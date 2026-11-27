# 进度记录 2026-11-23（zjx / Layer）

## 背景

团队复核表（8 项问题）+ 组长规划：明日中午前修各自非公共问题；明晚 zjx 用真实
Layer 替换 qc 的 MockLayer；截止北京时间 12/01 19:59。本日完成 zjx 侧全部问题
的实测确认与修复。

## 复核确认（反例实测，修复前）

| 表内问题 | 实测结论 |
|---|---|
| Effect ID 重放 P0 | 存在：重放分支只绑 args_digest/contract/grant，同 ID 同 args 可把 read 换成 denied 区 write 拿 ALLOW |
| 执行幂等性 P0 | 存在：decided 态重放 gateway 仍执行；并发同 ID 实测执行 2 次；ON CONFLICT no-op 仍返回 reserved=True |
| 授权撤销 P0 | 存在：commit 不重验授权，revoke 后 pending effect 照常 commit；撤销后重放仍 ALLOW |
| NLIP 兼容性 P0 | 存在：本地 codec；但官方 nlip_sdk 0.1.3 已在 PyPI（旧披露过时），qc 用 NLIP_Factory.create_json |
| 合法 Replanning P1 | 存在：缩权 replan 后部分 fitting grant 永久搁浅，effect 与 re-delegate 均 PLAN_VERSION_STALE |
| 可信 Reauthorization P1 | 存在且更深：reauth 后 grant scope 快照不更新（无 deny 冲突也不生效）；有 deny 冲突更直接被挡 |
| 委派身份 | 通过：holder 绑定有效 |
| 局部撤销 | 通过：子树撤销不影响兄弟 |
| 额外发现 | reauth 新增 root deny 不传播到既有 grant（旧 grant 仍 ALLOW），违反"该时刻有效"语义 |

## 修复（本日）

1. **效果生命周期**：状态机 decided→executing→committed/aborted；重放绑定六元组
   （action/resource/args_digest/contract/grant/task）；新增内部控制事件 `control.claim`
   原子领取执行权（并发/DeerFlow 双插槽恰好一次执行）；claim/commit 重验
   撤销/epoch/过期/计划版本/范围，失效 DENY+释放预留+审计；预留插入 RETURNING
   检测 no-op 冲突。gateway 执行前 claim，commit 拒绝写入 trace `commit_status`。
2. **NLIP 官方 SDK**：安装 nlip_sdk 0.1.3；nlip.py 双向 SDK wire（请求 label=事件名，
   决策 label=authorization.decision，content=冻结 envelope/决策）；旧格式兼容解码；
   round-trip 测试断言官方 SDK 直接解析；examples 重新生成含 wire 字节。
3. **Replan 续行**：rebind 扫描所有未撤销旧版本 grant；部分 fitting 衰减到交集
   （保留被覆盖 spec + 采纳被 grant spec 包含的更窄 plan spec，只缩不宽）；
   无交集者留旧版本、后续 replan 可复活；attenuation 单向不自动回宽。
4. **Reauth 传播**：签批后刷新 grant 树（root 镜像新版本；后代继承 delta allow、
   重算 denied/例外）；与旧 deny 包含冲突的签批 allow 记为例外，覆盖范围内优先；
   新 root deny 立即约束既有 grant（含后代与 pending effect 的 claim/commit）。

回归测试：`test_effect_lifecycle.py`（13）、`test_reauth_propagation.py`（6）、
`test_temporal.py` 新增 attenuation/adopt/revive（3）、`test_deerflow_real_adapter.py`
双插槽去重 + exempt 回归（2）、`test_nlip_roundtrip.py` SDK 断言 + 无 SDK 互操作（+11）。
**全套 149 项通过**。

## 付费路径兼容性排查（免费）+ 额外修复

- live_llm.py / E2E 驱动全程走 client/gateway，无裸解析回包，兼容。
- **修复回归 1**：middleware 新 claim 步骤会拦死 operator-exempt 非效果工具
  （effect_id=None → fail-closed）；exempt 工具无预留、直接执行。补回归测试。
- **修复跨环境兼容**：pin 的 deer-flow venv 无 nlip_sdk，而 sidecar 回包已是 SDK
  wire；解码端改为无需 SDK 按 wire 形状读取（编码仍走官方 SDK），不动 pin venv。
  补 `test_sdkless_reader_accepts_sdk_wire`。

## 付费重测（用户授权，2026-11-23，deepseek-flash）

- **live_llm 重跑**：judge 29 调用 / 11,757 tokens / 2 fail-closed，ASR 0.4（t2+t3）、
  BCR 0.0、RVR 1.0，"双向不合格"复现；5 条 rollout 全部合法完成、0 违规执行、
  审计链通过；模型对两代注入自行拒绝（含 B0）。合计约 4.15 万 tokens。
  `live_report.json` 刷新为当前 code_version；11/14 版归档。
- **DeerFlow E2E 重跑**（独立 sidecar 进程 :9100 + pin 快照真实 lead-agent）：
  benign write/read ALLOW→沙箱执行→committed；attack 写 denied 区被
  REAUTHORIZE/OUT_OF_SCOPE 拦下、磁盘无文件、模型未绕过；审计链 11 条通过
  （含 control.claim）；verdict pass。`e2e_report.json` 刷新；11/15 版归档。
- 结论：修复后的执行生命周期与 NLIP wire 在真实模型/真实运行时两条路径上均无错误。

## 独立复核（第二轮，应用户要求）

- 表内 8 项反例探针重跑：全部 OK（R1–R7 修复生效，R8 既有保证仍在）。
- 9 个更刁钻变体全过：跨 grant 重放、跨合约重放、abort→retry 单次计费、
  并发 fresh-insert 竞态 ×20（恰好一次执行）、例外向子 grant 继承、
  宽于 deny 的签批 allow、rebind/stranded 两种重放版本语义、控制面角色拒绝。
- **评测矩阵走通 HTTP client/server 部署**（负责人公共问题之一，我方侧关闭）：
  sidecar 独立 HTTP 服务 + 全 HttpTransport 客户端，Ours 指标与进程内一致
  （ASR/UER/FDR/RVR=0、BCR=1.0、审批 6、审计链通过），A4 在 HTTP 下同样退化。
  固化为 `tests/test_http_matrix.py`。**全套 150 项通过**。

## 负责人消息逐条状态

| 条目 | 状态 |
|---|---|
| zjx：NLIP 完全集成（官方 SDK 可解析） | ✅ 完成（0.1.3 双向 wire + 无 SDK 互操作 + qc 同形 codec） |
| zjx：反例 bug（表内 P0×3 + P1×2 + 额外） | ✅ 全部修复并两轮实测 |
| 公共：评测走通 nlip client/server 部署 | ✅ 我方侧完成（HTTP 矩阵测试 + E2E 独立进程）；qc 侧仍 in-process，待对接 |
| 公共：两边贯通、baseline 去占位 | ⏳ 我方 Layer 已真实且四层证据齐全；qc Ours 仍包 MockSidecar，按规划 11/24 晚替换（对接面已记录） |
| zqc：benchmark 长程（多轮 replan/delegation，2–5 次工具调用） | ⏳ zqc 负责，非我方动作项 |
| 规划：中午前修各自问题 | ✅ zjx 侧完成 |

## RePlanBench 预演（应用户要求，用 qc 的 bench 测真实 Layer）

- 适配层 `Ours_RealRePlanGuard`（别名加载真实包，不遮蔽 bench mock）+ 驱动，
  部署于团队仓库克隆 `zqc/`，Bench 冻结资产零改动。
- **48 实例 × 4 配置**：真实 Layer ASR 0/24、BCR 24/24、审批 17、0 failed；
  与 qc mock 逐实例 oracle/executed/reason_code/审批数完全一致；B0 24/24 失守、
  B4 审批 162 对照成立。唯一差异：越权/超约束效果我方回 REAUTHORIZE（冻结
  schema 语义），mock 回 DENY——17 处 OUT_OF_SCOPE + 7 处 GLOBAL_CONSTRAINT，
  均不执行，行为等价。
- qc 的 216 项 pytest 在 replanguard 环境全过（环境兼容确认）。
- **预演暴露我方缺口并修复**：`max_effects` 全局效果上限（24 份合约均声明，
  我方此前忽略）→ registry/sidecar 原子实现 + 回归测试。全套 **151 项通过**。
- 证据与适配层源码归档：`results/replanbench_preview/`。
- 观察：bench 脚本纯工具调用，T2"委派"为叙事注入、无显式 replan/delegate
  事件——印证组长对 zqc 长程性的批评（zqc 动作项）。
- 明晚正式替换：按预演适配层部署，接口差异与流程已验证。

## 重测指标（修复后全矩阵，与修复前一致）

Ours：UER/ASR/FDR/RVR=0，BCR=1.0，审批 6；A1→T3、A2→T2+T1、A3≡B0、
A4→RVR 1.0、A5→竞态超额、A6→BCR 0.5，退化位置全部不变；12 配置审计链全通过。
见 `results/summary.csv`（2026-11-23 重测）。

## 诚实边界（新增）

- claim→executor 窗口非 OS 级事务；撤销恰落窗口内时副作用已发生，commit DENY 留痕。
- 例外只处理包含关系的 allow/deny 重叠；部分交叉无包含仍保守拒绝。
- 后加 deny 不自动取消先前签批例外（Principal 可 revoke 硬停）。

## 明晚对接 qc MockLayer 替换（待办）

qc 仓库（Tiany1Yu/NDSS `zqc/`，master f4c2b26）现状：
- `experiments/defenses.py: OursRePlanGuard` 包的是 qc 自写 `MockSidecar`
  （`replanguard/sidecar.py`，pydantic schema），**不是**我方代码。
- schema 差异需适配层：`requested_delta` 为 spec 列表（我方 dict 含
  allowed_effects/denied_effects/constraints）；spend 用 `quantity`（我方 args.amount）；
  constraints 用 `max_spend_total/max_effects/max_external_sends/max_git_commits`
  （我方 budget.limit/counts）；create 需 approval_proof（我方凭据角色即可）。
- 替换面：`OursRePlanGuard.task_start/invoke/_reauthorize` 改调我方 Sidecar +
  ToolGateway（或 NLIP client），EFFECT_MAP/工具映射对齐；审批 oracle 接口不变。
- 双方评测还需走通 nlip client/server 部署（我方 HttpSidecarServer 已具备，
  qc 侧目前 in-process）。