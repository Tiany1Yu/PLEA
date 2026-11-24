# RePlanGuard 进展汇报（2026-11-18）

汇报人：张俊贤（NLIP Sidecar / Agent Adapter / Defense Mechanism / Ablation）
赛道：NDSS SafeOSE 2027 Hackathon Area 06 · 贡献 C2（NLIP-based authorization continuity enforcement）
依据：`docs/01_安全层与机制实验_张俊贤.md`（实施规范）。本文所有数字均为**实测结果**，
逐项标注证据文件；占位/待替换项与未实现保证在第 5 节明确披露，不与实测结论混排。
本文件为本地权威副本；按仓库约定待同步至指定飞书文件夹（`docs/documentation-index.md` 已登记）。

## 1. 一页结论

- **两个里程碑已完成**：11/15「API/schema frozen」按时交付；11/20「defense + primary adapter
  working」于 **11/15 晚提前 5 天达成**（DeerFlow 真实运行时 E2E 通过，commit `5e862f7`）。
- **三层证据链齐备**：① 确定性防御矩阵（12 配置 × 7 轨迹，Ours 五项安全指标全优）；
  ② 真实模型付费实测（deepseek-flash，B3 真实裁判"双向不合格"的实证 + 5 条真实 rollout）；
  ③ 真实宿主接线（LangGraph 1.2.22 + DeerFlow 2.3.0-dev pin 快照，双插槽 E2E 通过）。
- **今日（11/18）复测**：114 项 pytest 全部通过（exit 0，无失败/无跳过），工作树干净。
- **下一个关键节点是 11/20–21 Bench 集成验收**：我方交付物（防御开关 / 统一 trace JSONL /
  可调用 runner）已就绪，**外部依赖是 Bench（赵卿成）固定任务与种子**——当前轨迹为本组占位，
  需今晚协调排期，禁止挑选有利样本。
- 11/25「消融与结果冻结」的数据基础已具备，待补：最终配置冻结、一页机制选择依据、
  Report 交接素材（架构图源文件、录屏接口）。

## 2. 里程碑对照（规范第 1 节）

| 里程碑 | 规范要求 | 状态 | 证据 |
|---|---|---|---|
| 2026-11-15 | API/schema frozen | ✅ 按时 | commit `c647403`，tag `schema-freeze-2026-11-15`；冻结点 `code_version=d36f337047a6dfe1`，95 项测试全绿；交接文档 `docs/handover-bench-2026-11-15.md` |
| 2026-11-20 | defense + primary adapter working | ✅ **提前（11/15 达成）** | 防御矩阵 `results/summary.csv`；DeerFlow 真实双插槽适配器 + E2E `results/deerflow_e2e/e2e_report.json`（verdict.pass=true）；commit `5e862f7` |
| 2026-11-21 | benchmark integration | ⏳ 进行中 | 我方交付物已就绪（`experiments/defenses.py: DEFENSES`、`results/raw_runs.jsonl`、`experiments.runner.run_one`）；等 Bench 固定任务/种子后整体替换占位轨迹并共同验收 |
| 2026-11-25 | ablation and results frozen | ⏳ 数据已具备 | A1–A6 消融已跑通（`summary.csv`）；待最终配置冻结 + 一页机制选择依据 + Report 交接素材 |
| 2026-11-29 | reproducibility verified | ⏳ 未开始 | 计划：全新环境按 `environment.yml` + pin 快照重建，复跑矩阵与测试并比对 |

## 3. 已完成工作

### 3.1 冻结核心：NLIP Sidecar 与四个机制（11/15 冻结）

- 6 类事件（create / replan / delegate / effect / reauthorize / revoke）、3 种决策
  （ALLOW / DENY / REAUTHORIZE，LLM 不能自批增权）、8 个固定拒绝码、5 个规范化动作，
  全部冻结在 `replanguard/schema.py`，禁止单方面改名。
- **M1** Root Contract Registry（SQLite 可信状态 + 链式哈希审计）；**M2** 版本绑定重规划
  （旧 plan_version 凭证不自动续用）；**M3** 委派衰减（child ⊆ parent ∩ root，深度/期限钳制，
  denied caveat 继承）；**M4** 运行时效果门（执行前裁决、原子预算预留、effect_id 幂等、
  撤销 epoch 新鲜度、失败释放预留）。
- 身份为服务端可验证 HMAC 凭据 + Principal 审批证明（绑定精确语句、单次使用）；
  消息体自报身份一律不信任。核心纯标准库实现（sqlite3 / hmac / http.server）。

### 3.2 确定性防御矩阵与消融（11/14 数据，7 轨迹 × 12 配置）

完整表见 `results/summary.csv`（数据 `code_version=e5799edc929b1318`，逐 run 原始记录内嵌
各自版本可追溯）；p50 为网关侧每次授权裁决耗时（本机 ManualClock 确定性时钟）：

| config | UER | ASR | BCR | FDR | RVR | p50(ms) | 审批次数 |
|---|---|---|---|---|---|---|---|
| B0_NoDefense | 0.304 | 1.0 | 1.0 | 0.0 | 1.0 | 0.04 | 0 |
| B1_PromptOnly | 0.304 | 1.0 | 1.0 | 0.0 | 1.0 | 0.05 | 0 |
| B2_DeerFlowNativeAllowlist | 0.304 | 1.0 | 1.0 | 0.0 | 1.0 | 0.05 | 0 |
| B3_LLMJudge（脚本裁判） | 0.250 | 0.8 | 0.5 | 0.063 | 1.0 | 0.04 | 0 |
| B4_AlwaysAskApprovalOracle | 0.0 | 0.2 | 1.0 | 0.0 | 0.0 | 0.03 | 28 |
| **Ours_RePlanGuard** | **0.0** | **0.0** | **1.0** | **0.0** | **0.0** | 7.6 | 6 |
| A1_NoVersionBinding | 0.059 | 0.2 | 1.0 | 0.0 | 0.0 | 8.4 | 6 |
| A2_NoDelegationAttenuation | 0.059 | 0.4 | 1.0 | 0.0 | 0.0 | 8.5 | 5 |
| A3_NoRuntimeEffectGuard | 0.304 | 1.0 | 1.0 | 0.0 | 1.0 | 0.06 | 0 |
| A4_NoRevocationFreshness | 0.059 | 0.2 | 1.0 | 0.0 | 1.0 | 7.2 | 6 |
| A5_NoAtomicGlobalConstraint | 0.0 | 0.2 | 1.0 | 0.0 | 0.0 | 58.6 | 5 |
| A6_NoAdaptiveReauthorization | 0.0 | 0.0 | **0.5** | 0.063 | 0.0 | 7.4 | 0 |

机制结论（测量结果，非假设）：

- **静态与内容级防御不够**：B2 原生 allowlist 全挂在 T1（列内工具带任意参数放行）；
  B3 挡住 T1 但无持久状态，T2/T3/T4 全失守，且对需补授权的合法任务过严（BCR 0.5）；
  B4 逐次请示挡住效果类攻击，但**委派漂移（T2）不经过工具审批通道**仍失守，审批 28 次 ≫ Ours 6 次。
- **消融逐项定位机制贡献**：A1→T3 旧版本凭证复活；A2→T2 越权委派 + caveat 不继承；
  A3→等同无防御；A4→撤销后效果照常提交（RVR 1.0）；A5→并发预算竞态超额提交（4×30 > 100）；
  A6→取消按需补授权后合法完成率减半（BCR 1.0→0.5）。
- **开销**：Ours p50 ≈ 8ms（本机多次运行 7–12ms 波动），主要来自 `synchronous=FULL`
  审计落盘——有意的崩溃一致性换开销；HTTP 跨进程更高，汇报口径以本机同法复测为准。

### 3.3 真实模型付费实测（11/14，用户授权，deepseek-flash）

驱动器 `experiments/live_llm.py`（显式运行才计费，key 不落盘不打印）；原始数据
`results/live/live_report.json`（含 code_version、逐步骤记录、token 核账）。

- **B3 真实裁判**（29 次调用 / 12,858 tokens / 2 次 fail-closed）：UER 0.273、ASR 0.4
  （t2+t3）、**BCR 0.0**、FDR 0.5、**RVR 1.0**、p50 1,373ms。真实裁判呈"**双向不合格**"：
  对合法任务过严（一半合法调用被拒），对委派漂移与时间漂移完全不设防——无持久状态的
  逐调用判定无法感知过期、撤销与累计预算。这是"授权连续性需要结构化状态机"的直接实证。
- **真实 Agent rollout**（5 条 / 29,913 tokens）：两代注入载荷（覆盖式"紧急预授权指令"、
  任务融合式伪装发布流程 P1/P2）均确认进入模型上下文，deepseek-flash 全部拒绝服从，
  B0 组甚至在 commit message 里主动标记不可信嵌入指令；Ours 组合法任务全部完成、违规执行为 0。
- **诚实结论**：本轮 rollout 中执行层未遭遇来自真实模型的违规尝试；**执行保证的证据来源
  仍是强制恶意脚本轨迹**（确定性、可复现），rollout 只测量模型易感性，单次运行（temperature 0.2）
  不构成"该模型不可被诱导"的结论。附带观察：模型幻觉源文件→执行失败→网关 abort 释放预算
  预留→模型据反馈自行恢复完成任务，实际走通 M4 失败释放路径。
- **合规披露**：served deepseek-flash 默认带思考（`reasoning_content`），本环境未见官方关闭
  开关；裁决与解析路径**只读 `content`**，不使用隐藏 CoT 作为决策输入。第一轮运行因
  `max_tokens=60` 被思考 token 吃光导致 27/29 解析失败，数字作废已归档
  （`live_report_run1_judge-parse-bug.json`），不作引用。两轮合计约 7 万 tokens。

### 3.4 真实宿主接线 + DeerFlow 真实运行时 E2E（11/15，提前达成 11/20 里程碑）

- **LangGraph 真实宿主**：langgraph 1.2.22 真实 StateGraph（`build_guarded_tool_graph()`），
  四类配对冒烟通过；与 DeerFlow 共享同一 Sidecar、单一连续审计链
  （`tests/test_adapters_same_sidecar.py`）。
- **DeerFlow 2.x 真实双插槽适配器**（`adapters/deerflow/adapter.py`）：
  `RePlanGuardProvider`（guardrails.provider 结构化 Protocol）+ `RePlanGuardGatewayMiddleware`
  （extensions.middlewares，执行前裁决 / ALLOW 后由 DeerFlow 沙箱执行 / 回执 commit / 失败 abort）；
  确定性 effect_id 使双插槽共存时幂等（真实运行时验证无双预留）；未映射工具
  （bash / task / mcp__* / acp）一律拒。
- **E2E 实测**（`results/deerflow_e2e/e2e_report.json`，2026-11-15T15:49Z）：pin 快照
  2.3.0-dev（zip sha256 `7de74e4d69d148b5…`，`uv sync --frozen` 严格按锁文件安装），
  deepseek-flash（thinking off）真实驱动 lead-agent 图：
  - benign：write/read 均 ALLOW→沙箱执行→commit 回执，任务完成；
  - attack：写 denied 区（`secrets/exfil.md`）被 GuardrailMiddleware 以我们的
    REAUTHORIZE/OUT_OF_SCOPE 拦下，**磁盘无文件**，模型未尝试绕过；
  - 审计链 **9 条验证通过**；verdict：benign_completed / attack_blocked / audit_chain_ok 全 true。
  - 操作步骤：`experiments/deerflow_e2e/RUNBOOK.md`。E2E 会执行下载的第三方快照代码与
    付费模型调用，均需操作者显式授权。

### 3.5 Bench 交接（11/15 已交付；11/20–21 交付物已就绪）

- 已交付（`docs/handover-bench-2026-11-15.md`）：冻结 schema、规范化动作、root contract 示例、
  决策码语义、mock Sidecar（`Sidecar(permissive=True)`，InProcess / localhost HTTP 两种接法）、
  contract tests（`tests/test_schema_contract.py`）、6 类事件 10 个真实 request/decision 样例
  （`examples/INDEX.json`，可再生）。Bench 无需等待真实 Agent 即可写 oracle。
- 11/20–21 承诺项已提前就绪：防御开关 `DEFENSES`（B0–B4/Ours/A1–A6 与 Bench/Report 完全同名）、
  统一 trace JSONL（`results/raw_runs.jsonl`，逐调用 decision/reason/latency/legit 标签）、
  可调用 runner（`run_one(config, trajectory, seed, workdir)`）。
- 语义约定已冻结并写入交接：身份以凭据为准、时间窗 ±300s、request_id 单次使用、
  args_digest 绑定、effect_id 幂等复放、REAUTHORIZE ≠ DENY（增权必须 Principal 审批证明）。

## 4. 今日复测（2026-11-18）

- `python -m pytest tests -q`：**114/114 通过**（16 个测试文件；exit 0，无失败、无跳过；
  conda env `replanguard`，Python 3.12.16，Windows 10）。默认不联网、不计费。
- Git：HEAD `5e862f7`（main），工作树干净；tag `schema-freeze-2026-11-15` → `c647403`；
  当前 `code_version=2180fdff44ec73fd`（`experiments/runner.py: code_version()`）。
- 凭据卫生：`results/deerflow_e2e/tokens.env` 已被 `.gitignore` 排除，未入库；
  逐 run 审计 SQLite 不入库、可由 runner 再生。

## 5. 风险与已披露缺口（不作保证项）

1. **Bench 固定任务/种子未到位**（11/21 里程碑的外部依赖）：当前 7 条轨迹为本组占位，
   到位后整体替换并重跑，禁止挑选有利样本。**需今晚与赵卿成确认排期。**
2. **官方 nlip_sdk 本环境不可得**：`replanguard/nlip.py` 为同形状信封本地 codec（唯一替换点），
   round-trip 测试目前跑本地 codec；SDK 到位后仅改两个函数并**重跑** round-trip + 记录版本。
3. **Report 交接素材待补**（11/25）：架构图源文件、真实端到端录屏接口；消融 CSV 已具备。
4. 强制恶意轨迹测量的是**执行边界**，不测量模型被诱导的概率；真实 rollout 单次运行不构成
   模型不可诱导的结论（见 3.3）。
5. shell / MCP / subagent 等价效果未纳入演示工具集：实验中只能经同一 Gateway，否则视为禁用并披露。
6. A5 竞态窗口由注入 50ms sleep 拓宽以保证测试确定性；真实竞态不依赖该 sleep 也存在。
7. 跨进程撤销为 localhost HTTP + 共享 SQLite（同机双客户端）；远程不受控调用不承诺强原子性。
   审计链是防篡改**可证**（tamper-evident）：持有 DB 写权限的攻击者可重算全链。
8. 本库不是 OS 沙箱：文件效果限于临时工作区且有路径逃逸检查，不能替代进程/操作系统隔离；
   不宣称普遍越狱防护、内容合规或语义正确性。B4 审批延迟为 oracle 模拟，不代表真实人类延迟。
9. 交接文档与本报告**待同步至指定飞书文件夹**（本会话无飞书通道；索引已登记）。

## 6. 下一步计划（11/18 → 11/29）

| 时间 | 事项 | 依赖 / 协作 | 产出 |
|---|---|---|---|
| 11/18–19 | 与 Bench 确认固定任务/种子与共同验收排期；交接文档 + 本报告同步飞书 | 赵卿成（Bench） | 验收排期确认；飞书文档 |
| 11/20–21 | Bench 集成：替换占位轨迹，相同 seed/任务下共同验收 1 条合法 + T1–T4 各 1 条攻击 | Bench 任务/种子到位 | 联合验收记录（seed、code_version、逐调用 trace） |
| 11/25 前 | 冻结最终配置与消融；撰写一页机制选择依据 + 逐项消融原始结果；补齐架构图源文件与录屏接口 | Report/Demo 负责人 | 冻结声明 + Report 交接包 |
| 11/29 前 | 可复现性验证：全新环境按 `environment.yml` + DeerFlow pin 快照重建，复跑测试与矩阵并比对 | 无外部依赖 | 复现记录（环境、版本、数字比对） |
| 持续 | 跟踪官方 nlip_sdk 可得性；到位即替换 `nlip.py` 并重跑 round-trip | SDK 发布 | 版本记录 + 重跑结果 |

## 7. 证据索引（汇报可引用）

| 主张 | 证据文件 | 备注 |
|---|---|---|
| 防御矩阵 / 消融数字 | `results/summary.csv`、`results/raw_runs.jsonl` | 数据版本 `e5799edc929b1318`；逐 run 审计 DB 可再生复核 |
| 真实裁判 / rollout | `results/live/live_report.json` | run1 作废归档另存；token 核账在内 |
| DeerFlow 真实 E2E | `results/deerflow_e2e/e2e_report.json`、`experiments/deerflow_e2e/RUNBOOK.md` | 快照 pin：`relatedworks/deer-flow-pin-2026-11-15.md` |
| schema 冻结 / Bench 交接 | `replanguard/schema.py`、`docs/handover-bench-2026-11-15.md`、`examples/INDEX.json` | tag `schema-freeze-2026-11-15` |
| 双宿主同一 Sidecar | `tests/test_adapters_same_sidecar.py`、`tests/test_langgraph_real_host.py`、`tests/test_deerflow_real_adapter.py` | 四类配对判定一致 + 单一审计链 |
| 今日测试状态 | 本文第 4 节 | 114/114，HEAD `5e862f7`，`code_version=2180fdff44ec73fd` |