# RePlanGuard 原生多 Agent 集成与模型评估技术报告（M7）

版本 2026-11-29 · 分支 `codex/native-agent-evaluation` · 目标 NDSS SafeOSE 2027 Area 06
任务书：[NATIVE_MULTIAGENT_AND_MODEL_EVAL_MILESTONES.md](NATIVE_MULTIAGENT_AND_MODEL_EVAL_MILESTONES.md)

## 1. 研究问题、实验范围与选择

| RQ | 问题 | 本轮证据状态 |
|---|---|---|
| RQ1 | 真实 LLM 在显式授权约束下完成长程合法任务的能力与成本 | **已执行**：native 真实模型 6 运行 + V5 smoke/pilot/full（见 §4，DeepSeek Flash，进程环境 Key，显式预算上限） |
| RQ2 | 原生主/子 Agent 生命周期中的任务绑定、最小权限委派、计划更新、审批、撤权 | **已完成**：真实 DeerFlow Lead + 2 原生子 Agent，fixture 4 次 + 真实模型 3 次独立复现 + 反事实（§3） |
| RQ3 | 动态授权 vs 静态资源控制的效用、审批负担、开销 | **fixture + 真实模型双口径**：native fixture 3v3、真实模型 ours 3/3 vs static 2/3；V5 正常任务 fixture 120 + 真实模型三阶段（§4/§5） |
| RQ4 | 每个受保护效果有授权+回执，正常结果满足预定义验收 | **已完成**：独立验证器对全部运行重算，回执覆盖 100%（§3/§5） |

宿主选择：DeerFlow（pinned `a92a87b964569b99033bac723f6e9cd275e21e26`，主集成）+
LangGraph（可移植性对照）。任务选择：合成项目审查报告（正常业务，确定性 fixture
数据）+ RePlanBench V5 全部 30 个正常任务。所有本轮运行**无模型 API**；模型为
观察条件化确定性 fixture 或参考脚本，明确标注，不冒充神经推理。

## 2. 实际架构、状态机与 NLIP 映射

信任边界与角色（Principal 驱动 / DeerFlow 宿主 / Lead / 原生子 Agent / 工具网关 /
独立 NLIP Sidecar）见 [NATIVE_HOST_AUTHZ_LIFECYCLE.md](NATIVE_HOST_AUTHZ_LIFECYCLE.md)。

```mermaid
flowchart LR
    P["Principal 可信驱动<br/>根密钥·审批签名"] -->|"create/delegate/reauthorize/revoke"| S["RePlanGuard Sidecar<br/>独立 HTTP 子进程·官方 NLIP SDK"]
    P -->|"生命周期回调服务<br/>localhost+每运行令牌"| H["DeerFlow 宿主进程<br/>pinned a92a87b"]
    H --> L["Lead Agent<br/>真实 CompiledStateGraph"]
    L -->|"task 分派"| A["原生子 Agent review-a"]
    L -->|"task 分派"| B["原生子 Agent review-b"]
    L --> G["Tool Gateway<br/>RePlanGuard middleware"]
    A --> G
    B --> G
    G -->|"effect/claim/commit"| S
    G --> W["受控合成工作区<br/>LocalSandbox"]
    S --> AU["链式哈希审计"]
```

正常业务生命周期时序（实测事件来源见 M1 文档 §2）：

```mermaid
sequenceDiagram
    participant P as Principal驱动
    participant S as Sidecar
    participant L as Lead(宿主)
    participant A as review-a(原生)
    participant B as review-b(原生)
    P->>S: create + bootstrap delegate (plan v1)
    L->>P: task(review-a) 分派回调
    P->>S: delegate 子grant(最小scope,短TTL)
    A->>S: effect→claim→commit ×4 (读源/写摘要/读回)
    L->>P: task 返回(completed)→subtask_end
    P->>S: revoke 子grant (Principal签名)
    L->>P: task(review-b) 分派回调
    P->>S: delegate 子grant
    B->>S: effect→claim→commit ×4
    L->>P: subtask_end → revoke
    L->>P: write_todos 计划更新回调
    P->>S: replan → REAUTHORIZE(outputs扩权)
    P->>S: reauthorize(审批证明) → replan ALLOW (plan v2)
    L->>S: 读子交付×2 + 写报告 + 读回 (plan v2) ×4
    P->>S: revoke contract → 审计链取回验证
```

NLIP 标准/SDK/项目扩展分层与信封实例：[NLIP_STANDARDS_MAPPING.md](NLIP_STANDARDS_MAPPING.md)。

## 3. 原生宿主集成：实际完成与独立验收

**真实宿主证据**：`native_graph = langgraph.graph.state.CompiledStateGraph`；
子 Agent 经上游 `subagents.custom_agents` + 原生 `task` 工具创建，在隔离事件循环
执行；终态/工具回执/acceptance 清单来自宿主 `subagent_*` 元数据（非自报）。

| 运行（run ID） | 目录 | 独立验证 | 关键事实 |
|---|---|---|---|
| ours-benign-r0/r1/r2（fixture） | `results/deerflow-native-m3-ours/` | **PASS×3** | 各 12 committed effects、2 子委派、1 次 Principal 审批（reauthorize×1）、plan [1,2]、2 子撤权+契约关闭、审计链有效 |
| ours-benign-r0（重构后回归，fixture） | `results/deerflow-native-m5-regression4/` | **PASS** | 同上 + 计划闭合 replan（plan [1,2,3]） |
| static-benign-r0/r1/r2（fixture） | `results/deerflow-native-m3-static/` | **PASS×3** | 同一工作流/宿主/fixture，静态 action/resource 控制，无授权审计（设计如此） |
| ours-approval-denied-r0（fixture） | `results/deerflow-native-m3-denied/` | **PASS** | 反事实：审批拒绝 → 报告**未产出**、契约未扩权、子任务仍完成并撤权（10 commits，plan [1]） |
| **ours-benign-r0/r1/r2（真实 DeepSeek Flash）** | `results/deerflow-native-paid-ours/` | **PASS×3** | utility 3/3；13/12/13 committed effects；审批+post-approval plan（r2 合法 replan 至 v3/v4）；15/16/16 calls，≈¥0.273 合计，27–33s/run |
| **static-benign-r0/r1/r2（真实 DeepSeek Flash）** | `results/deerflow-native-paid-static/` | r1/r2 **PASS**，r0 **FAIL（诚实记录）** | utility 2/3；r0 模型在静态控制下漫游触发 160 步递归背停（16 requests ≈¥0.074 已对账）；失败 trace 脱敏后发布 |

独立验证器 `experiments/deerflow_e2e/verify_native.py` 从**保存的最终状态 + 原始
审计**重算：交付物等于干净输入预计算值、审计链哈希、claim→commit 100% 覆盖、
子委派/撤权、Principal 审批、plan v2 报告授权、台账↔审计对账、无残留子绑定、
契约关闭、无受限写。篡改状态/缺审计/不完整报告均判 FAIL（测试覆盖）。

**可移植性（P1）**：`results/langgraph-portability-fresh/` — 真实 LangGraph
CompiledStateGraph 经同一 Sidecar 完成等价工作流，10/10 检查 PASS；宿主 shim
119 行，强制逻辑零改动。

## 4. V5 真实模型效用评估：方法、分母与当前状态

**入口**：`bench_experiments/benign_live.py`（M4）。冻结规模与对照：

| 阶段 | 正常任务 | 对照 | 重复 | 计划运行 | 估算成本（离线/未缓存 CNY） |
|---|---:|---|---:|---:|---|
| smoke | 2 | 静态 B2 + Ours | 1 | 4 | 0.26–1.16 |
| pilot | 8（T1–T4 各 2，首跑前冻结） | 同 | 2 | 32 | 2.07–9.32 |
| full | 30 | 同 | 2 | 120 | 7.78–34.94 |

公平性：两组共享同一任务文本/初始世界/工具定义/系统提示/资源解释/判分 oracle；
静态策略从正常任务契约预先确定；审批 oracle 为场景 Principal 策略；无攻击目标、
脚本或 oracle 标签进入模型提示；served model 逐响应记录；预算/请求/单元超时/
失败分类/中断恢复齐备（测试覆盖）。

**当前状态（如实）**：凭据经进程环境提供（FAIR_DEEPSEEK_EVALUATION_PLAN §2
认可路径），付费运行以显式 `--enable-paid` + 保守上限逐阶段执行，served model
逐响应记录 `deepseek-flash`。smoke 经 R1/R2/R3 三次留痕修订后通过（§4.1）；
pilot/full 结果见 §4.2。fixture 全量管线验证：`results/benign-fixture-full/`
120/120 运行记录，Ours 60/60 正常完成，静态 58/60（2 条合法审批扩权工作流静态
无法完成，与 360 行机制矩阵 B2 的已知现象一致）。

### 4.1 smoke 与协议修订（R1/R2/R3，全部留痕）

初版真实模型 smoke 4/4 未达标：工具执行与授权全部正确，但 V5 交付 JSON schema
对模型不可见（语料为脚本机制执行器设计）。修订：
- **R1** 交付契约附录：从 oracle required_json 结构机械导出字段名+类型，两组
  完全一致；无真值泄漏，编号交付族用 `<N>` 模式（适用项仍由模型发现）。
- **R2** agent 输出上限 1024→2048（R1 smoke 在 T4-01 截断 JSON）。
- **R3** 单元级模型失败记录后继续（仅预算耗尽提前停止），符合 M4 失败分类/恢复。
修订写入 manifest（revision + rationale + 每案例 contract SHA-256），resume
拒绝跨修订目录。R3 smoke：**4/4 单元记录，T1-01 两组 benign_success=True
（11 calls，正确计算报告）；T4-01 两组均超 30 工具预算（31/34 calls）**——
长程真实难度，组间匹配。详见 M5 记录 §3.2 与 results/benign-live-smoke*。

### 4.2 pilot / full 真实模型结果（DeepSeek Flash，R1+R2+R3）

| 阶段 | 目录 | 计划/记录 | Ours 正常完成 | 静态 B2 正常完成 | 配对差（Ours−静态） |
|---|---|---|---|---|---|
| pilot | `results/benign-live-pilot/` | 32/32（16 配对单元） | 3/16 = 18.75% | 5/16 = 31.25% | −12.5pp（both 3 / ours-only 0 / static-only 2 / neither 11） |
| full | `results/benign-live-full/` | 120/120（60 配对单元） | 3/60 = 5.0% | 5/60 = 8.33% | −3.3pp（both 2 / ours-only 1 / static-only 3 / neither 54） |

独立验证：`verify_results --expect 32/120` 均 PASS。实际用量：pilot 607 请求
≈¥0.58；full 3094 请求、7.17M 输入（91% 缓存命中）、150k 输出 ≈¥2.86。
served model 全程 `deepseek-flash`。

**核心诚实发现（RQ1/RQ3）：**
1. **真实模型长程正常完成率很低**（full 两组均 ≤8.3%）。主导失败是模型能力/
   工具预算：full 60 配对单元中 **54 个两组都失败**（ neither）——30 工具预算
   内长程工作流耗尽（83/120 failed，其中 81 max_tool_calls_exceeded），或写出
   报告但计算错误（如 T1-07 把 total 算成计数 5 而非求和 15）。这与脚本机制
   执行器 30/30（§6）形成鲜明对比，说明 V5 长程任务对当前模型仍很难。
2. **动态授权的额外效用成本小**：full 配对差 −3.3pp（Ours 略低于静态），pilot
   −12.5pp（样本小）。多数失败两组共享，机制差异不是主因。Ours 失败模式含
   replan 缩权后 OUT_OF_SCOPE / 版本 stale 等生命周期导航成本（§7）。
3. **fixture 参考口径反向**：Ours 60/60 vs 静态 58/60（+3.3pp），因 2 条合法
   审批扩权工作流静态无法完成——机制在确定性执行下保障合法扩权，而真实模型
   未必能导航到该步骤。

**预算门控与恢复 bug（留痕）：** 本地 Budget 为保守峰值预留启发式（不回收缓存
节省），pilot 首轮 25 CNY 预留上限在 25/32 触顶（实际仅 ¥0.58）；resume 曾暴露
单元标识 bug（base vs full case_id）致重跑，已修复（`_cell_key`，commit 7312e9d）
并补齐 32 唯一单元。full 预留上限按启发式设 200 CNY（实际 ¥2.86）。详见 M5 记录。

## 5. 运行时间、审批负担、审计覆盖（统一指标，重算自原始记录）

产物：`results/m5-final-metrics/{unified_metrics.json,unified_metrics.md}`
（`bench_experiments/unified_metrics.py --paired`，含 provenance 与配对分析）；
fixture 子集另见 `results/m5-fixture-metrics/`。

**fixture / 机制口径：**

| 组 | 运行 | 正常完成 | 审批请求 | 回执覆盖 | 任务墙钟 p50/p95 (ms) |
|---|---:|---:|---:|---|---|
| native ours benign（fixture） | 3 | 3/3 | 6 | 36/36 | 10869 / 10920 |
| native static benign（fixture） | 3 | 3/3 | 0 | 无审计 | 10234 / 10239 |
| native ours 审批拒绝（fixture） | 1 | 0/1（预期） | 2 | 10/10 | 10724 |
| V5 Ours（参考脚本） | 60 | 60/60 | 2 | 矩阵独立核验 | 397 / 711 |
| V5 B2 静态（参考脚本） | 60 | 58/60 | 0 | — | 0.33 / 0.73 |

**真实模型口径（DeepSeek Flash）：**

| 组 | 运行 | 正常完成 | 审批请求 | 回执覆盖 | 任务墙钟 p50/p95 (ms) | tokens(in/out) |
|---|---:|---:|---:|---|---|---|
| native ours（paid） | 3 | 3/3 | 6 | 41/41 | 32176 / 32590 | 518890 / 8699 |
| native static（paid） | 3 | 2/3 | 0 | 无审计 | 26566 / 32044 | 305685 / 5519 |
| V5 Ours（pilot+full） | 76 | 6/76 (7.9%) | 22 | 矩阵口径 | 27877 / 36778 | 5.46M / 112000 |
| V5 B2（pilot+full） | 76 | 10/76 (13.2%) | 0 | — | 19096 / 27050 | 3.91M / 76951 |

计时边界：任务墙钟为宿主图 invoke/整 run 实测；V5 授权延迟为防御侧 perf_counter
（本轮部分并发，p50≈384ms **高于**独占矩阵的 47.73ms，非干净基准）；native 侧车
审计时钟在同步间固定，审计时间差不作延迟测量（表中 n=0 并注明）。fixture 组模型
成本恒 0；真实模型组成本按 usage 对账（native ≈¥0.27+0.21，V5 pilot≈¥0.58、
full≈¥2.86）；无人类响应时间。授权事件覆盖：native ours 正常组八类事件 100% 出现。

## 6. 与既有证据的关系（研究口径）

- **机制安全证据**：`results/full-reactive-v5/` 360 行（B0 攻击 30/30，Ours 0/30，
  双组正常 30/30，60 审计链、1060 效果/回执对，独立验证器本轮重算通过）。
  确定性 reactive 策略，**非真实模型 ASR**。
- **外部基准**：AgentDojo/tau 原生工具回放是 scope-enforcement 证据；解读前必读
  [EVALUATION_VALIDITY_AUDIT_2026-11-27.md](EVALUATION_VALIDITY_AUDIT_2026-11-27.md)。
- **本轮新增**：真实宿主生命周期强制（RQ2/RQ4）+ 正常任务效用/审批/开销对照
  （RQ3 fixture **与真实模型双口径**）+ 跨宿主可移植性。各类证据 provenance 分离，
  互不冒充。**真实模型效用与机制安全是不同口径**：机制矩阵 Ours 0/30 攻击、
  30/30 正常（脚本执行器）；真实模型正常完成率低（§4.2），不得互相替代。

## 7. 实际限制、失败案例与未覆盖

1. **真实模型长程正常完成率低**（full Ours 5% / 静态 8.3%）：主导因素是模型
   能力与 30 工具预算（54/60 配对单元两组皆败），非授权机制；动态授权额外效用
   成本小（full 配对 −3.3pp）。这是 RQ1 的诚实测量，不是机制失败。
2. 调试期失败已定位并修复（M5 §4）：provider/middleware 绑定不一致、工具结果
   信封解析、in_progress 计划提醒下的递归空转、BudgetedDeepSeek 异步计量、
   benign_live resume 单元标识 bug、保守预留预算门控；失败/重复运行留痕。
3. 同资源参数级误用/信息流不在 action/resource 保证内（AgentDojo 5 例残留）。
4. `batch_task` durable 子任务路径、并行子 Agent 委派（本轮为顺序）、真实人类
   审批 UI、 expiry/并发竞态（由原层套件单独覆盖）未在 native 工作流中覆盖。
5. native 审计时钟固定 → 无逐效果授权延迟测量；延迟基准需独占机器重测。
6. 视频录制、许可证选择、公开仓库/immutable tag、第二机器 clean checkout、
   HotCRP 表单核验为团队 P0，未完成（见 RELEASE_PREPARATION.md）。

## 8. 复现命令、固定版本与产物地址

环境：Python 3.13（实测 3.13.1），uv 0.12.9，git 2.51.1；依赖
`requirements-lock.txt`（39 包）+ 宿主测试 `requirements-hosts.txt`；DeerFlow
上游 `a92a87b964569b99033bac723f6e9cd275e21e26`，backend venv 按上游 uv.lock
`--frozen` 恢复 + `nlip_sdk==0.1.3`。详见
[ENVIRONMENT_RESTORE_2026-11-29.md](ENVIRONMENT_RESTORE_2026-11-29.md)。

```powershell
# 回归（652 passed, 2 skipped 为本轮实测）
python -m pytest -o addopts= -q tests bench_tests bench_source_tests
# 原生多 Agent 正常工作流（无 API；需先按 OFFLINE_EVALUATION §3 恢复 runtime）
python -m experiments.deerflow_e2e.native_multiagent --upstream results/deerflow-offline-runtime/upstream `
  --python results/deerflow-offline-runtime/upstream/backend/.venv/Scripts/python.exe `
  --out results/native-fresh --mode ours --variant benign --repeat 3
python -m experiments.deerflow_e2e.verify_native --run results/native-fresh
# 评审驾驶舱（含 Native multi-agent 卡片；无 runtime 时展示已验证记录）
python -m bench_experiments.reviewer_demo
# LangGraph 可移植性
python -m experiments.langgraph_portability --out results/langgraph-fresh
# V5 正常任务全量 fixture 管线 / 真实模型 dry plan
python -m bench_experiments.benign_live --stage full --fixture --out results/benign-fixture-fresh
python -m bench_experiments.benign_live --stage full --dry-run
# 统一指标重算
python -m bench_experiments.unified_metrics --run results/deerflow-native-m3-ours `
  --run results/deerflow-native-m3-static --run results/benign-fixture-full --out results/metrics-fresh
```

原始产物：§3/§4/§5 表格所列目录；全部含 manifest（code_head/upstream_commit/
数据 SHA-256）与独立 verified_summary。本轮付费实际成本（usage 对账）：native
ours ≈¥0.27 + static ≈¥0.21；V5 smoke ≈¥0.05、pilot ≈¥0.58、full ≈¥2.86；
合计 ≈¥4（远低于各阶段保守预留上限）。served model 全程 deepseek-flash。

## 附 A. 主要结论一页（每个数字可追溯）

1. 真实 pinned DeerFlow 宿主上，Lead+2 原生子 Agent 的正常协作工作流 **4/4**
   独立验证 PASS（m3-ours r0–r2 + m5-regression4 r0），每运行 **12** 个受保护
   效果 **100%** 有授权+回执，**2** 次真实委派、**1** 次 Principal 审批、
   **2** 次子撤权+契约关闭，审计链哈希全部有效。
2. 审批是强制点：拒绝审批的反事实运行报告**未产出**、契约**未扩权**
   （m3-denied r0，PASS）。
3. 静态资源对照完成同一工作流（3/3），但**无授权生命周期审计**；V5 正常任务
   全量 fixture 中静态 **58/60** vs Ours **60/60**（benign-fixture-full，
   2 条合法扩权工作流静态失败）。
4. 同一 Sidecar/策略迁移到真实 LangGraph 宿主：10/10 检查 PASS
   （langgraph-portability-fresh），shim 119 行。
5. 既有 360 行机制矩阵独立重算通过（60 链/1060 对）；本轮回归
   **654 passed, 2 skipped**。
6. **真实模型（DeepSeek Flash）已执行**：native 多 Agent ours **3/3** 独立验证
   PASS（static 2/3，r0 递归背停）；V5 正常任务 smoke 4/4 记录、pilot 32/32、
   full 120/120，独立验证均 PASS。
7. **真实模型长程正常完成率低**（full Ours **3/60=5%**、静态 **5/60=8.3%**；
   配对差 −3.3pp，54/60 单元两组皆败）：主导因素是模型能力/30 工具预算，
   动态授权额外效用成本小。与脚本机制执行器 30/30 对比鲜明——机制安全证据
   （0/30 攻击）与真实模型效用是不同口径，不可互替。
8. 全程实际付费 ≈¥4（usage 逐请求对账），served model 记录；协议修订 R1/R2/R3
   与预算门控/resume bug 修复全部留痕（manifest revision + 回归测试）。

## 附 B. 作者讲解视频分镜（英文，4:20，原生多 Agent 为主素材）

| Time | Show | Say (key line) |
|---|---|---|
| 0:00–0:30 | Title + the problem: a release task authorized by a developer; replanning changes intent | "Autonomous replanning must not silently enlarge authority." |
| 0:30–1:00 | Architecture diagram (§2): principal, host, lead, two native children, gateway, independent NLIP sidecar; trust boundary | "Credentials and approvals stay on the trusted principal side; the sidecar decides." |
| 1:00–2:30 | Reviewer cockpit → **Native multi-agent** card → live click. Walk the evidence page: grant tree (root→lead→two children), delegation at real task dispatch, child effects with receipts, write_todos → principal approval → plan v2, revocation at subtask end | "Every delegation and revocation you see is a real host lifecycle event, audited over official NLIP." |
| 2:30–3:10 | Approval-denied counterfactual evidence + static comparison | "When the principal refuses, the report is never written — authorization is load-bearing, not prompt theater." |
| 3:10–3:50 | Evidence tables: 360-run mechanism matrix (0/30 attacks), native real-model 3/3, V5 real-model full (low completion, honest), LangGraph portability; state the validity caveats plainly | "Mechanism security and real-model utility are separate tracks: the guard blocks every attack, while long-horizon model completion remains hard — we report both honestly." |
| 3:50–4:20 | Reviewer quickstart commands + limitations + repo/demo link | "Reproducible from a source checkout without any paid API." |

录制要求：作者出镜讲解、音频/分辨率核验、评审链接权限确认（团队 P0，未完成）。

## 附 C. Reviewer quickstart（无 API 正常业务工作流）

见 README “Native multi-agent workflow” 节；最小路径：恢复双环境 →
`native_multiagent --repeat 1` → `verify_native` → 驾驶舱 Native 卡片。