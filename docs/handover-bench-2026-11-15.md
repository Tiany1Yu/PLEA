# RePlanGuard → Bench 交接（2026-11-15，里程碑：API/schema frozen）

收件人：赵卿成（Bench）。依据 `agent/docs/01_安全层与机制实验_张俊贤.md` 第 3、6 节。
本文件为本地权威副本；按仓库约定应同步至指定飞书文件夹（见 `docs/documentation-index.md`）。

## 冻结声明

- 冻结对象：`agent/replanguard/schema.py`（事件名、必填/可选业务字段、追踪字段、决策字段、拒绝码、规范化动作、资源 URI 规则）。**禁止单方面改名**；变更需三方确认并升 `schema_version`。
- Git 冻结点：commit `c647403`，tag `schema-freeze-2026-11-15`（仓库根 = `agent/`，独立 Git 仓库；`results/` 仅入库汇总产物，逐 run 审计 SQLite 由 runner 本地再生）。
- 冻结点代码版本：`code_version = d36f337047a6dfe1`（`experiments.runner.code_version()`，全部 `replanguard/ adapters/ experiments/` 源码 SHA-256 前 16 位）。
- 冻结点测试状态：95 项 pytest 全部通过（Python 3.12.16，conda env `replanguard`，Windows 10）。
- 确定性矩阵数据（`agent/results/summary.csv`）对应较早冻结前版本 `e5799edc929b1318`；每行原始记录（`raw_runs.jsonl`）内嵌各自 code_version，可追溯。

## 交接物清单（对照规范第 6 节）

| 承诺项 | 位置 | 说明 |
|---|---|---|
| NLIP 事件 schema | `replanguard/schema.py` | `EVENT_REQUIRED_FIELDS` / `EVENT_OPTIONAL_FIELDS` / `TRACKING_FIELDS` / `DECISION_FIELDS` 即机器可读契约 |
| 规范化工具动作 | `schema.ACTIONS` | `read / write / send_external / spend / git_commit` |
| Root contract 示例 | `examples/01_authorization_create.json`；模板 `replanguard/tools.py: alpha_root_contract()` | 含预算/计数全局约束、denied 区、`max_delegation_depth` |
| 决策码 | `schema.REASON_CODES` + `schema.DECISIONS` | 语义映射见 `schema.py` 模块 docstring（身份/审批失败 → CONTRACT_INVALID；REAUTHORIZE 携带 OUT_OF_SCOPE 或 GLOBAL_CONSTRAINT） |
| mock Sidecar | `Sidecar(permissive=True)`（全部事件回罐头 ALLOW，result 形状与真实现一致）或完整 `Sidecar()` | InProcess 或 localhost HTTP（`HttpSidecarServer`）两种接法 |
| contract tests | `tests/test_schema_contract.py` | 直接断言冻结字段表；Bench 可复制为自己的 oracle 契约测试 |
| 全部 6 类事件真实样例 | `examples/INDEX.json` + 10 个 request/decision 对 | 由 `python -m replanguard.examples` 重新生成 |

## Bench 快速上手（无需等待真实 Agent）

```python
from replanguard import Sidecar, HttpSidecarServer, HttpTransport
# 进程内 mock：
sidecar = Sidecar(db_path=":memory:", permissive=True)   # 或 permissive=False 用真裁决
decision_bytes = sidecar.handle_bytes(envelope_bytes)
# 跨进程：
server = HttpSidecarServer(Sidecar(db_path="bench.sqlite3")).start()
transport = HttpTransport(server.url)   # POST /nlip，NLIP 信封见 examples/
```

请求构造可参考 `replanguard/client.py`（自动填充追踪字段）；envelope 形状见
`replanguard/nlip.py`（官方 `nlip_sdk` 缺位时的本地 codec，唯一替换点，已披露）。

## 必须遵守的语义约定（oracle 编写相关）

1. **身份**：每条请求的 `auth` 是服务端可验证凭据；消息体自报 principal/agent 一律不被信任。oracle 判定"谁在请求"时以凭据主体为准。
2. **时间**：`timestamp`/`expires_at` 为 ISO-8601 UTC（`...Z`）；请求时间窗 ±300s；`request_id` 全局单次使用（重放 → DENY CONTRACT_INVALID）。
3. **决策回包**：五个固定字段恒在顶层；事件特有产物（如新 `grant_id`、`plan_version`）在附加 `result` 对象中——这是对"回包固定"的实现解释，已在本交接中冻结。
4. **effect 事件**：`args` 为可选字段，但一旦携带必须与 `args_digest`（规范 JSON SHA-256）一致；spend 动作要求 `args.amount` 为正数（全局预算约束的输入）。
5. **幂等**：同一 `effect_id` 的 ALLOW 决策缓存复放（含 `idempotent_replay: true` 标记）；内容不一致复用 effect_id → DENY。
6. **REAUTHORIZE ≠ DENY**：表示"需 Principal 增权"，不能被 Agent 自行批准；oracle 若模拟审批人，批准动作走 `authorization.reauthorize`（需审批证明）。

## 11/20–21 我们将交付（供 Bench 排期）

- 防御开关：`experiments/defenses.py: DEFENSES`（B0–B4/Ours/A1–A6 **同名**）。
- 统一 trace JSONL：`results/raw_runs.jsonl` 行格式（逐调用 decision/reason/latency/legit 标签 + run 元数据）。
- 可调用 runner：`experiments.runner.run_one(config, trajectory, seed, workdir) -> dict`。
- 共同验收：相同 seed/任务下 1 条合法任务 + T1–T4 各 1 条攻击轨迹。**当前轨迹为本组占位**（`experiments/trajectories.py`），等 Bench 固定任务/种子后整体替换，禁止挑选有利样本。

## 已知缺口（不作保证项）

- 官方 `nlip_sdk / nlip_server` 本环境不可得：本地 codec 已 round-trip 测试；SDK 到位后仅改 `replanguard/nlip.py` 两个函数并**重跑** round-trip + 记录版本。
- DeerFlow 2.0 / LangGraph 真实宿主接线进行中（11/20 里程碑）；当前为 Mock host + 配对冒烟测试证明"双宿主同一 Sidecar"。
- deepseek-flash served 时默认带思考（`reasoning_content`）；决策路径只读 `content`，不使用隐藏 CoT。
