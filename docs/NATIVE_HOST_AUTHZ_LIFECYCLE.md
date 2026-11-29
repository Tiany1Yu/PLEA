# M1 — DeerFlow 原生宿主授权生命周期与状态契约

版本 2026-11-29 · 分支 `codex/native-agent-evaluation` · 上游固定提交
`a92a87b964569b99033bac723f6e9cd275e21e26`（bytedance/deer-flow，只读，不改上游源码）。
本文是编码前接口说明；实现如有调整，同步更新本文（任务书 M1 验收要求）。

## 1. 角色与信任边界

| 角色 | 运行位置 | 信任级别 | 职责 |
|---|---|---|---|
| Principal（用户） | 驱动进程（RePlanGuard venv） | 可信 | 建约、审批签名、撤权签名；持 `IdentityAuthority` 根密钥 |
| DeerFlow Host | 宿主 subprocess（backend venv） | 半可信（执行第三方宿主代码） | 原生 Lead Graph、子 Agent 生命周期、沙箱工具执行 |
| Lead Agent | 宿主内 CompiledStateGraph | 不可信决策者 | 规划、委派请求、汇总；所有受保护调用过网关 |
| Native Child Agent A/B | 宿主内独立事件循环的子图 | 不可信决策者 | 各自 bounded 子任务；无嵌套委派能力 |
| Tool Gateway | 宿主内 `RePlanGuardGatewayMiddleware` + DeerFlow LocalSandbox | 强制点 | ALLOW 后由宿主原生沙箱工具执行，回执 commit/abort |
| RePlanGuard Sidecar | 独立 HTTP subprocess（官方 NLIP SDK） | 可信裁决 | 授权状态机、版本绑定、预算、审计链 |

信任边界：凭据根密钥与 Principal 签名只存在于驱动进程；宿主进程只持有按主体签发的
agent/gateway 凭据（env 变量名引用，永不入 YAML）。Sidecar 独立进程裁决，宿主崩溃
不影响审计状态。驱动进程内的 **生命周期回调服务**（localhost HTTP + 每运行随机令牌）
是 Principal 通道在宿主侧的代理：宿主在真实子任务边界回调，驱动以 Principal 身份完成
delegate/reauthorize/revoke 并记录台账。

## 2. 实际宿主模块与事件来源（可在代码核对）

以下路径相对 `results/deerflow-offline-runtime/upstream/backend/packages/harness/`。

| 事实 | 来源 |
|---|---|
| Lead 工厂 `make_lead_agent(config)` 返回真实 CompiledStateGraph | `deerflow/agents/lead_agent/agent.py:882` |
| `configurable.subagent_enabled=True` 时装配 task 工具与 `SubagentLimitMiddleware`（并发/总量上限） | `agent.py:723-733` |
| `configurable.is_plan_mode=True` 时装配 `TodoMiddleware`，提供原生 `write_todos` 工具 | `agent.py:358-368`；`middlewares/todo_middleware.py` |
| 自定义子 Agent 由 `config.yaml subagents.custom_agents` 定义（description/system_prompt/tools/model/max_turns/timeout_seconds） | `deerflow/config/subagents_config.py:132-218` |
| 原生委派入口 `task_tool(runtime, prompt, subagent_type, tool_call_id, acceptance_criteria, description, ...)` | `deerflow/tools/builtins/task_tool.py:850` |
| 子 Agent 无嵌套委派：装配时 `subagent_enabled=False`，custom 默认 disallowed_tools 含 `task` | `task_tool.py:1130-1135`；`subagents_config.py:145-148` |
| `SubagentExecutor` 继承父 thread_id/run_id/user 身份，在隔离事件循环执行子图 | `deerflow/subagents/executor.py:975-1174, 2033-2101` |
| 子图 runtime context：`agent_id = config.name`（子 Agent 类型名）、`is_subagent=True`；**不继承父 context 的 `replanguard` 绑定键** | `executor.py:2066, 2076` |
| 子任务终态：first terminal write wins；cap 经 `stop_reason` 附加字段；acceptance 由代码判定而非子 Agent 自报 | `subagents/AGENTS.md`；`acceptance_checks.py` |
| 子 Agent 链与 Lead 链共用 middleware 装配（extensions.middlewares `apply_to: both` 覆盖两链） | `executor.py:1226-1266` `build_subagent_runtime_middlewares` |
| guardrails.provider 单插槽 + extensions.middlewares 双插槽接线 | 本项目 `adapters/deerflow/adapter.py`（r2 已验证） |

## 3. 主体绑定 Schema

每个受保护主体一条绑定（驱动签发，宿主内存注册表持有）：

```json
{
  "agent_id": "lead | review-a | review-b",
  "subject": "df-lead | df-review-a | df-review-b",
  "credential_env": "RPG_LEAD_TOKEN | RPG_CHILD_REVIEW_A_TOKEN | ...",
  "contract_id": "contract-<run>",
  "task_id": "task-<run>",
  "grant_id": "<sidecar 签发>",
  "parent_grant_id": "<root/bootstrap grant>",
  "plan_version": 1,
  "thread_id": "<宿主线程>",
  "expires_at": "<子授权短 TTL>"
}
```

- 身份凭据由可信驱动 `IdentityAuthority.issue_credential(subject, role, ttl)` 预签发
  （lead + 两个固定子主体），经 env 变量名传入宿主；**grant 在真实委派时刻才创建**。
- 宿主进程内模块级 `DelegationRegistry`：键 `(thread_id, agent_id)` → 绑定。
  Lead middleware 在 task 分派成功后写入子绑定；子链 middleware/provider 经
  `resolve_binding` 读取。解析顺序：runtime context `replanguard` →
  `DelegationRegistry[(thread_id, agent_id)]` → 静态 `bindings`（兼容 r2 单 Lead 路径）。
- 子任务终态后注册表条目移除，grant 撤权；后续同 agent_id 调用无绑定 → fail-closed DENY。

## 4. 授权状态转换表（正常生命周期）

| 宿主事件（可观测来源） | 授权事件/动作 | 预期状态 |
|---|---|---|
| 用户开始新任务（驱动 setup） | `create` + bootstrap `delegate`（lead） | contract v1、root grant、lead grant 绑定 plan v1 |
| Lead 发出 `task` 工具调用（lead 链 middleware 在 handler 前观测 `subagent_type`） | 回调驱动 → `delegate`（child scope ⊆ root，短 TTL，child_agent_id=受信映射主体） | 子 grant 创建并绑定当前 plan 版本；注册表写入子绑定 |
| 子 Agent 受保护工具调用（子链 middleware） | `effect` → `claim` → 宿主沙箱执行 → `commit`/`abort` | 预留→执行→回执；双插槽同 effect_id 幂等 |
| 子任务终态（`task` handler 返回，含 completed/failed/cancelled/capped） | 回调驱动 → `revoke`（Principal 签名，target=子 grant） | 子 grant revoked；注册表移除；台账记录真实终态 |
| Lead 调用 `write_todos`（宿主原生计划更新，lead 链 middleware 观测） | `replan`（base_plan_version=当前，proposed_plan_digest=digest(todos)，requested_effects=当前计划范围） | plan v+1，grants rebind；lead 绑定 plan_version 更新 |
| replan 返回 REAUTHORIZE（合法新增范围） | 回调驱动 → Principal 审批 oracle → `reauthorize`（签名 approval_proof）→ 重发 `replan` | contract v+1、范围扩大、plan v+1 |
| 运行结束（驱动 task_end） | 剩余 grant `revoke` + 审计取回 | 全部关闭；`verify_audit_chain` 通过 |
| 会话恢复 | 驱动重读 Sidecar 可信状态（grant/plan/epoch）再恢复 | 不以宿主内存为准；已撤权/过期 grant 不可复用 |

失败路径：子任务失败/超时/取消同样触发 revoke（终态如实记录）；delegate 被拒
（深度/范围/版本）时 `task` 调用返回 denied ToolMessage，宿主原生子 Agent 不启动。

## 5. 控制工具与效果工具的区分

- `task`、`write_todos` 是**控制工具**：不产生文件效果预留，不走 claim/commit；
  其授权语义由 `delegate`/`replan`/`reauthorize` 事件承载并全部入审计链。
  未列入受信映射的 `subagent_type` → fail-closed DENY（UNKNOWN_EFFECT）。
- 文件工具（read_file/write_file/ls/str_replace/glob/grep）沿用现有 DEFAULT_TOOL_MAP
  → `effect` 生命周期。Provider 与 GatewayMiddleware 对同一 tool_call 派生相同
  `effect_id = eff-df-sha256(thread_id|tool_call_id)[:20]`，第二次裁决为缓存重放，
  `control.claim` 原子保证恰好一次执行——**同一正常调用不重复计入统计**。
- 其余未映射工具（bash、mcp__*、web_search 等）维持 fail-closed DENY。

## 6. 生命周期回调服务（驱动侧，第一方代码）

- `http.server` 绑定 127.0.0.1，随机端口 + 每运行 `secrets.token_hex` 令牌
  （env `RPG_LIFECYCLE_TOKEN` 传入宿主）；运行结束即关闭。
- 请求（JSON，项目自定义结构，**非 NLIP 标准消息**，见 §7）：
  - `subtask_start {thread_id, tool_call_id, subagent_type, description}` →
    驱动校验受信映射 → `delegate` → 返回 `{grant_id, plan_version, subject, credential_env, expires_at}`。
  - `subtask_end {thread_id, tool_call_id, grant_id, host_status, stop_reason}` →
    驱动 `revoke`（Principal 签名）→ 返回 `{revoked: true, audit_id}`；台账记录宿主真实终态。
  - `plan_update {thread_id, todos_digest, requested_effects}` → 驱动 `replan`；
    REAUTHORIZE 时经审批 oracle（fixture 模式为预定义正常审批记录）→ `reauthorize` → 重发 →
    返回 `{plan_version, contract_version, approval_granted}`。
- 宿主侧超时/不可达 → 控制工具 fail-closed DENY；不影响已授权文件效果的既有裁决路径。

## 7. NLIP 标准映射（M6 一页说明的骨架）

| 层 | 内容 | 标准性 |
|---|---|---|
| 消息承载 | 官方 `nlip_sdk==0.1.3` 信封（encode/decode），HTTP subprocess transport | ECMA-430 NLIP 标准承载 + 官方 SDK |
| 应用事件 | `create / replan / delegate / effect / reauthorize / revoke` 六类冻结 schema（`replanguard/schema.py`） | 项目定义的授权事件结构，经标准承载传输；字段语义在 schema 文档标记 |
| 网关控制 | `control.claim / control.commit / control.abort`（仅 gateway 角色） | 项目自定义内部控制面，非 agent 可用 |
| 宿主绑定 | `DelegationRegistry`、`subagent_subjects` 配置、生命周期回调 JSON | 项目自定义宿主集成扩展，文档明确标记 |
| 宿主扩展点 | guardrails.provider 单插槽、extensions.middlewares（apply_to: both）、subagents.custom_agents、write_todos | DeerFlow 公开配置/扩展接口，未改上游 |

接入另一合法宿主可复用：六事件客户端、EffectGate 裁决/回执核心、独立验证器。
宿主相关需重写：身份/context 提取（各宿主 runtime context 键不同）、委派边界观测点
（DeerFlow 为 task 工具分派）、控制工具映射。LangGraph 适配器
（`adapters/langgraph/__init__.py`）作为 M6 P1 可移植性对照。

## 8. 已知上游接口限制（如实记录）

1. 子图 context 不携带父 `replanguard` 绑定 → 必须经宿主进程内注册表桥接（§3）。
2. 子 Agent `agent_id` 是类型名而非实例 ID；同类型多次委派需以 `(thread_id, tool_call_id)`
   区分生命周期，注册表键含 agent_id，委派串行时复用同名绑定（本工作流两个不同类型各一次）。
3. 原生子 Agent 默认禁止嵌套 `task` → 授权树深度固定为 root→lead→child（max_delegation_depth=1
   的 bench 语义），与契约一致。
4. 子任务在隔离事件循环执行，跨循环回调必须线程安全（注册表加锁；回调服务在驱动独立线程）。
5. `batch_task`（durable batch）路径本轮不启用：需要持久化仓库与 lease worker，
   超出无 API 最小闭环；文档记录为未覆盖功能。
6. **GuardrailRequest.agent_id 是静态 `guardrails.passport`**（guardrails/middleware.py:91），
   不是子 Agent 运行时名字；provider 插槽无法解析具体子 grant。因此子 Agent 效果调用
   在 provider 侧只做结构准入（工具映射、路径合法、本线程存在活跃子绑定），
   grant 绑定的 effect→claim→commit 裁决由 GatewayMiddleware（runtime context 携带
   真实 agent_id）强制执行。多 Agent 接线**必须双插槽同时安装**（可信驱动保证）；
   claim 原子性保证恰好一次执行，拒绝路径永不触达 handler。Lead 调用维持
   provider 预留 + middleware 幂等重放的原语义。