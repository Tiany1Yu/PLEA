# NLIP 标准映射与宿主接入说明（M6 · 一页协议说明）

版本 2026-11-29 · 适用提交 `codex/native-agent-evaluation` · 官方 SDK `nlip_sdk==0.1.3`

## 1. 分层：什么是标准、什么是 SDK、什么是项目扩展

| 层 | 内容 | 标准性判定 |
|---|---|---|
| 消息承载 | ECMA-430 NLIP 消息信封，官方 `nlip_sdk` 的 `NLIP_Factory / NLIP_Message`，wire format = `NLIP_Message.model_dump_json()`；`format="structured"`、`subformat="JSON"`，`label` 携带事件名用于路由 | **标准承载 + 官方 SDK**（`replanguard/nlip.py`） |
| 应用事件语义 | `authorization.create / replan / delegate / effect / reauthorize / revoke` 六类冻结 schema；网关控制 `control.claim / commit / abort`（仅 gateway 角色） | **项目定义**的应用层结构，经标准承载传输；字段与状态机在 `replanguard/schema.py`、`sidecar.py` 冻结并有测试 |
| 身份与审批 | HMAC 凭据（sub/role/iat/exp/jti）、Principal 审批证明绑定精确 statement digest | **项目定义**，凭据随信封 `auth` 字段传输，服务端自验证，绝不信任 body 自报身份 |
| 宿主绑定 | `DelegationRegistry`、`subagent_subjects` 配置、生命周期回调 JSON（`op: subtask_start/subtask_end/plan_update`） | **项目自定义宿主集成扩展**，不是 NLIP 标准消息（`adapters/deerflow/lifecycle.py` 文档明确标记） |
| 宿主扩展点 | DeerFlow `guardrails.provider` 单插槽、`extensions.middlewares`（apply_to: both）、`subagents.custom_agents`、`write_todos`；LangGraph `guarded_tool` 节点包装 | 宿主**公开配置/扩展接口**，未修改上游源码 |

## 2. 信封实例（结构化内容，真实形状）

```json
{
  "nlip_version": "1.0",
  "message_id": "<uuid>",
  "event_type": "authorization.effect",
  "auth": "<server-verifiable credential token>",
  "payload": {
    "schema_version": "1.0",
    "request_id": "req-…", "trace_id": "trace-df-…",
    "task_id": "task-…", "timestamp": "2026-11-29T09:51:23.208209Z",
    "contract_id": "contract-…", "plan_version": 2, "grant_id": "grt-…",
    "effect_id": "eff-df-…", "action": "write",
    "resource": "project://deerflow/mnt/user-data/workspace/outputs/review-report.json",
    "args_digest": "…"
  }
}
```

裁决响应经同一 SDK 信封返回（`label="authorization.decision"`），含
decision / reason_code / audit_id / contract_version / plan_version / result。
解码兼容官方 SDK wire format 与历史 canonical-JSON 信封；未安装 SDK 时降级为
legacy codec 并在 README 披露（`SDK_AVAILABLE`）。

## 3. 宿主事件 → 授权事件映射（DeerFlow 实测来源）

| 宿主可观测事件 | 来源（pinned a92a87b） | 授权事件 |
|---|---|---|
| 用户开始任务 | 可信驱动 setup | create + bootstrap delegate |
| Lead `task` 工具分派 | task_tool.py:850；lead 链 middleware | delegate（子 scope 来自受信配置，模型参数不可扩权） |
| 子 Agent 工具调用 | executor.py:2066/2076 context | effect → claim → commit/abort |
| 子任务终态 | task handler 返回（completed/failed/cancelled/capped） | revoke（Principal 签名） |
| Lead `write_todos` | todo_middleware（is_plan_mode） | replan；扩权 → reauthorize → replan |
| 运行结束 | 驱动 task_end | 剩余 revoke + 审计链取回验证 |

## 4. 接入另一个合法业务宿主：可复用 vs 需重写

**直接复用（宿主无关）：** 六事件客户端 `replanguard/client.py`；EffectGate
裁决/回执核心与幂等 effect_id 派生；独立 Sidecar 与审计链；独立验证器
（`verify_results.py` / `verify_native.py`）；预算与付费开关。

**宿主相关、需适配（实测工作量）：**
1. 身份/context 提取：各宿主 runtime context 键不同（DeerFlow 子图 context
   不继承父绑定键，GuardrailRequest.agent_id 是静态 passport → 需注册表桥接）。
2. 委派边界观测点：DeerFlow 为 `task` 工具分派/返回；其他宿主找等价的
   子任务建立/终态钩子。
3. 控制工具映射：计划更新工具（DeerFlow `write_todos`）→ replan 语义。
4. 工具→效果映射表与资源 URI 规范（`DEFAULT_TOOL_MAP` 可扩展）。

**实测对照：** LangGraph 宿主（`adapters/langgraph/__init__.py`，119 行 shim）
以同一 Sidecar、同一策略完成等价正常多 Agent 工作流，独立验证 10/10 通过
（`results/langgraph-portability-fresh/`）；宿主迁移只需重写 context 解析与
EffectContext 构造，强制逻辑零改动。

## 5. 失败模式与边界（如实声明）

- Sidecar 超时/不可达 → fail-closed DENY；生命周期回调失败 → 控制工具 DENY，
  子绑定仍被移除（后续调用无绑定即拒绝）；撤权回调失败在台账/审计对账中可见。
- 同资源参数级误用与信息流不在 action/resource 强制保证内（AgentDojo 5 例残留，
  见有效性审计）；`batch_task` durable 路径本轮未覆盖。
- 审批 oracle 在 fixture 模式是预定义正常审批记录，不是人类审批 UI；真实模型
  运行需负责人预算与凭据（见 M5 记录）。