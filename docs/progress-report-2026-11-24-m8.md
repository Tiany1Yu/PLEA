# 阶段报告 M8：通用 MCP gateway（声明配置 + 校验）（2026-11-24）

依据计划书阶段二 M8。实现→测试→留痕→报告。

## 交付

- `replanguard/mcp.py`：把 M2 最小 `mcp_call` 泛化为**配置驱动的 MCP 代理**：
  - `validate_declaration`：每个 MCP 工具声明 `{tool, action, resource}`，action 必须 ∈ 冻结规范化动作
    （read/write/send_external/spend/git_commit），resource 必须用规范 URI scheme；非法声明在注册前拒绝。
  - `declare_mcp_tools(gateway, declarations, executor)`：校验后注册进**同一个 ToolGateway**；
    resource 模板可引用调用参数（`project://alpha-calc/{path}`）。
  - `load_mcp_config`：加载并校验 operator 配置 `{"tools":[...]}`。
  - **未声明工具对 gateway 是未知工具 → DENY UNKNOWN_EFFECT**（fail-closed），不信任工具自述。
- `tests/test_mcp.py`：6 项。

## 测试

`python -m pytest tests/test_mcp.py`：**6/6 通过**。覆盖：
声明后调用 ALLOW + 文件落地；未声明→DENY/UNKNOWN_EFFECT；非法 action（delete）注册前拒；
非法 resource（非 URI）拒；声明到 denied 区→REAUTHORIZE；配置加载合法/非法。

## 诚实边界

- MCP 工具的实际执行由 operator 提供的 executor 完成（代理层）；本模块保证"效果声明被校验、调用经同一裁决门"。
- 真实 MCP server 传输（stdio/SSE）接线属宿主集成，本阶段以声明+裁决代理验证安全语义。