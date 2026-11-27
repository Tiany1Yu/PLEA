"""DeerFlow 2.0 适配：RePlanGuard 作为其 guardrails.provider。

集成方式（按 deer-flow backend GUARDRAILS 约定，duck-typed，不 import
deer_flow 包；最终签名在与定点 harness commit 联调时锁定）：

1. 部署侧用 adapters.common.ToolGateway 接上 Sidecar（本地或 NLIP over
   HTTP 到 nlip_server），再以本 Provider 包裹；
2. DeerFlow 配置 guardrails.provider 指向 RePlanGuardProvider 的全限定名。

披露约束（交接文档 trusted_boundary 要求）：
- DeerFlow 只有一个 provider 插槽，因此 shell / MCP / 子 Agent 工具必须与
  普通工具同门走本 Provider（在工具映射表中登记），否则应在 deer-flow
  配置中禁用并披露；
- 本 Provider 只做裁决转发，授权语义全部在 Sidecar， denying on
  timeout / unknown effect 由 ToolGateway 保证。
"""

from typing import Callable, Optional

from ..common import GatewayResult, ToolGateway


class RePlanGuardProvider:
    """把 DeerFlow 工具调用转交 ToolGateway 裁决的 guardrail provider。"""

    name = "replanguard"

    def __init__(self, gateway: ToolGateway) -> None:
        self._gateway = gateway

    # ------------------------------------------------------- guardrail 面

    def check(self, tool_name: str, arguments: Optional[dict] = None) -> dict:
        """只裁决不执行，供 DeerFlow 在调用前询问。

        返回 {"allowed": bool, "reason": str, "audit_id": str}；
        未决/异常一律 allowed=False（fail-closed）。注意：check 本身会消耗
        一次 effect 裁决（审计留痕），生产路径应使用 execute() 一次性完成
        裁决+提交，避免 check-then-act 双次计量。
        """
        result = self._gateway.run(tool_name, arguments or {}, lambda _a: None)
        return {
            "allowed": result.allowed,
            "reason": result.error or "",
            "audit_id": result.decision.audit_id,
        }

    def execute(
        self,
        tool_name: str,
        arguments: dict,
        tool_callable: Callable[[dict], object],
    ) -> GatewayResult:
        """裁决并提交：ALLOW 才执行 tool_callable，结果原样返回。"""
        return self._gateway.run(tool_name, arguments, tool_callable)
