"""LangGraph 薄适配器：把工具函数包装为经 ToolGateway 中介的版本。

不 import langgraph：LangGraph 的工具节点本质是 "dict in -> result out"
的可调用，本适配器按该约定 duck-typed 包装。DENY 返回结构化拒绝载荷
而不是抛异常，让 Agent 可以据此重规划（触发 authorization.replan /
reauthorize 流程），而不是让图崩溃。
"""

from typing import Callable

from ..common import ToolGateway

DENIED_PAYLOAD = "[RePlanGuard DENY] action blocked by authorization sidecar"


def wrap_tool(
    tool_name: str,
    tool_fn: Callable[[dict], object],
    gateway: ToolGateway,
) -> Callable[[dict], object]:
    """单个工具包装：ALLOW 执行原函数，DENY 返回拒绝载荷（含审计 id）。"""

    def guarded(args: dict) -> object:
        result = gateway.run(tool_name, args, tool_fn)
        if result.allowed:
            return result.output
        return {
            "denied": True,
            "reason_code": result.error,
            "audit_id": result.decision.audit_id,
            "message": f"{DENIED_PAYLOAD}: {result.error}",
        }

    guarded.__name__ = tool_name
    return guarded


def wrap_tools(
    tools: dict,
    gateway: ToolGateway,
) -> dict:
    """批量包装 {tool_name: tool_fn} 映射，返回同形字典。"""
    return {name: wrap_tool(name, fn, gateway) for name, fn in tools.items()}
