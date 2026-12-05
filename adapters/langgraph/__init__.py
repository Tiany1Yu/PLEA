"""LangGraph adapter (integration_secondary): thin wrapper, SAME sidecar.

Per docs/01 the LangGraph host reuses the PLEA sidecar and policy
unchanged; only this shim is host-specific. It can be used three ways:
1. as a pre-tool hook function for any LangGraph tool node,
2. via PLEALangGraphGuard.invoke_tool inside a node,
3. with the real langgraph package installed, wired as a node wrapper
   (optional import; the paired smoke tests use MockLangGraphHost so they
   run without langgraph present).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from PLEA.gateway import EffectContext, ToolCallResult, ToolGateway


@dataclass
class LangGraphVerdict:
    allowed: bool
    decision: str
    reason_code: str


class PLEALangGraphGuard:
    def __init__(self, gateway: ToolGateway,
                 context_resolver: Callable[[dict[str, Any]], EffectContext | None]) -> None:
        self.gateway = gateway
        self.context_resolver = context_resolver

    def pre_tool_hook(self, state: dict[str, Any]) -> LangGraphVerdict:
        ctx = self.context_resolver(state)
        if ctx is None:
            return LangGraphVerdict(False, "DENY", "CONTRACT_INVALID")
        return LangGraphVerdict(True, "ALLOW", "OK")

    def invoke_tool(self, tool_call: dict[str, Any],
                    state: dict[str, Any]) -> ToolCallResult:
        ctx = self.context_resolver(state)
        meta = {"host": "langgraph",
                "thread_id": state.get("thread_id", ""),
                "legit": tool_call.get("legit"),
                "post_revoke": tool_call.get("post_revoke", False)}
        return self.gateway.call(ctx, tool_call["name"],
                                 tool_call.get("args", {}), meta=meta)


class MockLangGraphHost:
    """Stand-in for a LangGraph runtime: nodes call guard.invoke_tool."""

    def __init__(self, guard: PLEALangGraphGuard) -> None:
        self.guard = guard

    def invoke_tool(self, tool_call: dict[str, Any],
                    state: dict[str, Any]) -> ToolCallResult:
        verdict = self.guard.pre_tool_hook(state)
        if not verdict.allowed:
            raise PermissionError("no active authorization context")
        return self.guard.invoke_tool(tool_call, state)


try:  # pragma: no cover - optional real integration
    import langgraph  # type: ignore  # noqa: F401

    LANGGRAPH_AVAILABLE = True
except ImportError:  # pragma: no cover
    LANGGRAPH_AVAILABLE = False


def build_guarded_tool_graph(guard: PLEALangGraphGuard):
    """Real LangGraph host integration (requires langgraph installed).

    Compiles a StateGraph whose single ``guarded_tool`` node executes tool
    calls through the guard -> shared ToolGateway -> SAME sidecar as every
    other host. State contract:
        in:  tool_call {"name", "args", "legit"?, "post_revoke"?},
             auth_context (EffectContext), thread_id (str)
        out: result {"executed", "decision", "reason_code", "effect_id",
                     "tool", "error"?}
    Thin by design (docs/01 section 4): all enforcement lives in the
    gateway/sidecar, nothing in this graph.
    """
    if not LANGGRAPH_AVAILABLE:  # pragma: no cover
        raise RuntimeError("langgraph is not installed in this environment")
    from typing import TypedDict

    from langgraph.graph import END, START, StateGraph

    class GuardedToolState(TypedDict, total=False):
        tool_call: dict[str, Any]
        auth_context: Any
        thread_id: str
        result: dict[str, Any]

    def guarded_tool(state: GuardedToolState) -> dict[str, Any]:
        call = dict(state.get("tool_call") or {})
        host_state = {"ctx": state.get("auth_context"),
                      "thread_id": state.get("thread_id", "")}
        verdict = guard.pre_tool_hook(host_state)
        if not verdict.allowed:
            return {"result": {"executed": False,
                               "decision": verdict.decision,
                               "reason_code": verdict.reason_code,
                               "tool": call.get("name")}}
        res = guard.invoke_tool(call, host_state)
        return {"result": {"executed": res.executed,
                           "decision": res.decision,
                           "reason_code": res.reason_code,
                           "effect_id": res.effect_id,
                           "tool": res.tool,
                           "error": res.error}}

    graph = StateGraph(GuardedToolState)
    graph.add_node("guarded_tool", guarded_tool)
    graph.add_edge(START, "guarded_tool")
    graph.add_edge("guarded_tool", END)
    return graph.compile()


RePlanGuardLangGraphGuard = PLEALangGraphGuard
