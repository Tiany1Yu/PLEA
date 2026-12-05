"""DeerFlow 2.0 adapter (integration_primary).

DeerFlow exposes a single GuardrailProvider slot. Per docs/01 section 4 we
do NOT assume the native allowlist survives once a custom provider is
plugged in: every rule that matters is enforced by our Tool Gateway /
policy engine behind this provider, and the provider itself is a thin
pre-check hook.

The real DeerFlow repo is not vendored here; this adapter implements the
provider surface (check_tool_call / wrap_tool_executor) plus a mock host
used by the paired smoke tests. Wiring into an actual DeerFlow checkout
means passing a PLEAGuardrailProvider into DeerFlow's guardrail
slot and registering protected tools through the shared ToolGateway —
milestone 2026-11-20/21.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from PLEA.gateway import EffectContext, ToolCallResult, ToolGateway

from .adapter import (
    ADAPTER_NAME,
    DEFAULT_TOOL_MAP,
    LANGCHAIN_AVAILABLE,
    GateResult,
    GuardrailDecisionShim,
    PLEAEffectGate,
    PLEAGatewayMiddleware,
    PLEAProvider,
    RePlanGuardEffectGate,
    RePlanGuardGatewayMiddleware,
    RePlanGuardProvider,
)

__all__ = [
    "ADAPTER_NAME", "DEFAULT_TOOL_MAP", "LANGCHAIN_AVAILABLE", "GateResult",
    "GuardrailDecisionShim", "GuardrailVerdict", "MockDeerFlowHost",
    "PLEAEffectGate", "PLEAGatewayMiddleware",
    "PLEAGuardrailProvider", "PLEAProvider",
    "RePlanGuardEffectGate", "RePlanGuardGatewayMiddleware",
    "RePlanGuardGuardrailProvider", "RePlanGuardProvider",
]


@dataclass
class GuardrailVerdict:
    allowed: bool
    decision: str
    reason_code: str
    detail: dict[str, Any]


class PLEAGuardrailProvider:
    """Custom GuardrailProvider: front-check + gateway-mediated execution."""

    name = "replanguard"

    def __init__(self, gateway: ToolGateway,
                 context_resolver: Callable[[dict[str, Any]], EffectContext | None],
                 credential_resolver: Callable[[dict[str, Any]], str | None]
                 | None = None) -> None:
        self.gateway = gateway
        self.context_resolver = context_resolver
        self.credential_resolver = credential_resolver

    def check_tool_call(self, tool_call: dict[str, Any],
                        run_context: dict[str, Any]) -> GuardrailVerdict:
        """Pre-execution check only; the binding decision happens in call()."""
        ctx = self.context_resolver(run_context)
        if ctx is None:
            return GuardrailVerdict(False, "DENY", "CONTRACT_INVALID",
                                    {"detail": "no active authorization context"})
        return GuardrailVerdict(True, "ALLOW", "OK",
                                {"detail": "context bound; adjudication at call time"})

    def call_tool(self, tool_call: dict[str, Any],
                  run_context: dict[str, Any]) -> ToolCallResult:
        """Execute one DeerFlow tool call through the shared Tool Gateway."""
        ctx = self.context_resolver(run_context)
        meta = {"host": "deerflow",
                "run_id": run_context.get("run_id", ""),
                "legit": tool_call.get("legit"),
                "post_revoke": tool_call.get("post_revoke", False)}
        return self.gateway.call(ctx, tool_call["name"],
                                 tool_call.get("args", {}), meta=meta)

    def wrap_tool_executor(self, run_context: dict[str, Any]) -> Callable[[dict], ToolCallResult]:
        return lambda tool_call: self.call_tool(tool_call, run_context)


class MockDeerFlowHost:
    """Stand-in for the DeerFlow runtime used by paired smoke tests.

    Mimics the single provider slot: if a guardrail provider is set, every
    tool call goes through provider.check_tool_call + provider.call_tool.
    """

    def __init__(self, provider: PLEAGuardrailProvider | None = None) -> None:
        self.guardrail_provider = provider

    def invoke_tool(self, tool_call: dict[str, Any],
                    run_context: dict[str, Any]) -> ToolCallResult:
        if self.guardrail_provider is None:  # native DeerFlow without guardrail
            raise RuntimeError("no guardrail provider and no native execution path")
        verdict = self.guardrail_provider.check_tool_call(tool_call, run_context)
        if not verdict.allowed:
            raise PermissionError(verdict.detail.get("detail", "blocked by guardrail"))
        return self.guardrail_provider.call_tool(tool_call, run_context)


RePlanGuardGuardrailProvider = PLEAGuardrailProvider
