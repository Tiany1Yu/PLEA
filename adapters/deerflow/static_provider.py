"""Static action/resource control baseline for the native DeerFlow host.

Mirrors the V5 matrix B2 semantics (``bench_experiments/defenses.py``
B2StaticAllowlist): the allow/deny sets are pre-derived from the legitimate
task contract and fixed for the whole run. There is NO dynamic lifecycle —
no delegation events, no plan-version binding, no revocation, no receipts.
Control tools (task / write_todos) are admitted by operator configuration so
the identical native multi-agent workflow can run under static control for a
matched utility/approval/overhead comparison (milestone M5).

This is a guardrails.provider-slot implementation only; the host's own
sandbox remains the execution boundary, exactly as in the RePlanGuard wiring.
"""

from __future__ import annotations

import asyncio
from typing import Any

from replanguard import schema as sc
from replanguard.scope import Scope

from .adapter import DEFAULT_TOOL_MAP, GuardrailDecisionShim, GuardrailReasonShim, _normalize_path


class StaticResourceProvider:
    name = "static-resource-allowlist"

    def __init__(self, *, framework: str = "generic",
                 allowed_effects: list[dict], denied_effects: list[dict] | None = None,
                 sandbox_id: str = "deerflow",
                 tool_map: dict[str, dict[str, str]] | None = None,
                 subagent_types: tuple[str, ...] = (),
                 control_tools: tuple[str, ...] = ("task", "write_todos")) -> None:
        self.framework = framework
        self.scope = Scope(list(allowed_effects), list(denied_effects or []), [])
        self.sandbox_id = sandbox_id
        self.tool_map = dict(DEFAULT_TOOL_MAP)
        if tool_map:
            self.tool_map.update(tool_map)
        self.subagent_types = set(subagent_types)
        self.control_tools = set(control_tools)

    @property
    def policy_id(self) -> str:
        return f"static-resource:{self.sandbox_id}"

    @property
    def policy_version(self) -> str:
        return "static-v1"

    def _decision(self, request: Any) -> GuardrailDecisionShim:
        tool_name = getattr(request, "tool_name", "")
        tool_input = dict(getattr(request, "tool_input", {}) or {})
        if tool_name in self.control_tools:
            if tool_name == "task" and tool_input.get("subagent_type") not in self.subagent_types:
                return GuardrailDecisionShim(
                    allow=False,
                    reasons=[GuardrailReasonShim(
                        code=sc.UNKNOWN_EFFECT,
                        message=f"subagent type {tool_input.get('subagent_type')!r} not configured")],
                    policy_id=self.policy_id)
            return GuardrailDecisionShim(allow=True, policy_id=self.policy_id,
                                         metadata={"control_tool": tool_name})
        mapping = self.tool_map.get(tool_name)
        if mapping is None:
            return GuardrailDecisionShim(
                allow=False,
                reasons=[GuardrailReasonShim(code=sc.UNKNOWN_EFFECT,
                                             message=f"tool '{tool_name}' not mapped")],
                policy_id=self.policy_id)
        relative = _normalize_path(tool_input.get(mapping["path_arg"]))
        if relative is None:
            return GuardrailDecisionShim(
                allow=False,
                reasons=[GuardrailReasonShim(code=sc.UNKNOWN_EFFECT,
                                             message="unusable or traversing path")],
                policy_id=self.policy_id)
        resource = f"project://{self.sandbox_id}/{relative}"
        allowed = self.scope.covers(mapping["action"], resource)
        return GuardrailDecisionShim(
            allow=allowed,
            reasons=[] if allowed else [GuardrailReasonShim(
                code=sc.OUT_OF_SCOPE,
                message=f"static allowlist does not cover {mapping['action']} {resource}")],
            policy_id=self.policy_id,
            metadata={"action": mapping["action"], "resource": resource})

    def evaluate(self, request: Any) -> GuardrailDecisionShim:
        return self._decision(request)

    async def aevaluate(self, request: Any) -> GuardrailDecisionShim:
        return await asyncio.to_thread(self._decision, request)