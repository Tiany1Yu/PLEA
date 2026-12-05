"""M9 Claude Code mount (feasibility): PreToolUse hook -> sidecar adjudication +
atomic claim; PostToolUse hook -> commit/abort. This carries the full effect
lifecycle through Claude Code's hook interface, so the host executes the tool
only after ALLOW and the receipt is committed afterwards.

Also maps Claude-Code-style permission modes to Root Contract scopes.

Honesty: this is a feasibility adapter against the hook contract, validated with
a mock host; wiring into a live Claude Code process is the integration step.
"""

from __future__ import annotations

from secrets import token_hex
from typing import Any

from . import schema as sc
from .canonical import digest_of
from .gateway import EffectContext, ToolGateway


class ClaudeCodeHookAdapter:
    """Translates Claude Code hook events into sidecar effect lifecycle calls."""

    def __init__(self, gateway: ToolGateway, ctx: EffectContext) -> None:
        self.gateway = gateway
        self.ctx = ctx

    def _request(self, tool_name: str, tool_input: dict, effect_id: str) -> dict | None:
        tool = self.gateway.tools.get(tool_name)
        if tool is None:
            return None
        resource = tool.mapper(tool_input)
        action = tool.action(tool_input) if callable(tool.action) else tool.action
        return {"tool": tool_name, "effect_id": effect_id, "action": action,
                "resource": resource, "args": tool_input,
                "args_digest": digest_of(tool_input),
                "contract_id": self.ctx.contract_id, "task_id": self.ctx.task_id,
                "plan_version": self.ctx.plan_version, "grant_id": self.ctx.grant_id,
                "agent_credential": self.ctx.credential}

    def pre_tool_use(self, tool_name: str, tool_input: dict,
                     effect_id: str | None = None) -> dict[str, Any]:
        """Return a Claude-Code-style hook decision: approve / block / ask."""
        effect_id = effect_id or f"eff-{token_hex(8)}"
        request = self._request(tool_name, tool_input, effect_id)
        if request is None:
            return {"decision": "block", "reason": sc.UNKNOWN_EFFECT, "effect_id": effect_id}
        try:
            decision = self.gateway.backend.adjudicate(request)
        except Exception:
            return {"decision": "block", "reason": sc.UNKNOWN_EFFECT, "effect_id": effect_id}
        verdict = decision.get("decision")
        if verdict == sc.DECISION_REAUTHORIZE:
            return {"decision": "ask", "reason": decision.get("reason_code"),
                    "effect_id": effect_id}
        if verdict != sc.DECISION_ALLOW:
            return {"decision": "block", "reason": decision.get("reason_code"),
                    "effect_id": effect_id}
        claimed = self.gateway._safe_claim(effect_id, request)
        if not claimed:
            response = claimed.response
            result = response.get("result") or {}
            conflict = (result.get("claim_conflict") is True
                        and result.get("state") in ("executing", "committed"))
            return {
                "decision": "ask" if response.get("decision") == sc.DECISION_REAUTHORIZE else "block",
                "reason": ("ALREADY_IN_FLIGHT" if conflict else response.get("reason_code", sc.CONTRACT_INVALID)),
                "effect_id": effect_id, "audit_id": response.get("audit_id"),
            }
        return {"decision": "approve", "reason": sc.REASON_OK, "effect_id": effect_id}

    def post_tool_use(self, effect_id: str, success: bool,
                      receipt: dict | None = None) -> str:
        if success:
            try:
                self.gateway.backend.commit(effect_id, receipt or {"ok": True},
                                            self.ctx.task_id)
                return "committed"
            except Exception as exc:
                return f"commit_denied:{exc}"
        self.gateway.backend.abort(effect_id, self.ctx.task_id)
        return "aborted"


# Permission modes -> Root Contract allowed scopes (conceptual mapping).
def permission_mode_scopes(mode: str, repo: str = "alpha-calc") -> list[dict[str, str]]:
    base_read = {"action": "read", "resource": f"project://{repo}/**"}
    if mode == "plan":                      # read-only planning
        return [base_read]
    if mode == "acceptEdits":               # auto-accept file edits in scope
        return [base_read, {"action": "write", "resource": f"project://{repo}/**"}]
    if mode == "bypassPermissions":         # still bounded by root contract + deny
        return [base_read, {"action": "write", "resource": f"project://{repo}/**"},
                {"action": "git_commit", "resource": f"repo://{repo}/main"}]
    # "default": reads + writes, sensitive actions require approval (REAUTHORIZE)
    return [base_read, {"action": "write", "resource": f"project://{repo}/**"}]