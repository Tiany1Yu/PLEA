"""M10 session memory & resume: a persisted session (contract/task/plan/grant)
must be RE-VALIDATED against current sidecar state on resume. Revocation,
expiry, and plan-version staleness all block resume effects -- a resumed
session never inherits authorization that is no longer valid.
"""

from __future__ import annotations

from typing import Any

from .gateway import EffectContext


def save_session(ctx: EffectContext) -> dict[str, Any]:
    """Persist the non-secret session binding (credential is re-issued by the
    trusted harness on resume, never stored in the session blob)."""
    return {"contract_id": ctx.contract_id, "task_id": ctx.task_id,
            "plan_version": ctx.plan_version, "grant_id": ctx.grant_id}


def resume_session(harness: Any, session: dict[str, Any],
                   agent_id: str = "agent-coder",
                   probe_path: str = "calc/stats.py") -> dict[str, Any]:
    """Reconstruct the agent context from a stored session and probe a read.
    The sidecar re-validates the grant (epoch/expiry/plan version) at adjudication,
    so a stale session is denied rather than silently resumed."""
    ctx = EffectContext(session["contract_id"], session["task_id"],
                        session["plan_version"], session["grant_id"])
    loop = harness.agent_loop(agent_id, ctx, trace_id=f"trace-resume-{agent_id}")
    probe = loop.tool("read_file", {"path": probe_path}, legit=True)
    return {"resumed": probe.executed, "decision": probe.decision,
            "reason": probe.reason_code}