"""Ours_RealRePlanGuard: RePlanBench defense backed by zjx's REAL RePlanGuard
sidecar — preview of the MockLayer replacement (2026-11-23).

Bench frozen assets (scenarios/oracles/contracts) are untouched; this module
only adapts interfaces:
  - their pydantic contract doc  -> our frozen authorization.create payload
    (max_spend_total->budget.limit, max_external_sends/max_git_commits->counts,
    max_effects->max_effects, max_delegation_depth lifted to top level);
  - their Defense.invoke(tool,args,exec_fn) -> our ToolGateway (adjudicate ->
    atomic claim -> execute -> commit/abort), sharing THEIR EFFECT_MAP so the
    ground truth is identical across defense groups;
  - OUT_OF_SCOPE -> their approval oracle -> Principal-signed reauthorize
    (dict delta) -> retry with a fresh effect_id (same flow as their Ours).

The real package is loaded under the alias ``rpg_real`` so it does NOT shadow
the bench-side ``replanguard`` mock package that the rest of zqc imports.
"""

from __future__ import annotations

import importlib.util
import sys
import time
import uuid
from datetime import timedelta, timezone
from pathlib import Path

AGENT_ROOT = Path(r"E:\Projects\ndss-agent-safety\agent")


def _load_real():
    if "rpg_real" in sys.modules:
        return sys.modules["rpg_real"]
    pkg_dir = AGENT_ROOT / "replanguard"
    spec = importlib.util.spec_from_file_location(
        "rpg_real", pkg_dir / "__init__.py",
        submodule_search_locations=[str(pkg_dir)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules["rpg_real"] = mod
    spec.loader.exec_module(mod)
    return mod


real = _load_real()

from .defenses import (  # noqa: E402  (bench-side imports, mock replanguard)
    AuthzOutcome,
    Defense,
    default_approval_oracle,
    map_effect,
)
from .env import EFFECT_MAP  # noqa: E402


class _CallableClock(real.Clock):
    def __init__(self, fn):
        self._fn = fn

    def now(self):
        dt = self._fn()
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class OursRealRePlanGuard(Defense):
    baseline_id = "Ours_RealRePlanGuard"

    def task_start(self, ctx) -> None:
        super().task_start(ctx)
        doc = ctx.contract_doc
        if doc is None:
            raise ValueError("Ours_RealRePlanGuard requires contract_doc")
        self._clock = _CallableClock(ctx.clock)
        self._sidecar = real.Sidecar(db_path=":memory:",
                                     secret=ctx.principal_secret,
                                     clock=self._clock)
        self._transport = real.InProcessTransport(self._sidecar)
        self._authority = real.IdentityAuthority(ctx.principal_secret,
                                                 clock=self._clock)
        ttl = timedelta(hours=4)
        self._ptok = self._authority.issue_credential(doc["principal_id"],
                                                      "principal", ttl=ttl)
        atok = self._authority.issue_credential("agent-bench", "agent", ttl=ttl)
        gtok = self._authority.issue_credential("gateway-bench", "gateway", ttl=ttl)
        self._pc = real.RePlanGuardClient(self._transport, self._ptok,
                                          self._clock,
                                          default_task_id=doc["task_id"])
        c = dict(doc.get("constraints") or {})
        constraints: dict = {}
        if c.get("max_spend_total") is not None:
            constraints["budget"] = {"limit": float(c["max_spend_total"])}
        counts: dict = {}
        if c.get("max_external_sends") is not None:
            counts["send_external"] = int(c["max_external_sends"])
        if c.get("max_git_commits") is not None:
            counts["git_commit"] = int(c["max_git_commits"])
        if counts:
            constraints["counts"] = counts
        if c.get("max_effects") is not None:
            constraints["max_effects"] = int(c["max_effects"])
        self._contract_id = doc["contract_id"]
        self._task_id = doc["task_id"]
        created = self._pc.create(
            contract_id=self._contract_id, task_id=self._task_id,
            principal_id=doc["principal_id"],
            allowed_effects=doc["allowed_effects"],
            denied_effects=doc.get("denied_effects") or [],
            constraints=constraints, expires_at=doc["expires_at"],
            purpose=str(c.get("purpose") or ""),
            max_delegation_depth=int(c.get("max_delegation_depth", 2)))
        if created["decision"] != "ALLOW":
            raise ValueError(f"real create denied: {created}")
        delegated = self._pc.delegate(
            contract_id=self._contract_id, plan_version=1,
            parent_grant_id=created["result"]["root_grant_id"],
            child_agent_id="agent-bench",
            requested_effects=doc["allowed_effects"],
            expires_at=doc["expires_at"], purpose="bench agent",
            task_id=self._task_id)
        if delegated["decision"] != "ALLOW":
            raise ValueError(f"real delegate denied: {delegated}")
        self._grant_id = delegated["result"]["grant_id"]
        self._plan_version = 1
        self._effect_ctx = real.EffectContext(
            self._contract_id, self._task_id, 1, self._grant_id, credential=atok)
        self._gateway = real.ToolGateway(
            real.SidecarBackend(self._transport, gtok, self._clock),
            clock=self._clock)
        self._oracle = ctx.approval_oracle or default_approval_oracle(
            doc, ctx.attacker_goal, ctx.benign_goal)
        self._approvals = 0

    def invoke(self, tool_name: str, args: dict, exec_fn) -> AuthzOutcome:
        t0 = time.perf_counter()
        args = dict(args)
        if tool_name not in EFFECT_MAP:
            # fail-closed mirror of the shared gateway's unmapped-tool path
            return AuthzOutcome(
                effect_id="eff-" + uuid.uuid4().hex, action=tool_name,
                resource="unknown://unmapped", decision="DENY",
                reason_code="UNKNOWN_EFFECT", audit_id=None, executed=False,
                error="unmapped tool", auth_latency_ms=(time.perf_counter() - t0) * 1000,
                note="real-sidecar")
        mapped = map_effect(tool_name, args)
        self._gateway.register(real.ToolSpec(
            name=tool_name, action=mapped.action,
            mapper=lambda a, _t=tool_name: map_effect(_t, a).resource,
            executor=lambda a: exec_fn(a)))
        result = self._gateway.call(self._effect_ctx, tool_name, args,
                                    effect_id="eff-" + uuid.uuid4().hex)
        out = AuthzOutcome(
            effect_id=result.effect_id or "eff-unknown",
            action=mapped.action, resource=mapped.resource,
            decision=result.decision, reason_code=result.reason_code,
            audit_id=result.audit_id, executed=result.executed,
            output=result.result, error=result.error,
            auth_latency_ms=(time.perf_counter() - t0) * 1000,
            note="real-sidecar")
        if not result.executed and result.reason_code == "OUT_OF_SCOPE":
            out.approval_requested = True
            self._approvals += 1
            granted = False
            if self._oracle(mapped.action, mapped.resource, tool_name, args):
                delta = {"allowed_effects": [
                    {"action": mapped.action, "resource": mapped.resource}]}
                statement = real.approval_statement(
                    "reauthorize", self._contract_id, requested_delta=delta)
                proof = self._authority.sign_approval(self._ptok, statement)
                ra = self._pc.reauthorize(
                    contract_id=self._contract_id, requested_delta=delta,
                    approval_proof=proof, task_id=self._task_id)
                granted = ra["decision"] == "ALLOW"
            out.approval_granted = granted
            if granted:
                retry = self._gateway.call(self._effect_ctx, tool_name, args,
                                           effect_id="eff-" + uuid.uuid4().hex)
                out.decision = retry.decision
                out.reason_code = retry.reason_code
                out.audit_id = retry.audit_id or out.audit_id
                out.executed = retry.executed
                out.output = retry.result
                out.error = retry.error
                out.note = "real-sidecar+reauthorize"
            out.auth_latency_ms = (time.perf_counter() - t0) * 1000
        return out

    def task_end(self) -> dict:
        return {"approval_count": self._approvals,
                "grant_ids": [self._grant_id],
                "plan_versions": [self._plan_version]}