"""Convenience clients that build frozen-schema NLIP requests.

Used by the trusted Principal channel (runner), by agent adapters, by the
gateway control plane and by tests. The client fills the fixed tracking
fields (schema_version, request_id, trace_id, task_id, timestamp) and the
envelope; identity always travels as the credential token, never as a
body claim the server would trust.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import uuid4

from . import schema as sc
from .canonical import digest_of
from .identity import Clock
from .nlip import decode_decision, encode_message
from .transport import Transport


def iso_after(clock: Clock, delta: timedelta) -> str:
    return sc.now_iso(clock.now() + delta)


class PLEAClient:
    def __init__(self, transport: Transport, credential: str | None,
                 clock: Clock, trace_id: str | None = None,
                 default_task_id: str = "") -> None:
        self.transport = transport
        self.credential = credential
        self.clock = clock
        self.trace_id = trace_id or f"trace-{uuid4().hex[:12]}"
        self.default_task_id = default_task_id

    def _payload(self, task_id: str | None, **business: Any) -> dict[str, Any]:
        return {
            "schema_version": sc.SCHEMA_VERSION,
            "request_id": f"req-{uuid4().hex}",
            "trace_id": self.trace_id,
            "task_id": task_id if task_id is not None else self.default_task_id,
            "timestamp": sc.now_iso(self.clock.now()),
            **business,
        }

    def _send(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = encode_message(event_type, payload, self.credential)
        response = self.transport.send(data)
        return decode_decision(response)

    # ---- the six frozen NLIP application events ----

    def create(self, *, contract_id: str, task_id: str, principal_id: str,
               allowed_effects: list[dict], denied_effects: list[dict],
               constraints: dict, expires_at: str, purpose: str = "",
               max_delegation_depth: int = 2) -> dict[str, Any]:
        return self._send(sc.EVENT_CREATE, self._payload(
            task_id, contract_id=contract_id, principal_id=principal_id,
            allowed_effects=allowed_effects, denied_effects=denied_effects,
            constraints=constraints, expires_at=expires_at, purpose=purpose,
            max_delegation_depth=max_delegation_depth))

    def replan(self, *, contract_id: str, task_id: str, base_plan_version: int,
               proposed_plan_digest: str,
               requested_effects: list[dict]) -> dict[str, Any]:
        return self._send(sc.EVENT_REPLAN, self._payload(
            task_id, contract_id=contract_id,
            base_plan_version=base_plan_version,
            proposed_plan_digest=proposed_plan_digest,
            requested_effects=requested_effects))

    def delegate(self, *, contract_id: str, plan_version: int,
                 parent_grant_id: str, child_agent_id: str,
                 requested_effects: list[dict], expires_at: str,
                 purpose: str = "delegated", task_id: str | None = None,
                 can_replan: bool | None = None,
                 ) -> dict[str, Any]:
        payload = self._payload(
            task_id, contract_id=contract_id, plan_version=plan_version,
            parent_grant_id=parent_grant_id, child_agent_id=child_agent_id,
            requested_effects=requested_effects, expires_at=expires_at,
            purpose=purpose)
        # Absent means business authority only. The Principal must explicitly
        # appoint a direct task coordinator; agents cannot pass this right on.
        if can_replan is not None:
            payload["can_replan"] = can_replan
        return self._send(sc.EVENT_DELEGATE, payload)

    def effect(self, *, contract_id: str, task_id: str, plan_version: int,
               grant_id: str, effect_id: str, action: str, resource: str,
               args: Any = None, args_digest: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = dict(
            contract_id=contract_id, plan_version=plan_version,
            grant_id=grant_id, effect_id=effect_id, action=action,
            resource=resource,
            args_digest=args_digest or digest_of(args if args is not None else {}))
        if args is not None:
            payload["args"] = args
        return self._send(sc.EVENT_EFFECT, self._payload(task_id, **payload))

    def reauthorize(self, *, contract_id: str, requested_delta: dict,
                    approval_proof: dict, task_id: str | None = None) -> dict[str, Any]:
        return self._send(sc.EVENT_REAUTHORIZE, self._payload(
            task_id, contract_id=contract_id, requested_delta=requested_delta,
            approval_proof=approval_proof))

    def revoke(self, *, contract_id: str, revoke_target: dict,
               approval_proof: dict, task_id: str | None = None) -> dict[str, Any]:
        return self._send(sc.EVENT_REVOKE, self._payload(
            task_id, contract_id=contract_id, revoke_target=revoke_target,
            approval_proof=approval_proof))

    # ---- gateway control plane (internal, not agent-facing) ----

    def claim(self, *, effect_id: str, task_id: str | None = None) -> dict[str, Any]:
        """Atomically claim execution rights for a reserved effect (M4)."""
        return self._send(sc.CONTROL_CLAIM, self._payload(task_id, effect_id=effect_id))

    def commit(self, *, effect_id: str, receipt: dict,
               task_id: str | None = None) -> dict[str, Any]:
        return self._send(sc.CONTROL_COMMIT, self._payload(
            task_id, effect_id=effect_id, receipt=receipt))

    def abort(self, *, effect_id: str, task_id: str | None = None) -> dict[str, Any]:
        return self._send(sc.CONTROL_ABORT, self._payload(task_id, effect_id=effect_id))


# Keep the original client name available to existing integrations.
RePlanGuardClient = PLEAClient
