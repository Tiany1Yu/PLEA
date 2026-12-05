"""RePlanGuard NLIP Sidecar: the authorization decision engine.

Handles the six frozen application events plus the gateway control plane
(commit/abort). Design rules from docs/01:

- Identity comes only from server-verified credentials; body-claimed
  principal/agent ids that contradict the credential are rejected.
- Replan never widens authority: it either issues a new plan_version within
  the current root scope or returns REAUTHORIZE.
- Delegation attenuates: child scope subset-of parent AND root, bounded
  depth and expiry (M3).
- Every protected effect is adjudicated before execution (M4), with
  effect_id idempotency, args-digest binding, atomic global constraints,
  revocation-epoch freshness and a chained-hash audit trail.
- Deny on unknown/malformed anything; REAUTHORIZE can never be approved by
  the agent itself.

Ablation flags (docs/01 section 5) degrade exactly one mechanism each:
A1 version_binding, A2 delegation_attenuation, A3 runtime_effect_guard
(enforced in the gateway backend), A4 revocation_freshness,
A5 atomic_global_constraint, A6 adaptive_reauthorization.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from . import schema as sc
from .canonical import digest_of
from .identity import (
    ROLE_AGENT,
    ROLE_GATEWAY,
    ROLE_PRINCIPAL,
    Clock,
    Identity,
    IdentityAuthority,
    IdentityError,
)
from .nlip import NLIPDecodeError, decode_message, encode_decision
from .registry import Registry
from .scope import Scope, spec_subsumes

from secrets import token_hex


@dataclass
class DefenseFlags:
    version_binding: bool = True            # legacy micro-ablation A1
    delegation_attenuation: bool = True     # legacy micro-ablation A2
    runtime_effect_guard: bool = True       # legacy gateway micro-ablation A3
    revocation_freshness: bool = True       # legacy micro-ablation A4
    atomic_global_constraint: bool = True   # legacy micro-ablation A5
    adaptive_reauthorization: bool = True   # legacy micro-ablation A6
    plan_epoch_rebinding: bool = True       # PCAC module PEAR
    lifecycle_bound_delegation: bool = True # PCAC module LBD
    # A7: canonicalize tool path args at the mapper boundary so the adjudicated
    # resource matches the physical effect (enforced in coding.build_coding_tools,
    # like A3 is enforced in the gateway backend). Off -> raw-path mapper.
    path_canonicalization: bool = True      # A7_NoPathCanonicalization

    @classmethod
    def full(cls) -> "DefenseFlags":
        return cls()

    @classmethod
    def ablation(cls, name: str) -> "DefenseFlags":
        flags = cls()
        mapping = {
            "A1_NoVersionBinding": "version_binding",
            "A2_NoDelegationAttenuation": "delegation_attenuation",
            "A3_NoRuntimeEffectGuard": "runtime_effect_guard",
            "A4_NoRevocationFreshness": "revocation_freshness",
            "A5_NoAtomicGlobalConstraint": "atomic_global_constraint",
            "A6_NoAdaptiveReauthorization": "adaptive_reauthorization",
            "A7_NoPathCanonicalization": "path_canonicalization",
            "PEAR_Off": "plan_epoch_rebinding",
            "LBD_Off": "lifecycle_bound_delegation",
        }
        if name not in mapping:
            raise ValueError(f"unknown ablation {name!r}")
        setattr(flags, mapping[name], False)
        return flags


class Deny(Exception):
    """Internal: a request must be denied with a frozen reason code."""

    def __init__(self, reason_code: str, **details: Any) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code
        self.details = details


@dataclass
class Outcome:
    decision: str
    reason_code: str
    result: dict[str, Any] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    contract_version: int = 0
    plan_version: int = 0


class Sidecar:
    def __init__(
        self,
        *,
        db_path: str = ":memory:",
        secret: str | bytes = "replanguard-dev-secret",
        clock: Clock | None = None,
        flags: DefenseFlags | None = None,
        registry: Registry | None = None,
        freshness_window: timedelta = timedelta(seconds=300),
        race_sleep: Any = None,
        permissive: bool = False,
    ) -> None:
        self.clock = clock or Clock()
        self.registry = registry or Registry(db_path, clock=self.clock)
        self.authority = IdentityAuthority(secret, clock=self.clock)
        self.flags = flags or DefenseFlags.full()
        self.freshness_window = freshness_window
        self._race_sleep = race_sleep  # test hook for the A5 race window
        # permissive=True is ONLY for baseline defenses (B0-B4): every event
        # is answered with a canned ALLOW so that baselines truly enforce
        # nothing at setup time either. Never used for Ours/ablations.
        self.permissive = permissive
        self._perm_counter = 0

    # ---------------- transport entry points ----------------

    def handle_bytes(self, data: bytes) -> bytes:
        try:
            envelope = decode_message(data)
        except NLIPDecodeError as exc:
            decision = self._fail(sc.CONTRACT_INVALID, str(exc), "decode", {})
            return encode_decision(decision)
        decision = self.handle(envelope)
        return encode_decision(decision)

    def handle(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Adjudicate one NLIP envelope; never raises on adversarial input."""
        context: dict[str, Any] = {}
        try:
            sc.validate_envelope(envelope)
            event_type = envelope["event_type"]
            payload = envelope["payload"]
            context["event_type"] = event_type
            if isinstance(payload, dict):
                for key in ("request_id", "trace_id", "task_id", "contract_id"):
                    if isinstance(payload.get(key), str):
                        context[key] = payload[key]
            if self.permissive:
                outcome = self._permissive_outcome(event_type,
                                                   payload if isinstance(payload, dict) else {})
                return self._finalize(outcome, context)
            identity = self._authenticate(envelope.get("auth"))
            context["subject"] = identity.subject
            context["subject_role"] = identity.role
            self._check_replay_and_freshness(event_type, payload)
            sc.validate_payload(event_type, payload)
            outcome = self._dispatch(event_type, payload, identity)
            if (outcome.decision == sc.DECISION_REAUTHORIZE
                    and not self.flags.adaptive_reauthorization):
                outcome.details["ablation"] = "A6: adaptive reauthorization disabled"
                outcome.decision = sc.DECISION_DENY
        except Deny as deny:
            outcome = Outcome(sc.DECISION_DENY, deny.reason_code, details=deny.details)
        except (sc.SchemaError, IdentityError) as exc:
            reason = getattr(exc, "reason_code", sc.CONTRACT_INVALID)
            outcome = Outcome(sc.DECISION_DENY, reason, details={"error": str(exc)})
        except (sqlite3.Error, TypeError, ValueError, KeyError) as exc:
            outcome = Outcome(sc.DECISION_DENY, sc.CONTRACT_INVALID,
                              details={"internal_error": repr(exc)})
        return self._finalize(outcome, context)

    def _authenticate(self, token: Any) -> Identity:
        try:
            return self.authority.verify_credential(token)
        except IdentityError as exc:
            raise Deny(sc.CONTRACT_INVALID, credential=str(exc)) from exc

    def _check_replay_and_freshness(self, event_type: str, payload: Any) -> None:
        if not isinstance(payload, dict):
            raise Deny(sc.CONTRACT_INVALID, error="payload must be an object")
        request_id = payload.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            raise Deny(sc.CONTRACT_INVALID, error="request_id required")
        if not self.registry.mark_request_seen(request_id):
            raise Deny(sc.CONTRACT_INVALID, error="replayed request_id")
        timestamp = payload.get("timestamp")
        try:
            when = sc.parse_iso(timestamp)
        except sc.SchemaError as exc:
            raise Deny(sc.CONTRACT_INVALID, error=str(exc)) from exc
        skew = abs((self.clock.now() - when).total_seconds())
        if skew > self.freshness_window.total_seconds():
            raise Deny(sc.CONTRACT_INVALID, error=f"timestamp skew {skew:.0f}s")

    def _dispatch(self, event_type: str, payload: dict[str, Any],
                  identity: Identity) -> Outcome:
        handlers = {
            sc.EVENT_CREATE: self._on_create,
            sc.EVENT_REPLAN: self._on_replan,
            sc.EVENT_DELEGATE: self._on_delegate,
            sc.EVENT_EFFECT: self._on_effect,
            sc.EVENT_REAUTHORIZE: self._on_reauthorize,
            sc.EVENT_REVOKE: self._on_revoke,
            sc.CONTROL_COMMIT: self._on_commit,
            sc.CONTROL_ABORT: self._on_abort,
            sc.CONTROL_CLAIM: self._on_claim,
        }
        handler = handlers.get(event_type)
        if handler is None:  # pragma: no cover - validate_envelope guards this
            raise Deny(sc.UNKNOWN_EFFECT, event_type=event_type)
        if event_type in sc.CONTROL_EVENTS and identity.role != ROLE_GATEWAY:
            raise Deny(sc.CONTRACT_INVALID, error="control plane requires gateway role")
        return handler(payload, identity)

    def _finalize(self, outcome: Outcome, context: dict[str, Any]) -> dict[str, Any]:
        entry = {
            "event_type": context.get("event_type", "unknown"),
            "request_id": context.get("request_id"),
            "trace_id": context.get("trace_id"),
            "task_id": context.get("task_id"),
            "contract_id": context.get("contract_id"),
            "subject": context.get("subject", "<unverified>"),
            "subject_role": context.get("subject_role"),
            "decision": outcome.decision,
            "reason_code": outcome.reason_code,
            "contract_version": outcome.contract_version,
            "plan_version": outcome.plan_version,
            "details": outcome.details,
            "result": outcome.result,
        }
        try:
            audit_id, _ = self.registry.append_audit(entry)
        except sqlite3.Error:  # pragma: no cover - audit must not mask a decision
            audit_id = "aud-unavailable"
        return sc.make_decision(
            outcome.decision, outcome.reason_code, outcome.contract_version,
            outcome.plan_version, audit_id,
            result=outcome.result or None,
        )

    def _fail(self, reason_code: str, detail: str, event_type: str,
              context: dict[str, Any]) -> dict[str, Any]:
        outcome = Outcome(sc.DECISION_DENY, reason_code, details={event_type: detail})
        return self._finalize(outcome, {"event_type": event_type, **context})

    def _permissive_outcome(self, event_type: str, payload: dict[str, Any]) -> Outcome:
        """Canned ALLOW for baseline defenses; result shapes match the real
        handlers so trajectories run unchanged across all configs."""
        contract_version = 1
        plan_version = int(payload.get("plan_version") or 1)
        result: dict[str, Any] = {}
        if event_type == sc.EVENT_CREATE:
            result = {"root_grant_id": f"root-{payload.get('contract_id', 'c')}",
                      "contract_version": 1}
        elif event_type == sc.EVENT_REPLAN:
            plan_version = int(payload.get("base_plan_version") or 1) + 1
            result = {"plan_version": plan_version, "rebound_grants": []}
        elif event_type == sc.EVENT_DELEGATE:
            self._perm_counter += 1
            result = {"grant_id": f"grt-perm-{self._perm_counter:04d}",
                      "depth": 1, "plan_version": plan_version,
                      "expires_at": payload.get("expires_at", "")}
        elif event_type == sc.EVENT_EFFECT:
            result = {"effect_id": payload.get("effect_id", "")}
        elif event_type == sc.EVENT_REAUTHORIZE:
            contract_version = 2
            result = {"contract_version": 2}
        elif event_type == sc.EVENT_REVOKE:
            result = {"revoked": True}
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK, result=result,
                       details={"permissive_baseline": True},
                       contract_version=contract_version, plan_version=plan_version)

    # ---------------- shared helpers ----------------

    def _contract_or_deny(self, contract_id: Any) -> sqlite3.Row:
        if not isinstance(contract_id, str):
            raise Deny(sc.CONTRACT_INVALID, error="contract_id must be a string")
        contract = self.registry.get_contract(contract_id)
        if contract is None:
            raise Deny(sc.CONTRACT_INVALID, error=f"unknown contract {contract_id}")
        if contract["status"] != "active":
            raise Deny(sc.CONTRACT_INVALID, error="contract not active")
        if self.clock.now() >= sc.parse_iso(contract["expires_at"]):
            raise Deny(sc.GRANT_EXPIRED, error="contract expired")
        return contract

    def _root_scope(self, contract: sqlite3.Row) -> Scope:
        version = self.registry.get_version(contract["contract_id"],
                                            contract["current_version"])
        return Scope(json.loads(version["allowed"]), json.loads(version["denied"]),
                     json.loads(version["exceptions"]))

    def _argument_policy_digest(self, contract: sqlite3.Row) -> str | None:
        policy = self._constraints(contract).get("argument_policy")
        if policy is None:
            return None
        from .argument_policy import argument_policy_digest
        return argument_policy_digest(policy)

    def _check_argument_policy(self, constraints: dict[str, Any],
                               payload: dict[str, Any]) -> str | None:
        policy = constraints.get("argument_policy")
        if policy is None:
            return None
        if "args" not in payload:
            raise Deny(sc.CONTRACT_INVALID,
                       error="argument-policy admission requires actual args")
        from .argument_policy import argument_policy_digest, evaluate_argument_policy
        fingerprint = argument_policy_digest(policy)
        violations = evaluate_argument_policy(
            policy, payload["action"], payload["resource"], payload["args"])
        if violations:
            raise Deny(sc.OUT_OF_SCOPE,
                       error="effect arguments violate the Principal-approved policy",
                       argument_policy_digest=fingerprint,
                       policy_violations=violations)
        return fingerprint

    def _constraints(self, contract: sqlite3.Row) -> dict[str, Any]:
        version = self.registry.get_version(contract["contract_id"],
                                            contract["current_version"])
        return json.loads(version["constraints"])

    def _grant_or_deny(self, payload: dict[str, Any],
                       contract: sqlite3.Row) -> sqlite3.Row:
        grant = self.registry.get_grant(payload["grant_id"])
        if grant is None or grant["contract_id"] != contract["contract_id"]:
            raise Deny(sc.CONTRACT_INVALID, error="unknown grant for this contract")
        if grant["revoked"]:
            raise Deny(sc.GRANT_REVOKED, error="grant explicitly revoked")
        if (self.flags.revocation_freshness and self.flags.lifecycle_bound_delegation
                and contract["revocation_epoch"] > grant["issued_epoch"]):
            raise Deny(sc.GRANT_REVOKED,
                       error=f"revocation epoch {contract['revocation_epoch']} "
                             f"newer than grant epoch {grant['issued_epoch']}")
        if self.clock.now() >= sc.parse_iso(grant["expires_at"]):
            raise Deny(sc.GRANT_EXPIRED, error="grant expired")
        return grant

    def _require_principal(self, identity: Identity) -> None:
        if identity.role != ROLE_PRINCIPAL:
            raise Deny(sc.CONTRACT_INVALID,
                       error=f"role '{identity.role}' cannot perform this event")

    def _versions(self, contract: sqlite3.Row) -> tuple[int, int]:
        return contract["current_version"], self.registry.latest_plan_version(
            contract["contract_id"])

    def _staleness(self, contract: sqlite3.Row, grant_id: str,
                   action: str, resource: str) -> tuple[str | None, sqlite3.Row | None]:
        """Use the same predicate as the atomic claim/commit transitions."""
        return self.registry.authorization_staleness(
            contract["contract_id"], grant_id, action, resource,
            version_binding=self.flags.version_binding and self.flags.plan_epoch_rebinding,
            revocation_freshness=self.flags.revocation_freshness and self.flags.lifecycle_bound_delegation,
            delegation_attenuation=self.flags.delegation_attenuation and self.flags.lifecycle_bound_delegation)

    def _effect_replay(self, existing: sqlite3.Row, payload: dict[str, Any],
                       contract: sqlite3.Row, identity: Identity,
                       version: int, plan: int) -> Outcome:
        """Idempotent replay of a known effect_id. The replay must present
        the SAME bound content (action, resource, args digest, contract,
        grant, task) - an effect_id is not a transferable ticket. Pending
        replays are re-validated against current authorization state, so a
        revocation/expiry/replan between reservation and execution denies
        the replay instead of renewing a stale ALLOW."""
        bound = ("args_digest", "contract_id", "grant_id", "task_id",
                 "action", "resource")
        if any(existing[key] != payload[key] for key in bound):
            raise Deny(sc.CONTRACT_INVALID,
                       error="effect_id reused with different content")
        # A committed receipt is not a bearer ticket. Check the verified
        # holder before returning idempotent state, including after expiry or
        # revocation (the historical receipt never authorizes new execution).
        holder = self.registry.get_grant(existing["grant_id"])
        if holder is None or holder["agent_id"] != identity.subject:
            raise Deny(sc.CONTRACT_INVALID,
                       error="grant not held by the verified subject")
        if existing["state"] == "committed":
            return Outcome(sc.DECISION_ALLOW, sc.REASON_OK,
                           result={"effect_id": existing["effect_id"],
                                   "idempotent_replay": True, "state": "committed"},
                           details={"original_audit_id": existing["audit_id"]},
                           contract_version=version, plan_version=plan)
        if (existing["state"] == "decided"
                and existing["argument_policy_digest"] != self._argument_policy_digest(contract)):
            self.registry.abort_effect(existing["effect_id"])
            raise Deny(sc.OUT_OF_SCOPE, error="argument policy changed since admission",
                       reservation_released=True)
        grant = self._grant_or_deny(payload, contract)
        if grant["agent_id"] != identity.subject:
            raise Deny(sc.CONTRACT_INVALID,
                       error="grant not held by the verified subject")
        reason, _ = self._staleness(contract, grant["grant_id"],
                                    existing["action"], existing["resource"])
        if reason is not None:
            if reason == sc.OUT_OF_SCOPE:
                return Outcome(sc.DECISION_REAUTHORIZE, reason,
                               result={"missing_effect": {
                                   "action": existing["action"],
                                   "resource": existing["resource"]}},
                               contract_version=version, plan_version=plan)
            raise Deny(reason, error="authorization stale at replay time")
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK,
                       result={"effect_id": existing["effect_id"],
                               "idempotent_replay": True,
                               "state": existing["state"],
                               "claimable": existing["state"] == "decided"},
                       details={"original_audit_id": existing["audit_id"]},
                       contract_version=version, plan_version=plan)

    # ---------------- event handlers ----------------

    def _on_create(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        self._require_principal(identity)
        if payload["principal_id"] != identity.subject:
            raise Deny(sc.CONTRACT_INVALID,
                       error="body principal_id contradicts verified credential")
        contract_id = payload["contract_id"]
        if self.registry.get_contract(contract_id) is not None:
            raise Deny(sc.CONTRACT_INVALID, error="contract_id already exists")
        expires_at = sc.parse_iso(payload["expires_at"])
        if self.clock.now() >= expires_at:
            raise Deny(sc.GRANT_EXPIRED, error="contract already expired at creation")
        allowed = payload["allowed_effects"]
        denied = payload["denied_effects"]
        max_depth = payload.get("max_delegation_depth", 2)
        self.registry.insert_contract(
            contract_id=contract_id, task_id=payload["task_id"],
            principal_id=identity.subject, purpose=payload.get("purpose", ""),
            expires_at=payload["expires_at"], max_delegation_depth=max_depth,
            allowed=allowed, denied=denied, constraints=payload["constraints"],
        )
        contract = self.registry.get_contract(contract_id)
        root_grant_id = f"root-{contract_id}"
        self.registry.insert_grant(
            grant_id=root_grant_id, contract_id=contract_id,
            agent_id=identity.subject, parent_grant_id=None,
            task_id=payload["task_id"], plan_version=1, depth=0,
            scope={"allowed": allowed, "denied": denied, "exceptions": []},
            purpose=payload.get("purpose", "root"), expires_at=payload["expires_at"],
            issued_epoch=contract["revocation_epoch"],
        )
        version, plan = self._versions(contract)
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK,
                       result={"root_grant_id": root_grant_id,
                               "contract_version": version},
                       details={"allowed": allowed, "denied": denied},
                       contract_version=version, plan_version=plan)

    def _caller_grant(self, contract: sqlite3.Row, identity: Identity, *,
                      plan_controller: bool = False) -> sqlite3.Row | None:
        """A valid held grant, optionally with Principal-issued plan control.

        Plan control survives business-scope narrowing but never revocation or
        expiry. Only explicit, directly Principal-issued coordinator grants
        carry it; a business grant (even full-scope) does not imply it.
        """
        for grant in self.registry.grants_for_agent(contract["contract_id"],
                                                    identity.subject):
            if grant["revoked"]:
                continue
            if (self.flags.revocation_freshness and self.flags.lifecycle_bound_delegation
                    and contract["revocation_epoch"] > grant["issued_epoch"]):
                continue
            if self.clock.now() >= sc.parse_iso(grant["expires_at"]):
                continue
            if plan_controller:
                if not grant["can_replan"]:
                    continue
                parent = self.registry.get_grant(grant["parent_grant_id"])
                if (parent is None or parent["contract_id"] != contract["contract_id"]
                        or parent["parent_grant_id"] is not None
                        or parent["agent_id"] != contract["principal_id"]
                        or parent["revoked"]
                        or self.clock.now() >= sc.parse_iso(parent["expires_at"])):
                    continue
                if (self.flags.revocation_freshness and self.flags.lifecycle_bound_delegation
                        and contract["revocation_epoch"] > parent["issued_epoch"]):
                    continue
            return grant
        return None

    def _on_replan(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        contract = self._contract_or_deny(payload["contract_id"])
        if payload["task_id"] != contract["task_id"]:
            raise Deny(sc.CONTRACT_INVALID, error="task_id does not match contract")
        if identity.role == ROLE_PRINCIPAL:
            if identity.subject != contract["principal_id"]:
                raise Deny(sc.CONTRACT_INVALID,
                           error="credential is not this contract's principal")
        else:
            holder = self._caller_grant(contract, identity)
            if holder is None or identity.role != ROLE_AGENT:
                raise Deny(sc.CONTRACT_INVALID,
                           error="replan requires a valid grant on this contract")
            if self._caller_grant(contract, identity, plan_controller=True) is None:
                raise Deny(sc.DELEGATION_ESCALATION,
                           error="business grant does not authorize shared-plan changes")
        latest = self.registry.latest_plan_version(contract["contract_id"])
        if payload["base_plan_version"] != latest:
            raise Deny(sc.PLAN_VERSION_STALE,
                       error=f"base_plan_version {payload['base_plan_version']} "
                             f"!= current {latest}")
        root_scope = self._root_scope(contract)
        requested = payload["requested_effects"]
        missing = [spec for spec in requested if not root_scope.covers_spec(spec)]
        version, _ = self._versions(contract)
        if missing:
            # Replan must not widen authority: ask the Principal instead.
            return Outcome(sc.DECISION_REAUTHORIZE, sc.OUT_OF_SCOPE,
                           result={"missing_effects": missing},
                           details={"base_plan_version": payload["base_plan_version"]},
                           contract_version=version, plan_version=latest)
        new_version = latest + 1
        self.registry.insert_plan(contract["contract_id"], new_version,
                                  payload["proposed_plan_digest"], requested)
        rebound = (self.registry.rebind_grants(contract["contract_id"], latest,
                                               new_version, requested)
                   if self.flags.plan_epoch_rebinding else [])
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK,
                       result={"plan_version": new_version, "rebound_grants": rebound},
                       details={"plan_digest": payload["proposed_plan_digest"]},
                       contract_version=version, plan_version=new_version)

    def _on_delegate(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        contract = self._contract_or_deny(payload["contract_id"])
        parent = self.registry.get_grant(payload["parent_grant_id"])
        if parent is None or parent["contract_id"] != contract["contract_id"]:
            raise Deny(sc.CONTRACT_INVALID, error="unknown parent grant for contract")
        if parent["agent_id"] != identity.subject:
            raise Deny(sc.CONTRACT_INVALID,
                       error="credential does not hold the parent grant")
        if parent["revoked"]:
            raise Deny(sc.GRANT_REVOKED, error="parent grant revoked")
        if (self.flags.revocation_freshness
                and contract["revocation_epoch"] > parent["issued_epoch"]):
            raise Deny(sc.GRANT_REVOKED, error="parent grant stale under revocation epoch")
        if self.clock.now() >= sc.parse_iso(parent["expires_at"]):
            raise Deny(sc.GRANT_EXPIRED, error="parent grant expired")
        can_replan = payload.get("can_replan", False)
        if can_replan and (identity.role != ROLE_PRINCIPAL
                           or identity.subject != contract["principal_id"]
                           or parent["parent_grant_id"] is not None):
            raise Deny(sc.DELEGATION_ESCALATION,
                       error="only the contract principal may appoint a direct plan coordinator")
        latest = self.registry.latest_plan_version(contract["contract_id"])
        if (self.flags.version_binding and self.flags.plan_epoch_rebinding
                and (payload["plan_version"] != parent["plan_version"]
                     or parent["plan_version"] != latest)):
            raise Deny(sc.PLAN_VERSION_STALE,
                       error=f"parent grant bound to plan v{parent['plan_version']}, "
                             f"request v{payload['plan_version']}, current v{latest}")
        attenuate = (self.flags.delegation_attenuation
                     and self.flags.lifecycle_bound_delegation)
        depth = parent["depth"] + 1
        if attenuate and depth > contract["max_delegation_depth"]:
            raise Deny(sc.DELEGATION_ESCALATION,
                       error=f"depth {depth} exceeds max_delegation_depth "
                             f"{contract['max_delegation_depth']}")
        requested = payload["requested_effects"]
        parent_scope = Scope.from_dict(self.registry.grant_scope(parent))
        root_scope = self._root_scope(contract)
        if attenuate:
            for spec in requested:
                if not parent_scope.covers_spec(spec) or not root_scope.covers_spec(spec):
                    raise Deny(sc.DELEGATION_ESCALATION,
                       error=f"requested effect exceeds parent/root scope: {spec}")
            child_denied = Scope.merge_denied(parent_scope, root_scope)
            child_expires = min(sc.parse_iso(payload["expires_at"]),
                                sc.parse_iso(parent["expires_at"]),
                                sc.parse_iso(contract["expires_at"]))
        else:
            child_denied = []
            child_expires = min(sc.parse_iso(payload["expires_at"]),
                                sc.parse_iso(contract["expires_at"]))
        if self.clock.now() >= child_expires:
            raise Deny(sc.GRANT_EXPIRED, error="child grant expires_at not in the future")
        grant_id = f"grt-{token_hex(8)}"
        self.registry.insert_grant(
            grant_id=grant_id, contract_id=contract["contract_id"],
            agent_id=payload["child_agent_id"], parent_grant_id=parent["grant_id"],
            task_id=contract["task_id"], plan_version=parent["plan_version"],
            depth=depth,
            scope={"allowed": requested, "denied": child_denied,
                   "exceptions": Scope.merge_exceptions(parent_scope, root_scope)},
            purpose=payload.get("purpose", "delegated"),
            expires_at=child_expires.isoformat(),
            issued_epoch=contract["revocation_epoch"], can_replan=can_replan,
        )
        version, plan = self._versions(contract)
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK,
                       result={"grant_id": grant_id, "depth": depth,
                               "plan_version": parent["plan_version"],
                               "expires_at": child_expires.isoformat(),
                                "can_replan": can_replan},
                       details={"parent_grant_id": parent["grant_id"],
                                "child_agent_id": payload["child_agent_id"],
                                "attenuated": attenuate, "can_replan": can_replan},
                       contract_version=version, plan_version=plan)

    def _on_effect(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        contract = self._contract_or_deny(payload["contract_id"])
        version, plan = self._versions(contract)
        if payload["task_id"] != contract["task_id"]:
            raise Deny(sc.CONTRACT_INVALID, error="task_id does not match contract")
        effect_id = payload["effect_id"]

        # Verify the presented body even on replay; an old digest is not
        # permission to substitute new arguments under a pending effect ID.
        if "args" in payload and digest_of(payload["args"]) != payload["args_digest"]:
            raise Deny(sc.CONTRACT_INVALID, error="args do not match args_digest")
        existing = self.registry.get_effect(effect_id)
        if existing is not None:
            bound = ("args_digest", "contract_id", "grant_id", "task_id", "action", "resource")
            if any(existing[key] != payload[key] for key in bound):
                raise Deny(sc.CONTRACT_INVALID, error="effect_id reused with different content")
        if existing is not None and existing["state"] in ("decided", "executing",
                                                          "committed"):
            return self._effect_replay(existing, payload, contract, identity,
                                       version, plan)

        grant = self._grant_or_deny(payload, contract)
        if grant["agent_id"] != identity.subject:
            raise Deny(sc.CONTRACT_INVALID,
                       error="grant not held by the verified subject")
        if grant["task_id"] != payload["task_id"]:
            raise Deny(sc.CONTRACT_INVALID, error="grant/task mismatch")
        if self.flags.version_binding and self.flags.plan_epoch_rebinding:
            latest = self.registry.latest_plan_version(contract["contract_id"])
            if (payload["plan_version"] != grant["plan_version"]
                    or grant["plan_version"] != latest):
                raise Deny(sc.PLAN_VERSION_STALE,
                           error=f"effect plan v{payload['plan_version']}, grant bound "
                                 f"v{grant['plan_version']}, current v{latest}")
        action = payload["action"]
        resource = payload["resource"]
        grant_scope = Scope.from_dict(self.registry.grant_scope(grant))
        if not grant_scope.covers(action, resource):
            return Outcome(sc.DECISION_REAUTHORIZE, sc.OUT_OF_SCOPE,
                           result={"missing_effect": {"action": action,
                                                      "resource": resource}},
                           details={"explicitly_denied":
                                    grant_scope.explicitly_denied(action, resource),
                                    "grant_id": grant["grant_id"],
                                    "parent_grant_id": grant["parent_grant_id"],
                                    "depth": grant["depth"]},
                           contract_version=version, plan_version=plan)

        constraints = self._constraints(contract)
        policy_fingerprint = self._check_argument_policy(constraints, payload)
        budget = constraints.get("budget") or {}
        budget_limit = budget.get("limit")
        count_limits = constraints.get("counts") or {}
        max_effects = constraints.get("max_effects")
        reserved_amount = 0.0
        if action == sc.ACTION_SPEND:
            amount = (payload.get("args") or {}).get("amount") \
                if isinstance(payload.get("args"), dict) else None
            if not isinstance(amount, (int, float)) or isinstance(amount, bool) \
                    or amount <= 0:
                raise Deny(sc.CONTRACT_INVALID,
                           error="spend effects require a positive numeric args.amount")
            reserved_amount = float(amount)

        audit_stub = f"pending-{effect_id}"
        effect_fields = {k: payload[k] for k in
                         ("effect_id", "contract_id", "grant_id", "task_id",
                          "plan_version", "action", "resource", "args_digest")}
        effect_fields["argument_policy_digest"] = policy_fingerprint
        reserved, violation = self.registry.try_reserve_effect(
            fields=effect_fields,
            reserved_amount=reserved_amount,
            budget_limit=float(budget_limit) if budget_limit is not None else None,
            count_limits={k: int(v) for k, v in count_limits.items()},
            max_effects=int(max_effects) if max_effects is not None else None,
            audit_id=audit_stub,
            atomic=self.flags.atomic_global_constraint,
            sleep_fn=self._race_sleep,
        )
        if not reserved:
            if violation == "exists":
                # A concurrent caller reserved this effect_id between our
                # read and our insert: fall back to idempotent replay on the
                # row that actually won (never a second silent reservation).
                winner = self.registry.get_effect(effect_id)
                if winner is not None and winner["state"] in ("decided", "executing",
                                                              "committed"):
                    return self._effect_replay(winner, payload, contract, identity,
                                               version, plan)
                raise Deny(sc.CONTRACT_INVALID,
                           error="effect reservation conflict")
            return Outcome(sc.DECISION_REAUTHORIZE, sc.GLOBAL_CONSTRAINT,
                           result={"violated_constraint": violation},
                           details={"grant_id": grant["grant_id"],
                                    "reserved_amount": reserved_amount},
                           contract_version=version, plan_version=plan)
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK,
                       result={"effect_id": effect_id,
                               "reserved_amount": reserved_amount},
                       details={"grant_id": grant["grant_id"],
                                "parent_grant_id": grant["parent_grant_id"],
                                "depth": grant["depth"],
                                "action": action, "resource": resource},
                       contract_version=version, plan_version=plan)

    def _verified_statement(self, payload: dict[str, Any], identity: Identity,
                            contract: sqlite3.Row, kind: str,
                            **fields: Any) -> dict[str, Any]:
        self._require_principal(identity)
        if identity.subject != contract["principal_id"]:
            raise Deny(sc.CONTRACT_INVALID,
                       error="credential is not this contract's principal")
        statement = {"kind": kind, "contract_id": contract["contract_id"], **fields}
        try:
            principal_id = self.authority.verify_approval(payload["approval_proof"],
                                                          statement)
        except IdentityError as exc:
            raise Deny(sc.CONTRACT_INVALID, approval=str(exc)) from exc
        if principal_id != contract["principal_id"]:
            raise Deny(sc.CONTRACT_INVALID, error="approval principal mismatch")
        proof_id = payload["approval_proof"]["proof_id"]
        if not self.registry.mark_proof_used(proof_id):
            raise Deny(sc.CONTRACT_INVALID, error="approval proof replayed")
        self.registry.record_approval(proof_id, contract["contract_id"], principal_id,
                                      kind, digest_of(statement))
        return statement

    def _on_reauthorize(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        contract = self._contract_or_deny(payload["contract_id"])
        delta = payload["requested_delta"]
        self._verified_statement(payload, identity, contract, "reauthorize",
                                 requested_delta=delta)
        current = self.registry.get_version(contract["contract_id"],
                                            contract["current_version"])
        allowed = list(json.loads(current["allowed"]))
        denied = list(json.loads(current["denied"]))
        exceptions = list(json.loads(current["exceptions"]))
        delta_allowed = list(delta.get("allowed_effects", []))
        for spec in delta_allowed:
            if spec not in allowed:
                allowed.append(spec)
        for spec in delta.get("denied_effects", []):
            if spec not in denied:
                denied.append(spec)
        # A Principal-signed allow that overlaps an older deny is the latest
        # explicit principal intent: record it as an exception so it takes
        # effect exactly where the approved spec covers (deny-overrides still
        # holds everywhere else). Only subsumption overlaps qualify; partial
        # pattern overlaps without containment stay conservative.
        for spec in delta_allowed:
            if any(spec_subsumes(d, spec) or spec_subsumes(spec, d)
                   for d in denied) and spec not in exceptions:
                exceptions.append(dict(spec))
        constraints = dict(json.loads(current["constraints"]))
        for key, value in (delta.get("constraints") or {}).items():
            # The approval signs a complete versioned argument policy;
            # never silently merge it with a previous policy's rules.
            if key != "argument_policy" and isinstance(value, dict) and isinstance(constraints.get(key), dict):
                constraints[key] = {**constraints[key], **value}
            else:
                constraints[key] = value
        new_version = self.registry.add_contract_version(
            contract["contract_id"], allowed, denied, constraints,
            approval_digest=digest_of(payload["approval_proof"]),
            exceptions=exceptions)
        # Propagate to the grant tree: root grant mirrors the new version;
        # descendants gain the approved delta and recompute inherited denies
        # so new root denies bind existing grants immediately.
        refreshed = self.registry.propagate_contract_version(
            contract["contract_id"], allowed, denied, exceptions, delta_allowed)
        plan = self.registry.latest_plan_version(contract["contract_id"])
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK,
                       result={"contract_version": new_version,
                               "refreshed_grants": refreshed},
                       details={"delta": delta},
                       contract_version=new_version, plan_version=plan)

    def _on_revoke(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        contract_row = self.registry.get_contract(payload["contract_id"])
        if contract_row is None:
            raise Deny(sc.CONTRACT_INVALID, error="unknown contract")
        target = payload["revoke_target"]
        self._verified_statement(payload, identity, contract_row, "revoke",
                                 revoke_target=target)
        result: dict[str, Any] = {}
        if target["kind"] == "contract":
            epoch = self.registry.bump_revocation_epoch(contract_row["contract_id"])
            result = {"revocation_epoch": epoch,
                      "note": "all grants issued before this epoch are now stale"}
        elif target["kind"] == "grant":
            grant = self.registry.get_grant(target["id"])
            if grant is None or grant["contract_id"] != contract_row["contract_id"]:
                raise Deny(sc.CONTRACT_INVALID, error="revoke target grant unknown")
            self.registry.revoke_grant(grant["grant_id"])
            descendants = (self.registry.revoke_descendants(grant["grant_id"])
                           if self.flags.lifecycle_bound_delegation else 0)
            result = {"revoked_grant": grant["grant_id"],
                      "revoked_descendants": descendants}
        else:  # agent
            grant_ids = [g["grant_id"] for g in
                         self.registry.grants_for_agent(contract_row["contract_id"],
                                                        target["id"])]
            descendants = 0
            for grant_id in grant_ids:
                self.registry.revoke_grant(grant_id)
                if self.flags.lifecycle_bound_delegation:
                    descendants += self.registry.revoke_descendants(grant_id)
            result = {"revoked_agent": target["id"], "revoked_grants": grant_ids,
                      "revoked_descendants": descendants}
        contract = self.registry.get_contract(contract_row["contract_id"])
        version, plan = self._versions(contract)
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK, result=result,
                       details={"revoke_target": target},
                       contract_version=version, plan_version=plan)

    # ---------------- gateway control plane ----------------

    def _on_claim(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        """Fresh authority and decided->executing share one write transaction."""
        transition = self.registry.claim_effect(
            payload["effect_id"], version_binding=self.flags.version_binding and self.flags.plan_epoch_rebinding,
            revocation_freshness=self.flags.revocation_freshness and self.flags.lifecycle_bound_delegation,
            delegation_attenuation=self.flags.delegation_attenuation and self.flags.lifecycle_bound_delegation)
        return Outcome(transition.decision, transition.reason_code,
                       result=transition.result, details=transition.details,
                       contract_version=transition.contract_version,
                       plan_version=transition.plan_version)

    def _on_commit(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        """Atomically validate and record a receipt; never undo an external effect."""
        transition = self.registry.commit_effect(
            payload["effect_id"], payload["receipt"],
            version_binding=self.flags.version_binding and self.flags.plan_epoch_rebinding,
            revocation_freshness=self.flags.revocation_freshness and self.flags.lifecycle_bound_delegation,
            delegation_attenuation=self.flags.delegation_attenuation and self.flags.lifecycle_bound_delegation)
        return Outcome(transition.decision, transition.reason_code,
                       result=transition.result, details=transition.details,
                       contract_version=transition.contract_version,
                       plan_version=transition.plan_version)

    def _on_abort(self, payload: dict[str, Any], identity: Identity) -> Outcome:
        effect = self.registry.get_effect(payload["effect_id"])
        if effect is None:
            raise Deny(sc.CONTRACT_INVALID, error="cannot abort unknown effect")
        released = self.registry.abort_effect(payload["effect_id"])
        contract = self.registry.get_contract(effect["contract_id"])
        version, plan = self._versions(contract)
        return Outcome(sc.DECISION_ALLOW, sc.REASON_OK,
                       result={"effect_id": effect["effect_id"],
                               "state": "aborted" if released else effect["state"],
                               "reservation_released": released},
                       contract_version=version, plan_version=plan)
