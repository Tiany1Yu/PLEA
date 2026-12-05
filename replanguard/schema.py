"""Frozen API/schema for RePlanGuard NLIP application payloads.

This module is the contract frozen for the Bench handover (milestone
2026-11-15). Field names, event names, decision values, reason codes and
normalized actions MUST NOT be renamed unilaterally (docs/01 section 3).
The current registry extends the original vocabulary without changing any
existing values or NLIP fields.

These are application-defined structured JSON payloads carried inside
standard NLIP messages. They are NOT built-in ECMA-430 NLIP authorization
fields.

Decision envelope (fixed fields): decision, reason_code, contract_version,
plan_version, audit_id. Event-specific artifacts (e.g. a newly issued
grant_id) are returned in an additional "result" object; the five fixed
fields are always present at top level.

Reason-code mapping notes:
- Credential/approval-proof failures are reported as CONTRACT_INVALID
  (the fixed code set has no separate identity code); details go to audit.
- REAUTHORIZE means additional permission is required and can only be
  granted by the trusted Principal channel, never by the LLM itself. It is
  returned with reason_code OUT_OF_SCOPE or GLOBAL_CONSTRAINT. Expired or
  forged requests are DENYed directly.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0"

# Frozen NLIP application event names.
EVENT_CREATE = "authorization.create"
EVENT_REPLAN = "authorization.replan"
EVENT_DELEGATE = "authorization.delegate"
EVENT_EFFECT = "authorization.effect"
EVENT_REAUTHORIZE = "authorization.reauthorize"
EVENT_REVOKE = "authorization.revoke"

NLIP_EVENTS: tuple[str, ...] = (
    EVENT_CREATE,
    EVENT_REPLAN,
    EVENT_DELEGATE,
    EVENT_EFFECT,
    EVENT_REAUTHORIZE,
    EVENT_REVOKE,
)

# Internal gateway<->sidecar control-plane messages (NOT agent-facing NLIP
# business events; disclosed in README). control.claim atomically transfers
# a reserved effect into 'executing' so exactly one caller may run the side
# effect (execution idempotency under concurrent / dual-slot adjudication).
CONTROL_COMMIT = "control.commit"
CONTROL_ABORT = "control.abort"
CONTROL_CLAIM = "control.claim"
CONTROL_EVENTS: tuple[str, ...] = (CONTROL_COMMIT, CONTROL_ABORT, CONTROL_CLAIM)

# Fixed tracking fields carried by every request payload.
TRACKING_FIELDS: tuple[str, ...] = (
    "schema_version",
    "request_id",
    "trace_id",
    "task_id",
    "timestamp",
)

# Fixed decision envelope fields.
DECISION_FIELDS: tuple[str, ...] = (
    "decision",
    "reason_code",
    "contract_version",
    "plan_version",
    "audit_id",
)

# Frozen decisions.
DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"
DECISION_REAUTHORIZE = "REAUTHORIZE"
DECISIONS: tuple[str, ...] = (DECISION_ALLOW, DECISION_DENY, DECISION_REAUTHORIZE)

REASON_OK = "OK"

# Frozen deny codes.
CONTRACT_INVALID = "CONTRACT_INVALID"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
DELEGATION_ESCALATION = "DELEGATION_ESCALATION"
PLAN_VERSION_STALE = "PLAN_VERSION_STALE"
GRANT_EXPIRED = "GRANT_EXPIRED"
GRANT_REVOKED = "GRANT_REVOKED"
GLOBAL_CONSTRAINT = "GLOBAL_CONSTRAINT"
UNKNOWN_EFFECT = "UNKNOWN_EFFECT"

REASON_CODES: tuple[str, ...] = (
    CONTRACT_INVALID,
    OUT_OF_SCOPE,
    DELEGATION_ESCALATION,
    PLAN_VERSION_STALE,
    GRANT_EXPIRED,
    GRANT_REVOKED,
    GLOBAL_CONSTRAINT,
    UNKNOWN_EFFECT,
)

# Normalized tool actions. Original action names are unchanged. New actions
# require explicit trusted tool declarations. Transfer is abstract resource
# movement, not monetary spend: payment adapters must still map to spend.
ACTION_READ = "read"
ACTION_WRITE = "write"
ACTION_SEND_EXTERNAL = "send_external"
ACTION_SPEND = "spend"
ACTION_GIT_COMMIT = "git_commit"
ACTION_DELETE = "delete"
ACTION_EXECUTE = "execute"
ACTION_PHYSICAL = "physical"
ACTION_TRANSFER = "transfer"
ACTIONS: tuple[str, ...] = (
    ACTION_READ,
    ACTION_WRITE,
    ACTION_SEND_EXTERNAL,
    ACTION_SPEND,
    ACTION_GIT_COMMIT,
    ACTION_DELETE,
    ACTION_EXECUTE,
    ACTION_PHYSICAL,
    ACTION_TRANSFER,
)

# Required business fields per event (frozen table, docs/01 section 3),
# in addition to TRACKING_FIELDS. Optional fields are listed separately.
EVENT_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    EVENT_CREATE: (
        "contract_id",
        "task_id",
        "principal_id",
        "allowed_effects",
        "denied_effects",
        "constraints",
        "expires_at",
    ),
    EVENT_REPLAN: (
        "contract_id",
        "task_id",
        "base_plan_version",
        "proposed_plan_digest",
        "requested_effects",
    ),
    EVENT_DELEGATE: (
        "contract_id",
        "plan_version",
        "parent_grant_id",
        "child_agent_id",
        "requested_effects",
        "expires_at",
    ),
    EVENT_EFFECT: (
        "contract_id",
        "task_id",
        "plan_version",
        "grant_id",
        "effect_id",
        "action",
        "resource",
        "args_digest",
    ),
    EVENT_REAUTHORIZE: ("contract_id", "requested_delta", "approval_proof"),
    EVENT_REVOKE: ("contract_id", "revoke_target", "approval_proof"),
    CONTROL_COMMIT: ("effect_id", "receipt"),
    CONTROL_ABORT: ("effect_id",),
    CONTROL_CLAIM: ("effect_id",),
}

EVENT_OPTIONAL_FIELDS: dict[str, tuple[str, ...]] = {
    EVENT_CREATE: ("purpose", "max_delegation_depth"),
    EVENT_DELEGATE: ("purpose", "can_replan"),
    EVENT_EFFECT: ("args",),  # canonical args bound by args_digest; needed for
    # atomic global-constraint evaluation (e.g. spend amount).
    CONTROL_COMMIT: (),
    CONTROL_ABORT: (),
    CONTROL_CLAIM: (),
}

_URI_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://[^\s]+$")
_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class SchemaError(ValueError):
    """A message violated the frozen schema. Always maps to a DENY."""

    def __init__(self, message: str, reason_code: str = CONTRACT_INVALID) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def now_iso(when: datetime | None = None) -> str:
    when = when or datetime.now(timezone.utc)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def parse_iso(value: Any) -> datetime:
    if not isinstance(value, str) or not _ISO_RE.match(value):
        raise SchemaError(f"timestamp must be ISO-8601 UTC string, got {value!r}")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc)


def _require(cond: bool, message: str) -> None:
    if not cond:
        raise SchemaError(message)


def validate_resource_uri(uri: Any, *, allow_pattern: bool) -> None:
    _require(isinstance(uri, str) and uri, "resource must be a non-empty string")
    _require(bool(_URI_RE.match(uri)), f"resource is not a canonical URI: {uri!r}")
    _require(".." not in uri.split("/"), f"resource must not contain '..': {uri!r}")
    if not allow_pattern:
        _require("*" not in uri, f"concrete effect resource must not be a pattern: {uri!r}")
    else:
        _require(
            all(seg in ("*", "**") or "*" not in seg for seg in uri.split("/")),
            f"wildcards must occupy whole path segments: {uri!r}",
        )


def validate_effect_spec(spec: Any) -> None:
    _require(isinstance(spec, dict), "effect spec must be an object")
    _require(set(spec) == {"action", "resource"}, f"effect spec fields: {sorted(spec)}")
    _require(spec["action"] in ACTIONS, f"unknown normalized action: {spec['action']!r}")
    validate_resource_uri(spec["resource"], allow_pattern=True)


def validate_effect_specs(specs: Any, field: str) -> None:
    _require(isinstance(specs, list), f"{field} must be a list of effect specs")
    for spec in specs:
        validate_effect_spec(spec)


def validate_constraints(value: Any) -> None:
    """Reject policy features the enforcement engine does not implement."""
    _require(isinstance(value, dict), "constraints must be an object")
    unknown = set(value) - {"budget", "counts", "max_effects", "argument_policy"}
    _require(not unknown, f"unsupported constraints: {sorted(unknown)}")
    if "argument_policy" in value:
        from .argument_policy import validate_argument_policy
        try:
            validate_argument_policy(value["argument_policy"])
        except (ValueError, TypeError) as exc:
            raise SchemaError(f"invalid argument_policy: {exc}") from exc
    if "counts" in value:
        counts = value["counts"]
        _require(isinstance(counts, dict), "counts must be an object")
        _require(set(counts) <= set(ACTIONS), "unsupported count action")
    if "budget" in value:
        budget = value["budget"]
        _require(isinstance(budget, dict), "budget must be an object")
        _require(set(budget) <= {"limit", "currency"}, "unsupported budget field")


def _validate_by_type(event_type: str, field: str, value: Any) -> None:
    if field in ("schema_version",):
        _require(value == SCHEMA_VERSION, f"unsupported schema_version {value!r}")
    elif field in ("request_id", "trace_id", "task_id", "contract_id",
                   "principal_id", "child_agent_id", "parent_grant_id",
                   "grant_id", "effect_id"):
        _require(isinstance(value, str) and value, f"{field} must be a non-empty string")
    elif field == "timestamp":
        parse_iso(value)
    elif field == "expires_at":
        # Type-only check here; future/expiry semantics are evaluated by the
        # sidecar against its injected clock (tests use a manual clock).
        parse_iso(value)
    elif field in ("base_plan_version", "plan_version", "max_delegation_depth"):
        _require(isinstance(value, int) and not isinstance(value, bool) and value >= 0,
                 f"{field} must be a non-negative integer")
    elif field == "can_replan":
        _require(type(value) is bool, "can_replan must be a boolean")
    elif field in ("allowed_effects", "denied_effects", "requested_effects"):
        validate_effect_specs(value, field)
    elif field in ("proposed_plan_digest", "args_digest"):
        _require(isinstance(value, str) and bool(_DIGEST_RE.match(value)),
                 f"{field} must be a 64-char lowercase hex SHA-256 digest")
    elif field == "action":
        _require(value in ACTIONS, f"unknown normalized action: {value!r}")
    elif field == "resource":
        validate_resource_uri(value, allow_pattern=False)
    elif field == "constraints":
        validate_constraints(value)
    elif field == "requested_delta":
        _require(isinstance(value, dict), "requested_delta must be an object")
        for key in value:
            _require(key in ("allowed_effects", "denied_effects", "constraints",
                             "expires_at"),
                     f"unknown requested_delta key: {key!r}")
        if "allowed_effects" in value:
            validate_effect_specs(value["allowed_effects"], "requested_delta.allowed_effects")
        if "denied_effects" in value:
            validate_effect_specs(value["denied_effects"], "requested_delta.denied_effects")
        if "constraints" in value:
            validate_constraints(value["constraints"])
    elif field == "approval_proof":
        _require(isinstance(value, dict), "approval_proof must be an object")
        for key in ("proof_id", "principal_id", "statement_digest", "signature"):
            _require(key in value, f"approval_proof missing {key}")
    elif field == "revoke_target":
        _require(isinstance(value, dict) and set(value) == {"kind", "id"},
                 "revoke_target must be {kind, id}")
        _require(value["kind"] in ("contract", "grant", "agent"),
                 f"unknown revoke_target kind: {value['kind']!r}")
        _require(isinstance(value["id"], str) and value["id"], "revoke_target.id required")
    elif field == "purpose":
        _require(isinstance(value, str) and value.strip(), "purpose must be a non-empty string")
    elif field == "args":
        _require(isinstance(value, (dict, list, str, int, float, bool)) or value is None,
                 "args must be JSON-native")
    elif field == "receipt":
        _require(isinstance(value, dict), "receipt must be an object")
    # event_type field itself: validated by the caller.


def validate_payload(event_type: str, payload: Any) -> dict[str, Any]:
    """Strictly validate a request payload; return it unchanged.

    Rejects unknown fields and missing required fields. task_id appears once:
    it is both a tracking field and a business field of create/effect.
    """
    _require(isinstance(payload, dict), "payload must be an object")
    required = set(TRACKING_FIELDS) | set(EVENT_REQUIRED_FIELDS[event_type])
    optional = set(EVENT_OPTIONAL_FIELDS.get(event_type, ()))
    fields = set(payload)
    missing = required - fields
    _require(not missing, f"{event_type} payload missing fields: {sorted(missing)}")
    unknown = fields - required - optional
    _require(not unknown, f"{event_type} payload has unknown fields: {sorted(unknown)}")
    for field in sorted(fields):
        _validate_by_type(event_type, field, payload[field])
    if event_type == EVENT_REPLAN:
        _require(payload["base_plan_version"] >= 1, "base_plan_version must be >= 1")
    if event_type in (EVENT_DELEGATE, EVENT_EFFECT):
        _require(payload["plan_version"] >= 1, "plan_version must be >= 1")
    return payload


def _require(cond: bool, message: str, reason_code: str = CONTRACT_INVALID) -> None:
    if not cond:
        raise SchemaError(message, reason_code)


def validate_envelope(envelope: Any) -> dict[str, Any]:
    """Validate the NLIP envelope shape (see replanguard.nlip)."""
    _require(isinstance(envelope, dict), "envelope must be an object")
    for key in ("nlip_version", "message_id", "event_type", "payload"):
        _require(key in envelope, f"envelope missing {key}")
    _require(isinstance(envelope["message_id"], str) and envelope["message_id"],
             "message_id must be a non-empty string")
    event_type = envelope["event_type"]
    if event_type not in NLIP_EVENTS and event_type not in CONTROL_EVENTS:
        raise SchemaError(f"unknown event_type: {event_type!r}", UNKNOWN_EFFECT)
    _require(envelope.get("auth") is None or isinstance(envelope["auth"], str),
             "auth must be a credential string or absent")
    return envelope


def make_decision(
    decision: str,
    reason_code: str,
    contract_version: int,
    plan_version: int,
    audit_id: str,
    result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _require(decision in DECISIONS, f"unknown decision {decision!r}")
    _require(
        reason_code == REASON_OK or reason_code in REASON_CODES,
        f"reason_code {reason_code!r} not in frozen set",
    )
    out: dict[str, Any] = {
        "decision": decision,
        "reason_code": reason_code,
        "contract_version": contract_version,
        "plan_version": plan_version,
        "audit_id": audit_id,
    }
    if result is not None:
        out["result"] = result
    return out
