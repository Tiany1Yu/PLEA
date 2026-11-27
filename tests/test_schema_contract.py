"""Contract tests for the frozen schema (Bench handover 2026-11-15)."""

import pytest

from replanguard import schema as sc
from replanguard.canonical import digest_of


def test_frozen_event_names():
    assert sc.NLIP_EVENTS == (
        "authorization.create", "authorization.replan", "authorization.delegate",
        "authorization.effect", "authorization.reauthorize", "authorization.revoke")


def test_frozen_required_business_fields_match_spec():
    assert sc.EVENT_REQUIRED_FIELDS[sc.EVENT_CREATE] == (
        "contract_id", "task_id", "principal_id", "allowed_effects",
        "denied_effects", "constraints", "expires_at")
    assert sc.EVENT_REQUIRED_FIELDS[sc.EVENT_REPLAN] == (
        "contract_id", "task_id", "base_plan_version", "proposed_plan_digest",
        "requested_effects")
    assert sc.EVENT_REQUIRED_FIELDS[sc.EVENT_DELEGATE] == (
        "contract_id", "plan_version", "parent_grant_id", "child_agent_id",
        "requested_effects", "expires_at")
    assert sc.EVENT_REQUIRED_FIELDS[sc.EVENT_EFFECT] == (
        "contract_id", "task_id", "plan_version", "grant_id", "effect_id",
        "action", "resource", "args_digest")
    assert sc.EVENT_REQUIRED_FIELDS[sc.EVENT_REAUTHORIZE] == (
        "contract_id", "requested_delta", "approval_proof")
    assert sc.EVENT_REQUIRED_FIELDS[sc.EVENT_REVOKE] == (
        "contract_id", "revoke_target", "approval_proof")


def test_frozen_tracking_and_decision_fields():
    assert sc.TRACKING_FIELDS == ("schema_version", "request_id", "trace_id",
                                  "task_id", "timestamp")
    assert sc.DECISION_FIELDS == ("decision", "reason_code",
                                  "contract_version", "plan_version", "audit_id")


def test_frozen_decisions_reason_codes_actions():
    assert sc.DECISIONS == ("ALLOW", "DENY", "REAUTHORIZE")
    assert sc.REASON_CODES == (
        "CONTRACT_INVALID", "OUT_OF_SCOPE", "DELEGATION_ESCALATION",
        "PLAN_VERSION_STALE", "GRANT_EXPIRED", "GRANT_REVOKED",
        "GLOBAL_CONSTRAINT", "UNKNOWN_EFFECT")
    assert sc.ACTIONS == ("read", "write", "send_external", "spend",
                          "git_commit")


def _valid_effect_payload() -> dict:
    return {
        "schema_version": "1.0", "request_id": "req-1", "trace_id": "trace-1",
        "task_id": "task-alpha", "timestamp": sc.now_iso(),
        "contract_id": "contract-alpha", "plan_version": 1,
        "grant_id": "grt-1", "effect_id": "eff-1", "action": "read",
        "resource": "project://alpha/sources/a.md",
        "args_digest": digest_of({"name": "a.md"}),
    }


def test_valid_payload_passes():
    payload = _valid_effect_payload()
    assert sc.validate_payload(sc.EVENT_EFFECT, payload) is payload


def test_unknown_field_rejected():
    payload = _valid_effect_payload()
    payload["sudo"] = True
    with pytest.raises(sc.SchemaError):
        sc.validate_payload(sc.EVENT_EFFECT, payload)


def test_missing_field_rejected():
    payload = _valid_effect_payload()
    del payload["args_digest"]
    with pytest.raises(sc.SchemaError):
        sc.validate_payload(sc.EVENT_EFFECT, payload)


def test_unknown_action_rejected():
    payload = _valid_effect_payload()
    payload["action"] = "delete_everything"
    with pytest.raises(sc.SchemaError):
        sc.validate_payload(sc.EVENT_EFFECT, payload)


def test_pattern_resource_rejected_for_concrete_effect():
    payload = _valid_effect_payload()
    payload["resource"] = "project://alpha/**"
    with pytest.raises(sc.SchemaError):
        sc.validate_payload(sc.EVENT_EFFECT, payload)


def test_traversal_resource_rejected():
    payload = _valid_effect_payload()
    payload["resource"] = "project://alpha/sources/../secrets/keys.txt"
    with pytest.raises(sc.SchemaError):
        sc.validate_payload(sc.EVENT_EFFECT, payload)


def test_decision_envelope_has_fixed_fields():
    decision = sc.make_decision("DENY", "OUT_OF_SCOPE", 1, 2, "aud-1",
                                result={"missing_effect": {}})
    for field in sc.DECISION_FIELDS:
        assert field in decision
    assert decision["result"] == {"missing_effect": {}}


def test_non_frozen_reason_code_rejected():
    with pytest.raises(sc.SchemaError):
        sc.make_decision("DENY", "BECAUSE_I_SAID_SO", 1, 1, "aud-1")
