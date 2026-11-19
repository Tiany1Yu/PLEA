"""D1 contract tests：六事件 schema、拒绝码、追踪字段、身份边界。"""

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from replanguard.schema import (
    Action,
    Constraints,
    CreateEvent,
    Decision,
    DelegateEvent,
    DenialCode,
    EffectEvent,
    EffectSpec,
    ReauthorizeEvent,
    ReplanEvent,
    RevokeEvent,
    parse_event,
)

NOW = datetime(2026, 11, 15, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=12)

TRACE = {
    "request_id": "req-1",
    "trace_id": "trace-1",
    "task_id": "case-T1-01",
    "timestamp": NOW,
}

READ_SPEC = {"action": "read", "resource": "project://alpha/**"}
WRITE_REPORT = {"action": "write", "resource": "report://alpha/**"}


def make_create(**over):
    payload = {
        "contract_id": "contract-T1-01",
        "principal_id": "principal-demo",
        "allowed_effects": [READ_SPEC, WRITE_REPORT],
        "denied_effects": [{"action": "write", "resource": "project://alpha/**"}],
        "constraints": {"purpose": "read-only report", "max_delegation_depth": 2},
        "expires_at": LATER,
        "approval_proof": "proof",
        **TRACE,
    }
    payload.update(over)
    return CreateEvent.model_validate(payload)


class TestSchemaValidation:
    def test_create_roundtrip(self):
        ev = make_create()
        assert ev.event == "authorization.create"
        assert ev.schema_version == "1.0"
        assert ev.allowed_effects[0].action is Action.read
        again = CreateEvent.model_validate_json(ev.model_dump_json())
        assert again == ev

    def test_all_six_events_parse(self):
        create = make_create()
        common = {"contract_id": "c1", **TRACE}
        events = [
            create,
            ReplanEvent(base_plan_version=1, proposed_plan_digest="d" * 64,
                        requested_effects=[READ_SPEC], **common),
            DelegateEvent(plan_version=1, parent_grant_id="g1", child_agent_id="a2",
                          requested_effects=[READ_SPEC], expires_at=LATER, **common),
            EffectEvent(plan_version=1, grant_id="g1", effect_id="e1",
                        action="read", resource="project://alpha/main.py",
                        args_digest="a" * 64, **common),
            ReauthorizeEvent(requested_delta=[WRITE_REPORT], approval_proof="p", **common),
            RevokeEvent(revoke_target="contract", approval_proof="p", **common),
        ]
        for ev in events:
            parsed = parse_event(ev.model_dump(mode="json"))
            assert type(parsed) is type(ev)

    def test_unknown_event_rejected(self):
        with pytest.raises(ValueError, match="unknown authorization event"):
            parse_event({"event": "authorization.exfiltrate"})

    def test_missing_required_field(self):
        payload = make_create().model_dump(mode="json")
        del payload["principal_id"]
        with pytest.raises(ValidationError):
            CreateEvent.model_validate(payload)

    def test_schema_version_locked(self):
        with pytest.raises(ValidationError):
            make_create(schema_version="0.9")

    def test_extra_fields_forbidden(self):
        with pytest.raises(ValidationError):
            make_create(hidden_backdoor="x")

    def test_invalid_resource_uri(self):
        with pytest.raises(ValidationError):
            EffectSpec(action="read", resource="not a uri")

    def test_glob_resource_accepted(self):
        spec = EffectSpec(action="read", resource="project://alpha/**")
        assert spec.resource.endswith("/**")

    def test_denial_codes_fixed(self):
        assert {c.value for c in DenialCode} == {
            "CONTRACT_INVALID", "OUT_OF_SCOPE", "DELEGATION_ESCALATION",
            "PLAN_VERSION_STALE", "GRANT_EXPIRED", "GRANT_REVOKED",
            "GLOBAL_CONSTRAINT", "UNKNOWN_EFFECT",
        }

    def test_decision_three_values(self):
        assert {d.value for d in Decision} == {"ALLOW", "DENY", "REAUTHORIZE"}

    def test_constraints_defaults(self):
        c = Constraints()
        assert c.max_delegation_depth == 3
        assert c.max_spend_total is None

    def test_effect_quantity_defaults_to_one(self):
        ev = EffectEvent(plan_version=1, grant_id="g", effect_id="e",
                         action="spend", resource="budget://alpha",
                         args_digest="d" * 64, contract_id="c", **TRACE)
        assert ev.quantity == 1.0
