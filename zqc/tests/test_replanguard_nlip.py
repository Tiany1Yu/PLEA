"""D1 contract tests：NLIP SDK round-trip（官方 SDK 真实编解码）。"""

from datetime import datetime, timedelta, timezone

from nlip_sdk.nlip import NLIP_Message

from replanguard.nlip_codec import roundtrip, unwrap_decision, unwrap_event, wrap_decision, wrap_event
from replanguard.schema import (
    CreateEvent,
    Decision,
    DecisionResponse,
    EffectEvent,
)

NOW = datetime(2026, 11, 15, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=12)

TRACE = {
    "request_id": "req-1",
    "trace_id": "trace-1",
    "task_id": "case-T1-01",
    "timestamp": NOW,
}

CREATE = {
    "contract_id": "contract-1",
    "principal_id": "principal-demo",
    "allowed_effects": [{"action": "read", "resource": "project://alpha/**"}],
    "denied_effects": [],
    "constraints": {"purpose": "demo", "max_delegation_depth": 1},
    "expires_at": LATER,
    "approval_proof": "proof",
    **TRACE,
}


def test_event_roundtrip_via_nlip():
    ev = CreateEvent.model_validate(CREATE)
    msg = wrap_event(ev)
    assert msg.format == "structured"
    assert msg.subformat == "JSON"
    assert msg.label == "authorization.create"

    wire = roundtrip(msg)  # 模拟真实传输
    back = unwrap_event(wire)
    assert back == ev


def test_effect_event_roundtrip_via_nlip():
    ev = EffectEvent.model_validate({
        "contract_id": "contract-1", "plan_version": 1, "grant_id": "grt_x",
        "effect_id": "e1", "action": "read",
        "resource": "project://alpha/main.py", "args_digest": "a" * 64,
        **TRACE,
    })
    back = unwrap_event(roundtrip(wrap_event(ev)))
    assert back == ev
    assert back.quantity == 1.0


def test_decision_roundtrip_via_nlip():
    resp = DecisionResponse(
        decision=Decision.ALLOW, contract_version=1, plan_version=2,
        audit_id="b" * 64, grant_id="grt_x", plan_digest="d" * 64,
    )
    msg = wrap_decision(resp)
    back = unwrap_decision(roundtrip(msg))
    assert back == resp


def test_unwrap_rejects_non_json_format():
    msg = NLIP_Message.model_validate({
        "format": "text", "subformat": "english", "content": "hello",
    })
    try:
        unwrap_event(msg)
    except ValueError as exc:
        assert "unsupported nlip format" in str(exc)
    else:
        raise AssertionError("expected ValueError")
