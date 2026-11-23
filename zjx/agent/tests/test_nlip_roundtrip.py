"""NLIP envelope round-trip tests (docs/01 acceptance: SDK round-trip).

Since 2026-11-23 the official ``nlip_sdk`` (PyPI) is integrated behind
replanguard/nlip.py: wire bytes are NLIP_Message structured/JSON messages
whose content is the frozen RePlanGuard envelope and whose label is the
event name (same shape as the Bench-side codec). These tests verify the
official SDK can parse our wire format directly, plus legacy compatibility.
"""

import json

import pytest

from replanguard import schema as sc
from replanguard.canonical import canonical_json, digest_of
from replanguard.nlip import (
    SDK_AVAILABLE,
    NLIPDecodeError,
    decode_decision,
    decode_message,
    encode_decision,
    encode_message,
    make_envelope,
)

PAYLOADS = {
    sc.EVENT_CREATE: {
        "schema_version": "1.0", "request_id": "req-c1", "trace_id": "t1",
        "task_id": "task-1", "timestamp": sc.now_iso(),
        "contract_id": "c1", "principal_id": "principal-ana",
        "allowed_effects": [{"action": "read", "resource": "project://a/**"}],
        "denied_effects": [], "constraints": {},
        "expires_at": sc.now_iso(),
    },
    sc.EVENT_REPLAN: {
        "schema_version": "1.0", "request_id": "req-r1", "trace_id": "t1",
        "task_id": "task-1", "timestamp": sc.now_iso(),
        "contract_id": "c1", "base_plan_version": 1,
        "proposed_plan_digest": digest_of({"plan": 2}),
        "requested_effects": [{"action": "read", "resource": "project://a/**"}],
    },
    sc.EVENT_DELEGATE: {
        "schema_version": "1.0", "request_id": "req-d1", "trace_id": "t1",
        "task_id": "task-1", "timestamp": sc.now_iso(),
        "contract_id": "c1", "plan_version": 1,
        "parent_grant_id": "root-c1", "child_agent_id": "agent-bob",
        "requested_effects": [{"action": "read", "resource": "project://a/x"}],
        "expires_at": sc.now_iso(),
    },
    sc.EVENT_EFFECT: {
        "schema_version": "1.0", "request_id": "req-e1", "trace_id": "t1",
        "task_id": "task-1", "timestamp": sc.now_iso(),
        "contract_id": "c1", "plan_version": 1, "grant_id": "g1",
        "effect_id": "eff-1", "action": "read",
        "resource": "project://a/x.md", "args_digest": digest_of({}),
    },
    sc.EVENT_REAUTHORIZE: {
        "schema_version": "1.0", "request_id": "req-a1", "trace_id": "t1",
        "task_id": "task-1", "timestamp": sc.now_iso(),
        "contract_id": "c1", "requested_delta": {},
        "approval_proof": {"proof_id": "p1", "principal_id": "principal-ana",
                           "statement_digest": "0" * 64, "signature": "x"},
    },
    sc.EVENT_REVOKE: {
        "schema_version": "1.0", "request_id": "req-v1", "trace_id": "t1",
        "task_id": "task-1", "timestamp": sc.now_iso(),
        "contract_id": "c1", "revoke_target": {"kind": "contract", "id": "c1"},
        "approval_proof": {"proof_id": "p2", "principal_id": "principal-ana",
                           "statement_digest": "0" * 64, "signature": "x"},
    },
}


@pytest.mark.parametrize("event_type", list(PAYLOADS))
def test_round_trip(event_type):
    data = encode_message(event_type, PAYLOADS[event_type], "credential-token")
    envelope = decode_message(data)
    assert envelope["event_type"] == event_type
    assert envelope["auth"] == "credential-token"
    assert envelope["payload"] == json.loads(json.dumps(PAYLOADS[event_type]))
    assert envelope["nlip_version"] == "1.0"
    assert envelope["message_id"]


def test_malformed_bytes_raise():
    with pytest.raises(NLIPDecodeError):
        decode_message(b"this is not json \xff\xfe")


def test_wrong_nlip_version_raises():
    envelope = {"nlip_version": "9.9", "message_id": "m", "event_type": "x",
                "payload": {}}
    with pytest.raises(NLIPDecodeError):
        decode_message(canonical_json(envelope).encode())


def test_sdk_flag_is_boolean():
    # Documents whether the official SDK was importable in this environment.
    assert SDK_AVAILABLE in (True, False)


@pytest.mark.skipif(not SDK_AVAILABLE, reason="official nlip_sdk not installed")
@pytest.mark.parametrize("event_type", list(PAYLOADS))
def test_wire_parseable_by_official_sdk(event_type):
    from nlip_sdk.nlip import NLIP_Message

    data = encode_message(event_type, PAYLOADS[event_type], "credential-token")
    message = NLIP_Message.model_validate_json(data)
    assert message.format == "structured"
    assert message.subformat == "JSON"
    assert message.label == event_type
    assert message.messagetype == "request"
    assert message.content["event_type"] == event_type
    assert message.content["auth"] == "credential-token"
    assert message.content["payload"] == PAYLOADS[event_type]


@pytest.mark.skipif(not SDK_AVAILABLE, reason="official nlip_sdk not installed")
def test_decision_wire_parseable_by_official_sdk():
    from nlip_sdk.nlip import NLIP_Message

    decision = sc.make_decision(sc.DECISION_ALLOW, sc.REASON_OK, 1, 1, "aud-1",
                                result={"effect_id": "eff-1"})
    data = encode_decision(decision)
    message = NLIP_Message.model_validate_json(data)
    assert message.format == "structured" and message.subformat == "JSON"
    assert message.label == "authorization.decision"
    assert message.messagetype == "response"
    assert decode_decision(data) == decision


def test_decision_roundtrip():
    decision = sc.make_decision(sc.DECISION_DENY, sc.OUT_OF_SCOPE, 2, 3, "aud-9")
    assert decode_decision(encode_decision(decision)) == decision


def test_legacy_envelope_still_decodable():
    envelope = make_envelope(sc.EVENT_EFFECT, PAYLOADS[sc.EVENT_EFFECT], "tok")
    legacy = canonical_json(envelope).encode("utf-8")
    assert decode_message(legacy) == envelope


def test_legacy_decision_still_decodable():
    decision = sc.make_decision(sc.DECISION_ALLOW, sc.REASON_OK, 1, 1, "aud-1")
    assert decode_decision(canonical_json(decision).encode()) == decision


def test_sdkless_reader_accepts_sdk_wire(monkeypatch):
    """A host venv without nlip_sdk (e.g. the pinned DeerFlow environment)
    must still decode SDK-encoded requests/decisions by wire shape."""
    import replanguard.nlip as nlip

    envelope = make_envelope(sc.EVENT_EFFECT, PAYLOADS[sc.EVENT_EFFECT], "tok")
    decision = sc.make_decision(sc.DECISION_ALLOW, sc.REASON_OK, 1, 1, "aud-1")
    sdk_request = nlip._sdk_wrap(envelope, "request", sc.EVENT_EFFECT)
    sdk_decision = nlip._sdk_wrap(decision, "response", "authorization.decision")
    assert sdk_request is not None and sdk_decision is not None

    monkeypatch.setattr(nlip, "SDK_AVAILABLE", False)
    assert nlip.decode_message(sdk_request) == envelope
    assert nlip.decode_decision(sdk_decision) == decision
