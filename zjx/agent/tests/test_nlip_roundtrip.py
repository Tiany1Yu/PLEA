"""NLIP envelope round-trip tests (docs/01 acceptance: SDK round-trip).

The official nlip_sdk is not installed in this environment; these tests
exercise the local codec behind the same swap-in point (replanguard/nlip.py)
and must be re-run against the official SDK when it becomes available.
"""

import json

import pytest

from replanguard import schema as sc
from replanguard.canonical import digest_of
from replanguard.nlip import (
    SDK_AVAILABLE,
    NLIPDecodeError,
    decode_message,
    encode_message,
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
    from replanguard.canonical import canonical_json
    with pytest.raises(NLIPDecodeError):
        decode_message(canonical_json(envelope).encode())


def test_sdk_flag_is_boolean():
    # Documents whether the official SDK was importable in this environment.
    assert SDK_AVAILABLE in (True, False)
