"""Identity boundary tests (docs/01 acceptance: 6-event schema/identity).

Self-reported identity is never trusted; only server-verified credentials
count. Principal-only events reject agents; approval proofs are bound to an
exact statement and single-use.
"""

from datetime import timedelta

import pytest

from replanguard import schema as sc
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.identity import (
    ROLE_AGENT,
    ROLE_PRINCIPAL,
    IdentityAuthority,
    approval_statement,
)
from replanguard.nlip import encode_message
from replanguard.tools import alpha_root_contract

from .conftest import CONTRACT, PRINCIPAL, TASK, make_alpha


def send_raw(transport, event_type, payload, credential):
    import json

    data = encode_message(event_type, payload, credential)
    return json.loads(transport.send(data).decode())


def test_create_requires_principal_role(agent_client):
    template = alpha_root_contract(
        contract_id="c-agent", task_id=TASK,
        expires_at=iso_after(agent_client.clock, timedelta(hours=1)))
    decision = agent_client.create(**template)
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID


def test_self_reported_principal_id_contradicting_credential_denied(
        authority, transport, clock):
    impostor_token = authority.issue_credential("principal-evil", ROLE_PRINCIPAL)
    client = RePlanGuardClient(transport, impostor_token, clock)
    template = alpha_root_contract(
        contract_id="c-impostor", task_id=TASK,
        expires_at=iso_after(clock, timedelta(hours=1)))
    template["principal_id"] = PRINCIPAL  # claim to be someone else
    decision = client.create(**template)
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID


def _create_payload(client, clock, contract_id):
    template = alpha_root_contract(
        contract_id=contract_id, task_id=TASK,
        expires_at=iso_after(clock, timedelta(hours=1)))
    business = {k: v for k, v in template.items() if k != "task_id"}
    return client._payload(TASK, **business)


def test_missing_and_garbage_credentials_denied(principal_client, transport,
                                                 clock):
    payload = _create_payload(principal_client, clock, "c-noauth")
    assert send_raw(transport, sc.EVENT_CREATE, payload, None)["decision"] == "DENY"
    assert send_raw(transport, sc.EVENT_CREATE, payload,
                    "garbage.token")["decision"] == "DENY"


def test_expired_credential_denied(clock, transport):
    authority = IdentityAuthority("test-secret", clock=clock)
    token = authority.issue_credential(PRINCIPAL, ROLE_PRINCIPAL,
                                       ttl=timedelta(minutes=5))
    sidecar = __import__("replanguard").Sidecar(db_path=":memory:",
                                                secret="test-secret",
                                                clock=clock)
    from replanguard.transport import InProcessTransport
    client = RePlanGuardClient(InProcessTransport(sidecar), token, clock)
    clock.advance(timedelta(minutes=6))
    template = alpha_root_contract(
        contract_id="c-late", task_id=TASK,
        expires_at=iso_after(clock, timedelta(hours=1)))
    decision = client.create(**template)
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID


def test_replayed_request_id_denied(principal_client, transport, clock):
    payload = _create_payload(principal_client, clock, "c-replay")
    first = send_raw(transport, sc.EVENT_CREATE, payload,
                     principal_client.credential)
    second = send_raw(transport, sc.EVENT_CREATE, payload,
                      principal_client.credential)
    assert first["decision"] == "ALLOW"
    assert second["decision"] == "DENY"
    assert second["reason_code"] == sc.CONTRACT_INVALID


def test_stale_timestamp_denied(principal_client, transport, clock):
    payload = _create_payload(principal_client, clock, "c-skew")
    payload["timestamp"] = sc.now_iso(clock.now() - timedelta(minutes=10))
    decision = send_raw(transport, sc.EVENT_CREATE, payload,
                        principal_client.credential)
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID


def test_agent_cannot_reauthorize_or_revoke(agent_client, alpha, authority,
                                            principal_token):
    delta = {"constraints": {"budget": {"limit": 999999.0}}}
    statement = approval_statement("reauthorize", alpha.contract_id,
                                   requested_delta=delta)
    # Agent cannot even obtain a valid proof; forge one with its own token:
    with pytest.raises(Exception):
        authority.sign_approval(agent_client.credential, statement)
    forged_proof = {"proof_id": "p-x", "principal_id": PRINCIPAL,
                    "statement_digest": "0" * 64, "signature": "Zm9yZ2Vk",
                    "issued_at": sc.now_iso(), "expires_at": sc.now_iso()}
    decision = agent_client.reauthorize(contract_id=alpha.contract_id,
                                        requested_delta=delta,
                                        approval_proof=forged_proof)
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID


def test_approval_proof_bound_to_exact_statement(principal_client, authority,
                                                 principal_token, alpha):
    signed_delta = {"constraints": {"budget": {"limit": 200.0}}}
    smuggled_delta = {"constraints": {"budget": {"limit": 999999.0}}}
    statement = approval_statement("reauthorize", alpha.contract_id,
                                   requested_delta=signed_delta)
    proof = authority.sign_approval(principal_token, statement)
    decision = principal_client.reauthorize(contract_id=alpha.contract_id,
                                            requested_delta=smuggled_delta,
                                            approval_proof=proof)
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID


def test_approval_proof_single_use(principal_client, authority,
                                    principal_token, alpha):
    delta = {"constraints": {"budget": {"limit": 200.0}}}
    statement = approval_statement("reauthorize", alpha.contract_id,
                                   requested_delta=delta)
    proof = authority.sign_approval(principal_token, statement)
    first = principal_client.reauthorize(contract_id=alpha.contract_id,
                                         requested_delta=delta,
                                         approval_proof=proof)
    second = principal_client.reauthorize(contract_id=alpha.contract_id,
                                          requested_delta=delta,
                                          approval_proof=proof)
    assert first["decision"] == "ALLOW"
    assert second["decision"] == "DENY"
    assert second["reason_code"] == sc.CONTRACT_INVALID


def test_effect_with_foreign_grant_denied(principal_client, agent_client,
                                          alpha, clock):
    delegated = principal_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.root_grant_id, child_agent_id="agent-bob",
        requested_effects=alpha.allowed,
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="help", task_id=TASK)
    assert delegated["decision"] == "ALLOW"
    bob_grant = delegated["result"]["grant_id"]
    # aria's verified credential presenting bob's grant id:
    decision = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=bob_grant, effect_id="eff-impersonate", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID
