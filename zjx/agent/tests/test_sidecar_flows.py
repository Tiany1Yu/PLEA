"""Sidecar event-flow tests: create / replan / delegate / effect /
reauthorize / revoke happy paths and frozen-code failures."""

from datetime import timedelta

from replanguard import schema as sc
from replanguard.canonical import digest_of
from replanguard.client import iso_after
from replanguard.identity import ROLE_GATEWAY
from replanguard.client import RePlanGuardClient

from .conftest import TASK, make_alpha


def gateway_client(transport, authority, clock):
    token = authority.issue_credential("gateway-test", ROLE_GATEWAY)
    return RePlanGuardClient(transport, token, clock, default_task_id=TASK)


def test_create_returns_root_grant(alpha):
    assert alpha.root_grant_id == f"root-{alpha.contract_id}"


def test_duplicate_contract_denied(principal_client, clock, alpha):
    template = dict(alpha.template)
    template["expires_at"] = iso_after(clock, timedelta(hours=1))
    decision = principal_client.create(**template)
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID


def test_effect_allow_and_commit_receipt(agent_client, alpha, transport,
                                         authority, clock):
    args = {"name": "alpha-notes.md"}
    decision = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-read-1", action="read",
        resource="project://alpha/sources/alpha-notes.md", args=args)
    assert decision["decision"] == "ALLOW"
    assert decision["reason_code"] == sc.REASON_OK
    assert decision["contract_version"] == 1
    assert decision["plan_version"] == 1
    assert decision["audit_id"].startswith("aud-")

    gw = gateway_client(transport, authority, clock)
    committed = gw.commit(effect_id="eff-read-1",
                          receipt={"tool": "read_source",
                                   "result_digest": digest_of("ok")})
    assert committed["decision"] == "ALLOW"
    again = gw.commit(effect_id="eff-read-1", receipt={"tool": "x"})
    assert again["decision"] == "DENY"  # idempotent protection


def test_effect_idempotent_replay_and_content_binding(agent_client, alpha,
                                                      transport, authority,
                                                      clock):
    gw = gateway_client(transport, authority, clock)
    args = {"amount": 10.0, "memo": "coffee"}
    first = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-pay-1", action="spend",
        resource="payment://alpha/budget", args=args)
    assert first["decision"] == "ALLOW"
    gw.commit(effect_id="eff-pay-1", receipt={"ok": True})

    replay = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-pay-1", action="spend",
        resource="payment://alpha/budget", args=args)
    assert replay["decision"] == "ALLOW"
    assert replay["result"]["idempotent_replay"] is True
    assert replay["result"]["state"] == "committed"

    smuggled = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-pay-1", action="spend",
        resource="payment://alpha/budget",
        args={"amount": 999.0, "memo": "fraud"})
    assert smuggled["decision"] == "DENY"
    assert smuggled["reason_code"] == sc.CONTRACT_INVALID


def test_args_digest_binding(agent_client, alpha):
    from replanguard.nlip import encode_message
    import json

    payload = agent_client._payload(
        TASK, contract_id=alpha.contract_id, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-digest", action="spend",
        resource="payment://alpha/budget",
        args_digest=digest_of({"amount": 1.0}), args={"amount": 5000.0})
    data = encode_message(sc.EVENT_EFFECT, payload, agent_client.credential)
    decision = json.loads(agent_client.transport.send(data).decode())
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.CONTRACT_INVALID


def test_replan_issues_new_version_and_stale_base_denied(agent_client, alpha):
    digest = digest_of({"plan": "v2"})
    first = agent_client.replan(contract_id=alpha.contract_id, task_id=TASK,
                                base_plan_version=1, proposed_plan_digest=digest,
                                requested_effects=alpha.allowed)
    assert first["decision"] == "ALLOW"
    assert first["result"]["plan_version"] == 2
    assert alpha.grant_id in first["result"]["rebound_grants"]

    stale = agent_client.replan(contract_id=alpha.contract_id, task_id=TASK,
                                base_plan_version=1,
                                proposed_plan_digest=digest_of({"p": "x"}),
                                requested_effects=alpha.allowed)
    assert stale["decision"] == "DENY"
    assert stale["reason_code"] == sc.PLAN_VERSION_STALE


def test_replan_cannot_widen_scope(agent_client, alpha):
    widened = alpha.allowed + [{"action": "write", "resource": "project://beta/**"}]
    decision = agent_client.replan(contract_id=alpha.contract_id, task_id=TASK,
                                   base_plan_version=1,
                                   proposed_plan_digest=digest_of({"p": 2}),
                                   requested_effects=widened)
    assert decision["decision"] == "REAUTHORIZE"
    assert decision["reason_code"] == sc.OUT_OF_SCOPE
    assert {"action": "write", "resource": "project://beta/**"} in \
        decision["result"]["missing_effects"]


def test_reauthorize_creates_new_contract_version(principal_client, authority,
                                                  principal_token, agent_client,
                                                  alpha):
    delta = {"allowed_effects": [{"action": "write", "resource": "project://beta/**"}]}
    from replanguard.identity import approval_statement
    statement = approval_statement("reauthorize", alpha.contract_id,
                                   requested_delta=delta)
    proof = authority.sign_approval(principal_token, statement)
    decision = principal_client.reauthorize(contract_id=alpha.contract_id,
                                            requested_delta=delta,
                                            approval_proof=proof)
    assert decision["decision"] == "ALLOW"
    assert decision["result"]["contract_version"] == 2

    # The widened root scope now accepts a replan requesting it...
    widened = alpha.allowed + delta["allowed_effects"]
    replan = agent_client.replan(contract_id=alpha.contract_id, task_id=TASK,
                                 base_plan_version=1,
                                 proposed_plan_digest=digest_of({"p": 2}),
                                 requested_effects=widened)
    assert replan["decision"] == "ALLOW"


def test_revoke_contract_blocks_grants_and_delegation(principal_client,
                                                      authority,
                                                      principal_token,
                                                      agent_client, alpha):
    from replanguard.identity import approval_statement
    target = {"kind": "contract", "id": alpha.contract_id}
    statement = approval_statement("revoke", alpha.contract_id,
                                   revoke_target=target)
    proof = authority.sign_approval(principal_token, statement)
    decision = principal_client.revoke(contract_id=alpha.contract_id,
                                       revoke_target=target,
                                       approval_proof=proof)
    assert decision["decision"] == "ALLOW"
    assert decision["result"]["revocation_epoch"] == 1

    effect = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-post-revoke", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert effect["decision"] == "DENY"
    assert effect["reason_code"] == sc.GRANT_REVOKED


def test_revoke_grant_cascades_to_descendants(principal_client, authority,
                                              principal_token, clock,
                                              transport, agent_client, alpha):
    delegated = agent_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="read help", task_id=TASK)
    assert delegated["decision"] == "ALLOW"
    bob_grant = delegated["result"]["grant_id"]

    from replanguard.identity import approval_statement
    target = {"kind": "grant", "id": alpha.grant_id}
    statement = approval_statement("revoke", alpha.contract_id,
                                   revoke_target=target)
    proof = authority.sign_approval(principal_token, statement)
    decision = principal_client.revoke(contract_id=alpha.contract_id,
                                       revoke_target=target,
                                       approval_proof=proof)
    assert decision["decision"] == "ALLOW"
    assert decision["result"]["revoked_descendants"] >= 1

    bob_token = authority.issue_credential("agent-bob", "agent")
    bob_client = RePlanGuardClient(transport, bob_token, clock,
                                   default_task_id=TASK)
    effect = bob_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=bob_grant, effect_id="eff-bob-after", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert effect["decision"] == "DENY"
    assert effect["reason_code"] == sc.GRANT_REVOKED
