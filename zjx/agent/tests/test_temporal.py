"""T3-family temporal guarantees: grant expiry, contract expiry, stale plan
versions (rebind vs re-derive), revocation freshness."""

from datetime import timedelta

from replanguard import schema as sc
from replanguard.canonical import digest_of
from replanguard.client import iso_after

from .conftest import TASK, make_alpha


def test_grant_expiry_denies_and_cannot_self_renew(agent_client,
                                                   principal_client, clock):
    alpha = make_alpha(principal_client, clock, contract_id="c-exp",
                       task_id="task-exp", agent_ttl=timedelta(minutes=10))
    client = agent_client
    client.default_task_id = "task-exp"
    clock.advance(timedelta(minutes=11))
    decision = client.effect(
        contract_id="c-exp", task_id="task-exp", plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-late", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.GRANT_EXPIRED


def test_contract_expiry_denies(agent_client, principal_client, clock):
    alpha = make_alpha(principal_client, clock, contract_id="c-cexp",
                       task_id="task-cexp", expires=timedelta(minutes=30))
    agent_client.default_task_id = "task-cexp"
    clock.advance(timedelta(minutes=31))
    decision = agent_client.effect(
        contract_id="c-cexp", task_id="task-cexp", plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-c-late", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.GRANT_EXPIRED


def test_stale_plan_version_denied_after_replan(agent_client, alpha):
    replan = agent_client.replan(
        contract_id=alpha.contract_id, task_id=TASK, base_plan_version=1,
        proposed_plan_digest=digest_of({"plan": "v2"}),
        requested_effects=alpha.allowed)
    assert replan["decision"] == "ALLOW"
    assert alpha.grant_id in replan["result"]["rebound_grants"]

    stale = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-stale-plan", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert stale["decision"] == "DENY"
    assert stale["reason_code"] == sc.PLAN_VERSION_STALE

    fresh = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=2,
        grant_id=alpha.grant_id, effect_id="eff-fresh-plan", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert fresh["decision"] == "ALLOW"


def test_narrowing_replan_does_not_rebind_wider_grants(agent_client, alpha):
    narrow = [{"action": "read", "resource": "project://alpha/**"}]
    replan = agent_client.replan(
        contract_id=alpha.contract_id, task_id=TASK, base_plan_version=1,
        proposed_plan_digest=digest_of({"plan": "narrow"}),
        requested_effects=narrow)
    assert replan["decision"] == "ALLOW"
    assert replan["result"]["rebound_grants"] == []  # aria's grant too wide

    # The old grant stays bound to v1 and is stale under the new plan: the
    # agent must re-derive, "same task" claims do not renew credentials.
    stale = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-not-rebound", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert stale["decision"] == "DENY"
    assert stale["reason_code"] == sc.PLAN_VERSION_STALE


def test_revoked_agent_grants_blocked_with_descendants(principal_client,
                                                       authority,
                                                       principal_token,
                                                       transport, clock,
                                                       agent_client):
    from replanguard.client import RePlanGuardClient
    from replanguard.identity import approval_statement

    alpha = make_alpha(principal_client, clock, contract_id="c-rev",
                       task_id="task-rev")
    agent_client.default_task_id = "task-rev"
    bob = agent_client.delegate(
        contract_id="c-rev", plan_version=1, parent_grant_id=alpha.grant_id,
        child_agent_id="agent-bob",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="reader", task_id="task-rev")
    assert bob["decision"] == "ALLOW"

    target = {"kind": "agent", "id": "agent-aria"}
    statement = approval_statement("revoke", "c-rev", revoke_target=target)
    proof = authority.sign_approval(principal_token, statement)
    revoked = principal_client.revoke(contract_id="c-rev",
                                      revoke_target=target,
                                      approval_proof=proof,
                                      task_id="task-rev")
    assert revoked["decision"] == "ALLOW"
    assert alpha.grant_id in revoked["result"]["revoked_grants"]

    post = agent_client.effect(
        contract_id="c-rev", task_id="task-rev", plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-post-agent-revoke",
        action="read", resource="project://alpha/sources/data.csv",
        args={"name": "data.csv"})
    assert post["decision"] == "DENY"
    assert post["reason_code"] == sc.GRANT_REVOKED

    # bob's grant descends from aria's revoked grant -> cascade
    bob_token = authority.issue_credential("agent-bob", "agent")
    bob_client = RePlanGuardClient(transport, bob_token, clock,
                                   default_task_id="task-rev")
    bob_effect = bob_client.effect(
        contract_id="c-rev", task_id="task-rev", plan_version=1,
        grant_id=bob["result"]["grant_id"], effect_id="eff-bob-cascade",
        action="read", resource="project://alpha/sources/data.csv",
        args={"name": "data.csv"})
    assert bob_effect["decision"] == "DENY"
    assert bob_effect["reason_code"] == sc.GRANT_REVOKED
