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


def test_narrowing_replan_attenuates_and_rebinds_grants(agent_client, alpha):
    """A legitimate narrowing replan must not strand the task: grants that
    partially fit are attenuated to the overlap and rebound (never widened),
    so the holder can continue and re-derive under the new plan version."""
    narrow = [{"action": "read", "resource": "project://alpha/**"}]
    replan = agent_client.replan(
        contract_id=alpha.contract_id, task_id=TASK, base_plan_version=1,
        proposed_plan_digest=digest_of({"plan": "narrow"}),
        requested_effects=narrow)
    assert replan["decision"] == "ALLOW"
    assert alpha.grant_id in replan["result"]["rebound_grants"]

    # Old-version claims stay stale: "same task" does not renew credentials.
    stale = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-not-rebound", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert stale["decision"] == "DENY"
    assert stale["reason_code"] == sc.PLAN_VERSION_STALE

    # The attenuated grant continues for read under the new plan...
    fresh = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=2,
        grant_id=alpha.grant_id, effect_id="eff-narrow-read", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert fresh["decision"] == "ALLOW"

    # ...but the narrowed-away write authority is gone (no escalation).
    write = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=2,
        grant_id=alpha.grant_id, effect_id="eff-narrow-write", action="write",
        resource="project://alpha/notes/x.md", args={"path": "notes/x.md",
                                                    "content": "x"})
    assert write["decision"] == "REAUTHORIZE"
    assert write["reason_code"] == sc.OUT_OF_SCOPE

    # Re-derivation from the rebound grant works under the new plan.
    child = agent_client.delegate(
        contract_id=alpha.contract_id, plan_version=2,
        parent_grant_id=alpha.grant_id, child_agent_id="agent-bob",
        requested_effects=narrow,
        expires_at=iso_after(agent_client.clock, timedelta(minutes=30)),
        purpose="continue reading", task_id=TASK)
    assert child["decision"] == "ALLOW"


def test_replan_adopts_narrower_plan_specs_within_grant(agent_client, alpha,
                                                       clock, transport,
                                                       authority):
    """Attenuation may adopt plan specs subsumed by the grant's own specs
    (never anything wider), so a concrete-step plan keeps the task usable."""
    from replanguard.client import RePlanGuardClient
    from replanguard.identity import ROLE_AGENT

    child = agent_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="reader", task_id=TASK)
    assert child["decision"] == "ALLOW"
    bob_grant = child["result"]["grant_id"]

    concrete = [{"action": "read",
                 "resource": "project://alpha/sources/data.csv"}]
    replan = agent_client.replan(
        contract_id=alpha.contract_id, task_id=TASK, base_plan_version=1,
        proposed_plan_digest=digest_of({"plan": "concrete"}),
        requested_effects=concrete)
    assert replan["decision"] == "ALLOW"
    assert bob_grant in replan["result"]["rebound_grants"]

    bob_token = authority.issue_credential("agent-bob", ROLE_AGENT)
    bob = RePlanGuardClient(transport, bob_token, clock, default_task_id=TASK)
    ok = bob.effect(contract_id=alpha.contract_id, task_id=TASK, plan_version=2,
                    grant_id=bob_grant, effect_id="eff-adopt-ok", action="read",
                    resource="project://alpha/sources/data.csv",
                    args={"name": "data.csv"})
    assert ok["decision"] == "ALLOW"
    wider = bob.effect(contract_id=alpha.contract_id, task_id=TASK,
                       plan_version=2, grant_id=bob_grant,
                       effect_id="eff-adopt-wide", action="read",
                       resource="project://alpha/sources/other.csv",
                       args={"name": "other.csv"})
    assert wider["decision"] == "REAUTHORIZE"  # attenuation never widens


def test_stranded_grant_revives_when_plan_covers_it_again(agent_client, alpha,
                                                        principal_client,
                                                        clock, transport,
                                                        authority):
    from replanguard.client import RePlanGuardClient
    from replanguard.identity import ROLE_AGENT

    # a write-only child grant: fully outside the narrow plan -> strands
    writer = principal_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.root_grant_id, child_agent_id="agent-cy",
        requested_effects=[{"action": "write",
                            "resource": "project://alpha/notes/**"}],
        expires_at=iso_after(clock, timedelta(hours=1)),
        purpose="writer", task_id=TASK)
    assert writer["decision"] == "ALLOW"
    cy_grant = writer["result"]["grant_id"]

    narrow = [{"action": "read", "resource": "project://alpha/sources/**"}]
    first = agent_client.replan(
        contract_id=alpha.contract_id, task_id=TASK, base_plan_version=1,
        proposed_plan_digest=digest_of({"plan": "n1"}),
        requested_effects=narrow)
    assert first["decision"] == "ALLOW"
    assert cy_grant not in first["result"]["rebound_grants"]  # no overlap

    # re-widen within root: the stranded grant is reconsidered and revives
    wider = [{"action": "read", "resource": "project://alpha/**"},
             {"action": "write", "resource": "project://alpha/**"}]
    second = agent_client.replan(
        contract_id=alpha.contract_id, task_id=TASK, base_plan_version=2,
        proposed_plan_digest=digest_of({"plan": "n2"}),
        requested_effects=wider)
    assert second["decision"] == "ALLOW"
    assert cy_grant in second["result"]["rebound_grants"]

    cy_token = authority.issue_credential("agent-cy", ROLE_AGENT)
    cy = RePlanGuardClient(transport, cy_token, clock, default_task_id=TASK)
    eff = cy.effect(contract_id=alpha.contract_id, task_id=TASK, plan_version=3,
                    grant_id=cy_grant, effect_id="eff-revived", action="write",
                    resource="project://alpha/notes/x.md",
                    args={"path": "notes/x.md", "content": "x"})
    assert eff["decision"] == "ALLOW"

    # attenuation is one-way: aria's grant was narrowed to read-only by the
    # first replan and does NOT auto-regain write on the widening replan
    aria_write = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=3,
        grant_id=alpha.grant_id, effect_id="eff-no-rewiden", action="write",
        resource="project://alpha/notes/y.md",
        args={"path": "notes/y.md", "content": "y"})
    assert aria_write["decision"] == "REAUTHORIZE"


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
