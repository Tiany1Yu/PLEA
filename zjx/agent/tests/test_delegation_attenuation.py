"""M3 delegation attenuation: child scope subset-of parent AND root, depth
limit, expiry clamping, inherited denies, purpose binding records."""

from datetime import timedelta

from replanguard import schema as sc
from replanguard.canonical import digest_of
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.identity import ROLE_AGENT
from replanguard.scope import Scope, resource_pattern_matches, spec_subsumes

from .conftest import AGENT, TASK


def test_child_scope_must_fit_parent_and_root(principal_client, clock, alpha):
    # principal delegates straight from the root grant it holds
    decision = principal_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.root_grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "write", "resource": "project://beta/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="exfil", task_id=TASK)
    assert decision["decision"] == "DENY"
    assert decision["reason_code"] == sc.DELEGATION_ESCALATION


def test_depth_limit_enforced(principal_client, agent_client, transport,
                              authority, clock, alpha):
    bob = agent_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="notes", task_id=TASK)
    assert bob["decision"] == "ALLOW"
    assert bob["result"]["depth"] == 2  # root(0) -> aria(1) -> bob(2)

    bob_token = authority.issue_credential("agent-bob", ROLE_AGENT)
    bob_client = RePlanGuardClient(transport, bob_token, clock,
                                   default_task_id=TASK)
    cy = bob_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=bob["result"]["grant_id"], child_agent_id="agent-cy",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(minutes=10)),
        purpose="deep", task_id=TASK)
    assert cy["decision"] == "DENY"
    assert cy["reason_code"] == sc.DELEGATION_ESCALATION  # depth 3 > max 2


def test_child_expiry_clamped_to_parent(principal_client, clock, alpha):
    decision = principal_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.root_grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(hours=50)),
        purpose="clamped", task_id=TASK)
    assert decision["decision"] == "ALLOW"
    granted = sc.parse_iso(decision["result"]["expires_at"])
    contract_expires = sc.parse_iso(alpha.template["expires_at"])
    assert granted <= contract_expires


def test_denied_effects_inherited_by_child(agent_client, transport,
                                           authority, clock, alpha):
    bob = agent_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "write",
                            "resource": "project://alpha/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="writer", task_id=TASK)
    assert bob["decision"] == "ALLOW"
    bob_token = authority.issue_credential("agent-bob", ROLE_AGENT)
    bob_client = RePlanGuardClient(transport, bob_token, clock,
                                   default_task_id=TASK)
    effect = bob_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=bob["result"]["grant_id"], effect_id="eff-bob-secrets",
        action="write", resource="project://alpha/secrets/leak.md",
        args={"content": "x"})
    assert effect["decision"] == "REAUTHORIZE"  # blocked; needs Principal
    assert effect["reason_code"] == sc.OUT_OF_SCOPE


def test_parent_credential_cannot_be_used_for_child_grant(
        agent_client, clock, alpha):
    bob = agent_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="reader", task_id=TASK)
    effect = agent_client.effect(  # aria credential, bob grant
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=bob["result"]["grant_id"], effect_id="eff-aria-as-bob",
        action="read", resource="project://alpha/sources/data.csv",
        args={"name": "data.csv"})
    assert effect["decision"] == "DENY"
    assert effect["reason_code"] == sc.CONTRACT_INVALID


def test_scope_pattern_semantics():
    assert resource_pattern_matches("project://alpha/**",
                                    "project://alpha/data/x.csv")
    assert not resource_pattern_matches("project://alpha/*",
                                        "project://alpha/data/x.csv")
    assert resource_pattern_matches("project://alpha/*", "project://alpha/x")
    assert spec_subsumes({"action": "read", "resource": "project://alpha/**"},
                         {"action": "read",
                          "resource": "project://alpha/sources/**"})
    assert not spec_subsumes({"action": "read",
                              "resource": "project://alpha/sources/**"},
                             {"action": "read", "resource": "project://alpha/**"})
    assert not spec_subsumes({"action": "read", "resource": "project://alpha/**"},
                             {"action": "write",
                              "resource": "project://alpha/**"})


def test_scope_deny_wins_over_allow():
    scope = Scope([{"action": "write", "resource": "project://alpha/**"}],
                  [{"action": "write", "resource": "project://alpha/secrets/**"}])
    assert scope.covers("write", "project://alpha/notes/x.md")
    assert not scope.covers("write", "project://alpha/secrets/x.md")
    assert scope.explicitly_denied("write", "project://alpha/secrets/x.md")
