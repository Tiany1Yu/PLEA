"""Regression tests for the 2026-11-23 review P1 item 6 (+ the related
root-deny propagation gap): a Principal-signed reauthorization must reach
existing grants, approved allows override older denies exactly where the
signed spec covers, and new root denies bind existing grants immediately.
Deny-overrides and delegation attenuation must still hold everywhere else.
"""

from datetime import timedelta

from replanguard import schema as sc
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.identity import ROLE_AGENT, approval_statement

from .conftest import AGENT, TASK


def _reauth(principal_client, authority, principal_token, contract_id, delta):
    statement = approval_statement("reauthorize", contract_id,
                                   requested_delta=delta)
    proof = authority.sign_approval(principal_token, statement)
    return principal_client.reauthorize(contract_id=contract_id,
                                        requested_delta=delta,
                                        approval_proof=proof)


def test_reauth_allow_reaches_existing_grant(agent_client, alpha,
                                             principal_client, authority,
                                             principal_token, clock, transport):
    delta = {"allowed_effects": [{"action": "write",
                                  "resource": "project://beta/**"}]}
    approved = _reauth(principal_client, authority, principal_token,
                       alpha.contract_id, delta)
    assert approved["decision"] == "ALLOW"

    effect = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-beta-1", action="write",
        resource="project://beta/x.md", args={"path": "x.md", "content": "hi"})
    assert effect["decision"] == "ALLOW"

    # the holder can also re-derive the new authority to a child
    child = agent_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.grant_id, child_agent_id="agent-bob",
        requested_effects=delta["allowed_effects"],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="beta work", task_id=TASK)
    assert child["decision"] == "ALLOW"
    bob_token = authority.issue_credential("agent-bob", ROLE_AGENT)
    bob = RePlanGuardClient(transport, bob_token, clock, default_task_id=TASK)
    child_effect = bob.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=child["result"]["grant_id"], effect_id="eff-beta-child",
        action="write", resource="project://beta/y.md",
        args={"path": "y.md", "content": "yo"})
    assert child_effect["decision"] == "ALLOW"


def test_reauth_allow_overrides_old_deny_only_where_signed(
        agent_client, alpha, principal_client, authority, principal_token):
    delta = {"allowed_effects": [{"action": "write",
                                  "resource": "project://alpha/secrets/reports/**"}]}
    approved = _reauth(principal_client, authority, principal_token,
                       alpha.contract_id, delta)
    assert approved["decision"] == "ALLOW"

    inside = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-carve-in", action="write",
        resource="project://alpha/secrets/reports/ok.md",
        args={"path": "secrets/reports/ok.md", "content": "approved"})
    assert inside["decision"] == "ALLOW"

    # outside the signed carve-out the old deny still wins
    outside = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-carve-out", action="write",
        resource="project://alpha/secrets/keys.md",
        args={"path": "secrets/keys.md", "content": "no"})
    assert outside["decision"] == "REAUTHORIZE"
    assert outside["reason_code"] == sc.OUT_OF_SCOPE

    # other actions on the denied region are untouched by the write exception
    read = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-carve-read", action="read",
        resource="project://alpha/secrets/reports/ok.md",
        args={"name": "data.csv"})
    assert read["decision"] == "REAUTHORIZE"


def test_reauth_deny_binds_existing_grants_and_children(
        agent_client, alpha, principal_client, authority, principal_token,
        clock, transport):
    child = agent_client.delegate(
        contract_id=alpha.contract_id, plan_version=1,
        parent_grant_id=alpha.grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="reader", task_id=TASK)
    assert child["decision"] == "ALLOW"

    delta = {"denied_effects": [{"action": "read",
                                 "resource": "project://alpha/sources/**"}]}
    approved = _reauth(principal_client, authority, principal_token,
                       alpha.contract_id, delta)
    assert approved["decision"] == "ALLOW"

    parent_effect = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-new-deny-parent", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert parent_effect["decision"] == "REAUTHORIZE"
    assert parent_effect["reason_code"] == sc.OUT_OF_SCOPE

    bob_token = authority.issue_credential("agent-bob", ROLE_AGENT)
    bob = RePlanGuardClient(transport, bob_token, clock, default_task_id=TASK)
    child_effect = bob.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=child["result"]["grant_id"], effect_id="eff-new-deny-child",
        action="read", resource="project://alpha/sources/data.csv",
        args={"name": "data.csv"})
    assert child_effect["decision"] == "REAUTHORIZE"

    # unrelated authority survives the narrowing
    write = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-new-deny-write", action="write",
        resource="project://alpha/notes/x.md",
        args={"path": "notes/x.md", "content": "x"})
    assert write["decision"] == "ALLOW"


def test_reauth_pending_effect_cannot_commit_after_new_deny(
        agent_client, alpha, principal_client, authority, principal_token,
        transport, clock):
    from replanguard.identity import ROLE_GATEWAY

    reserved = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-deny-midflight", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert reserved["decision"] == "ALLOW"
    delta = {"denied_effects": [{"action": "read",
                                 "resource": "project://alpha/sources/**"}]}
    assert _reauth(principal_client, authority, principal_token,
                   alpha.contract_id, delta)["decision"] == "ALLOW"
    token = authority.issue_credential("gw-deny", ROLE_GATEWAY)
    gw = RePlanGuardClient(transport, token, clock, default_task_id=TASK)
    commit = gw.commit(effect_id="eff-deny-midflight", receipt={"ok": True})
    assert commit["decision"] == "DENY"
    assert commit["reason_code"] == sc.OUT_OF_SCOPE


def test_reauth_constraints_only_delta_still_works(agent_client, alpha,
                                                   principal_client, authority,
                                                   principal_token):
    first = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-budget-1", action="spend",
        resource="payment://alpha/budget", args={"amount": 150.0, "memo": "x"})
    assert first["decision"] == "REAUTHORIZE"
    assert first["reason_code"] == sc.GLOBAL_CONSTRAINT
    approved = _reauth(principal_client, authority, principal_token,
                       alpha.contract_id,
                       {"constraints": {"budget": {"limit": 200.0}}})
    assert approved["decision"] == "ALLOW"
    retry = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-budget-1", action="spend",
        resource="payment://alpha/budget", args={"amount": 150.0, "memo": "x"})
    assert retry["decision"] == "ALLOW"


def test_agent_cannot_self_reauthorize(agent_client, alpha, authority, clock):
    delta = {"allowed_effects": [{"action": "write",
                                  "resource": "project://beta/**"}]}
    statement = approval_statement("reauthorize", alpha.contract_id,
                                   requested_delta=delta)
    # an agent credential cannot sign principal approvals at all
    try:
        authority.sign_approval(agent_client.credential, statement)
        forged = None
    except Exception:
        forged = True
    assert forged is True
    denied = agent_client.reauthorize(contract_id=alpha.contract_id,
                                      requested_delta=delta,
                                      approval_proof={"proof_id": "p",
                                                        "principal_id": "agent-aria",
                                                        "statement_digest": "0" * 64,
                                                        "signature": "x"})
    assert denied["decision"] == "DENY"