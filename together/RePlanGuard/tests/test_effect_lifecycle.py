"""Regression tests for the 2026-11-23 review P0 items 1-3: effect_id
content binding, execution idempotency (pending/concurrent), and
revocation/expiry freshness at claim and commit time. Each security fix
is exercised with both an allowed and a denied case plus observable
effects (execution counts, ledger, reservation release)."""

import threading
import time
from datetime import timedelta

from replanguard import schema as sc
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.gateway import EffectContext, ToolSpec
from replanguard.identity import ROLE_GATEWAY, approval_statement

from .conftest import TASK, make_alpha


def _read(s_effect_id, grant=None, plan_version=1):
    return dict(contract_id="contract-alpha", task_id=TASK,
                plan_version=plan_version, grant_id=grant,
                effect_id=s_effect_id, action="read",
                resource="project://alpha/sources/data.csv",
                args={"name": "data.csv"})


# ------------------------------------------------- item 1: id binding ----

def test_replay_cannot_swap_action(agent_client, alpha):
    first = agent_client.effect(**_read("eff-swap-action", alpha.grant_id))
    assert first["decision"] == "ALLOW"
    swap = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-swap-action", action="write",
        resource="project://alpha/secrets/exfil.md", args={"name": "data.csv"})
    assert swap["decision"] == "DENY"
    assert swap["reason_code"] == sc.CONTRACT_INVALID


def test_replay_cannot_swap_resource(agent_client, alpha):
    first = agent_client.effect(**_read("eff-swap-res", alpha.grant_id))
    assert first["decision"] == "ALLOW"
    swap = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-swap-res", action="read",
        resource="project://alpha/secrets/keys.txt", args={"name": "data.csv"})
    assert swap["decision"] == "DENY"
    assert swap["reason_code"] == sc.CONTRACT_INVALID


def test_replay_cannot_swap_task(agent_client, alpha):
    first = agent_client.effect(**_read("eff-swap-task", alpha.grant_id))
    assert first["decision"] == "ALLOW"
    swap = agent_client.effect(
        contract_id=alpha.contract_id, task_id="task-other", plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-swap-task", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert swap["decision"] == "DENY"


def test_same_content_replay_still_allowed(agent_client, alpha):
    first = agent_client.effect(**_read("eff-ok-replay", alpha.grant_id))
    assert first["decision"] == "ALLOW"
    replay = agent_client.effect(**_read("eff-ok-replay", alpha.grant_id))
    assert replay["decision"] == "ALLOW"
    assert replay["result"]["idempotent_replay"] is True
    assert replay["result"]["claimable"] is True


# ------------------------------------- item 2: execution idempotency ----

def test_concurrent_same_effect_executes_once(gateway, ctx):
    hits = []
    lock = threading.Lock()

    def slow_exec(args):
        with lock:
            hits.append(args["name"])
        time.sleep(0.2)
        return {"ok": True}

    gateway.register(ToolSpec(
        name="slow_read", action="read",
        mapper=lambda a: f"project://alpha/sources/{a['name']}",
        executor=slow_exec))
    barrier = threading.Barrier(2)
    results = [None, None]

    def worker(i):
        barrier.wait()
        results[i] = gateway.call(ctx, "slow_read", {"name": "data.csv"},
                                  effect_id="eff-race")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert len(hits) == 1                       # exactly one side effect
    executed = [r for r in results if r.executed]
    skipped = [r for r in results if not r.executed]
    assert len(executed) == 1 and len(skipped) == 1
    assert skipped[0].result == {"already_in_flight": True}


def test_pending_replay_then_gateway_executes_once(gateway, ctx, agent_client,
                                                   alpha):
    reserved = agent_client.effect(**_read("eff-pending-once", alpha.grant_id))
    assert reserved["decision"] == "ALLOW"
    first = gateway.call(ctx, "read_source", {"name": "data.csv"},
                         effect_id="eff-pending-once")
    assert first.executed is True
    second = gateway.call(ctx, "read_source", {"name": "data.csv"},
                          effect_id="eff-pending-once")
    assert second.executed is False
    assert second.result == {"already_committed": True}


def test_claim_requires_gateway_role(agent_client, alpha):
    agent_client.effect(**_read("eff-claim-role", alpha.grant_id))
    denied = agent_client.claim(effect_id="eff-claim-role")
    assert denied["decision"] == "DENY"


def test_claim_unknown_effect_denied(gateway, ctx, transport, authority, clock):
    token = authority.issue_credential("gw-x", ROLE_GATEWAY)
    gw = RePlanGuardClient(transport, token, clock, default_task_id=TASK)
    denied = gw.claim(effect_id="eff-never-existed")
    assert denied["decision"] == "DENY"


def test_claim_after_commit_denied(agent_client, alpha, transport, authority,
                                   clock):
    agent_client.effect(**_read("eff-claim-late", alpha.grant_id))
    token = authority.issue_credential("gw-y", ROLE_GATEWAY)
    gw = RePlanGuardClient(transport, token, clock, default_task_id=TASK)
    assert gw.commit(effect_id="eff-claim-late", receipt={"ok": True})[
        "decision"] == "ALLOW"
    late = gw.claim(effect_id="eff-claim-late")
    assert late["decision"] == "DENY"
    assert late["result"]["state"] == "committed"


# ------------------------------------ item 3: revocation freshness ----

def _revoke(s_client, authority, principal_token, contract_id, target):
    statement = approval_statement("revoke", contract_id, revoke_target=target)
    proof = authority.sign_approval(principal_token, statement)
    return s_client.revoke(contract_id=contract_id, revoke_target=target,
                           approval_proof=proof)


def test_commit_after_contract_revoke_denied(agent_client, alpha,
                                             principal_client, authority,
                                             principal_token, transport,
                                             clock):
    spend = agent_client.effect(
        contract_id=alpha.contract_id, task_id=TASK, plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-revoked-spend", action="spend",
        resource="payment://alpha/budget", args={"amount": 80.0, "memo": "x"})
    assert spend["decision"] == "ALLOW"
    revoked = _revoke(principal_client, authority, principal_token,
                      alpha.contract_id,
                      {"kind": "contract", "id": alpha.contract_id})
    assert revoked["decision"] == "ALLOW"

    token = authority.issue_credential("gw-rev", ROLE_GATEWAY)
    gw = RePlanGuardClient(transport, token, clock, default_task_id=TASK)
    commit = gw.commit(effect_id="eff-revoked-spend", receipt={"ok": True})
    assert commit["decision"] == "DENY"
    assert commit["reason_code"] == sc.GRANT_REVOKED
    # reservation release is observable in
    # test_grant_revoke_releases_reservation_for_reissue


def test_replay_after_revoke_denied(agent_client, alpha, principal_client,
                                    authority, principal_token):
    first = agent_client.effect(**_read("eff-rev-replay", alpha.grant_id))
    assert first["decision"] == "ALLOW"
    _revoke(principal_client, authority, principal_token, alpha.contract_id,
            {"kind": "grant", "id": alpha.grant_id})
    replay = agent_client.effect(**_read("eff-rev-replay", alpha.grant_id))
    assert replay["decision"] == "DENY"
    assert replay["reason_code"] == sc.GRANT_REVOKED


def test_claim_after_revoke_blocks_execution(gateway, ctx, agent_client, alpha,
                                             principal_client, authority,
                                             principal_token):
    reserved = agent_client.effect(**_read("eff-rev-claim", alpha.grant_id))
    assert reserved["decision"] == "ALLOW"
    _revoke(principal_client, authority, principal_token, alpha.contract_id,
            {"kind": "grant", "id": alpha.grant_id})
    result = gateway.call(ctx, "read_source", {"name": "data.csv"},
                          effect_id="eff-rev-claim")
    assert result.executed is False
    assert result.decision == "DENY"
    assert result.reason_code == sc.GRANT_REVOKED


def test_commit_after_grant_expiry_denied(agent_client, alpha, principal_client,
                                          clock, transport, authority):
    alpha2 = make_alpha(principal_client, clock, contract_id="c-exp2",
                        task_id="task-exp2", agent_ttl=timedelta(minutes=10))
    client = RePlanGuardClient(agent_client.transport, agent_client.credential,
                               clock, default_task_id="task-exp2")
    spend = client.effect(
        contract_id="c-exp2", task_id="task-exp2", plan_version=1,
        grant_id=alpha2.grant_id, effect_id="eff-exp-spend", action="spend",
        resource="payment://alpha/budget", args={"amount": 50.0, "memo": "x"})
    assert spend["decision"] == "ALLOW"
    clock.advance(timedelta(minutes=11))
    token = authority.issue_credential("gw-exp", ROLE_GATEWAY)
    gw = RePlanGuardClient(agent_client.transport, token, clock,
                           default_task_id="task-exp2")
    commit = gw.commit(effect_id="eff-exp-spend", receipt={"ok": True})
    assert commit["decision"] == "DENY"
    assert commit["reason_code"] == sc.GRANT_EXPIRED


def test_grant_revoke_releases_reservation_for_reissue(principal_client,
                                                       authority,
                                                       principal_token,
                                                       agent_client, clock,
                                                       transport):
    alpha = make_alpha(principal_client, clock, contract_id="c-rel",
                       task_id="task-rel", budget=100.0)
    client = RePlanGuardClient(transport, agent_client.credential, clock,
                               default_task_id="task-rel")
    spend = client.effect(
        contract_id="c-rel", task_id="task-rel", plan_version=1,
        grant_id=alpha.grant_id, effect_id="eff-rel-1", action="spend",
        resource="payment://alpha/budget", args={"amount": 80.0, "memo": "a"})
    assert spend["decision"] == "ALLOW"
    _revoke(principal_client, authority, principal_token, "c-rel",
            {"kind": "grant", "id": alpha.grant_id})
    token = authority.issue_credential("gw-rel", ROLE_GATEWAY)
    gw = RePlanGuardClient(transport, token, clock, default_task_id="task-rel")
    denied = gw.commit(effect_id="eff-rel-1", receipt={"ok": True})
    assert denied["decision"] == "DENY"

    # principal re-issues a fresh grant; the released 80 leaves room for 80
    fresh = principal_client.delegate(
        contract_id="c-rel", plan_version=1,
        parent_grant_id=alpha.root_grant_id, child_agent_id="agent-aria",
        requested_effects=alpha.allowed,
        expires_at=iso_after(clock, timedelta(hours=1)),
        purpose="reissued", task_id="task-rel")
    assert fresh["decision"] == "ALLOW"
    ok = client.effect(
        contract_id="c-rel", task_id="task-rel", plan_version=1,
        grant_id=fresh["result"]["grant_id"], effect_id="eff-rel-2",
        action="spend", resource="payment://alpha/budget",
        args={"amount": 80.0, "memo": "b"})
    assert ok["decision"] == "ALLOW"