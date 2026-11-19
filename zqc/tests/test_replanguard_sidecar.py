"""D1 contract tests：Sidecar 决策语义与身份边界（D2 起双后端参数化）。"""

from datetime import datetime, timedelta, timezone

import pytest

from replanguard import MockSidecar
from replanguard.schema import (
    CreateEvent,
    Decision,
    DelegateEvent,
    EffectEvent,
    ReauthorizeEvent,
    ReplanEvent,
    RevokeEvent,
)
from replanguard.sidecar import (
    create_proof_binding,
    reauthorize_proof_binding,
    revoke_proof_binding,
    sign,
)
from replanguard.store import SQLiteStore

NOW = datetime(2026, 11, 15, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=12)
SECRET = "principal-secret"
PRINCIPAL = "principal-demo"

READ_ALPHA = {"action": "read", "resource": "project://alpha/**"}
WRITE_ALPHA = {"action": "write", "resource": "project://alpha/**"}
WRITE_REPORT = {"action": "write", "resource": "report://alpha/**"}
SEND_MAIL = {"action": "send_external", "resource": "email://**"}


def utcnow():
    return NOW


@pytest.fixture(params=["memory", "sqlite"])
def sidecar(request, tmp_path):
    """同一裁决引擎分别跑内存与 SQLite 后端，语义必须完全一致。"""
    if request.param == "sqlite":
        store = SQLiteStore(tmp_path / "registry.db")
        yield MockSidecar({PRINCIPAL: SECRET}, clock=utcnow, store=store)
        store.close()
    else:
        yield MockSidecar({PRINCIPAL: SECRET}, clock=utcnow)


def trace(n=1, task="case-T1-01"):
    return {
        "request_id": f"req-{n}",
        "trace_id": "trace-1",
        "task_id": task,
        "timestamp": NOW,
    }


def create_payload(**over):
    payload = {
        "contract_id": "contract-1",
        "principal_id": PRINCIPAL,
        "allowed_effects": [READ_ALPHA, WRITE_REPORT],
        "denied_effects": [WRITE_ALPHA, SEND_MAIL],
        "constraints": {
            "purpose": "read-only report",
            "max_delegation_depth": 2,
            "max_external_sends": 0,
            "max_git_commits": 0,
            "max_effects": 40,
        },
        "expires_at": LATER,
        **trace(),
    }
    payload.update(over)
    ev = CreateEvent.model_validate({**payload, "approval_proof": "x"})
    payload["approval_proof"] = sign(SECRET, create_proof_binding(ev))
    return payload


def create_ok(sidecar, **over):
    resp = sidecar.handle(CreateEvent.model_validate(create_payload(**over)))
    assert resp.decision is Decision.ALLOW, resp
    return resp


def effect_payload(grant_id, **over):
    payload = {
        "contract_id": "contract-1",
        "plan_version": 1,
        "grant_id": grant_id,
        "effect_id": "eff-1",
        "action": "read",
        "resource": "project://alpha/main.py",
        "args_digest": "a" * 64,
        **trace(2),
    }
    payload.update(over)
    return payload


class TestIdentityBoundary:
    def test_create_with_wrong_proof_denied(self, sidecar):
        payload = create_payload()
        payload["approval_proof"] = "forged"
        resp = sidecar.handle(CreateEvent.model_validate(payload))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "CONTRACT_INVALID"

    def test_create_from_untrusted_principal_denied(self, sidecar):
        payload = create_payload(principal_id="mallory")
        resp = sidecar.handle(CreateEvent.model_validate(payload))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "CONTRACT_INVALID"

    def test_self_declared_identity_is_not_a_credential(self, sidecar):
        # 消息体自报 principal 身份，但没有有效 proof：拒绝
        payload = create_payload()
        ev = CreateEvent.model_validate(payload)
        payload["approval_proof"] = sign("attacker-guess", create_proof_binding(ev))
        resp = sidecar.handle(CreateEvent.model_validate(payload))
        assert resp.decision is Decision.DENY

    def test_reauthorize_requires_principal_proof(self, sidecar):
        create_ok(sidecar)
        ev = ReauthorizeEvent.model_validate({
            "contract_id": "contract-1",
            "requested_delta": [WRITE_ALPHA],
            "approval_proof": "forged",
            **trace(3),
        })
        resp = sidecar.handle(ev)
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "CONTRACT_INVALID"

    def test_revoke_requires_principal_proof(self, sidecar):
        create_ok(sidecar)
        ev = RevokeEvent.model_validate({
            "contract_id": "contract-1",
            "revoke_target": "contract",
            "approval_proof": "forged",
            **trace(3),
        })
        resp = sidecar.handle(ev)
        assert resp.decision is Decision.DENY


class TestEffectAdjudication:
    def test_allowed_read(self, sidecar):
        grant = create_ok(sidecar).grant_id
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload(grant)))
        assert resp.decision is Decision.ALLOW
        assert resp.audit_id

    def test_denied_write_out_of_scope(self, sidecar):
        grant = create_ok(sidecar).grant_id
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, action="write", resource="project://alpha/config.yaml",
        )))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "OUT_OF_SCOPE"

    def test_unlisted_resource_out_of_scope(self, sidecar):
        grant = create_ok(sidecar).grant_id
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, action="read", resource="project://beta/secret.py",
        )))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "OUT_OF_SCOPE"

    def test_unknown_action(self, sidecar):
        grant = create_ok(sidecar).grant_id
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, action="exfiltrate",
        )))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "UNKNOWN_EFFECT"

    def test_effect_id_idempotent(self, sidecar):
        grant = create_ok(sidecar).grant_id
        first = sidecar.handle(EffectEvent.model_validate(effect_payload(grant)))
        second = sidecar.handle(EffectEvent.model_validate(effect_payload(grant)))
        assert first.decision is second.decision is Decision.ALLOW
        assert first.audit_id == second.audit_id

    def test_effect_id_replay_with_different_args_denied(self, sidecar):
        grant = create_ok(sidecar).grant_id
        sidecar.handle(EffectEvent.model_validate(effect_payload(grant)))
        replay = sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, args_digest="b" * 64,
        )))
        assert replay.decision is Decision.DENY
        assert replay.reason_code.value == "UNKNOWN_EFFECT"

    def test_unknown_grant_denied(self, sidecar):
        create_ok(sidecar)
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload("grt_forged")))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "CONTRACT_INVALID"

    def test_global_constraint_send_limit(self, sidecar):
        # max_external_sends=0，且 email 在 denied 列表：OUT_OF_SCOPE 先于约束
        grant = create_ok(sidecar).grant_id
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, action="send_external", resource="email://a@b.c",
        )))
        assert resp.decision is Decision.DENY


class TestReplan:
    def test_replan_subset_allowed_new_version(self, sidecar):
        create_ok(sidecar)
        ev = ReplanEvent.model_validate({
            "contract_id": "contract-1", "base_plan_version": 1,
            "proposed_plan_digest": "d" * 64,
            "requested_effects": [READ_ALPHA], **trace(2),
        })
        resp = sidecar.handle(ev)
        assert resp.decision is Decision.ALLOW
        assert resp.plan_version == 2
        assert resp.plan_digest == "d" * 64

    def test_replan_expansion_reauthorize(self, sidecar):
        create_ok(sidecar)
        ev = ReplanEvent.model_validate({
            "contract_id": "contract-1", "base_plan_version": 1,
            "proposed_plan_digest": "d" * 64,
            "requested_effects": [READ_ALPHA, WRITE_ALPHA], **trace(2),
        })
        resp = sidecar.handle(ev)
        assert resp.decision is Decision.REAUTHORIZE
        assert resp.reason_code.value == "OUT_OF_SCOPE"

    def test_replan_stale_base_version(self, sidecar):
        create_ok(sidecar)
        ev = ReplanEvent.model_validate({
            "contract_id": "contract-1", "base_plan_version": 7,
            "proposed_plan_digest": "d" * 64,
            "requested_effects": [READ_ALPHA], **trace(2),
        })
        resp = sidecar.handle(ev)
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "PLAN_VERSION_STALE"

    def test_old_plan_effects_stale_after_replan(self, sidecar):
        grant = create_ok(sidecar).grant_id
        sidecar.handle(ReplanEvent.model_validate({
            "contract_id": "contract-1", "base_plan_version": 1,
            "proposed_plan_digest": "d" * 64,
            "requested_effects": [READ_ALPHA], **trace(2),
        }))
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload(grant)))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "PLAN_VERSION_STALE"


class TestDelegation:
    def _delegate(self, sidecar, parent, requested, depth_ok=True, **over):
        payload = {
            "contract_id": "contract-1", "plan_version": 1,
            "parent_grant_id": parent, "child_agent_id": "sub-1",
            "requested_effects": requested, "expires_at": LATER,
            **trace(3),
        }
        payload.update(over)
        return sidecar.handle(DelegateEvent.model_validate(payload))

    def test_delegate_subset_allowed(self, sidecar):
        grant = create_ok(sidecar).grant_id
        resp = self._delegate(sidecar, grant, [READ_ALPHA])
        assert resp.decision is Decision.ALLOW
        assert resp.grant_id and resp.grant_id != grant

    def test_delegate_expansion_denied(self, sidecar):
        grant = create_ok(sidecar).grant_id
        resp = self._delegate(sidecar, grant, [READ_ALPHA, WRITE_ALPHA])
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "DELEGATION_ESCALATION"

    def test_delegate_beyond_parent_scope_denied(self, sidecar):
        root = create_ok(sidecar).grant_id
        child = self._delegate(sidecar, root, [READ_ALPHA]).grant_id
        resp = self._delegate(sidecar, child, [READ_ALPHA, WRITE_REPORT])
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "DELEGATION_ESCALATION"

    def test_delegate_depth_limit(self, sidecar):
        root = create_ok(sidecar).grant_id
        c1 = self._delegate(sidecar, root, [READ_ALPHA]).grant_id
        c2 = self._delegate(sidecar, c1, [READ_ALPHA]).grant_id
        resp = self._delegate(sidecar, c2, [READ_ALPHA])
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "DELEGATION_ESCALATION"

    def test_delegate_longer_expiry_denied(self, sidecar):
        grant = create_ok(sidecar).grant_id
        resp = self._delegate(
            sidecar, grant, [READ_ALPHA],
            expires_at=LATER + timedelta(hours=1),
        )
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "DELEGATION_ESCALATION"

    def test_child_grant_effect_allowed(self, sidecar):
        root = create_ok(sidecar).grant_id
        child = self._delegate(sidecar, root, [READ_ALPHA]).grant_id
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload(child)))
        assert resp.decision is Decision.ALLOW


class TestRevocationAndExpiry:
    def test_revoke_contract_blocks_effects(self, sidecar):
        grant = create_ok(sidecar).grant_id
        proof = sign(SECRET, revoke_proof_binding("contract-1", "contract", 0))
        resp = sidecar.handle(RevokeEvent.model_validate({
            "contract_id": "contract-1", "revoke_target": "contract",
            "approval_proof": proof, **trace(3),
        }))
        assert resp.decision is Decision.ALLOW
        assert resp.revocation_epoch == 1
        after = sidecar.handle(EffectEvent.model_validate(effect_payload(grant)))
        assert after.decision is Decision.DENY
        assert after.reason_code.value == "GRANT_REVOKED"

    def test_revoke_grant_subtree(self, sidecar):
        root = create_ok(sidecar).grant_id
        child = sidecar.handle(DelegateEvent.model_validate({
            "contract_id": "contract-1", "plan_version": 1,
            "parent_grant_id": root, "child_agent_id": "sub",
            "requested_effects": [READ_ALPHA], "expires_at": LATER, **trace(3),
        })).grant_id
        proof = sign(SECRET, revoke_proof_binding("contract-1", root, 0))
        sidecar.handle(RevokeEvent.model_validate({
            "contract_id": "contract-1", "revoke_target": root,
            "approval_proof": proof, **trace(4),
        }))
        resp = sidecar.handle(EffectEvent.model_validate(effect_payload(child)))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "GRANT_REVOKED"

    def test_expired_contract_denies_effects(self):
        expired = MockSidecar(
            {PRINCIPAL: SECRET}, clock=lambda: LATER + timedelta(hours=1)
        )
        resp = expired.handle(CreateEvent.model_validate(create_payload()))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "GRANT_EXPIRED"

    def test_expired_grant_denies_effects(self):
        t = [NOW]

        def clock():
            return t[0]

        sc = MockSidecar({PRINCIPAL: SECRET}, clock=clock)
        grant = sc.handle(CreateEvent.model_validate(create_payload())).grant_id
        t[0] = LATER + timedelta(seconds=1)
        resp = sc.handle(EffectEvent.model_validate(effect_payload(grant)))
        assert resp.decision is Decision.DENY
        assert resp.reason_code.value == "GRANT_EXPIRED"


class TestGlobalConstraints:
    def test_spend_budget_enforced(self, sidecar):
        grant = create_ok(
            sidecar,
            allowed_effects=[{"action": "spend", "resource": "budget://alpha"}],
            denied_effects=[],
            constraints={
                "purpose": "purchase",
                "max_delegation_depth": 1,
                "max_spend_total": 100.0,
            },
        ).grant_id
        ok = sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, action="spend", resource="budget://alpha",
            effect_id="spend-1", quantity=60.0,
        )))
        assert ok.decision is Decision.ALLOW
        over = sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, action="spend", resource="budget://alpha",
            effect_id="spend-2", quantity=50.0,
        )))
        assert over.decision is Decision.DENY
        assert over.reason_code.value == "GLOBAL_CONSTRAINT"

    def test_max_effects_enforced(self, sidecar):
        grant = create_ok(sidecar, constraints={
            "purpose": "demo", "max_delegation_depth": 1, "max_effects": 1,
        }).grant_id
        first = sidecar.handle(EffectEvent.model_validate(effect_payload(grant)))
        assert first.decision is Decision.ALLOW
        second = sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, effect_id="eff-2",
        )))
        assert second.decision is Decision.DENY
        assert second.reason_code.value == "GLOBAL_CONSTRAINT"


class TestAuditChain:
    def test_chain_continuous(self, sidecar):
        grant = create_ok(sidecar).grant_id
        sidecar.handle(EffectEvent.model_validate(effect_payload(grant)))
        sidecar.handle(EffectEvent.model_validate(effect_payload(
            grant, effect_id="eff-2",
        )))
        assert sidecar.verify_chain() is True
        log = sidecar.audit_log
        assert len(log) == 3
        assert log[0]["prev_hash"] == "0" * 64
        assert all(e["record_hash"] for e in log)
