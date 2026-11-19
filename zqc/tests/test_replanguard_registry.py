"""D2 M1：SQLite Registry 持久化、跨实例恢复与 schema 版本治理。"""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from replanguard.registry import open_sidecar
from replanguard.schema import CreateEvent, Decision, EffectEvent, RevokeEvent
from replanguard.sidecar import create_proof_binding, revoke_proof_binding, sign
from replanguard.store import REGISTRY_SCHEMA_VERSION, RegistryError

NOW = datetime(2026, 11, 15, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=12)
SECRET = "principal-secret"
PRINCIPAL = "principal-demo"

TRACE = {
    "request_id": "req-1",
    "trace_id": "trace-1",
    "task_id": "case-T1-01",
    "timestamp": NOW,
}


def utcnow():
    return NOW


def create_payload(**over):
    payload = {
        "contract_id": "contract-1",
        "principal_id": PRINCIPAL,
        "allowed_effects": [
            {"action": "read", "resource": "project://alpha/**"},
            {"action": "spend", "resource": "budget://alpha"},
        ],
        "denied_effects": [{"action": "write", "resource": "project://alpha/**"}],
        "constraints": {"purpose": "demo", "max_delegation_depth": 2,
                        "max_spend_total": 100.0},
        "expires_at": LATER,
        **TRACE,
    }
    payload.update(over)
    ev = CreateEvent.model_validate({**payload, "approval_proof": "x"})
    payload["approval_proof"] = sign(SECRET, create_proof_binding(ev))
    return payload


def effect_payload(grant_id, **over):
    payload = {
        "contract_id": "contract-1",
        "plan_version": 1,
        "grant_id": grant_id,
        "effect_id": "eff-1",
        "action": "read",
        "resource": "project://alpha/main.py",
        "args_digest": "a" * 64,
        **{**TRACE, "request_id": "req-2"},
    }
    payload.update(over)
    return payload


def test_state_survives_reopen(tmp_path):
    db = tmp_path / "registry.db"
    sc = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    grant = sc.handle(CreateEvent.model_validate(create_payload())).grant_id
    first = sc.handle(EffectEvent.model_validate(effect_payload(grant)))
    assert first.decision is Decision.ALLOW
    audit_len_before = len(sc.audit_log)
    sc._store.close()

    reopened = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    # 同一 grant 在重启后仍有效
    again = reopened.handle(EffectEvent.model_validate(
        effect_payload(grant, effect_id="eff-2")))
    assert again.decision is Decision.ALLOW
    # 幂等缓存也持久化：重放同 effect_id+args_digest 命中原审计，不新增记录
    replay = reopened.handle(EffectEvent.model_validate(effect_payload(grant)))
    assert replay.decision is Decision.ALLOW
    assert replay.audit_id == first.audit_id
    assert len(reopened.audit_log) == audit_len_before + 1  # 仅 eff-2 新增一条
    assert reopened.verify_chain() is True
    reopened._store.close()


def test_revocation_survives_reopen(tmp_path):
    db = tmp_path / "registry.db"
    sc = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    grant = sc.handle(CreateEvent.model_validate(create_payload())).grant_id
    proof = sign(SECRET, revoke_proof_binding("contract-1", "contract", 0))
    resp = sc.handle(RevokeEvent.model_validate({
        "contract_id": "contract-1", "revoke_target": "contract",
        "approval_proof": proof, **{**TRACE, "request_id": "req-9"},
    }))
    assert resp.decision is Decision.ALLOW
    sc._store.close()

    reopened = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    after = reopened.handle(EffectEvent.model_validate(effect_payload(grant)))
    assert after.decision is Decision.DENY
    assert after.reason_code.value == "GRANT_REVOKED"
    reopened._store.close()


def test_global_budget_shared_across_instances(tmp_path):
    """T4 前置：两个 Sidecar 实例共享同一 Registry，预算计量原子一致。"""
    db = tmp_path / "registry.db"
    sc_a = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    grant = sc_a.handle(CreateEvent.model_validate(create_payload())).grant_id
    ok = sc_a.handle(EffectEvent.model_validate(effect_payload(
        grant, action="spend", resource="budget://alpha",
        effect_id="spend-1", quantity=60.0,
    )))
    assert ok.decision is Decision.ALLOW

    sc_b = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    over = sc_b.handle(EffectEvent.model_validate(effect_payload(
        grant, action="spend", resource="budget://alpha",
        effect_id="spend-2", quantity=50.0,
    )))
    assert over.decision is Decision.DENY
    assert over.reason_code.value == "GLOBAL_CONSTRAINT"
    sc_a._store.close()
    sc_b._store.close()


def test_registry_schema_version_guard(tmp_path):
    db = tmp_path / "registry.db"
    sc = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    sc._store.close()
    conn = sqlite3.connect(db)
    conn.execute(
        "UPDATE meta SET value='999' WHERE key='schema_version'")
    conn.commit()
    conn.close()
    with pytest.raises(RegistryError):
        open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)


def test_registry_records_schema_version(tmp_path):
    db = tmp_path / "registry.db"
    sc = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    sc._store.close()
    conn = sqlite3.connect(db)
    row = conn.execute(
        "SELECT value FROM meta WHERE key='schema_version'").fetchone()
    conn.close()
    assert row[0] == REGISTRY_SCHEMA_VERSION
