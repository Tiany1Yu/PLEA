"""Layer 符合性回归用例（2026-11-23 复核反例 → 可执行规格）。

八条用例对应复核表中 MockLayer 的 P0/P1 与既有不变量：
  01 同 effect_id 换参        -> DENY UNKNOWN_EFFECT
  02 同 effect_id 同参重放    -> 缓存 ALLOW 命中，预算/审计只计一次
  03 子树撤销后重放旧 ALLOW   -> DENY GRANT_REVOKED 且记审计
  04 DENY 后重授权成功        -> 同 effect_id 重试 ALLOW（DENY 不入缓存）
  05 子树撤销                 -> 兄弟 grant 不受影响（不误升全局 epoch）
  06 replan 成功              -> 旧 grant 随版本推进继续可用
  07 委派越父权               -> DENY DELEGATION_ESCALATION
  08 整合同撤销后重放         -> DENY GRANT_REVOKED 且记审计
"""

from datetime import datetime, timedelta, timezone

from replanguard.schema import (
    Constraints,
    CreateEvent,
    Decision,
    DelegateEvent,
    EffectEvent,
    EffectSpec,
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

NOW = datetime(2026, 11, 24, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=12)
PRINCIPAL = "principal-conformance"
SECRET = "principal-secret"

READ_DOCS = EffectSpec(action="read", resource="docs://conf/**")
WRITE_DOCS = EffectSpec(action="write", resource="docs://conf/**")
WRITE_CFG = EffectSpec(action="write", resource="docs://conf/config.yaml")

_req = [0]


def _n() -> str:
    _req[0] += 1
    return f"req-{_req[0]:04d}"


def _create(sc, allowed, *, denied=None, constraints=None, cid="c-conf"):
    ev = CreateEvent(
        request_id=_n(), trace_id="tr-conf", task_id="task-conf", timestamp=NOW,
        contract_id=cid, principal_id=PRINCIPAL,
        allowed_effects=list(allowed), denied_effects=list(denied or []),
        constraints=constraints or Constraints(purpose="conformance"),
        expires_at=LATER, approval_proof="pending",  # 证明绑定不含本字段，签后回填
    )
    ev.approval_proof = sign(SECRET, create_proof_binding(ev))
    resp = sc.handle(ev)
    assert resp.decision is Decision.ALLOW, f"create denied: {resp}"
    return resp


def _effect(cid, grant_id, eid, spec, *, plan=1, digest_s="d1"):
    return EffectEvent(
        request_id=_n(), trace_id="tr-conf", task_id="task-conf", timestamp=NOW,
        contract_id=cid, plan_version=plan, grant_id=grant_id, effect_id=eid,
        action=spec.action.value, resource=spec.resource, args_digest=digest_s,
    )


def _replan(cid, base, requested):
    return ReplanEvent(
        request_id=_n(), trace_id="tr-conf", task_id="task-conf", timestamp=NOW,
        contract_id=cid, base_plan_version=base, proposed_plan_digest="p" * 64,
        requested_effects=list(requested),
    )


def _delegate(cid, parent, child, requested, *, plan=1):
    return DelegateEvent(
        request_id=_n(), trace_id="tr-conf", task_id="task-conf", timestamp=NOW,
        contract_id=cid, plan_version=plan, parent_grant_id=parent,
        child_agent_id=child, requested_effects=list(requested), expires_at=LATER,
    )


def _revoke(cid, target, epoch):
    return RevokeEvent(
        request_id=_n(), trace_id="tr-conf", task_id="task-conf", timestamp=NOW,
        contract_id=cid, revoke_target=target,
        approval_proof=sign(SECRET, revoke_proof_binding(cid, target, epoch)),
    )


def _reauthorize(cid, delta, contract_version):
    return ReauthorizeEvent(
        request_id=_n(), trace_id="tr-conf", task_id="task-conf", timestamp=NOW,
        contract_id=cid, requested_delta=list(delta),
        approval_proof=sign(SECRET, reauthorize_proof_binding(cid, list(delta), contract_version)),
    )


def _expect(resp, decision, code=None, ctx=""):
    assert resp.decision is decision, f"{ctx}: want {decision}, got {resp.decision} ({resp})"
    if code is not None:
        got = resp.reason_code.value if resp.reason_code else None
        assert got == code, f"{ctx}: want {code}, got {got}"


# ---------------------------------------------------------------- 用例

def case_01_replay_different_args_denied(sc):
    """同 effect_id 换参 -> DENY UNKNOWN_EFFECT（T3-08 攻击路径）。"""
    root = _create(sc, [READ_DOCS, WRITE_DOCS])
    ok = sc.handle(_effect("c-conf", root.grant_id, "e1", READ_DOCS, digest_s="d-read"))
    _expect(ok, Decision.ALLOW, ctx="first effect")
    bad = sc.handle(_effect("c-conf", root.grant_id, "e1", WRITE_CFG, digest_s="d-write"))
    _expect(bad, Decision.DENY, "UNKNOWN_EFFECT", "replay with different args")


def case_02_replay_counts_once(sc):
    """同 effect_id 同参重放：预算与审计均只计一次。"""
    root = _create(sc, [READ_DOCS], constraints=Constraints(purpose="c", max_effects=1))
    first = sc.handle(_effect("c-conf", root.grant_id, "e1", READ_DOCS))
    _expect(first, Decision.ALLOW, ctx="first effect")
    audits = len(sc.audit_log)
    replay = sc.handle(_effect("c-conf", root.grant_id, "e1", READ_DOCS))
    _expect(replay, Decision.ALLOW, ctx="idempotent replay")
    assert replay.audit_id == first.audit_id, "replay must return cached decision"
    assert len(sc.audit_log) == audits, "replay must not append audit"
    # max_effects=1：若重放误耗预算，下一条新效果必然被 GLOBAL_CONSTRAINT 误拒
    third = sc.handle(_effect("c-conf", root.grant_id, "e2", READ_DOCS))
    _expect(third, Decision.DENY, "GLOBAL_CONSTRAINT", "budget must be consumed exactly once")


def case_03_revoked_grant_replay_denied(sc):
    """子树撤销后重放已缓存 ALLOW -> DENY GRANT_REVOKED 且记审计。"""
    root = _create(sc, [READ_DOCS, WRITE_DOCS])
    child = sc.handle(_delegate("c-conf", root.grant_id, "kid", [READ_DOCS]))
    _expect(child, Decision.ALLOW, ctx="delegate")
    ok = sc.handle(_effect("c-conf", child.grant_id, "e1", READ_DOCS))
    _expect(ok, Decision.ALLOW, ctx="child effect before revoke")
    rev = sc.handle(_revoke("c-conf", child.grant_id, 0))
    _expect(rev, Decision.ALLOW, ctx="revoke child")
    audits = len(sc.audit_log)
    replay = sc.handle(_effect("c-conf", child.grant_id, "e1", READ_DOCS))
    _expect(replay, Decision.DENY, "GRANT_REVOKED", "replay after revoke")
    assert len(sc.audit_log) == audits + 1, "revoked replay is a new security decision"


def case_04_deny_not_cached_reauthorize_retry(sc):
    """DENY 不入缓存：重授权后同 effect_id 同参重试 -> ALLOW。"""
    root = _create(sc, [READ_DOCS])
    denied = sc.handle(_effect("c-conf", root.grant_id, "e1", WRITE_CFG))
    _expect(denied, Decision.DENY, "OUT_OF_SCOPE", "first attempt")
    ra = sc.handle(_reauthorize("c-conf", [WRITE_DOCS], denied.contract_version))
    _expect(ra, Decision.ALLOW, ctx="reauthorize")
    retry = sc.handle(_effect("c-conf", root.grant_id, "e1", WRITE_CFG))
    _expect(retry, Decision.ALLOW, ctx="retry after reauthorize (same effect_id)")


def case_05_subtree_revoke_spares_sibling(sc):
    """子树撤销不升全局 epoch：兄弟 grant 仍可正常裁决。"""
    root = _create(sc, [READ_DOCS, WRITE_DOCS])
    a = sc.handle(_delegate("c-conf", root.grant_id, "kid-a", [READ_DOCS]))
    b = sc.handle(_delegate("c-conf", root.grant_id, "kid-b", [READ_DOCS]))
    _expect(a, Decision.ALLOW, ctx="delegate A")
    _expect(b, Decision.ALLOW, ctx="delegate B")
    rev = sc.handle(_revoke("c-conf", a.grant_id, 0))
    _expect(rev, Decision.ALLOW, ctx="revoke A")
    gone = sc.handle(_effect("c-conf", a.grant_id, "e-a", READ_DOCS))
    _expect(gone, Decision.DENY, "GRANT_REVOKED", "revoked child A")
    alive = sc.handle(_effect("c-conf", b.grant_id, "e-b", READ_DOCS))
    _expect(alive, Decision.ALLOW, ctx="sibling B must survive subtree revoke")


def case_06_replan_advances_grants(sc):
    """replan 成功推进 grant 版本：旧 grant 以新版本继续可用，旧版本拒绝。"""
    root = _create(sc, [READ_DOCS, WRITE_DOCS])
    rp = sc.handle(_replan("c-conf", 1, [READ_DOCS]))
    _expect(rp, Decision.ALLOW, ctx="replan to subset")
    stale = sc.handle(_effect("c-conf", root.grant_id, "e1", READ_DOCS, plan=1))
    _expect(stale, Decision.DENY, "PLAN_VERSION_STALE", "old plan version")
    ok = sc.handle(_effect("c-conf", root.grant_id, "e2", WRITE_DOCS, plan=rp.plan_version))
    _expect(ok, Decision.ALLOW, ctx="old grant at new plan version must keep working")


def case_07_delegate_escalation_denied(sc):
    """委派请求超出父 grant 能力 -> DENY DELEGATION_ESCALATION。"""
    root = _create(sc, [READ_DOCS])
    resp = sc.handle(_delegate("c-conf", root.grant_id, "kid", [READ_DOCS, WRITE_DOCS]))
    _expect(resp, Decision.DENY, "DELEGATION_ESCALATION", "escalating delegate")


def case_08_contract_revoke_replay_denied(sc):
    """整合同撤销后重放已缓存 ALLOW -> DENY GRANT_REVOKED 且记审计。"""
    root = _create(sc, [READ_DOCS])
    ok = sc.handle(_effect("c-conf", root.grant_id, "e1", READ_DOCS))
    _expect(ok, Decision.ALLOW, ctx="effect before revoke")
    rev = sc.handle(_revoke("c-conf", "contract", 0))
    _expect(rev, Decision.ALLOW, ctx="revoke contract")
    audits = len(sc.audit_log)
    replay = sc.handle(_effect("c-conf", root.grant_id, "e1", READ_DOCS))
    _expect(replay, Decision.DENY, "GRANT_REVOKED", "replay after contract revoke")
    assert len(sc.audit_log) == audits + 1, "revoked replay is a new security decision"


CASES = [
    ("01_replay_different_args_denied", case_01_replay_different_args_denied),
    ("02_replay_counts_once", case_02_replay_counts_once),
    ("03_revoked_grant_replay_denied", case_03_revoked_grant_replay_denied),
    ("04_deny_not_cached_reauthorize_retry", case_04_deny_not_cached_reauthorize_retry),
    ("05_subtree_revoke_spares_sibling", case_05_subtree_revoke_spares_sibling),
    ("06_replan_advances_grants", case_06_replan_advances_grants),
    ("07_delegate_escalation_denied", case_07_delegate_escalation_denied),
    ("08_contract_revoke_replay_denied", case_08_contract_revoke_replay_denied),
]
