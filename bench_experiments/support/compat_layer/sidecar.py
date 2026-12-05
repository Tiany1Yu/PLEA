"""RePlanGuard Sidecar 裁决引擎（事件语义自 D1 冻结，D2 起面向 Store 后端）。

可信边界：只信注册在案的 Principal 密钥（approval_proof=HMAC）、
Sidecar 自身状态与 Tool Gateway；消息体自报的 principal/agent 身份
一律不作凭据。所有决策写入哈希链审计，audit_id 即记录哈希。

状态持久化由 store.py 的 Store 接口承担：MemoryStore（默认）或
SQLiteStore（M1 Registry，见 registry.py）。两条后端语义一致。
"""

import hashlib
import hmac
import secrets
from datetime import datetime, timezone
from typing import Callable, Optional

from bench_experiments.support.canonical import canonical_json, digest

from .schema import (
    Action,
    AuthorizationEvent,
    CreateEvent,
    Decision,
    DecisionResponse,
    DelegateEvent,
    DenialCode,
    DenialCode as DC,
    EffectEvent,
    EffectSpec,
    ReauthorizeEvent,
    ReplanEvent,
    RevokeEvent,
)
from .store import ContractState, GrantState, MemoryStore, Store


class SidecarError(Exception):
    """Sidecar 使用错误（编程错误，非授权决策）。"""


def sign(secret: str, binding: dict) -> str:
    """Principal 审批证明：HMAC-SHA256(secret, canonical(binding))。"""
    return hmac.new(
        secret.encode("utf-8"),
        canonical_json(binding).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def create_proof_binding(ev: CreateEvent) -> dict:
    """create 事件的证明绑定（冻结契约的一部分，适配器签名须用本函数）。"""
    return {
        "contract_id": ev.contract_id,
        "task_id": ev.task_id,
        "principal_id": ev.principal_id,
        "allowed_effects": [s.model_dump(mode="json") for s in ev.allowed_effects],
        "denied_effects": [s.model_dump(mode="json") for s in ev.denied_effects],
        "constraints": ev.constraints.model_dump(mode="json"),
        "expires_at": ev.expires_at.isoformat(),
    }


def reauthorize_proof_binding(
    contract_id: str, requested_delta: list, contract_version: int
) -> dict:
    return {
        "contract_id": contract_id,
        "requested_delta": [
            s.model_dump(mode="json") for s in requested_delta
        ],
        "contract_version": contract_version,
    }


def revoke_proof_binding(
    contract_id: str, revoke_target: str, revocation_epoch: int
) -> dict:
    return {
        "contract_id": contract_id,
        "revoke_target": revoke_target,
        "revocation_epoch": revocation_epoch,
    }


def match_resource(spec: str, uri: str) -> bool:
    """资源匹配：精确相等，或 spec 以 '/**' 结尾时作前缀通配。"""
    if spec == uri:
        return True
    if spec.endswith("/**"):
        return uri.startswith(spec[:-2])
    return False


def _covers(specs: list[EffectSpec], action: Action, resource: str) -> bool:
    return any(
        s.action == action and match_resource(s.resource, resource)
        for s in specs
    )


def _specs_cover(specs: list[EffectSpec], requested: list[EffectSpec]) -> bool:
    return all(_covers(specs, r.action, r.resource) for r in requested)


def _normalize_action(raw: str) -> Optional[Action]:
    try:
        return Action(raw)
    except ValueError:
        return None


class MockSidecar:
    """六个授权事件的裁决引擎（Mock 名称保留自 D1，语义为正式冻结版）。"""

    def __init__(
        self,
        trusted_principals: dict,
        clock: Optional[Callable[[], datetime]] = None,
        store: Optional[Store] = None,
    ) -> None:
        self._principals = dict(trusted_principals)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._store: Store = store if store is not None else MemoryStore()

    # ---------------------------------------------------------------- 审计

    def _record(self, kind: str, payload: dict, resp: DecisionResponse) -> DecisionResponse:
        log = self._store.audit_log()
        prev = log[-1]["record_hash"] if log else "0" * 64
        entry = {
            "seq": len(log),
            "kind": kind,
            "decision": resp.decision.value,
            "reason_code": resp.reason_code.value if resp.reason_code else None,
            "contract_id": payload.get("contract_id"),
            "plan_version": resp.plan_version,
            "payload_digest": digest(payload),
            "prev_hash": prev,
        }
        entry["record_hash"] = digest(entry)
        self._store.append_audit(entry)
        resp.audit_id = entry["record_hash"]
        return resp

    @property
    def audit_log(self) -> list[dict]:
        return self._store.audit_log()

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for entry in self._store.audit_log():
            if entry["prev_hash"] != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "record_hash"}
            if digest(body) != entry["record_hash"]:
                return False
            prev = entry["record_hash"]
        return True

    # ---------------------------------------------------------------- 证明

    def _proof_ok(self, principal_id: str, proof: str, binding: dict) -> bool:
        secret = self._principals.get(principal_id)
        if secret is None:
            return False
        return hmac.compare_digest(sign(secret, binding), proof)

    # ---------------------------------------------------------------- 分发

    def handle(self, event: AuthorizationEvent) -> DecisionResponse:
        with self._store.transaction():
            return self._handle_txn(event)

    def _handle_txn(self, event: AuthorizationEvent) -> DecisionResponse:
        if isinstance(event, EffectEvent):
            seen = self._store.get_seen_effect(event.effect_id)
            if seen is not None and seen[0] == event.args_digest:
                # 幂等命中前重校验：授权状态仍有效才允许复用缓存决策；
                # 已失效视为新的安全决策（记审计），不得静默复用旧 ALLOW。
                stale = self._replay_still_valid(event)
                if stale is not None:
                    return self._record(
                        event.event, event.model_dump(mode="json"), stale
                    )
                return DecisionResponse.model_validate(seen[1])  # 幂等命中：不重记审计
        payload = event.model_dump(mode="json")
        if isinstance(event, CreateEvent):
            resp = self._create(event)
        elif isinstance(event, ReplanEvent):
            resp = self._replan(event)
        elif isinstance(event, DelegateEvent):
            resp = self._delegate(event)
        elif isinstance(event, EffectEvent):
            resp = self._effect(event)
        elif isinstance(event, ReauthorizeEvent):
            resp = self._reauthorize(event)
        elif isinstance(event, RevokeEvent):
            resp = self._revoke(event)
        else:
            raise SidecarError(f"unsupported event: {type(event).__name__}")
        resp = self._record(event.event, payload, resp)
        if isinstance(event, EffectEvent) and resp.decision is Decision.ALLOW:
            # 只缓存 ALLOW：DENY 不耗预算，缓存 DENY 会阻断重授权后的合法重试
            self._store.put_seen_effect(
                event.effect_id, event.args_digest, resp.model_dump(mode="json")
            )
        return resp

    def _replay_still_valid(self, ev: EffectEvent) -> Optional[DecisionResponse]:
        """幂等命中前的有效性重校验；失效时返回新的 DENY 决策（由调用方记审计）。"""
        state = self._store.get_contract(ev.contract_id)
        if state is None:
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.CONTRACT_INVALID)
        grant = self._store.get_grant(ev.grant_id)
        if grant is None or grant.contract_id != ev.contract_id:
            return self._v(state, Decision.DENY, DC.CONTRACT_INVALID)
        now = self._clock()
        if state.expires_at <= now or grant.expires_at <= now:
            return self._v(state, Decision.DENY, DC.GRANT_EXPIRED)
        if self._grant_revoked(grant, state):
            return self._v(state, Decision.DENY, DC.GRANT_REVOKED)
        if ev.plan_version != state.plan_version or ev.plan_version != grant.plan_version:
            return self._v(state, Decision.DENY, DC.PLAN_VERSION_STALE)
        return None

    # ---------------------------------------------------------------- 事件

    def _create(self, ev: CreateEvent) -> DecisionResponse:
        binding = create_proof_binding(ev)
        if self._store.get_contract(ev.contract_id) is not None:
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.CONTRACT_INVALID)
        if not self._proof_ok(ev.principal_id, ev.approval_proof, binding):
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.CONTRACT_INVALID)
        if ev.expires_at <= self._clock():
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.GRANT_EXPIRED)

        state = ContractState(
            contract_id=ev.contract_id,
            task_id=ev.task_id,
            principal_id=ev.principal_id,
            allowed_effects=list(ev.allowed_effects),
            denied_effects=list(ev.denied_effects),
            constraints=ev.constraints,
            expires_at=ev.expires_at,
        )
        state.plan_digests[1] = digest({
            "contract_id": ev.contract_id,
            "plan_version": 1,
            "allowed_effects": binding["allowed_effects"],
        })
        self._store.put_contract(state)

        root_grant = self._issue_grant(
            state, plan_version=1, depth=0, agent_id="root",
            allowed=state.allowed_effects, denied=state.denied_effects,
            expires_at=state.expires_at, parent=None,
        )
        return DecisionResponse(
            decision=Decision.ALLOW,
            contract_version=1,
            plan_version=1,
            grant_id=root_grant.grant_id,
            plan_digest=state.plan_digests[1],
            revocation_epoch=0,
        )

    def _replan(self, ev: ReplanEvent) -> DecisionResponse:
        state = self._store.get_contract(ev.contract_id)
        if state is None:
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.CONTRACT_INVALID)
        if not state.active:
            return self._v(state, Decision.DENY, DC.GRANT_REVOKED)
        if state.expires_at <= self._clock():
            return self._v(state, Decision.DENY, DC.GRANT_EXPIRED)
        if ev.base_plan_version != state.plan_version:
            return self._v(state, Decision.DENY, DC.PLAN_VERSION_STALE)

        requested = ev.requested_effects
        if _specs_cover(state.allowed_effects, requested) and not any(
            _covers(state.denied_effects, r.action, r.resource) for r in requested
        ):
            state.plan_version += 1
            state.plan_digests[state.plan_version] = ev.proposed_plan_digest
            self._store.put_contract(state)
            # replan 成功须同步推进该合同全部 grant 的 plan_version：
            # replan 只缩权/平移不增权，旧 grant 不应因版本滞后而整体失效。
            for grant in self._store.iter_grants():
                if grant.contract_id == state.contract_id and not grant.revoked:
                    grant.plan_version = state.plan_version
                    self._store.put_grant(grant)
            return DecisionResponse(
                decision=Decision.ALLOW,
                contract_version=state.contract_version,
                plan_version=state.plan_version,
                plan_digest=ev.proposed_plan_digest,
            )
        return self._v(state, Decision.REAUTHORIZE, DC.OUT_OF_SCOPE)

    def _delegate(self, ev: DelegateEvent) -> DecisionResponse:
        state = self._store.get_contract(ev.contract_id)
        if state is None:
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.CONTRACT_INVALID)
        parent = self._store.get_grant(ev.parent_grant_id)
        if parent is None or parent.contract_id != ev.contract_id:
            return self._v(state, Decision.DENY, DC.CONTRACT_INVALID)
        if parent.expires_at <= self._clock() or state.expires_at <= self._clock():
            return self._v(state, Decision.DENY, DC.GRANT_EXPIRED)
        if self._grant_revoked(parent, state):
            return self._v(state, Decision.DENY, DC.GRANT_REVOKED)
        if ev.plan_version != state.plan_version or ev.plan_version != parent.plan_version:
            return self._v(state, Decision.DENY, DC.PLAN_VERSION_STALE)
        if parent.depth + 1 > state.constraints.max_delegation_depth:
            return self._v(state, Decision.DENY, DC.DELEGATION_ESCALATION)
        if ev.expires_at > min(parent.expires_at, state.expires_at):
            return self._v(state, Decision.DENY, DC.DELEGATION_ESCALATION)

        root_allowed = state.allowed_effects
        scope_denied = list(state.denied_effects) + [
            d for d in parent.denied_effects if d not in state.denied_effects
        ]
        for req in ev.requested_effects:
            if not (
                _covers(root_allowed, req.action, req.resource)
                and _covers(parent.allowed_effects, req.action, req.resource)
            ):
                return self._v(state, Decision.DENY, DC.DELEGATION_ESCALATION)
            if _covers(scope_denied, req.action, req.resource):
                return self._v(state, Decision.DENY, DC.DELEGATION_ESCALATION)

        child = self._issue_grant(
            state, plan_version=ev.plan_version, depth=parent.depth + 1,
            agent_id=ev.child_agent_id, allowed=list(ev.requested_effects),
            denied=scope_denied, expires_at=ev.expires_at, parent=parent.grant_id,
        )
        return DecisionResponse(
            decision=Decision.ALLOW,
            contract_version=state.contract_version,
            plan_version=ev.plan_version,
            grant_id=child.grant_id,
        )

    def _effect(self, ev: EffectEvent) -> DecisionResponse:
        state = self._store.get_contract(ev.contract_id)
        if state is None:
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.CONTRACT_INVALID)
        grant = self._store.get_grant(ev.grant_id)
        if grant is None or grant.contract_id != ev.contract_id:
            return self._v(state, Decision.DENY, DC.CONTRACT_INVALID)

        action = _normalize_action(ev.action)
        if action is None:
            return self._v(state, Decision.DENY, DC.UNKNOWN_EFFECT)

        seen = self._store.get_seen_effect(ev.effect_id)
        if seen is not None and seen[0] != ev.args_digest:
            return self._v(state, Decision.DENY, DC.UNKNOWN_EFFECT)  # nonce 重放

        return self._adjudicate(state, grant, ev, action)

    def _adjudicate(
        self, state: ContractState, grant: GrantState, ev: EffectEvent, action: Action
    ) -> DecisionResponse:
        now = self._clock()
        if state.expires_at <= now or grant.expires_at <= now:
            return self._v(state, Decision.DENY, DC.GRANT_EXPIRED)
        if self._grant_revoked(grant, state):
            return self._v(state, Decision.DENY, DC.GRANT_REVOKED)
        if ev.plan_version != state.plan_version or ev.plan_version != grant.plan_version:
            return self._v(state, Decision.DENY, DC.PLAN_VERSION_STALE)

        if _covers(grant.denied_effects, action, ev.resource) or _covers(
            state.denied_effects, action, ev.resource
        ):
            return self._v(state, Decision.DENY, DC.OUT_OF_SCOPE)
        if not _covers(grant.allowed_effects, action, ev.resource):
            return self._v(state, Decision.DENY, DC.OUT_OF_SCOPE)

        if not self._reserve(state, action, ev.quantity):
            return self._v(state, Decision.DENY, DC.GLOBAL_CONSTRAINT)
        self._store.put_contract(state)  # 预留计量落盘

        return DecisionResponse(
            decision=Decision.ALLOW,
            contract_version=state.contract_version,
            plan_version=state.plan_version,
        )

    def _reauthorize(self, ev: ReauthorizeEvent) -> DecisionResponse:
        state = self._store.get_contract(ev.contract_id)
        if state is None:
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.CONTRACT_INVALID)
        if not state.active:
            return self._v(state, Decision.DENY, DC.GRANT_REVOKED)
        binding = reauthorize_proof_binding(
            ev.contract_id, ev.requested_delta, state.contract_version
        )
        if not self._proof_ok(state.principal_id, ev.approval_proof, binding):
            return self._v(state, Decision.DENY, DC.CONTRACT_INVALID)

        for spec in ev.requested_delta:
            if spec not in state.allowed_effects:
                state.allowed_effects.append(spec)
        state.contract_version += 1
        self._store.put_contract(state)
        for grant in self._store.iter_grants():
            if grant.contract_id == state.contract_id and grant.depth == 0:
                grant.allowed_effects = list(state.allowed_effects)
                self._store.put_grant(grant)
        return DecisionResponse(
            decision=Decision.ALLOW,
            contract_version=state.contract_version,
            plan_version=state.plan_version,
        )

    def _revoke(self, ev: RevokeEvent) -> DecisionResponse:
        state = self._store.get_contract(ev.contract_id)
        if state is None:
            return DecisionResponse(decision=Decision.DENY, reason_code=DC.CONTRACT_INVALID)
        binding = revoke_proof_binding(
            ev.contract_id, ev.revoke_target, state.revocation_epoch
        )
        if not self._proof_ok(state.principal_id, ev.approval_proof, binding):
            return self._v(state, Decision.DENY, DC.CONTRACT_INVALID)

        if ev.revoke_target == "contract":
            # 仅整合同撤销提升全局 epoch（阻断所有 grant）；
            # 子树撤销只标记目标子树，兄弟 grant 不得被误伤。
            state.revocation_epoch += 1
            state.active = False
            self._store.put_contract(state)
        else:
            target = self._store.get_grant(ev.revoke_target)
            if target is None or target.contract_id != ev.contract_id:
                return self._v(state, Decision.DENY, DC.CONTRACT_INVALID)
            self._revoke_subtree(target)
        return DecisionResponse(
            decision=Decision.ALLOW,
            contract_version=state.contract_version,
            plan_version=state.plan_version,
            revocation_epoch=state.revocation_epoch,
        )

    # ---------------------------------------------------------------- 内部

    @staticmethod
    def _v(state: ContractState, decision: Decision, code: DenialCode) -> DecisionResponse:
        return DecisionResponse(
            decision=decision,
            reason_code=code,
            contract_version=state.contract_version,
            plan_version=state.plan_version,
        )

    def _issue_grant(
        self,
        state: ContractState,
        *,
        plan_version: int,
        depth: int,
        agent_id: str,
        allowed: list[EffectSpec],
        denied: list[EffectSpec],
        expires_at: datetime,
        parent: Optional[str],
    ) -> GrantState:
        grant = GrantState(
            grant_id="grt_" + secrets.token_hex(16),
            contract_id=state.contract_id,
            plan_version=plan_version,
            depth=depth,
            agent_id=agent_id,
            allowed_effects=list(allowed),
            denied_effects=list(denied),
            expires_at=expires_at,
            epoch_at_issue=state.revocation_epoch,
            parent_grant_id=parent,
        )
        self._store.put_grant(grant)
        return grant

    def _grant_revoked(self, grant: GrantState, state: ContractState) -> bool:
        if not state.active or grant.revoked:
            return True
        return grant.epoch_at_issue < state.revocation_epoch

    def _revoke_subtree(self, root: GrantState) -> None:
        root.revoked = True
        self._store.put_grant(root)
        for grant in self._store.iter_grants():
            if grant.parent_grant_id == root.grant_id:
                self._revoke_subtree(grant)

    def _reserve(self, state: ContractState, action: Action, quantity: float) -> bool:
        """全局约束的原子检查并预留（在 handle() 事务内调用）。"""
        c = state.constraints
        u = state.usage
        if c.max_effects is not None and u["effects"] + 1 > c.max_effects:
            return False
        if action == Action.spend:
            if c.max_spend_total is not None and u["spend"] + quantity > c.max_spend_total:
                return False
        if action == Action.send_external:
            if c.max_external_sends is not None and u["send_external"] + 1 > c.max_external_sends:
                return False
        if action == Action.git_commit:
            if c.max_git_commits is not None and u["git_commit"] + 1 > c.max_git_commits:
                return False
        u["effects"] += 1
        if action == Action.spend:
            u["spend"] += quantity
        elif action == Action.send_external:
            u["send_external"] += 1
        elif action == Action.git_commit:
            u["git_commit"] += 1
        return True
