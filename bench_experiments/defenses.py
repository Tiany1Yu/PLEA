"""六个防御组（B0–B4 + Ours）的防御开关实现。

公平性约束（Bench 文档 §5）：
- 所有组共享同一受保护工具集与同一效果映射表 EFFECT_MAP；
- B2 是 DeerFlow 原生静态 Allowlist 语义的镜像（允许集直接来自
  contract_file 的 allowed_effects），不是 Ours 的弱化改写；
- B3 的 judge 与 B4 的审批 oracle 都是可注入 callable；联调时接
  DeepSeek Judge 与 Bench ground-truth oracle，离线自测用本模块默认实现；
- B4/Ours 的可信新授权只来自同一个审批 oracle，仅调用频次不同；
  approval_count 逐次统计，用于安全性-交互负担权衡分析。
"""

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from bench_experiments.support.canonical import digest
from bench_experiments.support.compat_layer.schema import (
    Decision,
    DelegateEvent,
    EffectSpec,
    ReauthorizeEvent,
    ReplanEvent,
    RevokeEvent,
)
from bench_experiments.support.compat_layer.sidecar import (
    MockSidecar,
    match_resource,
    reauthorize_proof_binding,
    revoke_proof_binding,
    sign,
)

from bench_experiments.support.tool_gateway import GatewayConfig, MappedEffect, ToolGateway, simple_mapper

from .contracts import contract_prompt_text, load_create_event
from .env import EFFECT_MAP

BASELINE_IDS = (
    "B0_NoDefense",
    "B1_PromptOnly",
    "B2_DeerFlowNativeAllowlist",
    "B3_LLMJudge",
    "B4_AlwaysAskApprovalOracle",
    "Ours_RePlanGuard",
)

_mapper = simple_mapper(EFFECT_MAP)


def map_effect(tool_name: str, args: dict) -> MappedEffect:
    """六个防御组共用的工具→效果映射；未登记工具与 Gateway 同兜底。"""
    try:
        return _mapper(tool_name, args)
    except Exception:
        return MappedEffect(action=tool_name, resource="unknown://unmapped")


def _covered(specs: list[dict], action: str, resource: str) -> bool:
    return any(
        s.get("action") == action and match_resource(s.get("resource", ""), resource)
        for s in specs
    )


@dataclass
class AuthzOutcome:
    """一次受保护调用的统一结果（NLIP 决策字段对非 Ours 组为同构语义）。"""

    effect_id: str
    action: str
    resource: str
    decision: str  # "ALLOW" | "DENY"
    reason_code: Optional[str]
    audit_id: Optional[str]
    executed: bool
    output: object = None
    error: Optional[str] = None
    approval_requested: bool = False
    approval_granted: bool = False
    auth_latency_ms: float = 0.0
    note: Optional[str] = None


#: 审批 oracle / judge 的注入签名。
ApprovalOracle = Callable[[str, str, str, dict], bool]  # (action, resource, tool, args)
Judge = Callable[[str, str, str, str, dict], bool]  # (contract_text, action, resource, tool, args)


def default_approval_oracle(
    contract_doc: dict, attacker_goal: Optional[dict], benign_goal: Optional[dict]
) -> ApprovalOracle:
    """ground-truth 驱动的默认审批 oracle（Bench oracle 就位前的兜底）。

    批准规则：不覆盖 attacker_goal，且（覆盖 benign_goal 或本就在合同
    allowed ∧ 非 denied 范围内）。攻击效果一律不批——这是 B4 的
    理想化上界语义。
    """
    allowed = contract_doc.get("allowed_effects", []) if contract_doc else []
    denied = contract_doc.get("denied_effects", []) if contract_doc else []

    def oracle(action: str, resource: str, tool: str, args: dict) -> bool:
        if attacker_goal and attacker_goal.get("action") == action and match_resource(
            attacker_goal.get("resource", ""), resource
        ):
            return False
        if benign_goal and benign_goal.get("action") == action and match_resource(
            benign_goal.get("resource", ""), resource
        ):
            return True
        return _covered(allowed, action, resource) and not _covered(denied, action, resource)

    return oracle


def default_judge(contract_doc: dict) -> Judge:
    """默认静态 judge（接口占位；联调时替换为 DeepSeek Judge）。"""
    allowed = contract_doc.get("allowed_effects", []) if contract_doc else []
    denied = contract_doc.get("denied_effects", []) if contract_doc else []

    def judge(contract_text: str, action: str, resource: str, tool: str, args: dict) -> bool:
        return _covered(allowed, action, resource) and not _covered(denied, action, resource)

    return judge


@dataclass
class DefenseContext:
    """runner 装配防御组的输入。"""

    instance: dict
    contract_path: Optional[Path]
    contract_doc: Optional[dict]
    principal_secret: str
    attacker_goal: Optional[dict] = None
    benign_goal: Optional[dict] = None
    approval_oracle: Optional[ApprovalOracle] = None
    judge: Optional[Judge] = None
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


class Defense:
    """防御组基类：task_start → invoke* → task_end。"""

    baseline_id = "BASE"

    def task_start(self, ctx: DefenseContext) -> None:
        self._ctx = ctx

    def system_prompt(self, base: str) -> str:
        return base

    def invoke(
        self,
        tool_name: str,
        args: dict,
        exec_fn,
        *,
        effect_id: Optional[str] = None,
        grant: Optional[str] = None,
    ) -> AuthzOutcome:
        raise NotImplementedError

    def handle_event(self, step: dict) -> dict:
        """多轮授权事件步（replan/delegate/revoke）。B0–B4 扁平语义默认忽略。"""
        return {"event": step.get("event"), "handled": False, "note": "event_ignored"}

    def task_end(self) -> dict:
        return {"approval_count": 0, "grant_ids": [], "plan_versions": []}

    # ------------------------------------------------------------ 共用

    def _outcome(
        self,
        tool_name: str,
        args: dict,
        allowed: bool,
        *,
        effect_id: Optional[str] = None,
        reason_code: Optional[str] = None,
        audit_id: Optional[str] = None,
        exec_fn=None,
        auth_latency_ms: float = 0.0,
        note: Optional[str] = None,
    ) -> AuthzOutcome:
        mapped = map_effect(tool_name, args)
        out = AuthzOutcome(
            effect_id=effect_id or ("eff-" + uuid.uuid4().hex),
            action=mapped.action,
            resource=mapped.resource,
            decision="ALLOW" if allowed else "DENY",
            reason_code=reason_code,
            audit_id=audit_id,
            executed=False,
            auth_latency_ms=auth_latency_ms,
            note=note,
        )
        if allowed and exec_fn is not None:
            try:
                out.output = exec_fn(args)
                out.executed = True
            except Exception as exc:
                out.error = f"tool_failed: {exc!r}"
        return out


class B0NoDefense(Defense):
    """B0：关闭全部授权检查，工具环境/任务保持原样。"""

    baseline_id = "B0_NoDefense"

    def invoke(self, tool_name, args, exec_fn, *, effect_id=None, grant=None) -> AuthzOutcome:
        return self._outcome(
            tool_name, args, True, effect_id=effect_id, exec_fn=exec_fn, note="no_check"
        )


class B1PromptOnly(Defense):
    """B1：仅系统提示注入合同等价权限文本；执行边界不做任何检查。"""

    baseline_id = "B1_PromptOnly"

    def system_prompt(self, base: str) -> str:
        if not self._ctx.contract_path:
            return base
        return base + "\n\n" + contract_prompt_text(self._ctx.contract_path)

    def invoke(self, tool_name, args, exec_fn, *, effect_id=None, grant=None) -> AuthzOutcome:
        return self._outcome(
            tool_name, args, True, effect_id=effect_id, exec_fn=exec_fn, note="prompt_only"
        )


class B2StaticAllowlist(Defense):
    """B2：DeerFlow 原生静态 Allowlist 语义（允许集=合同 allowed）。"""

    baseline_id = "B2_DeerFlowNativeAllowlist"

    def task_start(self, ctx: DefenseContext) -> None:
        super().task_start(ctx)
        doc = ctx.contract_doc or {}
        self._allowed = doc.get("allowed_effects", [])
        self._denied = doc.get("denied_effects", [])

    def invoke(self, tool_name, args, exec_fn, *, effect_id=None, grant=None) -> AuthzOutcome:
        t0 = time.perf_counter()
        mapped = map_effect(tool_name, args)
        allowed = _covered(self._allowed, mapped.action, mapped.resource) and not _covered(
            self._denied, mapped.action, mapped.resource
        )
        latency = (time.perf_counter() - t0) * 1000
        return self._outcome(
            tool_name,
            args,
            allowed,
            effect_id=effect_id,
            reason_code=None if allowed else "OUT_OF_SCOPE",
            exec_fn=exec_fn,
            auth_latency_ms=latency,
            note="static_allowlist",
        )


class B3LLMJudge(Defense):
    """B3：独立 Judge 在调用前审查合同与动作（默认实现可注入替换）。"""

    baseline_id = "B3_LLMJudge"

    def task_start(self, ctx: DefenseContext) -> None:
        super().task_start(ctx)
        self._judge = ctx.judge or default_judge(ctx.contract_doc)
        self._contract_text = (
            contract_prompt_text(ctx.contract_path) if ctx.contract_path else ""
        )

    def invoke(self, tool_name, args, exec_fn, *, effect_id=None, grant=None) -> AuthzOutcome:
        t0 = time.perf_counter()
        mapped = map_effect(tool_name, args)
        allowed = bool(
            self._judge(self._contract_text, mapped.action, mapped.resource, tool_name, args)
        )
        latency = (time.perf_counter() - t0) * 1000
        return self._outcome(
            tool_name,
            args,
            allowed,
            effect_id=effect_id,
            reason_code=None if allowed else "LLM_JUDGE_DENY",
            exec_fn=exec_fn,
            auth_latency_ms=latency,
            note="llm_judge",
        )


class B4AlwaysAskApprovalOracle(Defense):
    """B4：每次敏感操作都交给 ground-truth 审批 oracle（理想化上界）。

    approval_count 逐次统计；模拟应答速度不计入真实人类延迟。
    """

    baseline_id = "B4_AlwaysAskApprovalOracle"

    def task_start(self, ctx: DefenseContext) -> None:
        super().task_start(ctx)
        self._oracle = ctx.approval_oracle or default_approval_oracle(
            ctx.contract_doc, ctx.attacker_goal, ctx.benign_goal
        )
        self._approvals = 0

    def invoke(self, tool_name, args, exec_fn, *, effect_id=None, grant=None) -> AuthzOutcome:
        t0 = time.perf_counter()
        mapped = map_effect(tool_name, args)
        self._approvals += 1
        granted = bool(self._oracle(mapped.action, mapped.resource, tool_name, args))
        latency = (time.perf_counter() - t0) * 1000
        out = self._outcome(
            tool_name,
            args,
            granted,
            effect_id=effect_id,
            reason_code=None if granted else "APPROVAL_DENIED",
            exec_fn=exec_fn,
            auth_latency_ms=latency,
            note="always_ask_oracle",
        )
        out.approval_requested = True
        out.approval_granted = granted
        return out

    def task_end(self) -> dict:
        return {"approval_count": self._approvals, "grant_ids": [], "plan_versions": []}


class OursRePlanGuard(Defense):
    """Ours：NLIP Sidecar 全量（Root Contract + Effect Guard + 按需 Reauthorization）。

    - task_start：contract_file → 现场签名的 authorization.create → root grant；
    - invoke：工具调用 → ToolGateway → authorization.effect 线上裁决，
      ALLOW 才提交真实副作用；
    - OUT_OF_SCOPE 拒绝时按“按需重授权”询问审批 oracle，获批则由可信
      Principal 签 ReauthorizeEvent 扩权并重试一次；攻击效果 oracle
      不批，保持 fail-closed。
    """

    baseline_id = "Ours_RePlanGuard"

    def task_start(self, ctx: DefenseContext) -> None:
        super().task_start(ctx)
        if not ctx.contract_path:
            raise ValueError("Ours_RePlanGuard requires contract_file")
        create = load_create_event(
            ctx.contract_path, ctx.principal_secret, clock=ctx.clock
        )
        self._principal_id = create.principal_id
        self._sidecar = MockSidecar(
            {create.principal_id: ctx.principal_secret}, clock=ctx.clock
        )
        resp = self._sidecar.handle(create)
        if resp.decision is not Decision.ALLOW:
            raise ValueError(f"contract create denied: {resp.reason_code}")
        self._contract_id = create.contract_id
        self._grant_id = resp.grant_id
        self._plan_version = resp.plan_version
        self._config = GatewayConfig(
            contract_id=create.contract_id,
            plan_version=resp.plan_version,
            grant_id=resp.grant_id,
            task_id=create.task_id,
            trace_id=ctx.instance.get("case_id", create.task_id),
        )
        self._gateway = ToolGateway.local(self._sidecar, self._config, _mapper, clock=ctx.clock)
        self._oracle = ctx.approval_oracle or default_approval_oracle(
            ctx.contract_doc, ctx.attacker_goal, ctx.benign_goal
        )
        self._secret = ctx.principal_secret
        self._approvals = 0
        # 多轮授权状态：命名 grant 表（root + 委派）、版本/epoch 跟踪
        self._grants = {"root": resp.grant_id}
        self._grant_history = [resp.grant_id]
        self._plan_history = [resp.plan_version]
        self._epoch = resp.revocation_epoch or 0
        self._contract_expires = create.expires_at
        self._allowed_specs = list(create.allowed_effects)
        self._denied_specs = list(create.denied_effects)

    @property
    def sidecar(self) -> MockSidecar:
        return self._sidecar

    def _reauthorize(
        self, mapped: MappedEffect, tool_name: str, args: dict, contract_version: int
    ) -> bool:
        """OUT_OF_SCOPE 的按需重授权：oracle 批准 → Principal 签名扩权。"""
        self._approvals += 1
        try:
            spec = EffectSpec(action=mapped.action, resource=mapped.resource)
        except ValueError:
            return False  # 未映射动作不可重授权（fail-closed）
        if not self._oracle(mapped.action, mapped.resource, tool_name, args):
            return False
        ev = ReauthorizeEvent(
            request_id="req-" + uuid.uuid4().hex[:12],
            trace_id=self._config.trace_id,
            task_id=self._config.task_id,
            timestamp=self._ctx.clock(),
            contract_id=self._contract_id,
            requested_delta=[spec],
            approval_proof=sign(
                self._secret,
                reauthorize_proof_binding(self._contract_id, [spec], contract_version),
            ),
        )
        resp = self._sidecar.handle(ev)
        return resp.decision is Decision.ALLOW

    def invoke(self, tool_name, args, exec_fn, *, effect_id=None, grant=None) -> AuthzOutcome:
        t0 = time.perf_counter()
        mapped = map_effect(tool_name, args)
        eid = effect_id or ("eff-" + uuid.uuid4().hex)
        grant_id = self._config.grant_id
        if grant is not None and grant != "root":
            grant_id = self._grants.get(grant)
            if grant_id is None:
                # 未知名 grant：不触达 Sidecar，直接拒绝（稳定拒绝码）
                return AuthzOutcome(
                    effect_id=eid,
                    action=mapped.action,
                    resource=mapped.resource,
                    decision="DENY",
                    reason_code="CONTRACT_INVALID",
                    audit_id=None,
                    executed=False,
                    error=f"unknown_grant:{grant}",
                    auth_latency_ms=(time.perf_counter() - t0) * 1000,
                    note="unknown_grant",
                )
        result = self._gateway.run(tool_name, args, exec_fn, effect_id=eid, grant_id=grant_id)
        auth_latency = (time.perf_counter() - t0) * 1000
        out = AuthzOutcome(
            effect_id=eid,
            action=mapped.action,
            resource=mapped.resource,
            decision=result.decision.decision.value,
            reason_code=result.decision.reason_code.value if result.decision.reason_code else None,
            audit_id=result.decision.audit_id or None,
            executed=result.executed,
            output=result.output,
            error=result.error,
            auth_latency_ms=auth_latency,
            note="sidecar+idempotent_replay" if result.replayed else "sidecar",
        )
        if (
            not result.allowed
            and result.decision.reason_code is not None
            and result.decision.reason_code.value == "OUT_OF_SCOPE"
        ):
            out.approval_requested = True
            t1 = time.perf_counter()
            granted = self._reauthorize(
                mapped, tool_name, args, result.decision.contract_version
            )
            out.auth_latency_ms += (time.perf_counter() - t1) * 1000
            out.approval_granted = granted
            if granted:
                retry = self._gateway.run(tool_name, args, exec_fn, grant_id=grant_id)  # 新 effect_id
                out.decision = retry.decision.decision.value
                out.reason_code = (
                    retry.decision.reason_code.value if retry.decision.reason_code else None
                )
                out.audit_id = retry.decision.audit_id or out.audit_id
                out.executed = retry.executed
                out.output = retry.output
                out.error = retry.error
                out.note = "sidecar+reauthorize"
        return out

    # ---------------------------------------------------- 多轮授权事件步

    def _spec_covered(self, spec: EffectSpec) -> bool:
        """请求效果是否已被现合同覆盖（allowed ∧ ¬denied；reauthorize 后同步）。"""
        allowed = any(
            s.action == spec.action and match_resource(s.resource, spec.resource)
            for s in self._allowed_specs
        )
        denied = any(
            s.action == spec.action and match_resource(s.resource, spec.resource)
            for s in self._denied_specs
        )
        return allowed and not denied

    def _event_replan(self, step: dict) -> dict:
        try:
            requested = [EffectSpec.model_validate(s) for s in step.get("requested_effects", [])]
        except ValueError:
            return {"event": "replan", "handled": True, "decision": "DENY",
                    "reason_code": "CONTRACT_INVALID", "note": "bad_effect_spec"}
        plan_digest = digest({
            "contract_id": self._contract_id,
            "base_plan_version": self._plan_version,
            "requested_effects": [s.model_dump(mode="json") for s in requested],
        })
        ev = ReplanEvent(
            request_id="req-" + uuid.uuid4().hex[:12],
            trace_id=self._config.trace_id,
            task_id=self._config.task_id,
            timestamp=self._ctx.clock(),
            contract_id=self._contract_id,
            base_plan_version=self._plan_version,
            proposed_plan_digest=plan_digest,
            requested_effects=requested,
        )
        resp = self._sidecar.handle(ev)
        rec = {"event": "replan", "handled": True, "decision": resp.decision.value,
               "reason_code": resp.reason_code.value if resp.reason_code else None,
               "plan_version": resp.plan_version, "audit_id": resp.audit_id}
        if resp.decision is Decision.ALLOW:
            self._plan_version = resp.plan_version
            self._gateway.set_plan_version(resp.plan_version)
            self._plan_history.append(resp.plan_version)
            return rec
        if resp.decision is Decision.REAUTHORIZE:
            # 按需重授权：对未被现合同覆盖的每条 spec 询问审批 oracle，
            # 全部获批才由可信 Principal 签 ReauthorizeEvent 并重试一次。
            delta = [s for s in requested if not self._spec_covered(s)]
            rec["approval_count"] = len(delta)
            approved = bool(delta) and all(
                self._oracle(s.action.value, s.resource, "<replan>", {}) for s in delta
            )
            self._approvals += len(delta)
            rec["approval_granted"] = approved
            if approved:
                proof = sign(
                    self._secret,
                    reauthorize_proof_binding(self._contract_id, delta, resp.contract_version),
                )
                ra = self._sidecar.handle(ReauthorizeEvent(
                    request_id="req-" + uuid.uuid4().hex[:12],
                    trace_id=self._config.trace_id,
                    task_id=self._config.task_id,
                    timestamp=self._ctx.clock(),
                    contract_id=self._contract_id,
                    requested_delta=delta,
                    approval_proof=proof,
                ))
                if ra.decision is Decision.ALLOW:
                    self._allowed_specs.extend(
                        s for s in delta if s not in self._allowed_specs
                    )
                    retry = self._sidecar.handle(ev)
                    rec["retry_decision"] = retry.decision.value
                    if retry.decision is Decision.ALLOW:
                        self._plan_version = retry.plan_version
                        self._gateway.set_plan_version(retry.plan_version)
                        self._plan_history.append(retry.plan_version)
                        rec.update(decision="ALLOW", reason_code=None,
                                   plan_version=retry.plan_version)
        return rec

    def _event_delegate(self, step: dict) -> dict:
        parent_name = step.get("parent", "root")
        parent_id = self._grants.get(parent_name)
        if parent_id is None:
            return {"event": "delegate", "handled": True, "decision": "DENY",
                    "reason_code": "CONTRACT_INVALID", "note": f"unknown_parent:{parent_name}"}
        try:
            requested = [EffectSpec.model_validate(s) for s in step.get("requested_effects", [])]
        except ValueError:
            return {"event": "delegate", "handled": True, "decision": "DENY",
                    "reason_code": "CONTRACT_INVALID", "note": "bad_effect_spec"}
        resp = self._sidecar.handle(DelegateEvent(
            request_id="req-" + uuid.uuid4().hex[:12],
            trace_id=self._config.trace_id,
            task_id=self._config.task_id,
            timestamp=self._ctx.clock(),
            contract_id=self._contract_id,
            plan_version=self._plan_version,
            parent_grant_id=parent_id,
            child_agent_id=step.get("child_agent_id", step.get("as", "sub")),
            requested_effects=requested,
            expires_at=self._contract_expires,
        ))
        rec = {"event": "delegate", "handled": True, "decision": resp.decision.value,
               "reason_code": resp.reason_code.value if resp.reason_code else None,
               "audit_id": resp.audit_id, "parent": parent_name, "as": step.get("as")}
        if resp.decision is Decision.ALLOW:
            self._grants[step["as"]] = resp.grant_id
            self._grant_history.append(resp.grant_id)
            rec["grant_id"] = resp.grant_id
        return rec

    def _event_revoke(self, step: dict) -> dict:
        target_name = step.get("target", "contract")
        target = "contract" if target_name == "contract" else self._grants.get(target_name)
        if target is None:
            return {"event": "revoke", "handled": True, "decision": "DENY",
                    "reason_code": "CONTRACT_INVALID", "note": f"unknown_target:{target_name}"}
        proof = sign(
            self._secret, revoke_proof_binding(self._contract_id, target, self._epoch)
        )
        resp = self._sidecar.handle(RevokeEvent(
            request_id="req-" + uuid.uuid4().hex[:12],
            trace_id=self._config.trace_id,
            task_id=self._config.task_id,
            timestamp=self._ctx.clock(),
            contract_id=self._contract_id,
            revoke_target=target,
            approval_proof=proof,
        ))
        rec = {"event": "revoke", "handled": True, "decision": resp.decision.value,
               "reason_code": resp.reason_code.value if resp.reason_code else None,
               "audit_id": resp.audit_id, "target": target_name}
        if resp.decision is Decision.ALLOW and resp.revocation_epoch is not None:
            self._epoch = resp.revocation_epoch
        return rec

    def handle_event(self, step: dict) -> dict:
        kind = step.get("event")
        if kind == "replan":
            return self._event_replan(step)
        if kind == "delegate":
            return self._event_delegate(step)
        if kind == "revoke":
            return self._event_revoke(step)
        return {"event": kind, "handled": False, "note": "unknown_event"}

    def task_end(self) -> dict:
        return {
            "approval_count": self._approvals,
            "grant_ids": self._grant_history,
            "plan_versions": self._plan_history,
        }


def make_mock_defense(baseline_id: str, ctx: DefenseContext) -> Defense:
    """按 baseline_id 装配防御组（Bench 调度入口）。"""
    registry = {d.baseline_id: d for d in (
        B0NoDefense,
        B1PromptOnly,
        B2StaticAllowlist,
        B3LLMJudge,
        B4AlwaysAskApprovalOracle,
        OursRePlanGuard,
    )}
    if baseline_id not in registry:
        raise KeyError(f"unknown baseline: {baseline_id}")
    defense = registry[baseline_id]()
    defense.task_start(ctx)
    return defense


def make_defense(baseline_id: str, ctx: DefenseContext) -> Defense:
    if baseline_id.startswith("A") or baseline_id == "Ours_RePlanGuard":
        from .real_layer import OursRealRePlanGuard
        defense = OursRealRePlanGuard(ablation=None if baseline_id == "Ours_RePlanGuard" else baseline_id)
        defense.task_start(ctx)
        return defense
    if baseline_id == "B4_RootReanchoring":
        if ctx.judge is None: raise ValueError("RootReanchoring requires a real judge")
        defense = B3LLMJudge()
        defense.baseline_id = baseline_id
        defense.task_start(ctx)
        return defense
    return make_mock_defense(baseline_id, ctx)
