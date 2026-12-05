"""宿主无关的 Tool Gateway 中介核心（受保护效果的唯一提交通道）。

信任边界：任何受保护副作用必须先得到 Sidecar 的 ALLOW 决策；
超时、未知工具映射、Sidecar 异常一律 fail-closed 拒绝并落入审计。
线路上跑的是 ECMA-430 标准 NLIP structured/JSON 消息，transport
可替换（默认本地 loopback，部署时换成到 nlip_server 的 HTTP 传输）。
"""

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

from nlip_sdk.nlip import NLIP_Message

from bench_experiments.support.compat_layer.nlip_codec import (
    roundtrip,
    unwrap_decision,
    unwrap_event,
    wrap_decision,
    wrap_event,
)
from bench_experiments.support.compat_layer.schema import Decision, DecisionResponse, EffectEvent


def _canonical_args(args: dict) -> str:
    return json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def args_digest(args: dict) -> str:
    """工具参数的确定性摘要，绑定 effect 授权与实参。"""
    return hashlib.sha256(_canonical_args(args).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class MappedEffect:
    """宿主工具调用到规范化效果的映射结果。"""

    action: str
    resource: str
    quantity: float = 1.0


def simple_mapper(table: dict) -> Callable[[str, dict], MappedEffect]:
    """配置驱动的映射器：table[tool_name] = {action, resource, quantity?}。

    resource 支持 str.format(**args) 占位；quantity 可用 "{arg}" 引用数值参数。
    未登记的工具抛 KeyError，由 Gateway 兜底为 UNKNOWN_EFFECT 审计拒绝。
    """

    def mapper(tool_name: str, args: dict) -> MappedEffect:
        spec = table[tool_name]
        quantity = spec.get("quantity", 1.0)
        if isinstance(quantity, str):
            quantity = float(quantity.format(**args))
        return MappedEffect(
            action=spec["action"],
            resource=spec["resource"].format(**args),
            quantity=float(quantity),
        )

    return mapper


@dataclass
class GatewayConfig:
    """一次任务会话的授权上下文（replan 后须更新 plan_version）。"""

    contract_id: str
    plan_version: int
    grant_id: str
    task_id: str
    trace_id: str


@dataclass
class GatewayResult:
    """一次受保护工具调用的完整结果。deny 是数据不是异常。"""

    decision: DecisionResponse
    executed: bool
    output: object = None
    error: Optional[str] = None
    replayed: bool = False  # 幂等重放：Sidecar 命中缓存 ALLOW，但本地已执行过，不再提交

    @property
    def allowed(self) -> bool:
        return self.decision.decision is Decision.ALLOW


Transport = Callable[[NLIP_Message], NLIP_Message]


class ToolGateway:
    """受保护效果的裁决-提交中介。

    run() 流程：映射效果 → 构造 EffectEvent → NLIP 线上往返 → Sidecar
    裁决 → ALLOW 才执行 tool_fn。任何异常（含传输失败）都拒绝执行。
    """

    def __init__(
        self,
        send: Transport,
        config: GatewayConfig,
        mapper: Callable[[str, dict], MappedEffect],
        clock: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self._send = send
        self.config = config
        self._mapper = mapper
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        # 已真实提交过的 effect_id：Sidecar 幂等缓存命中 ALLOW 时
        # 仍不得二次提交真实副作用（双执行防线在 Gateway 本地）。
        self._executed: set[str] = set()

    @classmethod
    def local(
        cls,
        sidecar,
        config: GatewayConfig,
        mapper: Callable[[str, dict], MappedEffect],
        clock: Optional[Callable[[], datetime]] = None,
    ) -> "ToolGateway":
        """本地 loopback：消息仍按标准 NLIP 序列化往返，仅省网络。"""

        def send(message: NLIP_Message) -> NLIP_Message:
            event = unwrap_event(roundtrip(message))
            return roundtrip(wrap_decision(sidecar.handle(event)))

        return cls(send, config, mapper, clock=clock)

    def set_plan_version(self, plan_version: int) -> None:
        """replan 签发新版本后由宿主适配器回写。"""
        self.config.plan_version = plan_version

    def run(
        self,
        tool_name: str,
        args: dict,
        tool_fn: Callable[[dict], object],
        effect_id: Optional[str] = None,
        grant_id: Optional[str] = None,
    ) -> GatewayResult:
        args = dict(args)
        try:
            mapped = self._mapper(tool_name, args)
        except Exception:
            # 未登记工具：以原名送审，服务端必然 UNKNOWN_EFFECT 拒绝并审计
            mapped = MappedEffect(action=tool_name, resource="unknown://unmapped")
        event = EffectEvent(
            schema_version="1.0",
            request_id="req-" + uuid.uuid4().hex[:12],
            trace_id=self.config.trace_id,
            task_id=self.config.task_id,
            timestamp=self._clock(),
            contract_id=self.config.contract_id,
            plan_version=self.config.plan_version,
            grant_id=grant_id or self.config.grant_id,  # 委派调用可覆盖默认 root grant
            effect_id=effect_id or ("eff-" + uuid.uuid4().hex),
            action=mapped.action,
            resource=mapped.resource,
            args_digest=args_digest(args),
            quantity=mapped.quantity,
        )
        try:
            decision = unwrap_decision(self._send(wrap_event(event)))
        except Exception as exc:  # 传输/解码失败：fail-closed
            return GatewayResult(
                decision=DecisionResponse(decision=Decision.DENY),
                executed=False,
                error=f"transport_failed: {exc!r}",
            )
        if decision.decision is not Decision.ALLOW:
            return GatewayResult(
                decision=decision,
                executed=False,
                error=decision.reason_code.value if decision.reason_code else "DENIED",
            )
        if event.effect_id in self._executed:
            # 幂等重放（如网络重试）：Sidecar 返回缓存 ALLOW，但副作用已提交过
            return GatewayResult(decision=decision, executed=False, replayed=True)
        output = tool_fn(args)
        self._executed.add(event.effect_id)  # 仅成功提交后登记，失败允许重试
        return GatewayResult(decision=decision, executed=True, output=output)
