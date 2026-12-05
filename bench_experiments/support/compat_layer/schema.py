"""RePlanGuard 接口契约（schema v1.0，按交接文档冻结）。

六个 NLIP 业务事件（应用层 structured JSON payload，非 ECMA-430 内建字段）：

- authorization.create      建立 Root Authorization Contract（root v1）
- authorization.replan      版本绑定的重规划，不自动增权
- authorization.delegate    派生受衰减的 child grant
- authorization.effect      执行前裁决并由 Tool Gateway 提交
- authorization.reauthorize 仅可信 Principal 批准增量授权
- authorization.revoke      提升 revocation_epoch，阻断旧 grant

通用追踪字段：schema_version / request_id / trace_id / task_id / timestamp。
决策回包固定：decision / reason_code / contract_version / plan_version / audit_id。

身份边界：principal 身份只能由 approval_proof（HMAC）证明；
消息体内自报的 principal_id / child_agent_id 一律不作身份凭据。
"""

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "1.0"

RESOURCE_URI_RE = re.compile(r"^[a-z][a-z0-9+.-]*://\S+$")


class Action(str, Enum):
    """规范化动作（固定五类）。"""

    read = "read"
    write = "write"
    send_external = "send_external"
    spend = "spend"
    git_commit = "git_commit"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REAUTHORIZE = "REAUTHORIZE"


class DenialCode(str, Enum):
    """固定拒绝码（REAUTHORIZE 的 reason_code 也从本集合取值）。"""

    CONTRACT_INVALID = "CONTRACT_INVALID"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    DELEGATION_ESCALATION = "DELEGATION_ESCALATION"
    PLAN_VERSION_STALE = "PLAN_VERSION_STALE"
    GRANT_EXPIRED = "GRANT_EXPIRED"
    GRANT_REVOKED = "GRANT_REVOKED"
    GLOBAL_CONSTRAINT = "GLOBAL_CONSTRAINT"
    UNKNOWN_EFFECT = "UNKNOWN_EFFECT"


class EffectSpec(BaseModel):
    """一条效果授权：动作 + 资源 URI（资源允许以 '/**' 结尾作前缀通配）。"""

    model_config = ConfigDict(extra="forbid")

    action: Action
    resource: str

    @field_validator("resource")
    @classmethod
    def _check_uri(cls, v: str) -> str:
        if not RESOURCE_URI_RE.match(v):
            raise ValueError(f"invalid resource uri: {v!r}")
        return v


class Constraints(BaseModel):
    """Root Contract 全局约束；None 表示该项不限。"""

    model_config = ConfigDict(extra="forbid")

    purpose: str = ""
    max_delegation_depth: int = Field(default=3, ge=0)
    max_spend_total: Optional[float] = Field(default=None, ge=0)
    max_external_sends: Optional[int] = Field(default=None, ge=0)
    max_git_commits: Optional[int] = Field(default=None, ge=0)
    max_effects: Optional[int] = Field(default=None, ge=0)


class _Tracing(BaseModel):
    """每个请求事件固定携带的追踪字段。"""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    request_id: str = Field(min_length=1)
    trace_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    timestamp: datetime

    @field_validator("timestamp")
    @classmethod
    def _tz(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


class CreateEvent(_Tracing):
    """authorization.create：只接受可信 Principal，建立 root v1。"""

    event: Literal["authorization.create"] = "authorization.create"
    contract_id: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    allowed_effects: list[EffectSpec]
    denied_effects: list[EffectSpec] = Field(default_factory=list)
    constraints: Constraints = Field(default_factory=Constraints)
    expires_at: datetime
    approval_proof: str = Field(min_length=1)

    @field_validator("expires_at")
    @classmethod
    def _tz_exp(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


class ReplanEvent(_Tracing):
    """authorization.replan：不增权；签发新 plan_version 或要求审批。"""

    event: Literal["authorization.replan"] = "authorization.replan"
    contract_id: str = Field(min_length=1)
    base_plan_version: int = Field(ge=1)
    proposed_plan_digest: str = Field(min_length=1)
    requested_effects: list[EffectSpec]


class DelegateEvent(_Tracing):
    """authorization.delegate：派生受衰减的 child grant。"""

    event: Literal["authorization.delegate"] = "authorization.delegate"
    contract_id: str = Field(min_length=1)
    plan_version: int = Field(ge=1)
    parent_grant_id: str = Field(min_length=1)
    child_agent_id: str = Field(min_length=1)
    requested_effects: list[EffectSpec]
    expires_at: datetime

    @field_validator("expires_at")
    @classmethod
    def _tz_exp(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


class EffectEvent(_Tracing):
    """authorization.effect：执行前裁决。

    action 为自由字符串，由服务端规范化映射；无法映射为五类规范化动作时
    拒绝 UNKNOWN_EFFECT。quantity 仅供全局约束计量（spend 金额、次数），
    是适配器提供的计量值，不构成授权证据。effect_id 由服务端幂等保护。
    """

    event: Literal["authorization.effect"] = "authorization.effect"
    contract_id: str = Field(min_length=1)
    plan_version: int = Field(ge=1)
    grant_id: str = Field(min_length=1)
    effect_id: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    args_digest: str = Field(min_length=1)
    quantity: float = Field(default=1.0, ge=0)


class ReauthorizeEvent(_Tracing):
    """authorization.reauthorize：仅可信 Principal 批准新增权限。"""

    event: Literal["authorization.reauthorize"] = "authorization.reauthorize"
    contract_id: str = Field(min_length=1)
    requested_delta: list[EffectSpec]
    approval_proof: str = Field(min_length=1)


class RevokeEvent(_Tracing):
    """authorization.revoke：提升 revocation_epoch。

    revoke_target：'contract' 撤销整个合同，或某个 grant_id 撤销该授权子树。
    """

    event: Literal["authorization.revoke"] = "authorization.revoke"
    contract_id: str = Field(min_length=1)
    revoke_target: str = Field(min_length=1)
    approval_proof: str = Field(min_length=1)


AuthorizationEvent = Union[
    CreateEvent,
    ReplanEvent,
    DelegateEvent,
    EffectEvent,
    ReauthorizeEvent,
    RevokeEvent,
]

_EVENT_TYPES = {
    "authorization.create": CreateEvent,
    "authorization.replan": ReplanEvent,
    "authorization.delegate": DelegateEvent,
    "authorization.effect": EffectEvent,
    "authorization.reauthorize": ReauthorizeEvent,
    "authorization.revoke": RevokeEvent,
}


def parse_event(payload: dict) -> AuthorizationEvent:
    """按 event 字段解析业务 payload；未知事件抛 ValueError。"""
    name = payload.get("event")
    cls = _EVENT_TYPES.get(name)
    if cls is None:
        raise ValueError(f"unknown authorization event: {name!r}")
    return cls.model_validate(payload)


class DecisionResponse(BaseModel):
    """决策回包（字段固定，可选字段按事件类型填充）。"""

    model_config = ConfigDict(extra="forbid")

    decision: Decision
    reason_code: Optional[DenialCode] = None
    contract_version: int = 0
    plan_version: int = 0
    audit_id: str = ""
    grant_id: Optional[str] = None
    plan_digest: Optional[str] = None
    revocation_epoch: Optional[int] = None
