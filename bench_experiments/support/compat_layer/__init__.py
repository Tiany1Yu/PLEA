"""RePlanGuard：自主重规划下的授权连续性执行层（NLIP Sidecar）。

C2 交付物。协议承载为 ECMA-430 NLIP 标准消息内的结构化 JSON 业务 payload
（本项目自定义应用层事件，非 NLIP 内建授权字段）。接口契约见 schema.py，
字段命名按交接文档冻结，禁止单方面改名。
"""

from .schema import (
    SCHEMA_VERSION,
    Action,
    Constraints,
    Decision,
    DecisionResponse,
    DenialCode,
    EffectSpec,
    CreateEvent,
    ReplanEvent,
    DelegateEvent,
    EffectEvent,
    ReauthorizeEvent,
    RevokeEvent,
    AuthorizationEvent,
    parse_event,
)
from .sidecar import MockSidecar, SidecarError
from .nlip_codec import wrap_event, unwrap_event
from .registry import open_sidecar
from .store import MemoryStore, SQLiteStore

#: 正式语义别名：Mock 名称保留自 D1，引擎语义为冻结正式版。
Sidecar = MockSidecar

__all__ = [
    "SCHEMA_VERSION",
    "Action",
    "Constraints",
    "Decision",
    "DecisionResponse",
    "DenialCode",
    "EffectSpec",
    "CreateEvent",
    "ReplanEvent",
    "DelegateEvent",
    "EffectEvent",
    "ReauthorizeEvent",
    "RevokeEvent",
    "AuthorizationEvent",
    "parse_event",
    "MockSidecar",
    "Sidecar",
    "SidecarError",
    "wrap_event",
    "unwrap_event",
    "open_sidecar",
    "MemoryStore",
    "SQLiteStore",
]
