"""NLIP 承载层：用官方 nlip_sdk 编解码标准 NLIP 消息。

六个授权事件作为 structured JSON（subformat="JSON"）放入标准 NLIP 消息；
label 字段携带事件名便于路由。本层只做编解码，不做身份判断。
"""

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

from .schema import AuthorizationEvent, DecisionResponse, parse_event


def wrap_event(event: AuthorizationEvent, messagetype: str = "request") -> NLIP_Message:
    """业务事件 → 标准 NLIP structured/JSON 消息。"""
    return NLIP_Factory.create_json(
        event.model_dump(mode="json"),
        messagetype=messagetype,
        label=event.event,
    )


def unwrap_event(message: NLIP_Message) -> AuthorizationEvent:
    """标准 NLIP 消息 → 业务事件；格式不符抛 ValueError。"""
    if message.format != "structured" or message.subformat != "JSON":
        raise ValueError(f"unsupported nlip format: {message.format}/{message.subformat}")
    if not isinstance(message.content, dict):
        raise ValueError("nlip structured content is not a JSON object")
    return parse_event(message.content)


def wrap_decision(resp: DecisionResponse, messagetype: str = "response") -> NLIP_Message:
    """决策回包 → 标准 NLIP structured/JSON 消息。"""
    return NLIP_Factory.create_json(
        resp.model_dump(mode="json"),
        messagetype=messagetype,
        label="authorization.decision",
    )


def unwrap_decision(message: NLIP_Message) -> DecisionResponse:
    """标准 NLIP 消息 → 决策回包；格式不符抛 ValueError。"""
    if message.format != "structured" or message.subformat != "JSON":
        raise ValueError(f"unsupported nlip format: {message.format}/{message.subformat}")
    if not isinstance(message.content, dict):
        raise ValueError("nlip structured content is not a JSON object")
    return DecisionResponse.model_validate(message.content)


def roundtrip(message: NLIP_Message) -> NLIP_Message:
    """模拟真实传输：序列化后再解析（SDK round-trip）。"""
    return NLIP_Message.model_validate_json(message.model_dump_json())
