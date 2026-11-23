"""NLIP message envelope: encode/decode application payloads.

Protocol stance (docs/01 section 3): standard NLIP messages are encoded with
the official ``nlip_sdk`` (PyPI ``nlip_sdk``, integrated 2026-11-23). The
RePlanGuard business events live in application-defined structured JSON
content (``format="structured"``, ``subformat="JSON"``); the NLIP ``label``
carries the event name for routing, mirroring the Bench-side codec. The
full RePlanGuard envelope (nlip_version / message_id / event_type / auth /
payload) travels as the structured content, so the frozen schema and the
credential binding are unchanged.

Wire format: ``NLIP_Message.model_dump_json()``. Decoding accepts both the
official SDK wire format and the legacy canonical-JSON envelope (pre-SDK
examples and captures remain readable). Without the SDK installed the
legacy codec is used and ``SDK_AVAILABLE`` is False (disclosed in README).

Envelope shape (structured content):
    {
      "nlip_version": "1.0",
      "message_id": "<uuid>",
      "event_type": "authorization.effect",
      "auth": "<server-verifiable credential token>",
      "payload": { tracking fields + business fields }
    }
"""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from .canonical import canonical_json

NLIP_VERSION = "1.0"
CONTENT_TYPE = "application/json"
DECISION_LABEL = "authorization.decision"

try:  # pragma: no cover - depends on environment
    from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

    SDK_AVAILABLE = True
except ImportError:  # pragma: no cover
    NLIP_Factory = None
    NLIP_Message = None
    SDK_AVAILABLE = False


class NLIPDecodeError(ValueError):
    """A message could not be decoded as a NLIP envelope."""


def make_envelope(
    event_type: str,
    payload: dict[str, Any],
    credential: str | None = None,
    message_id: str | None = None,
) -> dict[str, Any]:
    return {
        "nlip_version": NLIP_VERSION,
        "message_id": message_id or f"msg-{uuid4().hex}",
        "event_type": event_type,
        "auth": credential,
        "payload": payload,
    }


def _sdk_wrap(content: dict[str, Any], messagetype: str, label: str) -> bytes | None:
    """Official SDK encoder (single swap-in point)."""
    if not SDK_AVAILABLE:
        return None
    message = NLIP_Factory.create_json(content, messagetype=messagetype, label=label)
    return message.model_dump_json().encode("utf-8")


def _sdk_unwrap(data: bytes) -> dict[str, Any] | None:
    """Official SDK decoder: returns the structured JSON content, or None
    when the bytes are not a structured/JSON message.

    Readers WITHOUT the SDK installed still accept the wire format by shape
    (it is plain JSON): a pinned host venv that lacks nlip_sdk must remain
    interoperable with an SDK-encoded sidecar. Encoding always uses the SDK
    when available; decoding never requires it.
    """
    if SDK_AVAILABLE:
        try:
            message = NLIP_Message.model_validate_json(data)
        except (ValueError, TypeError):
            message = None
        if message is not None:
            if message.format != "structured" or message.subformat != "JSON":
                return None
            return message.content if isinstance(message.content, dict) else None
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if isinstance(obj, dict) and obj.get("format") == "structured" \
            and obj.get("subformat") == "JSON" \
            and isinstance(obj.get("content"), dict):
        return obj["content"]
    return None


def encode_message(
    event_type: str,
    payload: dict[str, Any],
    credential: str | None = None,
) -> bytes:
    """Encode an application event into NLIP wire bytes (official SDK)."""
    envelope = make_envelope(event_type, payload, credential)
    encoded = _sdk_wrap(envelope, "request", event_type)
    if encoded is not None:
        return encoded
    return canonical_json(envelope).encode("utf-8")


def _validate_envelope_shape(decoded: Any) -> dict[str, Any]:
    if not isinstance(decoded, dict):
        raise NLIPDecodeError("NLIP message must decode to an object")
    for key in ("nlip_version", "message_id", "event_type", "payload"):
        if key not in decoded:
            raise NLIPDecodeError(f"NLIP envelope missing {key}")
    if decoded["nlip_version"] != NLIP_VERSION:
        raise NLIPDecodeError(f"unsupported nlip_version {decoded['nlip_version']!r}")
    return decoded


def decode_message(data: bytes | str) -> dict[str, Any]:
    """Decode NLIP wire bytes into an envelope dict; raises NLIPDecodeError.

    Accepts the official SDK wire format first, then the legacy canonical
    JSON envelope for backward compatibility with pre-SDK captures.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    content = _sdk_unwrap(data)
    if content is not None and "event_type" in content and "payload" in content:
        return _validate_envelope_shape(content)
    try:
        decoded = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NLIPDecodeError(f"malformed NLIP message: {exc}") from exc
    return _validate_envelope_shape(decoded)


def encode_decision(decision: dict[str, Any]) -> bytes:
    """Encode a decision envelope into NLIP wire bytes (response message)."""
    encoded = _sdk_wrap(decision, "response", DECISION_LABEL)
    if encoded is not None:
        return encoded
    return canonical_json(decision).encode("utf-8")


def decode_decision(data: bytes | str) -> dict[str, Any]:
    """Decode NLIP wire bytes into a decision dict (SDK or legacy JSON)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    content = _sdk_unwrap(data)
    if content is not None and "decision" in content:
        return content
    try:
        decoded = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NLIPDecodeError(f"malformed NLIP decision: {exc}") from exc
    if not isinstance(decoded, dict) or "decision" not in decoded:
        raise NLIPDecodeError("NLIP decision must be an object with 'decision'")
    return decoded