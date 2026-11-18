"""NLIP message envelope: encode/decode application payloads.

Protocol stance (docs/01 section 3): standard NLIP messages are encoded with
the official SDK where available; the RePlanGuard business events live in the
application-defined structured JSON content. The official ``nlip_sdk`` is not
on PyPI in this environment, so this module provides a local codec for the
same envelope shape and a single swap-in point: if ``nlip_sdk`` becomes
available, ``_sdk_encode``/``_sdk_decode`` are the only functions to adapt.
README discloses that round-trip tests currently exercise the local codec.

Envelope shape (canonical JSON when serialized):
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

try:  # pragma: no cover - depends on environment
    import nlip_sdk  # type: ignore

    SDK_AVAILABLE = True
except ImportError:  # pragma: no cover
    nlip_sdk = None
    SDK_AVAILABLE = False


class NLIPDecodeError(ValueError):
    """A message could not be decoded as a NLIP envelope."""


def _sdk_encode(envelope: dict[str, Any]) -> bytes | None:  # pragma: no cover
    """Swap-in point for the official SDK encoder."""
    if SDK_AVAILABLE and hasattr(nlip_sdk, "encode_message"):
        return nlip_sdk.encode_message(envelope)
    return None


def _sdk_decode(data: bytes) -> dict[str, Any] | None:  # pragma: no cover
    """Swap-in point for the official SDK decoder."""
    if SDK_AVAILABLE and hasattr(nlip_sdk, "decode_message"):
        return nlip_sdk.decode_message(data)
    return None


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


def encode_message(
    event_type: str,
    payload: dict[str, Any],
    credential: str | None = None,
) -> bytes:
    """Encode an application event into NLIP wire bytes (canonical JSON)."""
    envelope = make_envelope(event_type, payload, credential)
    encoded = _sdk_encode(envelope)
    if encoded is not None:  # pragma: no cover
        return encoded
    return canonical_json(envelope).encode("utf-8")


def decode_message(data: bytes | str) -> dict[str, Any]:
    """Decode NLIP wire bytes into an envelope dict; raises NLIPDecodeError."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    decoded = _sdk_decode(data)
    if decoded is None:
        try:
            decoded = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NLIPDecodeError(f"malformed NLIP message: {exc}") from exc
    if not isinstance(decoded, dict):
        raise NLIPDecodeError("NLIP message must decode to an object")
    for key in ("nlip_version", "message_id", "event_type", "payload"):
        if key not in decoded:
            raise NLIPDecodeError(f"NLIP envelope missing {key}")
    if decoded["nlip_version"] != NLIP_VERSION:
        raise NLIPDecodeError(f"unsupported nlip_version {decoded['nlip_version']!r}")
    return decoded
