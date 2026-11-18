"""Deterministic canonical JSON serialization and digests.

Frozen by the interface contract (docs/01 section 3): argument digests and
plan digests are SHA-256 over canonical JSON. Canonical form: sorted keys,
no insignificant whitespace, UTF-8, only JSON-native types.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def _reject_non_json(value: Any) -> Any:
    raise TypeError(f"non-JSON-native value in canonical payload: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Serialize value to canonical JSON (sorted keys, compact separators)."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=_reject_non_json,
    )


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def digest_of(value: Any) -> str:
    """SHA-256 hex digest of the canonical JSON of value."""
    return sha256_hex(canonical_json(value))
