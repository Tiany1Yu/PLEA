"""规范化 JSON 与摘要。

摘要必须跨语言可复算，因此统一使用：键排序、无多余空白、UTF-8、SHA-256。
"""

import hashlib
import json
from typing import Any


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def digest(value: Any) -> str:
    return hashlib.sha256(
        canonical_json(value).encode("utf-8")
    ).hexdigest()
