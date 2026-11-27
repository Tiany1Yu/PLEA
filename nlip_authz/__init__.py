"""nlip_authz 可复用内核：规范化 JSON 与内容摘要。

历史说明：原独立协议扩展路线（嵌套 act 委托/句柄/证据）已随 RePlanGuard
方向重置废弃；RePlanGuard 的哈希链审计只复用本模块的两个纯函数。
"""

from nlip_authz.canonical import canonical_json, digest

__all__ = ["canonical_json", "digest"]
