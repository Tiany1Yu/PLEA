"""Effect scope algebra: normalized actions + resource URI patterns.

Deterministic decision rules (Progent-style, docs/01 M1): explicit deny
wins over allow; anything not explicitly allowed is out of scope. The model
may propose policies but the engine only ever auto-narrows; widening
requires Principal approval through authorization.reauthorize.

Resource patterns use whole-segment globs:
  *   matches one path segment (no '/')
  **  matches any number of segments (including none beyond the prefix)
Example: project://alpha/** covers project://alpha/data/x.csv.

Pattern containment (spec_subsumes) is deliberately conservative: it only
accepts equality or a '/**'-suffixed parent pattern prefixing the child
pattern. Equivalent-but-differently-spelled patterns are rejected, which can
deny some legitimate attenuations; it can never accept an escalation.
"""

from __future__ import annotations

import re
from typing import Any

from .schema import SchemaError, validate_effect_spec


def _pattern_to_regex(pattern: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


_REGEX_CACHE: dict[str, re.Pattern[str]] = {}


def resource_pattern_matches(pattern: str, resource: str) -> bool:
    """True if concrete resource URI is covered by the scope pattern."""
    regex = _REGEX_CACHE.get(pattern)
    if regex is None:
        regex = _pattern_to_regex(pattern)
        _REGEX_CACHE[pattern] = regex
    return regex.match(resource) is not None


def spec_subsumes(parent: dict[str, str], child: dict[str, str]) -> bool:
    """Conservative containment: every resource matched by child spec is also
    matched by parent spec (same action required)."""
    if parent["action"] != child["action"]:
        return False
    p, c = parent["resource"], child["resource"]
    if p == c:
        return True
    if p.endswith("/**"):
        prefix = p[:-2]  # keep the trailing '/', e.g. 'project://alpha/'
        return c.startswith(prefix)
    return False


class Scope:
    """Allowed/denied effect specs. Deny wins over allow, EXCEPT where a
    Principal-approved exception covers the resource: reauthorization may
    carve an explicitly approved allow out of an older deny (the signed
    delta is the latest principal intent). Exceptions only ever permit what
    the Principal explicitly signed; deny-overrides holds everywhere else.
    """

    __slots__ = ("allowed", "denied", "exceptions")

    def __init__(
        self,
        allowed: list[dict[str, str]] | None = None,
        denied: list[dict[str, str]] | None = None,
        exceptions: list[dict[str, str]] | None = None,
    ) -> None:
        self.allowed = [dict(spec) for spec in (allowed or [])]
        self.denied = [dict(spec) for spec in (denied or [])]
        self.exceptions = [dict(spec) for spec in (exceptions or [])]
        for spec in self.allowed + self.denied + self.exceptions:
            validate_effect_spec(spec)

    @classmethod
    def from_dict(cls, value: Any) -> "Scope":
        if not isinstance(value, dict) or not {"allowed", "denied"} <= set(value) \
                or set(value) - {"allowed", "denied", "exceptions"}:
            raise SchemaError("scope must be {'allowed': [...], 'denied': [...]"
                              " (, 'exceptions': [...])}")
        return cls(value["allowed"], value["denied"], value.get("exceptions"))

    def to_dict(self) -> dict[str, list[dict[str, str]]]:
        return {"allowed": list(self.allowed), "denied": list(self.denied),
                "exceptions": list(self.exceptions)}

    def explicitly_denied(self, action: str, resource: str) -> bool:
        return any(
            spec["action"] == action and resource_pattern_matches(spec["resource"], resource)
            for spec in self.denied
        )

    def _excepted(self, action: str, resource: str) -> bool:
        return any(
            spec["action"] == action and resource_pattern_matches(spec["resource"], resource)
            for spec in self.exceptions
        )

    def covers(self, action: str, resource: str) -> bool:
        if self.explicitly_denied(action, resource) and not self._excepted(action, resource):
            return False
        return any(
            spec["action"] == action and resource_pattern_matches(spec["resource"], resource)
            for spec in self.allowed
        )

    def covers_spec(self, spec: dict[str, str]) -> bool:
        """Conservative check that a whole requested spec fits this scope."""
        if any(spec_subsumes(d, spec) for d in self.denied) \
                and not any(spec_subsumes(e, spec) for e in self.exceptions):
            return False
        return any(spec_subsumes(a, spec) for a in self.allowed)

    def covers_all(self, specs: list[dict[str, str]]) -> bool:
        return all(self.covers_spec(spec) for spec in specs)

    @staticmethod
    def merge_denied(*scopes: "Scope") -> list[dict[str, str]]:
        seen: list[dict[str, str]] = []
        for scope in scopes:
            for spec in scope.denied:
                if spec not in seen:
                    seen.append(dict(spec))
        return seen

    @staticmethod
    def merge_exceptions(*scopes: "Scope") -> list[dict[str, str]]:
        seen: list[dict[str, str]] = []
        for scope in scopes:
            for spec in scope.exceptions:
                if spec not in seen:
                    seen.append(dict(spec))
        return seen
