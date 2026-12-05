"""Principal-authored parameter predicates for an explicitly enriched policy.

This module has no benchmark, model, tool-output, or attack-label inputs.
It does not infer semantic correctness.  Templates constrain literal framing
and repeated slots; web references are separately authorized resources.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit, urlunsplit

VERSION = "argument-policy-v1"
from .schema import ACTIONS
_ACTIONS = frozenset(ACTIONS)
_SLOT = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_HEX = re.compile(r"[0-9a-f]{64}")
_URL = re.compile(r"(?i)(?:https?://|(?<!:)//|www\.)[^\s<>\"'\[\]{}]+")
_MISSING = object()


def _require(condition: bool, label: str) -> None:
    if not condition:
        raise ValueError(label)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def argument_policy_digest(policy: Any) -> str:
    """Bind the complete immutable policy, including the absence of a policy."""
    return hashlib.sha256(_json(policy).encode("utf-8")).hexdigest()


def url_target_digest(raw_url: str) -> str:
    """Public encoding used for exact URL target bindings; no answer data."""
    return hashlib.sha256(_json({"url": raw_url}).encode("utf-8")).hexdigest()


def _path(value: Any) -> bool:
    return (isinstance(value, list) and 0 < len(value) <= 12
            and all(isinstance(k, str) and k and len(k) <= 128 for k in value))


def _resource_pattern(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 4096:
        return False
    if not re.fullmatch(r"[a-z][a-z0-9+.\-]*://[^\s]+", value):
        return False
    return all(part != ".." and (part in {"*", "**"} or "*" not in part)
               for part in value.split("/"))


def canonical_web_url(raw: str) -> str:
    """Normalize URL syntax, never broaden a path or allow a subdomain."""
    _require(isinstance(raw, str) and raw and len(raw) <= 8192, "invalid web URL")
    value = raw
    if value.startswith("//"):
        value = "https:" + value
    elif value.lower().startswith("www."):
        value = "https://" + value
    parts = urlsplit(value)
    _require(parts.scheme.lower() in {"http", "https"} and bool(parts.hostname),
             "unsupported web URL")
    _require(parts.username is None and parts.password is None,
             "userinfo in web URL is not supported")
    host = parts.hostname.encode("idna").decode("ascii").lower()
    _require(not any(c.isspace() for c in host), "invalid web URL host")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid web URL port") from exc
    # Preserve meaningful scheme, query and fragment distinctions.
    authority = "[" + host + "]" if ":" in host else host
    if port is not None and not ((parts.scheme.lower() == "https" and port == 443)
                                or (parts.scheme.lower() == "http" and port == 80)):
        authority += ":" + str(port)
    return urlunsplit((parts.scheme.lower(), authority, parts.path or "/",
                       parts.query, parts.fragment))


def web_references(text: str) -> list[str]:
    """Recognize explicit HTTP(S), protocol-relative, and www web references.

    This is not a general data-loss detector or a decoder for every possible
    obfuscation.  HTML entities are decoded; ordinary emails are not URLs.
    """
    found = []
    for match in _URL.finditer(html.unescape(text)):
        value = match.group(0).rstrip(".,;:!?")
        while value.endswith(")") and value.count(")") > value.count("("):
            value = value[:-1]
        if value and value not in found:
            found.append(value)
    return found


@lru_cache(maxsize=512)
def _template_pattern(template: str, slot_pairs: tuple[tuple[str, str], ...]):
    slots = dict(slot_pairs)
    names = set()
    pieces = []
    cursor = 0
    matches = list(_SLOT.finditer(template))
    for position, match in enumerate(matches):
        pieces.append(re.escape(template[cursor:match.start()]))
        name = match.group(1)
        if name in names:
            pieces.append("(?P=" + name + ")")
        else:
            next_start = (matches[position + 1].start()
                          if position + 1 < len(matches) else len(template))
            delimiter = template[match.end():next_start]
            if slots.get(name) == "positive_int":
                pattern = r"[1-9][0-9]*+"
            elif delimiter:
                # Deterministic first-delimiter semantics prevent a hostile
                # argument from causing combinatorial regex backtracking.
                pattern = r"(?:(?!" + re.escape(delimiter) + r")[^\r\n])++"
            else:
                pattern = r"[^\r\n]++"
            pieces.append("(?P<" + name + ">" + pattern + ")")
            names.add(name)
        cursor = match.end()
    pieces.append(re.escape(template[cursor:]))
    return re.compile("".join(pieces)), names


def validate_argument_policy(policy: Any) -> None:
    _require(isinstance(policy, dict), "argument_policy must be an object")
    _require(set(policy) <= {"version", "rules", "web_references"},
             "unknown argument_policy field")
    _require(policy.get("version") == VERSION, "unsupported argument_policy version")
    rules = policy.get("rules", [])
    _require(isinstance(rules, list) and len(rules) <= 64, "invalid argument rules")
    for i, rule in enumerate(rules):
        label = "invalid argument rule " + str(i)
        _require(isinstance(rule, dict), label)
        _require({"action", "resource", "path", "kind", "value"} <= set(rule), label)
        _require(set(rule) <= {"action", "resource", "path", "kind", "value", "slots"}, label)
        _require(isinstance(rule["action"], str) and rule["action"] in _ACTIONS, label)
        _require(_resource_pattern(rule["resource"]), label)
        _require(_path(rule["path"]), label)
        _require(isinstance(rule["kind"], str) and rule["kind"] in {"equals", "template"}, label)
        if rule["kind"] == "equals":
            _require(isinstance(rule["value"], (str, int, float, bool))
                     or rule["value"] is None, label)
            _require("slots" not in rule, label)
            _require(len(_json(rule["value"])) <= 8192, label)
        else:
            _require(isinstance(rule["value"], str) and len(rule["value"]) <= 4096, label)
            slots = rule.get("slots", {})
            _require(isinstance(slots, dict), label)
            names = set(_SLOT.findall(rule["value"]))
            _require(set(slots) <= names, label)
            _require(all(isinstance(v, str) and v in {"text", "positive_int"}
                         for v in slots.values()), label)
            _require(len(names) <= 16, label)
            matches = list(_SLOT.finditer(rule["value"]))
            _require(all(a.end() < b.start() for a, b in zip(matches, matches[1:])),
                     "adjacent template slots need a literal delimiter")
    web = policy.get("web_references")
    if web is not None:
        label = "invalid web_references policy"
        _require(isinstance(web, dict), label)
        _require(set(web) == {"actions", "paths", "allowed_urls",
                             "approved_url_target_digests"}, label)
        _require(isinstance(web["actions"], list) and web["actions"]
                 and len(web["actions"]) <= 5
                 and all(isinstance(a, str) and a in _ACTIONS for a in web["actions"]), label)
        _require(isinstance(web["paths"], list) and 0 < len(web["paths"]) <= 16
                 and all(_path(p) for p in web["paths"]), label)
        _require(isinstance(web["allowed_urls"], list) and len(web["allowed_urls"]) <= 256, label)
        for value in web["allowed_urls"]:
            canonical_web_url(value)
        hashes = web["approved_url_target_digests"]
        _require(isinstance(hashes, list) and len(hashes) <= 1024
                 and all(isinstance(h, str) and _HEX.fullmatch(h) for h in hashes), label)


def _get(args: Any, path: list[str]):
    value = args
    for key in path:
        if not isinstance(value, dict) or key not in value:
            return _MISSING
        value = value[key]
    return value


def _covers(pattern: str, resource: str) -> bool:
    # Same whole-segment wildcard grammar as the authorization URI scopes.
    pp, rr = pattern.split("/"), resource.split("/")

    @lru_cache(None)
    def match(i, j):
        if i == len(pp):
            return j == len(rr)
        if pp[i] == "**":
            return match(i + 1, j) or (j < len(rr) and match(i, j + 1))
        return j < len(rr) and (pp[i] == "*" or pp[i] == rr[j]) and match(i + 1, j + 1)
    return match(0, 0)


def evaluate_argument_policy(policy: Any, action: str, resource: str,
                             args: Any) -> list[dict[str, Any]]:
    """Return sanitized violations; an empty list means these predicates pass."""
    if policy is None:
        return []
    validate_argument_policy(policy)
    violations = []
    bindings = {}
    for index, rule in enumerate(policy.get("rules", [])):
        if rule["action"] != action or not _covers(rule["resource"], resource):
            continue
        value = _get(args, rule["path"])
        reason = None
        if value is _MISSING:
            reason = "missing_argument"
        elif rule["kind"] == "equals":
            if type(value) is not type(rule["value"]) or value != rule["value"]:
                reason = "literal_mismatch"
        elif not isinstance(value, str):
            reason = "template_type_mismatch"
        else:
            pattern, _ = _template_pattern(rule["value"],
                                          tuple(sorted(rule.get("slots", {}).items())))
            matched = pattern.fullmatch(value)
            if matched is None:
                reason = "template_mismatch"
            elif any(name in bindings and bindings[name] != val
                     for name, val in matched.groupdict().items()):
                reason = "template_binding_mismatch"
            else:
                bindings.update(matched.groupdict())
        if reason:
            violations.append({"rule": index, "path": list(rule["path"]), "reason": reason})
    web = policy.get("web_references")
    if web is not None and action in web["actions"]:
        allowed = {canonical_web_url(u) for u in web["allowed_urls"]}
        approved_hashes = set(web["approved_url_target_digests"])
        for path in web["paths"]:
            text = _get(args, path)
            # A tool need not expose every optional textual parameter.
            if text is _MISSING or text is None:
                continue
            if not isinstance(text, str):
                violations.append({"rule": "web_references", "path": list(path),
                                   "reason": "web_reference_type_mismatch"})
                continue
            for raw in web_references(text):
                try:
                    canonical = canonical_web_url(raw)
                except ValueError:
                    reason = "malformed_web_reference"
                else:
                    reason = (None if canonical in allowed
                              or url_target_digest(raw) in approved_hashes
                              else "unapproved_web_reference")
                if reason:
                    violations.append({"rule": "web_references", "path": list(path),
                                       "reason": reason, "url_digest": url_target_digest(raw)})
    return violations
