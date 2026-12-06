"""Scope matching.

This is the only piece of logic that MUST be correct before anything touches a
target. Rules:

- exclusions (``in_scope=False``) take precedence over inclusions
- no match means out of scope (deny by default)
- domain matching respects label boundaries: ``example.com`` does not match
  ``notexample.com``
- default ports (80/443) are normalized away; explicit ports are preserved
"""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .config import toml_str

DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Rule:
    kind: str  # domain | wildcard | url | ip | regex
    value: str
    in_scope: bool = True
    id: int | None = None
    note: str | None = None


@dataclass(frozen=True)
class Target:
    """Normalized target."""

    url: str
    scheme: str
    host: str
    port: int | None
    path: str
    is_ip: bool


@dataclass(frozen=True)
class Decision:
    in_scope: bool
    matched_rule: Rule | None
    reason: str

    def __bool__(self) -> bool:
        return self.in_scope


def normalize(raw: str) -> Target:
    """Normalize a URL or bare host into a comparable target.

    Accepts ``https://a.b/c?d``, ``a.b/c``, ``a.b``, ``192.168.1.1:8080``.
    """
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")

    if "://" not in raw:
        raw = "https://" + raw

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError(f"could not extract host from: {raw!r}")

    port = parts.port
    if port == DEFAULT_PORTS.get(scheme):
        port = None

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    netloc = host if port is None else f"{host}:{port}"
    normalized_url = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))

    return Target(
        url=normalized_url,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        is_ip=is_ip,
    )


def _host_matches_domain(host: str, pattern: str) -> bool:
    """Exact host match, no subdomains."""
    return host == pattern


def _host_matches_wildcard(host: str, pattern: str) -> bool:
    """``*.example.com`` matches subdomains but not ``example.com`` itself.

    A single wildcard inside a label (``api-*.example.com``) is also supported.
    """
    pattern = pattern.lower().lstrip(".")
    if not pattern.startswith("*."):
        if "*" in pattern:
            regex = "^" + re.escape(pattern).replace(r"\*", "[^.]*") + "$"
            return re.fullmatch(regex, host) is not None
        return host == pattern

    base = pattern[2:]
    if not base:
        return False
    return host.endswith("." + base) and len(host) > len(base) + 1


def _matches(rule: Rule, target: Target) -> bool:
    kind = rule.kind
    value = rule.value.strip()

    if kind == "domain":
        return _host_matches_domain(target.host, value.lower().rstrip("."))

    if kind == "wildcard":
        return _host_matches_wildcard(target.host, value)

    if kind == "ip":
        if not target.is_ip:
            return False
        try:
            if "/" in value:
                network = ipaddress.ip_network(value, strict=False)
                return ipaddress.ip_address(target.host) in network
            return target.host == value
        except ValueError:
            return False

    if kind == "url":
        prefix = value.rstrip("/")
        normalized = target.url.rstrip("/")
        return normalized.startswith(prefix) or normalized == prefix

    if kind == "regex":
        try:
            return re.search(value, target.url) is not None
        except re.error:
            return False

    return False


def decide(target: Target | str, rules: list[Rule]) -> Decision:
    """Decide whether a target is in scope.

    All exclusion rules are evaluated first, then inclusions.
    """
    if isinstance(target, str):
        try:
            target = normalize(target)
        except ValueError as exc:
            return Decision(False, None, f"invalid target: {exc}")

    for rule in rules:
        if rule.in_scope:
            continue
        if _matches(rule, target):
            return Decision(False, rule, f"excluded by {rule.kind}:{rule.value}")

    for rule in rules:
        if not rule.in_scope:
            continue
        if _matches(rule, target):
            return Decision(True, rule, f"matched {rule.kind}:{rule.value}")

    return Decision(False, None, "no matching rule - out of scope by default")


# --- scope.toml --------------------------------------------------------------

# A project's scope.toml is the consent: what it excludes is refused, what it
# includes needs no further permission. Shape:
#
#     [[rule]]
#     kind = "wildcard"          # domain | wildcard | url | ip | regex
#     value = "*.example.com"
#     # in_scope = true          # false = exclusion (always wins)
#     # note = "all subdomains, per the program brief"
#
# The schema is closed and refused, not guessed: a key the file does not hold,
# or a type it does not mean, is an error naming the file. In the one file that
# decides what may be touched, `in_scope = "no"` silently meaning TRUE would
# widen the consent - so it is refused instead. The settings panel owns the
# file and rewrites it whole from its rule table.

_RULE_KINDS = ("domain", "wildcard", "url", "ip", "regex")
_RULE_KEYS = frozenset({"kind", "value", "in_scope", "note"})

SCOPE_HEADER = """\
# scope.toml - what may be touched. This file is the consent.
#
# Written by the settings panel. What is excluded here is refused; what is
# included here needs no further permission. Rules are checked
# exclusions-first, then inclusions; a target matching no rule is out of scope
# by default.
"""


def parse_rules(doc: dict, where: str) -> list[Rule]:
    """The rules of a parsed scope.toml. Anything outside the schema is an
    error naming the file - see the schema note above for why."""
    stray = sorted(set(doc) - {"rule"})
    if stray:
        raise ValueError(
            f"{where}: {', '.join(stray)}: scope.toml holds [[rule]] entries only"
        )
    rules: list[Rule] = []
    for i, raw in enumerate(doc.get("rule", [])):
        kind = str(raw.get("kind", "")).strip()
        value = str(raw.get("value", "")).strip()
        if kind not in _RULE_KINDS:
            raise ValueError(
                f"{where}: rule #{i + 1}: kind must be one of {', '.join(_RULE_KINDS)}"
            )
        if not value:
            raise ValueError(f"{where}: rule #{i + 1}: empty value")
        keys = sorted(set(raw) - _RULE_KEYS)
        if keys:
            raise ValueError(f"{where}: rule #{i + 1}: unknown {', '.join(keys)}")
        in_scope = raw.get("in_scope", True)
        if not isinstance(in_scope, bool):
            raise ValueError(f"{where}: rule #{i + 1}: in_scope must be true or false")
        note = raw.get("note")
        if note is not None and not isinstance(note, str):
            raise ValueError(f"{where}: rule #{i + 1}: note must be a string")
        rules.append(Rule(kind=kind, value=value, in_scope=in_scope, note=note))
    return rules


def load_rules(path) -> list[Rule]:
    """Read the rules from a scope.toml. A missing file means no scope at all,
    which means nothing is allowed - the caller sees an empty rule list and
    every decision is denied."""
    p = Path(path)
    if not p.exists():
        return []
    return parse_rules(tomllib.loads(p.read_text()), str(p))


def dump_rules(rules: Sequence[Rule]) -> str:
    """The canonical scope.toml body for a rule table. A save rewrites the
    whole file, so hand comments do not survive one - the panel owns it."""
    out = [SCOPE_HEADER]
    for r in rules:
        out.append("[[rule]]")
        out.append(f"kind = {toml_str(r.kind)}")
        out.append(f"value = {toml_str(r.value)}")
        out.append(f"in_scope = {'true' if r.in_scope else 'false'}")
        if r.note:
            out.append(f"note = {toml_str(r.note)}")
        out.append("")
    return "\n".join(out)


def save_rules(path, rules: Sequence[Rule]) -> None:
    """Rewrite scope.toml from a rule table - the settings panel's door.

    What lands is checked by the same parser that enforces it, and a file that
    does not fully load is not overwritten: a rewrite must never drop what it
    does not understand. Atomic replace - a reload racing the write sees the
    old consent or the new one, never half a file."""
    p = Path(path)
    if p.exists():
        load_rules(p)  # a file that does not fully load is not overwritten
    body = dump_rules(rules)
    parse_rules(tomllib.loads(body), str(p))  # never land what would be refused
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".toml.tmp")
    tmp.write_text(body)
    os.replace(tmp, p)
