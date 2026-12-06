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
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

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

_RULE_KINDS = ("domain", "wildcard", "url", "ip", "regex")


def load_rules(path) -> list[Rule]:
    """Read the rules from a scope.toml. A missing file means no scope at all,
    which means nothing is allowed - the caller sees an empty rule list and
    every decision is denied."""
    import tomllib
    from pathlib import Path

    p = Path(path)
    if not p.exists():
        return []
    doc = tomllib.loads(p.read_text())
    rules: list[Rule] = []
    for i, raw in enumerate(doc.get("rule", [])):
        kind = str(raw.get("kind", "")).strip()
        value = str(raw.get("value", "")).strip()
        if kind not in _RULE_KINDS:
            raise ValueError(
                f"{p}: rule #{i + 1}: kind must be one of {', '.join(_RULE_KINDS)}"
            )
        if not value:
            raise ValueError(f"{p}: rule #{i + 1}: empty value")
        rules.append(
            Rule(
                kind=kind,
                value=value,
                in_scope=bool(raw.get("in_scope", True)),
                note=raw.get("note"),
            )
        )
    return rules
