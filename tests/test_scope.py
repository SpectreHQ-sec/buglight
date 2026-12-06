"""Scope: matching, and the scope.toml the matching reads.

Matching is one of the three critical paths - exclusions first, deny by
default. The file contract rides with it: a closed schema (the consent must
never be guessed at) and the settings panel's writer, which lands only what
the matcher would accept.

Run with: uv run pytest tests/test_scope.py -v
"""

from __future__ import annotations

import pytest

from buglight.scope import Rule, decide, load_rules, normalize, save_rules

# --- normalization -----------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "host", "port", "url"),
    [
        (
            "https://a.example.com/path",
            "a.example.com",
            None,
            "https://a.example.com/path",
        ),
        (
            "https://a.example.com:443/path",
            "a.example.com",
            None,
            "https://a.example.com/path",
        ),
        ("http://a.example.com:80/x", "a.example.com", None, "http://a.example.com/x"),
        (
            "http://a.example.com:8080/x",
            "a.example.com",
            8080,
            "http://a.example.com:8080/x",
        ),
        ("a.example.com/p?q=1", "a.example.com", None, "https://a.example.com/p?q=1"),
        ("a.example.com", "a.example.com", None, "https://a.example.com/"),
        ("HTTPS://A.EXAMPLE.COM/", "a.example.com", None, "https://a.example.com/"),
        ("https://a.example.com./x", "a.example.com", None, "https://a.example.com/x"),
    ],
)
def test_normalize(raw: str, host: str, port: int | None, url: str) -> None:
    target = normalize(raw)
    assert target.host == host
    assert target.port == port
    assert target.url == url


def test_normalize_rejects_garbage() -> None:
    with pytest.raises(ValueError):
        normalize("")


# --- domain matching --------------------------------------------------------


def test_domain_matches_exactly() -> None:
    rules = [Rule("domain", "example.com")]
    assert decide("https://example.com/a", rules).in_scope


def test_domain_does_not_match_subdomain() -> None:
    rules = [Rule("domain", "example.com")]
    assert not decide("https://api.example.com/", rules).in_scope


def test_domain_does_not_match_lookalike() -> None:
    """The classic bug: `example.com` must not match `notexample.com`."""
    rules = [Rule("domain", "example.com")]
    assert not decide("https://notexample.com/", rules).in_scope
    assert not decide("https://example.com.evil.tld/", rules).in_scope


# --- wildcard matching ------------------------------------------------------


def test_wildcard_matches_subdomains() -> None:
    rules = [Rule("wildcard", "*.example.com")]
    assert decide("https://api.example.com/", rules).in_scope
    assert decide("https://a.b.example.com/", rules).in_scope


def test_wildcard_does_not_match_apex() -> None:
    rules = [Rule("wildcard", "*.example.com")]
    assert not decide("https://example.com/", rules).in_scope


def test_wildcard_does_not_match_suffix_lookalike() -> None:
    rules = [Rule("wildcard", "*.example.com")]
    assert not decide("https://notexample.com/", rules).in_scope
    assert not decide("https://example.com.evil.tld/", rules).in_scope


def test_wildcard_inside_label() -> None:
    rules = [Rule("wildcard", "api-*.example.com")]
    assert decide("https://api-1.example.com/", rules).in_scope
    assert decide("https://api-dev.example.com/", rules).in_scope
    assert not decide("https://api-1.example.com.evil.tld/", rules).in_scope


# --- exclusions win ---------------------------------------------------------


def test_exclusion_beats_inclusion() -> None:
    rules = [
        Rule("wildcard", "*.example.com"),
        Rule("url", "https://admin.example.com/", in_scope=False),
    ]
    assert decide("https://api.example.com/", rules).in_scope
    assert not decide("https://admin.example.com/", rules).in_scope
    assert not decide("https://admin.example.com/users", rules).in_scope


def test_exclusion_is_order_independent() -> None:
    """Exclusions are checked first no matter where they sit in the list."""
    rules = [
        Rule("url", "https://admin.example.com/", in_scope=False),
        Rule("wildcard", "*.example.com"),
    ]
    assert not decide("https://admin.example.com/", rules).in_scope


# --- ip and cidr ------------------------------------------------------------


def test_ip_exact() -> None:
    rules = [Rule("ip", "10.0.0.5")]
    assert decide("http://10.0.0.5/", rules).in_scope
    assert not decide("http://10.0.0.6/", rules).in_scope


def test_ip_cidr() -> None:
    rules = [Rule("ip", "10.0.0.0/24")]
    assert decide("http://10.0.0.5/", rules).in_scope
    assert decide("http://10.0.0.254/", rules).in_scope
    assert not decide("http://10.0.1.5/", rules).in_scope


def test_ip_rule_ignores_hostnames() -> None:
    rules = [Rule("ip", "10.0.0.0/24")]
    assert not decide("https://example.com/", rules).in_scope


# --- url prefix -------------------------------------------------------------


def test_url_prefix_respects_path_boundary() -> None:
    rules = [Rule("url", "https://example.com/api")]
    assert decide("https://example.com/api", rules).in_scope
    assert decide("https://example.com/api/users", rules).in_scope
    # A different scheme is a different target.
    assert not decide("http://example.com/api/users", rules).in_scope


# --- regex ------------------------------------------------------------------


def test_regex_rule() -> None:
    rules = [Rule("regex", r"^https://.*\.example\.com/v2/")]
    assert decide("https://api.example.com/v2/users", rules).in_scope
    assert not decide("https://api.example.com/v1/users", rules).in_scope


def test_invalid_regex_is_not_fatal() -> None:
    rules = [Rule("regex", "([unclosed")]
    decision = decide("https://example.com/", rules)
    assert not decision.in_scope


# --- deny by default --------------------------------------------------------


def test_no_rules_means_out_of_scope() -> None:
    decision = decide("https://example.com/", [])
    assert not decision.in_scope
    assert decision.matched_rule is None


def test_invalid_target_is_out_of_scope() -> None:
    decision = decide("", [Rule("domain", "example.com")])
    assert not decision.in_scope
    assert "invalid" in decision.reason


# --- ports ------------------------------------------------------------------


def test_non_default_port_is_part_of_url_rule() -> None:
    rules = [Rule("url", "http://example.com:8080/")]
    assert decide("http://example.com:8080/x", rules).in_scope
    assert not decide("http://example.com/x", rules).in_scope


# --- scope.toml: the file ---------------------------------------------------


def test_the_rule_schema_is_closed(tmp_path) -> None:
    """A key the file does not hold is refused, not carried: in the consent,
    a silently ignored typo is a silently different consent."""
    p = tmp_path / "scope.toml"
    p.write_text('[[rule]]\nkind = "domain"\nvalue = "x"\nreason = "why not"\n')
    with pytest.raises(ValueError, match="reason"):
        load_rules(p)


def test_a_stray_top_level_key_is_refused(tmp_path) -> None:
    p = tmp_path / "scope.toml"
    p.write_text('scope = "wide"\n\n[[rule]]\nkind = "domain"\nvalue = "x"\n')
    with pytest.raises(ValueError, match="scope.toml holds"):
        load_rules(p)


def test_an_empty_value_is_refused(tmp_path) -> None:
    p = tmp_path / "scope.toml"
    p.write_text('[[rule]]\nkind = "domain"\nvalue = "  "\n')
    with pytest.raises(ValueError, match="empty value"):
        load_rules(p)


def test_a_non_string_note_is_refused(tmp_path) -> None:
    p = tmp_path / "scope.toml"
    p.write_text('[[rule]]\nkind = "domain"\nvalue = "x"\nnote = 3\n')
    with pytest.raises(ValueError, match="note"):
        load_rules(p)


def test_in_scope_must_be_a_bool_not_a_string(tmp_path) -> None:
    """`in_scope = "no"` is truthy in Python - accepted, it would turn an
    exclusion into an inclusion and widen the consent by typo."""
    p = tmp_path / "scope.toml"
    p.write_text('[[rule]]\nkind = "domain"\nvalue = "x"\nin_scope = "no"\n')
    with pytest.raises(ValueError, match="in_scope"):
        load_rules(p)


def test_save_rules_rewrites_the_consent_from_the_table(tmp_path) -> None:
    """The panel's door onto scope.toml: a save is a full rewrite of the rule
    table, and what lands is what the matcher enforces from then on."""
    p = tmp_path / "scope.toml"
    rules = [
        Rule(kind="domain", value="acme.test", in_scope=True, note="per brief"),
        Rule(kind="url", value="https://acme.test/admin", in_scope=False),
        # a regex is arbitrary text too - the round trip must hold it exactly
        Rule(kind="regex", value=r"^https://acme\.test/a\"b$", in_scope=True),
    ]
    save_rules(p, rules)
    assert load_rules(p) == rules
    assert not decide("https://acme.test/admin", rules).in_scope


def test_save_rules_never_lands_what_would_be_refused(tmp_path) -> None:
    p = tmp_path / "scope.toml"
    with pytest.raises(ValueError, match="kind"):
        save_rules(p, [Rule(kind="magic", value="x")])
    assert not p.exists()


def test_save_rules_refuses_over_a_file_it_cannot_read(tmp_path) -> None:
    """A rewrite must never drop what it does not understand - a consent the
    matcher refuses is one no save silently replaces."""
    p = tmp_path / "scope.toml"
    p.write_text("[[rule]\n")
    with pytest.raises(ValueError):
        save_rules(p, [Rule(kind="domain", value="acme.test")])
    assert p.read_text() == "[[rule]\n"  # untouched
