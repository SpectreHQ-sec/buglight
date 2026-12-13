"""CT-log lookup: the destination is fixed in code and a dead source is quiet.

These pin the two properties the recon source lives or dies by: it only ever
talks to crt.sh (the request shape is not the caller's to choose), and every
failure mode reads as an empty list, never an exception a worker trips over."""

import httpx
import pytest

from buglight import ct


def _transport(handler):
    return httpx.MockTransport(handler)


def test_parses_names_strips_wildcards_and_dedupes():
    rows = [
        {"name_value": "a.acme.test\n*.a.acme.test", "common_name": "a.acme.test"},
        {"name_value": "b.acme.test", "common_name": "acme.test"},
        {"name_value": "admin@acme.test", "common_name": ""},  # email SAN: dropped
        {"name_value": "other.example.org", "common_name": ""},  # off-domain: dropped
    ]
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["url"] = str(req.url)
        return httpx.Response(200, json=rows)

    out = ct.subdomains("acme.test", transport=_transport(handler))
    assert out == ["a.acme.test", "acme.test", "b.acme.test"]
    # the destination and query shape are fixed, not the caller's
    assert seen["url"].startswith("https://crt.sh/?")
    assert "q=%25.acme.test" in seen["url"] and "output=json" in seen["url"]


def test_a_dead_or_odd_source_is_an_empty_list_never_a_raise():
    def five_oh_two(req):
        return httpx.Response(502, text="<html>Bad Gateway</html>")

    def garbage(req):
        return httpx.Response(200, text="not json at all")

    def boom(req):
        raise httpx.ConnectError("crt.sh unreachable")

    assert ct.subdomains("acme.test", transport=_transport(five_oh_two)) == []
    assert ct.subdomains("acme.test", transport=_transport(garbage)) == []
    assert ct.subdomains("acme.test", transport=_transport(boom)) == []


@pytest.mark.parametrize("domain", ["", "   ", "."])
def test_blank_domain_never_touches_the_wire(domain):
    def tripwire(req):  # pragma: no cover - must not be called
        raise AssertionError("blank domain reached the wire")

    assert ct.subdomains(domain, transport=_transport(tripwire)) == []
