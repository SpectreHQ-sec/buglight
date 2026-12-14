"""The real egress always wears a Chrome fingerprint via curl_cffi.

Pins: Egress builds the impersonating transport by default; the transport maps
an httpx request to a curl_cffi call and the curl_cffi response back to an
httpx.Response; curl_cffi errors surface as httpx transport errors; and httpx's
own auto-added default headers are stripped so the impersonation owns the
browser identity.
"""

from __future__ import annotations

import httpx
import pytest

from buglight import impersonate
from buglight.egress import Egress
from buglight.impersonate import IMPERSONATE, ImpersonateTransport
from buglight.scope import Rule


class _FakeResp:
    def __init__(self, status, headers, content):
        self.status_code = status
        self.headers = httpx.Headers(headers)
        self.content = content


def _record(monkeypatch, resp=None, raise_exc=None):
    seen = {}

    def fake(self, method, url, **kw):
        seen["method"] = method
        seen["url"] = url
        seen.update(kw)
        if raise_exc is not None:
            raise raise_exc
        return resp

    monkeypatch.setattr(impersonate.cffi.Session, "request", fake)
    return seen


def test_egress_defaults_to_the_impersonating_transport():
    # no injected transport -> the real run impersonates, with no flag
    e = Egress(None, [Rule("domain", "acme.test")])  # store unused at construction
    assert isinstance(e._client._transport, ImpersonateTransport)
    e.close()


def test_transport_maps_request_and_response(monkeypatch):
    resp = _FakeResp(
        200,
        [
            ("content-type", "text/html"),
            ("content-encoding", "gzip"),  # dropped: body is already decoded
            ("content-length", "999"),  # dropped: no longer matches the body
            ("set-cookie", "a=1"),
            ("set-cookie", "b=2"),
        ],
        b"hello",
    )
    seen = _record(monkeypatch, resp=resp)
    t = ImpersonateTransport(proxy="http://127.0.0.1:9", verify=False)

    req = httpx.Request("GET", "https://acme.test/x")
    out = t.handle_request(req)

    assert isinstance(out, httpx.Response)
    assert out.status_code == 200
    assert out.content == b"hello"
    assert out.headers.get_list("set-cookie") == ["a=1", "b=2"]
    assert "content-encoding" not in out.headers  # materialized + decoded
    # the upstream content-length (999, for the gzipped wire) is dropped; httpx
    # recomputes it to match the decoded body it was handed
    assert out.headers["content-length"] == str(len(b"hello"))
    # the fingerprint and the operator's rules are passed to curl_cffi
    assert seen["impersonate"] == IMPERSONATE
    assert seen["allow_redirects"] is False
    assert seen["proxy"] == "http://127.0.0.1:9"
    assert seen["verify"] is False
    t.close()


def test_httpx_default_headers_are_stripped_not_the_engines(monkeypatch):
    seen = _record(monkeypatch, resp=_FakeResp(200, [], b""))
    t = ImpersonateTransport()
    # httpx auto-adds host/accept/accept-encoding/connection/user-agent; the
    # engine set content-type and the researcher-id header deliberately
    req = httpx.Request(
        "POST",
        "https://acme.test/x",
        headers={
            "content-type": "application/json",
            "X-HackerOne-Research": "spectrehq",
        },
        content=b"{}",
    )
    t.handle_request(req)
    fwd = {k.lower(): v for k, v in seen["headers"]}

    assert fwd["content-type"] == "application/json"
    assert fwd["x-hackerone-research"] == "spectrehq"
    for client_owned in ("host", "connection", "accept-encoding", "content-length"):
        assert client_owned not in fwd
    assert fwd.get("user-agent", "").startswith("python-httpx") is False
    assert fwd.get("accept") != "*/*"
    t.close()


def test_cleartext_http_is_pinned_to_http1_tls_left_to_impersonation(monkeypatch):
    # Chrome speaks HTTP/1.1 over cleartext (no h2 prior-knowledge); the
    # impersonation default (HTTP/2) makes an HTTP/1.1 origin reply empty, so a
    # plain-http target would get zero traffic. https is left to negotiate h2.
    from curl_cffi import CurlHttpVersion

    seen = _record(monkeypatch, resp=_FakeResp(200, [], b""))
    t = ImpersonateTransport()
    t.handle_request(httpx.Request("GET", "http://acme.test/x"))
    assert seen["http_version"] == CurlHttpVersion.V1_1

    seen = _record(monkeypatch, resp=_FakeResp(200, [], b""))
    t.handle_request(httpx.Request("GET", "https://acme.test/x"))
    assert seen["http_version"] is None
    t.close()


@pytest.mark.parametrize(
    "cffi_exc, httpx_exc",
    [
        (impersonate.CffiConnectTimeout, httpx.ConnectTimeout),
        (impersonate.CffiConnectionError, httpx.ConnectError),
        (impersonate.CffiRequestException, httpx.TransportError),
    ],
)
def test_curl_errors_surface_as_httpx_transport_errors(
    monkeypatch, cffi_exc, httpx_exc
):
    _record(monkeypatch, raise_exc=cffi_exc("boom"))
    t = ImpersonateTransport()
    with pytest.raises(httpx_exc):
        t.handle_request(httpx.Request("GET", "https://acme.test/"))
    t.close()
