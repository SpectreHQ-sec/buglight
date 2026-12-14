"""The egress wears a real browser's TLS/HTTP2 fingerprint.

A plain httpx client is trivially fingerprinted by Cloudflare-class bot
management: its JA3/JA4 TLS handshake and HTTP2 settings differ from any
browser, so automated traffic is scored and blocked even when the headers look
like Chrome. This transport routes every real egress request through curl_cffi
(libcurl-impersonate), which reproduces a current Chrome handshake, while
keeping the httpx.Response surface the rest of ``Egress`` is built on.

It is the only transport a real run uses - there is no plain-httpx fall-back
and no flag. Tests still inject their own transport (httpx.MockTransport); an
injected transport wins, so the suite never touches the network or curl_cffi.

The browser identity headers (User-Agent, Accept, Accept-Encoding, sec-ch-ua,
...) and their order belong to the impersonation, so httpx's own auto-added
defaults are stripped before the request is forwarded - otherwise a
python-httpx User-Agent would ride on a Chrome handshake and give the game
away. Headers the operator or the engine set explicitly still pass through.
"""

from __future__ import annotations

import threading

import httpx
from curl_cffi import CurlHttpVersion
from curl_cffi import requests as cffi
from curl_cffi.requests.exceptions import (
    ConnectionError as CffiConnectionError,
)
from curl_cffi.requests.exceptions import (
    ConnectTimeout as CffiConnectTimeout,
)
from curl_cffi.requests.exceptions import (
    RequestException as CffiRequestException,
)

# The Chrome build curl_cffi ships; sets the JA3/JA4 + HTTP2 fingerprint and
# the default browser header set. "chrome" tracks the newest it supports.
IMPERSONATE = "chrome"

# httpx adds these itself; libcurl must own them, or the decoded body and the
# fingerprint stop matching the wire. Dropped unconditionally.
_CLIENT_OWNED = frozenset(
    {"host", "connection", "proxy-connection", "content-length", "accept-encoding"}
)
# curl_cffi returns a decoded, fully-read body, so these describe a wire the
# caller never sees; keeping them would misdescribe the stored response.
_RESP_DROP = frozenset({"content-encoding", "content-length", "transfer-encoding"})


class ImpersonateTransport(httpx.BaseTransport):
    """httpx transport that performs the exchange via curl_cffi with a Chrome
    fingerprint. One curl_cffi session per thread (the session is not shared
    across threads); every session is closed on ``close``."""

    def __init__(self, *, proxy: str | None = None, verify: bool = True) -> None:
        self._proxy = proxy or None
        self._verify = verify
        self._local = threading.local()
        self._sessions: list[cffi.Session] = []
        self._lock = threading.Lock()

    def _session(self) -> cffi.Session:
        s = getattr(self._local, "session", None)
        if s is None:
            s = cffi.Session()
            self._local.session = s
            with self._lock:
                self._sessions.append(s)
        return s

    def _forward_headers(self, request: httpx.Request) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for name, value in request.headers.multi_items():
            low = name.lower()
            if low in _CLIENT_OWNED:
                continue
            if low == "user-agent" and value.startswith("python-httpx"):
                continue  # httpx default; let the impersonation set the real UA
            if low == "accept" and value == "*/*":
                continue  # httpx default; the browser sends a specific Accept
            out.append((name, value))
        return out

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        to = request.extensions.get("timeout") or {}
        timeout = (to.get("connect") or 30.0, to.get("read") or 30.0)
        body = request.read()
        # Chrome negotiates HTTP/2 only over TLS (ALPN). Over cleartext http://
        # it speaks HTTP/1.1 - it never sends an h2 prior-knowledge preface. The
        # impersonation defaults to HTTP/2, which an HTTP/1.1-only origin answers
        # with an empty reply, so a plain-http target (a lab, an http-only
        # endpoint) would get zero traffic. None lets the impersonation pick its
        # native version (h2 over TLS); http pins HTTP/1.1, matching the browser.
        http_version = CurlHttpVersion.V1_1 if request.url.scheme == "http" else None
        try:
            r = self._session().request(
                request.method,
                str(request.url),
                content=body or None,
                headers=self._forward_headers(request),
                impersonate=IMPERSONATE,
                http_version=http_version,
                proxy=self._proxy,
                verify=self._verify,
                allow_redirects=False,  # Egress decides what a redirect means
                default_headers=True,  # keep the browser's own header set/order
                timeout=timeout,
                stream=False,
            )
        except CffiConnectTimeout as e:
            raise httpx.ConnectTimeout(str(e), request=request) from e
        except CffiConnectionError as e:
            raise httpx.ConnectError(str(e), request=request) from e
        except CffiRequestException as e:
            raise httpx.TransportError(str(e), request=request) from e

        headers = [
            (k, v) for k, v in r.headers.multi_items() if k.lower() not in _RESP_DROP
        ]
        return httpx.Response(
            r.status_code, headers=headers, content=r.content, request=request
        )

    def close(self) -> None:
        with self._lock:
            sessions, self._sessions = self._sessions, []
        for s in sessions:
            try:
                s.close()
            except Exception:
                pass
