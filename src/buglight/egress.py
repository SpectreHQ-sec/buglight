"""Egress: the one door out.

Every request that touches a target goes through here, and here only: the
scope check (the consent), the noise governor (pacing), and the capture (what
happened lands in the store). There is no MITM in the default path - the
client knows the request and the response by definition, so the capture *is*
the record.

Discipline enforced here, not in a prompt:

- **scope first**: a URL the scope refuses is never sent, and the refusal is
  an exception, not a warning;
- **pacing**: one governor per project - per-host token bucket, jitter,
  in-flight caps, backoff on 429/503 honoring Retry-After. A 429 seen by one
  caller slows everyone, because there is one door;
- **capture**: request/response bodies are content-addressed blobs, headers
  land in traffic; secret-bearing header values are replaced by fingerprints -
  the store holds fingerprints, never values;
- **identity**: a request may name an account from the project config; the
  credentials are injected here and never reach the agent, a tool result or
  the store. Two identities are the point - cross-account tests (IDOR,
  privilege) switch mid-conversation and every request carries who sent it;
- **quiet**: a cached GET answers repeats without a second request, but
  never across identities - that would forge evidence.

The governor's clock is injectable so tests do not sleep.
"""

from __future__ import annotations

import base64
import hashlib
import random
import threading
import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from pathlib import Path

import httpx

from .config import Identity
from .graph import Store
from .impersonate import ImpersonateTransport
from .scope import Rule, decide

# Header values that must never be stored as-is: they are credentials.
SECRET_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
    "x-auth-token",
    "x-csrf-token",
}

# How long a GET answer may be reused without asking again.
GET_CACHE_TTL = 30.0

# Cap on how long one 429/503 may park us.
MAX_BACKOFF = 60.0

# What a credential-bearing request body becomes in the store. The exchange
# is still evidence ("a login happened"), the secret is not.
REDACTED_BODY = b"[redacted: credential fingerprint]"


class ScopeViolation(RuntimeError):
    """The target is out of scope. Nothing was sent."""


class IdentityUnknown(RuntimeError):
    """No such identity in the config. Nothing was sent."""


def fingerprint(secret: str) -> str:
    """The store's stand-in for a secret: stable across sightings, useless
    as a credential."""
    return hashlib.sha256(secret.encode()).hexdigest()


@dataclass
class Capture:
    traffic_id: int
    status: int
    headers: dict
    body: bytes
    elapsed_ms: int
    cached: bool = False
    set_cookies: list[str] = field(default_factory=list)


class IdentityVault:
    """Named credentials from the project config - the only place values live.

    The agent names an identity ("acme-user-a") and nothing more. The values
    never leave this object: not into a prompt, not into a tool result, not
    into the store. Form identities get a real login flow here - credentials
    go in, a session comes out - and the login request itself is captured
    with a redacted body."""

    def __init__(self, identities: dict[str, Identity] | None = None):
        self._ids = dict(identities or {})
        self._sessions: dict[str, dict[str, str]] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._lock = threading.Lock()

    def resolve(self, name: str) -> Identity:
        try:
            return self._ids[name]
        except KeyError:
            known = ", ".join(sorted(self._ids)) or "none configured"
            raise IdentityUnknown(
                f"no identity {name!r} in config (known: {known})"
            ) from None

    def _lock_for(self, name: str) -> threading.Lock:
        with self._lock:
            return self._locks.setdefault(name, threading.Lock())

    def session(self, name: str) -> dict[str, str] | None:
        with self._lock:
            return dict(self._sessions[name]) if name in self._sessions else None

    def drop(self, name: str) -> None:
        """Forget a session (it expired - 401/403 said so)."""
        with self._lock:
            self._sessions.pop(name, None)

    def static_headers(self, ident: Identity) -> dict[str, str]:
        """The inject-and-forget kinds. Form is not here: its session comes
        from the login flow."""
        if ident.kind == "bearer":
            return {"authorization": f"Bearer {ident.password}"}
        if ident.kind == "basic":
            raw = base64.b64encode(f"{ident.login}:{ident.password}".encode()).decode()
            return {"authorization": f"Basic {raw}"}
        if ident.kind == "cookie":
            pair = f"{ident.login}={ident.password}" if ident.login else ident.password
            return {"cookie": pair}
        if ident.kind == "api":
            return {str(ident.data.get("header", "x-api-key")): ident.password}
        return {}

    def log_in(self, egress: Egress, name: str) -> dict[str, str]:
        """The form flow: POST the credentials, keep the session cookie.
        One login per identity at a time - two workers on the same account
        share one session."""
        ident = self.resolve(name)
        if ident.kind != "form":
            return self.static_headers(ident)
        url = str(ident.data.get("url", ""))
        if not url:
            raise IdentityUnknown(
                f"identity {name!r}: kind 'form' needs data.url - where to "
                f"log in is configuration, not something to discover"
            )
        with self._lock_for(name):
            have = self.session(name)
            if have is not None:
                return have
            user_field = str(ident.data.get("user_field", "username"))
            pass_field = str(ident.data.get("pass_field", "password"))
            if str(ident.data.get("format", "")) == "json":
                import json

                body = json.dumps({user_field: ident.login, pass_field: ident.password})
                headers = {"content-type": "application/json"}
            else:
                from urllib.parse import urlencode

                body = urlencode({user_field: ident.login, pass_field: ident.password})
                headers = {"content-type": "application/x-www-form-urlencoded"}
            cap = egress.send(
                "POST",
                url,
                headers=headers,
                body=body,
                actor=f"login:{name}",
                use_cache=False,
                redact_body=True,
                on_behalf_of=name,
            )
            cookies = "; ".join(
                p.split(";", 1)[0].strip() for p in cap.set_cookies if p
            )
            session = {"cookie": cookies} if cookies else {}
            with self._lock:
                self._sessions[name] = session
            return session


@dataclass
class _Bucket:
    tokens: float
    last: float


class Governor:
    """Per-host pacing."""

    PROFILES = {
        # (rate per second, burst). "stealth" holds the strictest published
        # program limits (2 req/s per endpoint, 60 req/min per source IP):
        # 1/s sustained is 60/min on any one host, burst under the 2/s cap.
        "stealth": (1.0, 2),
        "quiet": (2.0, 4),
        "balanced": (5.0, 10),
        "aggressive": (20.0, 40),
    }

    def __init__(
        self, profile: str = "balanced", sleep=None, now=None, jitter: bool = True
    ):
        try:
            self.rate, self.burst = self.PROFILES[profile]
        except KeyError:
            raise ValueError(
                f"unknown noise profile {profile!r}; one of {', '.join(self.PROFILES)}"
            ) from None
        self._sleep = sleep or time.sleep
        self._now = now or time.monotonic
        self._jitter = jitter
        self._buckets: dict[str, _Bucket] = {}
        self._backoff_until: dict[str, float] = {}
        self._inflight: dict[str, int] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> None:
        """Block until this host may take another request."""
        while True:
            with self._lock:
                now = self._now()
                bucket = self._buckets.setdefault(
                    host, _Bucket(tokens=self.burst, last=now)
                )
                # refill
                elapsed = now - bucket.last
                bucket.tokens = min(self.burst, bucket.tokens + elapsed * self.rate)
                bucket.last = now
                # backoff from a 429/503 seen by anyone
                parked = self._backoff_until.get(host, 0.0) - now
                if parked > 0:
                    need_wait = parked
                elif bucket.tokens >= 1:
                    bucket.tokens -= 1
                    self._inflight[host] = self._inflight.get(host, 0) + 1
                    return
                else:
                    need_wait = (1 - bucket.tokens) / self.rate
            if self._jitter:
                need_wait += need_wait * random.uniform(0, 0.2)
            self._sleep(need_wait)

    def done(self, host: str) -> None:
        with self._lock:
            self._inflight[host] = max(0, self._inflight.get(host, 0) - 1)

    def backoff(self, host: str, seconds: float | None) -> None:
        """A 429/503 slows everyone: park the host for the given (or default)
        interval."""
        seconds = MAX_BACKOFF if seconds is None else min(seconds, MAX_BACKOFF)
        with self._lock:
            self._backoff_until[host] = max(
                self._backoff_until.get(host, 0.0), self._now() + seconds
            )


class Egress:
    """Scope + pacing + capture, for one project."""

    def __init__(
        self,
        store: Store,
        rules: list[Rule],
        *,
        profile: str = "balanced",
        transport: httpx.BaseTransport | None = None,
        blob_dir: Path | None = None,
        governor: Governor | None = None,
        verify: bool = True,
        sleep=None,
        identities: dict[str, Identity] | None = None,
        extra_headers: dict[str, str] | None = None,
        proxy: str | None = None,
    ):
        self.store = store
        self.rules = rules
        self.governor = governor or Governor(profile, sleep=sleep)
        self.blob_dir = Path(blob_dir) if blob_dir else None
        self._sleep = sleep or time.sleep
        # Every real request wears a Chrome TLS/HTTP2 fingerprint via
        # ImpersonateTransport (see impersonate.py) - the only transport a real
        # run uses. A test injects its own, which wins and keeps the suite off
        # the network. The proxy is a transport hop, not a scope change (the
        # gate still runs on the URL first) and is handled inside the transport.
        self._client = httpx.Client(
            transport=transport or ImpersonateTransport(proxy=proxy, verify=verify),
            follow_redirects=False,
        )
        self.vault = IdentityVault(identities)
        # operator's voice on the wire: researcher identification some
        # programs expect. Applied last, at the wire - a request cannot
        # shed it, whatever headers the model or a session bring
        self.extra_headers = dict(extra_headers or {})
        self._cache: dict[tuple[str, str, str | None], tuple[float, Capture]] = {}
        self._inflight: dict[tuple[str, str, str | None], threading.Event] = {}
        self._cache_lock = threading.Lock()

    def close(self) -> None:
        self._client.close()

    # ------------------------------------------------------------------ send

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict | None = None,
        body: bytes | str | None = None,
        actor: str = "client",
        intent_id: int | None = None,
        use_cache: bool = True,
        identity: str | None = None,
        redact_body: bool = False,
        on_behalf_of: str | None = None,
    ) -> Capture:
        """``on_behalf_of`` attributes the row to an identity without using
        its credentials - the login flow's own request."""
        method = method.upper()
        req_headers = dict(headers or {})
        if isinstance(body, (dict, list)):
            # a JSON API is the common case; the model names the body as an
            # object and we serialize it, defaulting the content-type so the
            # server parses it. Passing a dict straight to httpx is a crash.
            import json

            body = json.dumps(body)
            if not any(k.lower() == "content-type" for k in req_headers):
                req_headers["content-type"] = "application/json"
        if isinstance(body, str):
            body = body.encode("utf-8")  # tool calls arrive as JSON strings
        decision = decide(url, self.rules)
        if not decision.in_scope:
            raise ScopeViolation(f"{url}: {decision.reason}")

        # resolve before the wire: an unknown name is a refusal, not a probe
        ident = self.vault.resolve(identity) if identity else None

        key = (method, url, identity)
        if method == "GET" and use_cache:
            hit = self._cache_hit(key)
            if hit is not None:
                return hit
            leader = self._claim(key)
            if not leader:  # another caller is already fetching this exact GET
                return self._cache_wait(key)

        fresh_login = False
        if ident is not None:
            if ident.kind == "form":
                session = self.vault.session(identity)
                if session is None:
                    session = self.vault.log_in(self, identity)
                    fresh_login = True
            else:
                session = self.vault.static_headers(ident)
            req_headers.update(session)  # identity wins on auth headers

        identity_id = (
            self._identity_row(ident)
            if ident is not None
            else (
                self._identity_row(self.vault.resolve(on_behalf_of))
                if on_behalf_of
                else None
            )
        )

        host = httpx.URL(url).host or ""
        self.governor.wait(host)
        try:
            capture = self._exchange(
                method,
                url,
                req_headers,
                body,
                actor,
                intent_id,
                identity_id,
                redact_body,
            )
            if (
                ident is not None
                and ident.kind == "form"
                and not fresh_login
                and capture.status in (401, 403)
            ):
                # the session expired: one re-login, one retry - and the 401
                # stays in traffic, the expiry is evidence too
                self.vault.drop(identity)
                req_headers.update(self.vault.log_in(self, identity))
                capture = self._exchange(
                    method,
                    url,
                    req_headers,
                    body,
                    actor,
                    intent_id,
                    identity_id,
                    redact_body,
                )
        except Exception:
            if method == "GET" and use_cache:
                self._cache_abort(key)
            raise
        finally:
            self.governor.done(host)

        if method == "GET" and use_cache:
            self._cache_put(key, capture)
        return capture

    def _identity_row(self, ident: Identity) -> int:
        """Which account sent this - fingerprint rows only, values never."""
        fp = fingerprint(f"{ident.login}\x00{ident.password}")
        row = self.store.db.execute(
            "SELECT id FROM identity WHERE fingerprint=?", (fp,)
        ).fetchone()
        if row is None:
            cur = self.store.db.execute(
                "INSERT INTO identity (fingerprint, kind, label) VALUES (?,?,?)",
                (fp, ident.kind, ident.nick),
            )
            self.store.db.commit()
            return int(cur.lastrowid)
        self.store.db.execute(
            "UPDATE identity SET last_seen=datetime('now','localtime') WHERE id=?",
            (row["id"],),
        )
        self.store.db.commit()
        return int(row["id"])

    def _exchange(
        self,
        method: str,
        url: str,
        headers: dict | None,
        body: bytes | None,
        actor: str,
        intent_id: int | None,
        identity_id: int | None,
        redact_body: bool,
    ) -> Capture:
        for attempt in (0, 1):
            req_headers = dict(headers or {})
            req_headers.update(self.extra_headers)  # config wins at the wire
            wire_headers = _coerce_headers(req_headers)
            started = time.monotonic()
            resp = self._client.request(method, url, headers=wire_headers, content=body)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            if resp.status_code in (429, 503) and attempt == 0:
                retry_after = _retry_after(resp.headers)
                host = httpx.URL(url).host or ""
                self.governor.backoff(host, retry_after)  # parks everyone
                self._sleep(min(retry_after or 1.0, MAX_BACKOFF))  # and us
                continue
            traffic_id = self._capture(
                method,
                url,
                req_headers,
                body,
                resp,
                actor,
                intent_id,
                elapsed_ms,
                identity_id,
                redact_body,
            )
            return Capture(
                traffic_id=traffic_id,
                status=resp.status_code,
                headers=dict(resp.headers),
                body=resp.content,
                elapsed_ms=elapsed_ms,
                set_cookies=resp.headers.get_list("set-cookie"),
            )
        raise AssertionError("unreachable")

    # --------------------------------------------------------------- capture

    def _capture(
        self,
        method: str,
        url: str,
        req_headers: dict,
        req_body: bytes | None,
        resp: httpx.Response,
        actor: str,
        intent_id: int | None,
        elapsed_ms: int,
        identity_id: int | None,
        redact_body: bool,
    ) -> int:
        import json

        u = httpx.URL(url)
        if redact_body:
            # the exchange is evidence ("a login happened"); the credential
            # body is not - it never reaches the blob store
            req_sha = self._blob(REDACTED_BODY)
        else:
            req_sha = self._blob(req_body) if req_body else None
        resp_sha = self._blob(resp.content) if resp.content else None
        cur = self.store.db.execute(
            "INSERT INTO traffic (intent_id, actor, method, url, host, status,"
            " req_headers, req_body_sha, resp_headers, resp_body_sha,"
            " resp_len, mime, duration_ms, identity_id, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now','localtime'))",
            (
                intent_id,
                actor,
                method,
                url,
                u.host or "",
                resp.status_code,
                json.dumps(clean_headers(req_headers)),
                req_sha,
                json.dumps(clean_headers(dict(resp.headers))),
                resp_sha,
                len(resp.content) or None,
                resp.headers.get("content-type"),
                elapsed_ms,
                identity_id,
            ),
        )
        self.store.db.commit()
        return int(cur.lastrowid)

    def _blob(self, data: bytes) -> str:
        sha = hashlib.sha256(data).hexdigest()
        row = self.store.db.execute(
            "SELECT sha FROM blob WHERE sha=?", (sha,)
        ).fetchone()
        if row is None:
            rel = f"{sha[:2]}/{sha}"
            if self.blob_dir is not None:
                path = self.blob_dir / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            self.store.db.execute(
                "INSERT INTO blob (sha, size, path) VALUES (?,?,?)",
                (sha, len(data), rel),
            )
            self.store.db.commit()
        return sha

    # ------------------------------------------------------------ quiet mode

    def _cache_hit(self, key) -> Capture | None:
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit and hit[0] > time.monotonic():
                # the copy is marked: an answer from the cache says so
                return Capture(**{**hit[1].__dict__, "cached": True})
        return None

    def _claim(self, key) -> bool:
        with self._cache_lock:
            if key in self._inflight:
                return False
            self._inflight[key] = threading.Event()
            return True

    def _cache_wait(self, key) -> Capture:
        with self._cache_lock:
            ev = self._inflight.get(key)
        if ev is not None:
            ev.wait(timeout=MAX_BACKOFF)
        hit = self._cache_hit(key)
        if hit is not None:
            out = Capture(**{**hit.__dict__, "cached": True})
            return out
        # the leader failed or vanished; try for real (send() claims again)
        return self.send(key[0], key[1], identity=key[2])

    def _cache_abort(self, key) -> None:
        with self._cache_lock:
            ev = self._inflight.pop(key, None)
        if ev is not None:
            ev.set()

    def _cache_put(self, key, capture: Capture) -> None:
        with self._cache_lock:
            self._cache[key] = (time.monotonic() + GET_CACHE_TTL, capture)
            ev = self._inflight.pop(key, None)
        if ev is not None:
            ev.set()


def _coerce_headers(headers: dict) -> dict[str, str | bytes]:
    """Model-supplied headers can carry non-string values: a JSON array
    (`"accept": ["a", "b"]`), a number, a bool, a null. httpx rejects anything
    that is not str/bytes ("Header value must be str or bytes, not list") and
    the request dies before the wire. Coerce at the wire: a list becomes one
    comma-joined field value (HTTP field combining), None is dropped, other
    scalars are stringified; str and bytes pass through."""
    out: dict[str, str | bytes] = {}
    for k, v in headers.items():
        if v is None:
            continue
        if isinstance(v, (str, bytes)):
            out[str(k)] = v
        elif isinstance(v, (list, tuple)):
            out[str(k)] = ", ".join(str(x) for x in v)
        else:
            out[str(k)] = str(v)
    return out


def clean_headers(headers: dict) -> dict:
    """Fingerprints, never values: secret-bearing headers are hashed."""
    out = {}
    for k, v in headers.items():
        if k.lower() in SECRET_HEADERS:
            out[k] = f"[fingerprint:{fingerprint(str(v))[:12]}]"
        else:
            out[k] = v
    return out


# The headers worth reading in a tool result; the rest stays in traffic.
DIGEST_HEADERS = (
    "content-type",
    "content-length",
    "location",
    "set-cookie",
    "www-authenticate",
    "allow",
    "retry-after",
    "server",
)

# The traffic_get window: how much of a stored body one reread returns.
BODY_LIMIT = 8000


def exchange_digest(cap: Capture, *, redact: bool) -> dict:
    """One captured exchange as a tool result - shared by the engine's
    http_request and the MCP face's send, so both report identically:
    status, the interesting headers, the body whole.

    No dumb size cut at birth: a chopped body is garbage in, garbage out -
    the optional local filter is the only cut here, and it needs the whole
    body to keep what matters. ``redact`` strips session material when the
    exchange ran as a named identity: session management is the workbench's
    job and the model never holds the cookie."""
    headers = {k: v for k, v in cap.headers.items() if k.lower() in DIGEST_HEADERS}
    if redact:
        headers = clean_headers(headers)
    return {
        "traffic_id": cap.traffic_id,
        "status": cap.status,
        "headers": headers,
        "body": cap.body.decode("utf-8", "replace"),
        "elapsed_ms": cap.elapsed_ms,
    }


def _retry_after(headers) -> float | None:
    raw = headers.get("retry-after")
    if not raw:
        return None
    try:
        return max(0.0, float(raw))
    except ValueError:
        try:
            dt = parsedate_to_datetime(raw)
            return max(0.0, dt.timestamp() - time.time())
        except (TypeError, ValueError):
            return None
