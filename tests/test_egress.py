"""Egress: scope is enforced before the wire, pacing is real, capture is
complete, secrets are fingerprints. The clock is fake so nothing sleeps."""

import hashlib
import threading
import time

import httpx
import pytest

from buglight.egress import Egress, Governor, ScopeViolation, clean_headers
from buglight.graph import Store
from buglight.scope import Rule


class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


def mk_egress(store, handler, tmp_path, clock=None, rules=None, extra=None):
    clock = clock or Clock()
    gov = Governor("balanced", sleep=clock.sleep, now=clock.now, jitter=False)
    e = Egress(
        store,
        rules or [Rule("domain", "acme.test")],
        transport=httpx.MockTransport(handler),
        blob_dir=tmp_path / "blobs",
        governor=gov,
        sleep=clock.sleep,
        extra_headers=extra,
    )
    return e, clock


def test_scope_refused_never_hits_the_wire(store, tmp_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200)

    e, _ = mk_egress(store, handler, tmp_path)
    with pytest.raises(ScopeViolation, match="out of scope"):
        e.send("GET", "https://evil.test/")
    assert calls == []
    assert e.store.db.execute("SELECT COUNT(*) FROM traffic").fetchone()[0] == 0


def test_capture_lands_in_traffic_and_blobs(store, tmp_path):
    body = b'{"orderId":1024}'

    def handler(request):
        return httpx.Response(
            200, headers={"content-type": "application/json"}, content=body
        )

    e, _ = mk_egress(store, handler, tmp_path)
    c = e.send("GET", "https://acme.test/api/Orders/1024")
    assert c.status == 200 and c.body == body
    row = e.store.db.execute("SELECT * FROM traffic").fetchone()
    assert row["host"] == "acme.test" and row["status"] == 200
    sha = hashlib.sha256(body).hexdigest()
    assert row["resp_body_sha"] == sha
    assert (tmp_path / "blobs" / sha[:2] / sha).read_bytes() == body
    assert e.store.db.execute("SELECT COUNT(*) FROM blob").fetchone()[0] == 1


def test_str_body_is_encoded_not_hashed_raw(store, tmp_path):
    # tool calls arrive as JSON: a body typed as text must reach the wire
    # as bytes and the blob store with it
    seen = {}

    def handler(request):
        seen["content"] = request.content
        return httpx.Response(200, content=b"ok")

    e, _ = mk_egress(store, handler, tmp_path)
    e.send("POST", "https://acme.test/api/login", body='{"user":"a"}')
    assert seen["content"] == b'{"user":"a"}'
    row = e.store.db.execute("SELECT req_body_sha FROM traffic").fetchone()
    sha = hashlib.sha256(b'{"user":"a"}').hexdigest()
    assert row["req_body_sha"] == sha


def test_secret_headers_are_fingerprints_not_values(store, tmp_path):
    seen = {}

    def handler(request):
        seen.update(request.headers)
        return httpx.Response(200, content=b"ok")

    e, _ = mk_egress(store, handler, tmp_path)
    e.send(
        "GET",
        "https://acme.test/x",
        headers={"Authorization": "Bearer super-secret", "X-Debug": "visible"},
    )
    row = e.store.db.execute("SELECT req_headers FROM traffic").fetchone()
    assert "super-secret" not in row["req_headers"]
    assert "fingerprint:" in row["req_headers"]
    assert "visible" in row["req_headers"]
    # the wire still got the real header
    assert seen["authorization"] == "Bearer super-secret"


def test_get_is_cached_and_reused(store, tmp_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, content=b"one")

    e, _ = mk_egress(store, handler, tmp_path)
    first = e.send("GET", "https://acme.test/api")
    second = e.send("GET", "https://acme.test/api")
    assert len(calls) == 1
    assert first.traffic_id == second.traffic_id  # no duplicate capture
    # a POST is never cached
    e.send("POST", "https://acme.test/api", body=b"{}")
    e.send("POST", "https://acme.test/api", body=b"{}")
    assert len(calls) == 3


def test_concurrent_identical_get_shares_one_request(store, tmp_path):
    def handler(request):
        time.sleep(0.05)
        return httpx.Response(200, content=b"shared")

    e, _ = mk_egress(store, handler, tmp_path)
    results = []
    t1 = threading.Thread(
        target=lambda: results.append(e.send("GET", "https://acme.test/api"))
    )
    t2 = threading.Thread(
        target=lambda: results.append(e.send("GET", "https://acme.test/api"))
    )
    t1.start()
    time.sleep(0.01)
    t2.start()
    t1.join()
    t2.join()
    assert len(results) == 2 and results[0].body == results[1].body == b"shared"
    assert e.store.db.execute("SELECT COUNT(*) FROM traffic").fetchone()[0] == 1


def test_429_parks_everyone_and_retries_after(store, tmp_path):
    state = {"n": 0}

    def handler(request):
        state["n"] += 1
        if state["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "3"})
        return httpx.Response(200, content=b"fine")

    e, clock = mk_egress(store, handler, tmp_path)
    c = e.send("GET", "https://acme.test/api")
    assert c.status == 200
    assert 3.0 in clock.sleeps  # we honored Retry-After before retrying
    # and the host is parked for everyone else meanwhile
    assert e.governor._backoff_until.get("acme.test", 0) > 0


def test_extra_headers_ride_on_every_hit_and_win(store, tmp_path):
    """Configured identification is the operator's voice: present on every
    wire hit - including a retry - and not sheddable by what the model
    (or a login session) puts in the request."""
    seen = []
    state = {"n": 0}

    def handler(request):
        seen.append(dict(request.headers))
        state["n"] += 1
        if state["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "1"})
        return httpx.Response(200, content=b"fine")

    e, _ = mk_egress(
        store,
        handler,
        tmp_path,
        extra={"User-Agent": "hackerone/spectrehq", "X-Engagement": "crypto-com"},
    )
    e.send(
        "GET",
        "https://acme.test/api",
        headers={"User-Agent": "model-chosen-ua", "X-Model": "1"},
    )
    assert len(seen) == 2  # original + retry after 429
    for hit in seen:
        assert hit["user-agent"] == "hackerone/spectrehq"  # config wins
        assert hit["x-engagement"] == "crypto-com"
        assert hit["x-model"] == "1"  # model's own headers still ride


def test_proxy_is_a_transport_hop_not_a_scope_bypass(store, tmp_path):
    """A proxy routes the packet; it does not widen what may be sent. The scope
    gate still refuses an out-of-scope URL before anything reaches the proxy,
    and an injected transport (the test seam) wins over the proxy so the suite's
    wiring is unaffected."""
    # a real proxy url, no transport: constructs fine (no connection until used),
    # and scope still refuses out-of-scope before the wire
    e = Egress(
        store,
        [Rule("domain", "acme.test")],
        blob_dir=tmp_path / "blobs",
        proxy="http://127.0.0.1:9",
    )
    try:
        with pytest.raises(ScopeViolation):
            e.send("GET", "https://evil.test/")
    finally:
        e.close()

    # transport injected AND a proxy set: the constructor drops the proxy
    # (they cannot both drive one client) and the request lands on the transport
    hits: list[str] = []

    def handler(req):
        hits.append(str(req.url))
        return httpx.Response(200, content=b"ok")

    e2 = Egress(
        store,
        [Rule("domain", "acme.test")],
        transport=httpx.MockTransport(handler),
        blob_dir=tmp_path / "blobs",
        proxy="http://127.0.0.1:9",
    )
    try:
        e2.send("GET", "https://acme.test/x")
        assert hits == ["https://acme.test/x"]
    finally:
        e2.close()


def test_governor_paces_per_host():
    clock = Clock()
    gov = Governor("balanced", sleep=clock.sleep, now=clock.now, jitter=False)
    for _ in range(10):  # burst: free
        gov.wait("a.test")
    assert clock.sleeps == []
    gov.wait("a.test")  # bucket empty: must wait
    assert len(clock.sleeps) == 1 and clock.sleeps[0] > 0
    # another host has its own bucket
    gov.wait("b.test")
    assert len(clock.sleeps) == 1


def test_governor_backoff_parks_the_host():
    clock = Clock()
    gov = Governor("balanced", sleep=clock.sleep, now=clock.now, jitter=False)
    gov.backoff("a.test", 10)
    gov.wait("a.test")
    assert clock.sleeps and clock.sleeps[0] == pytest.approx(10)


def test_stealth_profile_holds_the_strictest_published_limits():
    """A rate-limited program's tour runs on this profile: 1/s sustained
    never exceeds 60 req/min on a host, and the 2-token burst stays under
    a published 2 req/s per-endpoint cap."""
    clock = Clock()
    gov = Governor("stealth", sleep=clock.sleep, now=clock.now, jitter=False)
    assert (gov.rate, gov.burst) == (1.0, 2)
    gov.wait("a.test")
    gov.wait("a.test")  # burst: free
    assert clock.sleeps == []
    gov.wait("a.test")  # empty bucket: paced at 1/s
    assert clock.sleeps == [pytest.approx(1.0)]


def test_unknown_profile_is_refused():
    with pytest.raises(ValueError, match="noise profile"):
        Governor("ludicrous")


def testclean_headers_unit():
    out = clean_headers({"Cookie": "sid=1", "Accept": "application/json"})
    assert out["Cookie"].startswith("[fingerprint:")
    assert out["Accept"] == "application/json"


def test_dict_body_is_serialized_as_json(store, tmp_path):
    """A JSON API is the common case: the model names the body as an object
    and the egress serializes it, defaulting the content-type so the server
    parses it. A dict handed straight to httpx used to crash."""
    seen = {}

    def handler(request):
        seen["body"] = request.content
        seen["ctype"] = request.headers.get("content-type")
        return httpx.Response(200)

    e, _ = mk_egress(store, handler, tmp_path)
    e.send("POST", "https://acme.test/login", body={"user": "a", "pass": "b"})
    assert seen["body"] == b'{"user": "a", "pass": "b"}'
    assert seen["ctype"] == "application/json"


def test_dict_body_keeps_callers_content_type(store, tmp_path):
    """An explicit content-type wins - the default only fills a gap."""
    seen = {}

    def handler(request):
        seen["ctype"] = request.headers.get("content-type")
        return httpx.Response(200)

    e, _ = mk_egress(store, handler, tmp_path)
    e.send(
        "POST",
        "https://acme.test/x",
        headers={"Content-Type": "application/vnd.api+json"},
        body={"a": 1},
    )
    assert seen["ctype"] == "application/vnd.api+json"


def test_coerce_headers_drops_none_and_stringifies():
    """Non-string header values must be normalized before the wire."""
    from buglight.egress import _coerce_headers

    out = _coerce_headers(
        {"a": None, "b": 7, "c": True, "d": "x", "e": b"y", "f": ["p", "q"]}
    )
    assert "a" not in out  # None is dropped
    assert out == {"b": "7", "c": "True", "d": "x", "e": b"y", "f": "p, q"}


def test_list_header_value_reaches_the_wire_joined(store, tmp_path):
    """A model can emit a header as a JSON array; httpx rejects a list value.
    It must be comma-joined, not crash the request before the wire."""
    seen = {}

    def handler(request):
        seen["accept"] = request.headers.get("accept")
        return httpx.Response(200)

    e, _ = mk_egress(store, handler, tmp_path)
    c = e.send(
        "GET",
        "https://acme.test/x",
        headers={"accept": ["application/json", "text/html"]},
    )
    assert c.status == 200
    assert seen["accept"] == "application/json, text/html"
