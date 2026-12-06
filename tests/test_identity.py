"""Identity: the agent names the account, never holds the credential.

Two contracts are pinned here. First, the one the feature exists for: two
identities are distinguishable per request - cross-account tests (IDOR,
privilege) switch mid-conversation and every row of traffic carries who sent
it. Second, the one the store lives by: a configured secret appears nowhere -
not in a traffic row, not in a blob, not in a tool result."""

import base64
import hashlib
import json
from types import SimpleNamespace
from urllib.parse import urlencode

import httpx
import pytest

from buglight.config import Identity
from buglight.egress import (
    REDACTED_BODY,
    Egress,
    Governor,
    IdentityUnknown,
    clean_headers,
)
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


def mk_egress(store, handler, tmp_path, identities=None):
    clock = Clock()
    gov = Governor("balanced", sleep=clock.sleep, now=clock.now, jitter=False)
    return Egress(
        store,
        [Rule("domain", "acme.test")],
        transport=httpx.MockTransport(handler),
        blob_dir=tmp_path / "blobs",
        governor=gov,
        sleep=clock.sleep,
        identities=identities,
    )


def secret_somewhere(store, blob_dir, needle: str) -> bool:
    """Every traffic row and every blob byte - does the secret leak anywhere?"""
    for row in store.db.execute("SELECT * FROM traffic"):
        if needle in json.dumps(dict(row)):
            return True
    for p in blob_dir.rglob("*"):
        if p.is_file() and needle.encode() in p.read_bytes():
            return True
    return False


# --------------------------------------------------------------- static kinds


@pytest.mark.parametrize(
    "kind, login, password, data, want_header, want_value",
    [
        (
            "bearer",
            "",
            "tok-bearer-9911",
            {},
            "authorization",
            "Bearer tok-bearer-9911",
        ),
        (
            "basic",
            "alice",
            "pw-basic-9911",
            {},
            "authorization",
            "Basic " + base64.b64encode(b"alice:pw-basic-9911").decode(),
        ),
        ("cookie", "session", "cookie-9911", {}, "cookie", "session=cookie-9911"),
        ("api", "", "apikey-9911", {"header": "x-api-key"}, "x-api-key", "apikey-9911"),
    ],
)
def test_static_kinds_inject_the_header_but_never_store_the_value(
    store, tmp_path, kind, login, password, data, want_header, want_value
):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200)

    ident = Identity(
        nick="acme-a", kind=kind, login=login, password=password, data=data
    )
    e = mk_egress(store, handler, tmp_path, identities={"acme-a": ident})
    e.send("GET", "https://acme.test/x", identity="acme-a")

    assert calls[0].headers.get(want_header) == want_value
    assert not secret_somewhere(store, tmp_path / "blobs", password)


# ------------------------------------------------------------- two identities


def test_two_identities_are_distinct_evidence(store, tmp_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200)

    idents = {
        "acme-user-a": Identity(
            nick="acme-user-a", kind="bearer", password="token-a-8811"
        ),
        "acme-user-b": Identity(
            nick="acme-user-b", kind="bearer", password="token-b-8811"
        ),
    }
    e = mk_egress(store, handler, tmp_path, identities=idents)
    url = "https://acme.test/api/orders/123"
    cap_a = e.send("GET", url, identity="acme-user-a")
    cap_b = e.send("GET", url, identity="acme-user-b")
    cap_a2 = e.send("GET", url, identity="acme-user-a")

    # the cache never crosses identities - that would forge evidence -
    # but it still answers a true repeat
    assert len(calls) == 2
    assert cap_a2.traffic_id == cap_a.traffic_id and cap_a2.cached

    rows = {r["id"]: dict(r) for r in store.db.execute("SELECT * FROM traffic")}
    assert (
        rows[cap_a.traffic_id]["identity_id"] != rows[cap_b.traffic_id]["identity_id"]
    )
    labels = {r["label"] for r in store.db.execute("SELECT * FROM identity")}
    assert labels == {"acme-user-a", "acme-user-b"}
    assert not secret_somewhere(store, tmp_path / "blobs", "token-a-8811")
    assert not secret_somewhere(store, tmp_path / "blobs", "token-b-8811")


def test_identity_row_is_a_fingerprint_not_the_credential(store, tmp_path):
    ident = Identity(nick="acme-a", kind="bearer", login="", password="tok-fp-7711")
    e = mk_egress(
        store, lambda r: httpx.Response(200), tmp_path, identities={"acme-a": ident}
    )
    e.send("GET", "https://acme.test/x", identity="acme-a")
    row = store.db.execute("SELECT * FROM identity").fetchone()
    want = hashlib.sha256(b"\x00tok-fp-7711").hexdigest()
    assert row["fingerprint"] == want
    assert row["kind"] == "bearer" and row["label"] == "acme-a"
    assert "tok-fp-7711" not in json.dumps(dict(row))


# ----------------------------------------------------------------- form flow


def test_form_login_session_is_reused_and_the_credential_body_is_redacted(
    store, tmp_path
):
    password = "hunter2-form-6611"
    calls = []

    def handler(request):
        calls.append(request)
        if request.url.path == "/login":
            assert (
                request.content
                == urlencode(
                    {"email": "tester@buglight.test", "password": password}
                ).encode()
            )
            return httpx.Response(
                200, headers=[("set-cookie", "session=s3cr3t; Path=/")]
            )
        if request.headers.get("cookie") == "session=s3cr3t":
            return httpx.Response(200, json={"orders": []})
        return httpx.Response(401)

    ident = Identity(
        nick="acme-form",
        kind="form",
        login="tester@buglight.test",
        password=password,
        data={"url": "https://acme.test/login", "user_field": "email"},
    )
    e = mk_egress(store, handler, tmp_path, identities={"acme-form": ident})
    cap = e.send("GET", "https://acme.test/api/orders", identity="acme-form")
    assert cap.status == 200
    cap2 = e.send("GET", "https://acme.test/api/other", identity="acme-form")
    assert cap2.status == 200

    # one login, then the session is reused
    assert [c.url.path for c in calls] == ["/login", "/api/orders", "/api/other"]

    # the login exchange is evidence ("a login happened") - its body is the
    # redaction marker, and the credential appears in no row and no blob
    login_row = store.db.execute(
        "SELECT * FROM traffic WHERE actor LIKE 'login:%'"
    ).fetchone()
    blob = store.db.execute(
        "SELECT path FROM blob WHERE sha=?", (login_row["req_body_sha"],)
    ).fetchone()
    assert (tmp_path / "blobs" / blob["path"]).read_bytes() == REDACTED_BODY
    assert not secret_somewhere(store, tmp_path / "blobs", password)
    assert not secret_somewhere(store, tmp_path / "blobs", "s3cr3t")
    assert login_row["identity_id"] is not None


def test_expired_session_reauthenticates_once_and_the_401_stays_as_evidence(
    store, tmp_path
):
    state = {"logins": 0, "good": ""}

    def handler(request):
        if request.url.path == "/login":
            state["logins"] += 1
            state["good"] = f"session=s{state['logins']}"
            return httpx.Response(
                200, headers=[("set-cookie", f"{state['good']}; Path=/")]
            )
        # the server invalidates a session after one use
        if request.headers.get("cookie") == state["good"]:
            state["good"] = ""
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(401)

    ident = Identity(
        nick="acme-form",
        kind="form",
        login="u",
        password="p-5511",
        data={"url": "https://acme.test/login"},
    )
    e = mk_egress(store, handler, tmp_path, identities={"acme-form": ident})
    first = e.send("GET", "https://acme.test/api/a", identity="acme-form")
    assert first.status == 200  # login s1

    second = e.send("GET", "https://acme.test/api/b", identity="acme-form")
    assert second.status == 200  # 401 -> re-login s2 -> retry
    assert state["logins"] == 2

    statuses = [
        r["status"]
        for r in store.db.execute(
            "SELECT status FROM traffic WHERE url LIKE '%/api/b' ORDER BY id"
        )
    ]
    assert statuses == [401, 200]  # the expiry is evidence too


# ------------------------------------------------------------------- refusals


def test_unknown_identity_is_refused_before_the_wire(store, tmp_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200)

    e = mk_egress(
        store,
        handler,
        tmp_path,
        identities={"acme-a": Identity(nick="acme-a", kind="bearer", password="tok")},
    )
    with pytest.raises(IdentityUnknown, match="no identity"):
        e.send("GET", "https://acme.test/x", identity="acme-nope")
    assert calls == []


def test_form_identity_without_url_says_why(store, tmp_path):
    ident = Identity(nick="acme-form", kind="form", login="u", password="p")
    e = mk_egress(
        store, lambda r: httpx.Response(200), tmp_path, identities={"acme-form": ident}
    )
    with pytest.raises(IdentityUnknown, match="data.url"):
        e.send("GET", "https://acme.test/x", identity="acme-form")


# ------------------------------------------------------------- tool boundary


def test_tool_result_never_holds_the_session_cookie(tmp_path):
    """What the model sees: named account in, no credential out - a fresh
    set-cookie is a session, and sessions are the workbench's business."""
    from buglight.engine import Engine, EngineConfig
    from buglight.project import init_project
    from buglight.tools import WriteContext

    project = init_project("demo", tmp_path / "ws")
    ident = Identity(nick="acme-a", kind="bearer", password="tok-4411")

    def handler(request):
        return httpx.Response(200, headers={"set-cookie": "session=leaky; Path=/"})

    store = project.store()
    egress = Egress(
        store,
        [Rule("domain", "acme.test")],
        transport=httpx.MockTransport(handler),
        blob_dir=project.blobs_path,
        identities={"acme-a": ident},
    )
    engine = Engine(
        project, EngineConfig(), planner_llm=None, worker_llm=None, egress=egress
    )
    ctx = WriteContext(store=store, actor="worker", role="worker")
    tc = SimpleNamespace(
        name="http_request",
        arguments={"method": "GET", "url": "https://acme.test/x", "identity": "acme-a"},
    )

    out = engine._run_probe_tool(ctx, tc, False)
    assert out["status"] == 200
    assert out["headers"]["set-cookie"].startswith("[fingerprint:")
    assert "leaky" not in json.dumps(out) and "tok-4411" not in json.dumps(out)

    # without an identity the cookie passes as before - the boundary is the
    # identity, not a blanket change
    tc2 = SimpleNamespace(
        name="http_request", arguments={"method": "GET", "url": "https://acme.test/y"}
    )
    out2 = engine._run_probe_tool(ctx, tc2, False)
    assert out2["headers"]["set-cookie"] == "session=leaky; Path=/"


def test_clean_headers_fingerprints_only_secrets():
    cleaned = clean_headers(
        {
            "authorization": "Bearer tok",
            "set-cookie": "session=s3cr3t",
            "content-type": "application/json",
        }
    )
    assert cleaned["authorization"].startswith("[fingerprint:")
    assert cleaned["set-cookie"].startswith("[fingerprint:")
    assert cleaned["content-type"] == "application/json"
