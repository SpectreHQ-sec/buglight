"""OAST: the second channel, on the real interactsh wire shapes.

A fake interactsh server speaks the actual protocol — register/poll/deregister,
RSA-OAEP-SHA256 wrapped AES-256-CTR with the IV prefixed, the 33-char label
window — so these tests pin protocol conformance, not just our own round trip.
What they promise: an interaction is evidence (it lands in the store with who
planted it), polling is destructive there and durable here, and a session
outlives the process that opened it."""

import base64
import json
import secrets
from datetime import UTC, datetime

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from buglight.graph import Store
from buglight.oast import (
    NONCE_LEN,
    XID_ALPHABET,
    ZBASE32_ALPHABET,
    OASTPool,
    OASTServer,
)
from buglight.tools import ToolRefused, WriteContext, call


class FakeInteractsh:
    """The server side, faithful to projectdiscovery/interactsh."""

    def __init__(self):
        self.sessions: dict[str, dict] = {}
        self.requests: list[tuple[str, str, bytes]] = []

    def transport(self):
        return httpx.MockTransport(self.handler)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, str(request.url), request.content or b""))
        path = request.url.path
        if path == "/register":
            body = json.loads(request.content)
            assert set(body) == {"public-key", "secret-key", "correlation-id"}
            cid = body["correlation-id"]
            assert len(cid) == 20 and set(cid) <= set(XID_ALPHABET)
            if cid in self.sessions:
                return httpx.Response(
                    400, json={"error": "correlation ID already registered"}
                )
            pub = serialization.load_pem_public_key(
                base64.b64decode(body["public-key"])
            )
            self.sessions[cid] = {
                "secret": body["secret-key"],
                "pub": pub,
                "aes_key": secrets.token_bytes(32),
                "events": [],
            }
            return httpx.Response(200, json={"message": "registration successful"})
        if path == "/poll":
            cid = request.url.params.get("id", "")
            secret = request.url.params.get("secret", "")
            sess = self.sessions.get(cid)
            if sess is None or sess["secret"] != secret:
                return httpx.Response(
                    400,
                    json={
                        "error": "could not get interactions: invalid correlation id"
                    },
                )
            aes_key = base64.b64encode(
                sess["pub"].encrypt(
                    sess["aes_key"],
                    padding.OAEP(
                        mgf=padding.MGF1(hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
            ).decode()
            data = [self._encrypt(sess, ev) for ev in sess["events"]]
            sess["events"].clear()  # a poll returns and forgets
            return httpx.Response(
                200, json={"data": data, "extra": [], "aes_key": aes_key}
            )
        if path == "/deregister":
            body = json.loads(request.content)
            self.sessions.pop(body["correlation-id"], None)
            return httpx.Response(200, json={"message": "deregistration successful"})
        return httpx.Response(404)

    @staticmethod
    def _encrypt(sess, interaction: dict) -> str:
        iv = secrets.token_bytes(16)
        enc = Cipher(algorithms.AES(sess["aes_key"]), modes.CTR(iv)).encryptor()
        body = enc.update(json.dumps(interaction).encode()) + enc.finalize()
        return base64.b64encode(iv + body).decode()

    def interaction(
        self,
        host: str,
        *,
        protocol: str = "dns",
        q_type: str = "A",
        raw: str = "",
        remote: str = "203.0.113.9:53",
    ) -> None:
        """What the real server does to an arriving callback: slide the
        33-char window, attribute to the correlation id."""
        label = host.split(".")[0]
        assert len(label) == 20 + NONCE_LEN
        assert set(label[:20]) <= set(XID_ALPHABET)
        assert set(label[20:]) <= set(ZBASE32_ALPHABET)
        cid = label[:20]
        assert cid in self.sessions, "callback for an unregistered session"
        self.sessions[cid]["events"].append(
            {
                "protocol": protocol,
                "unique-id": label,
                "full-id": host,
                "q-type": q_type,
                "raw-request": raw or f"GET /{q_type} {host}",
                "remote-address": remote,
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


@pytest.fixture()
def fake():
    return FakeInteractsh()


def mk_intent(store) -> int:
    """A real intent node — the engine always has one; events pin to it."""
    return store.add_node("intent", "running", {"summary": "test intent"})


def mk_ctx(store, fake):
    pool = OASTPool(
        {"default": OASTServer("https://oast.pro")}, transport=fake.transport()
    )
    return WriteContext(
        store=store,
        actor="worker",
        role="worker",
        intent_id=mk_intent(store),
        oast=pool,
    )


# ------------------------------------------------------------- protocol shape


def test_callback_label_is_the_interactsh_shape(store, fake):
    ctx = mk_ctx(store, fake)
    first = call(ctx, "oob_alloc", {})["url"]
    second = call(ctx, "oob_alloc", {})["url"]

    assert first.startswith("https://") and first.endswith(".oast.pro")
    label = first.split("//", 1)[1].split(".")[0]
    assert len(label) == 20 + NONCE_LEN
    assert set(label[:20]) <= set(XID_ALPHABET)  # the preamble
    assert set(label[20:]) <= set(ZBASE32_ALPHABET)  # the nonce
    # one session, fresh nonce per plant — which one fired is the question
    assert len(fake.sessions) == 1
    cid = next(iter(fake.sessions))
    assert label.startswith(cid) and second.split("//")[1].startswith(cid)
    assert label[20:] != second.split("//")[1].split(".")[0][20:]

    reg = [r for r in fake.requests if r[1].endswith("/register")]
    assert len(reg) == 1 and reg[0][0] == "POST"


def test_alloc_result_points_at_the_poll(store, fake):
    """The poll door only opens after the allocation, so the result is
    where the model learns the poll exists: a follow-up named in the
    result is a follow-up that can be called next turn."""
    ctx = mk_ctx(store, fake)
    out = call(ctx, "oob_alloc", {})
    assert out["poll"] == "oob_events"


def test_register_poll_on_the_real_wire_shapes(store, fake):
    ctx = mk_ctx(store, fake)
    url = call(ctx, "oob_alloc", {"note": "blind xss plant"})["url"]
    host = url.split("//", 1)[1]

    fake.interaction(
        host,
        protocol="http",
        raw=f"GET /x?q=<script src=https://{host}/a>",
        remote="198.51.100.7:443",
    )
    out = call(ctx, "oob_events", {"note": "xss fired"})

    assert out["count"] == 1
    ev = out["events"][0]
    assert ev["protocol"] == "http"
    assert ev["remote_address"] == "198.51.100.7:443"
    row = store.db.execute("SELECT * FROM oob_event").fetchone()
    assert row["protocol"] == "http" and row["note"] == "xss fired"
    assert row["intent_id"] == ctx.intent_id
    assert "<script src=" in row["raw_request"]
    assert (
        row["session_id"]
        == store.db.execute("SELECT id FROM oob_session").fetchone()["id"]
    )

    poll_reqs = [r for r in fake.requests if "/poll" in r[1]]
    assert poll_reqs and poll_reqs[0][0] == "GET"
    assert "id=" in poll_reqs[0][1] and "secret=" in poll_reqs[0][1]


def test_poll_is_destructive_there_and_durable_here(store, fake):
    ctx = mk_ctx(store, fake)
    host = call(ctx, "oob_alloc", {})["url"].split("//", 1)[1]
    fake.interaction(host)

    assert call(ctx, "oob_events", {})["count"] == 1
    assert call(ctx, "oob_events", {})["count"] == 0  # nothing new there
    assert store.db.execute("SELECT COUNT(*) FROM oob_event").fetchone()[0] == 1

    # a replayed event (server-side duplicate) lands once: the unique
    # constraint is the fence, not politeness
    fake.interaction(host)
    cid = next(iter(fake.sessions))
    fake.sessions[cid]["events"].append(dict(fake.sessions[cid]["events"][-1]))
    fake.sessions[cid]["events"].append(dict(fake.sessions[cid]["events"][-1]))
    assert call(ctx, "oob_events", {})["count"] == 1
    assert store.db.execute("SELECT COUNT(*) FROM oob_event").fetchone()[0] == 2


def test_each_plant_is_answered_separately(store, fake):
    ctx = mk_ctx(store, fake)
    a = call(ctx, "oob_alloc", {})["url"].split("//", 1)[1]
    b = call(ctx, "oob_alloc", {})["url"].split("//", 1)[1]

    fake.interaction(a, raw="A fired")
    out = call(ctx, "oob_events", {})
    assert out["count"] == 1
    fired = out["events"][0]["full_id"]
    assert fired == a and fired != b


# -------------------------------------------------------------- continuity


def test_a_session_outlives_the_process_that_opened_it(store, fake):
    ctx = mk_ctx(store, fake)
    url = call(ctx, "oob_alloc", {})["url"]
    host = url.split("//", 1)[1]

    # "restart": a brand-new pool over the same store
    pool2 = OASTPool(
        {"default": OASTServer("https://oast.pro")}, transport=fake.transport()
    )
    ctx2 = WriteContext(
        store=store,
        actor="worker",
        role="worker",
        intent_id=mk_intent(store),
        oast=pool2,
    )
    fake.interaction(host, raw="hit after restart")
    out = call(ctx2, "oob_events", {})

    assert out["count"] == 1
    assert len(fake.sessions) == 1  # same registration, resumed
    assert store.db.execute("SELECT COUNT(*) FROM oob_session").fetchone()[0] == 1
    row = store.db.execute("SELECT * FROM oob_event").fetchone()
    assert row["intent_id"] == ctx2.intent_id
    assert row["raw_request"] == "hit after restart"


def test_events_stay_visible_when_a_background_poll_drains_first(store, fake):
    """The serve poller may get there first. An interaction must never be
    invisible because someone else collected it."""
    ctx = mk_ctx(store, fake)
    host = call(ctx, "oob_alloc", {})["url"].split("//", 1)[1]
    fake.interaction(host, raw="the plant fired")

    poller_pool = OASTPool(
        {"default": OASTServer("https://oast.pro")}, transport=fake.transport()
    )
    poller_ctx = WriteContext(
        store=store, actor="oast", role="worker", oast=poller_pool
    )
    drained = call(poller_ctx, "oob_events", {"note": "background poll"})
    assert drained["count"] == 1

    out = call(ctx, "oob_events", {})
    assert out["count"] == 0  # nothing new on the server
    assert len(out["events"]) == 1  # but the interaction is right there
    ev = out["events"][0]
    assert ev["raw_request"] == "the plant fired"
    assert ev["new"] is False


# ----------------------------------------------------------------- refusals


def test_unknown_server_names_the_known_ones(store, fake):
    pool = OASTPool({"lab": OASTServer("https://oast.lab")}, transport=fake.transport())
    ctx = WriteContext(store=store, role="worker", oast=pool)
    with pytest.raises(ToolRefused, match="known: lab"):
        call(ctx, "oob_alloc", {"server": "nope"})


def test_a_sick_server_is_a_refusal_not_a_crash(store):
    def handler(request):
        return httpx.Response(500, text="smoking ruins")

    pool = OASTPool(
        {"default": OASTServer("https://oast.pro")},
        transport=httpx.MockTransport(handler),
    )
    ctx = WriteContext(store=store, role="worker", oast=pool)
    with pytest.raises(ToolRefused, match="registration refused"):
        call(ctx, "oob_alloc", {})


def test_roles_may_use_the_second_channel(store, fake):
    pool = OASTPool(
        {"default": OASTServer("https://oast.pro")}, transport=fake.transport()
    )
    for role in ("planner", "worker", "harness", "operator"):
        ctx = WriteContext(store=store, role=role, oast=pool)
        call(ctx, "oob_alloc", {})
        call(ctx, "oob_events", {})


def test_poll_errors_are_read_as_refusals(store):
    pool = OASTPool(
        {"default": OASTServer("https://oast.pro")},
        transport=httpx.MockTransport(
            lambda r: (
                httpx.Response(200, json={"message": "registration successful"})
                if r.url.path == "/register"
                else httpx.Response(403, text="expired")
            )
        ),
    )
    ctx = WriteContext(store=store, role="worker", oast=pool)
    call(ctx, "oob_alloc", {})
    with pytest.raises(ToolRefused, match="poll refused"):
        call(ctx, "oob_events", {})
