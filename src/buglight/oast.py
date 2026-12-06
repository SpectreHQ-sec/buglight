"""OAST: a second channel for bugs that no response body can show.

Blind XSS, blind SSRF, XXE with an external DTD, exfiltration through DNS -
the effect happens somewhere the HTTP response cannot report. An interactsh
session gives the workbench a callback address: plant it, and when anything
touches it the interaction arrives here and becomes evidence like a traffic
row.

Wire protocol: the interactsh protocol as implemented by
projectdiscovery/interactsh - ``POST /register`` with a public key,
``GET /poll?id=&secret=``, ``POST /deregister``. Events arrive RSA-OAEP-SHA256
wrapped around an AES-256 key, bodies AES-CTR with the IV prefixed to the
ciphertext. The callback label is exactly correlation-id (20 xid-alphabet
chars) + nonce (13 zbase32-alphabet chars) - the server matches by sliding
that fixed 33-char window over host labels.

Polling is destructive server-side (a poll returns and forgets), so the store
is the record: every event lands in ``oob_event`` the moment it arrives. The
public default server is ``oast.pro``; any interactsh server works, own or
public, configured under ``[oast.<nick>]``.
"""

from __future__ import annotations

import base64
import json
import secrets
import threading
from dataclasses import dataclass

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# The two alphabets the server validates (xid preamble, zbase32 nonce).
XID_ALPHABET = "0123456789abcdefghijklmnopqrstuv"
ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769"
CORRELATION_LEN = 20
NONCE_LEN = 13

DEFAULT_OAST_URL = "https://oast.pro"


class OASTError(RuntimeError):
    """The server said no, or said nothing we can read. The message says why."""


@dataclass(frozen=True)
class OASTServer:
    url: str = DEFAULT_OAST_URL
    token: str = ""  # for self-hosted servers that ask for Authorization


@dataclass
class OOBEvent:
    """One interaction - what touched the callback, from where, how."""

    protocol: str
    unique_id: str
    full_id: str = ""
    q_type: str = ""
    raw_request: str = ""
    raw_response: str = ""
    remote_address: str = ""
    event_time: str = ""

    @classmethod
    def from_interaction(cls, d: dict) -> OOBEvent:
        return cls(
            protocol=str(d.get("protocol", "")),
            unique_id=str(d.get("unique-id", "")),
            full_id=str(d.get("full-id", "")),
            q_type=str(d.get("q-type", "")),
            raw_request=str(d.get("raw-request", "")),
            raw_response=str(d.get("raw-response", "")),
            remote_address=str(d.get("remote-address", "")),
            event_time=str(d.get("timestamp", "")),
        )


def _b64_pem_pubkey(pub: rsa.RSAPublicKey) -> str:
    """The registration wire format: base64 of the PKIX PEM."""
    pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(pem).decode()


def _decrypt_event(priv: rsa.RSAPrivateKey, aes_key_b64: str, data_b64: str) -> dict:
    """AES-256-CTR body under an RSA-OAEP-SHA256 wrapped key, IV prefixed -
    the interactsh event envelope, reversed."""
    wrapped = base64.b64decode(aes_key_b64)
    try:
        key = priv.decrypt(
            wrapped,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
            ),
        )
    except ValueError as exc:
        raise OASTError(f"event key did not unwrap: {exc}") from exc
    blob = base64.b64decode(data_b64)
    if len(blob) < 16:
        raise OASTError("event ciphertext shorter than one IV block")
    iv, body = blob[:16], blob[16:]
    dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    plain = dec.update(body) + dec.finalize()
    try:
        return json.loads(plain.decode("utf-8", "replace").rstrip(" \t\r\n"))
    except json.JSONDecodeError as exc:
        raise OASTError(f"event body is not JSON: {exc}") from exc


class OASTSession:
    """One registered callback session against one interactsh server."""

    def __init__(
        self,
        base_url: str,
        correlation_id: str,
        secret_key: str,
        private_key_pem: bytes,
        token: str = "",
        transport: httpx.BaseTransport | None = None,
        verify: bool = True,
        db_id: int | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.correlation_id = correlation_id
        self.secret_key = secret_key
        self.token = token
        self.db_id = db_id
        self._priv = serialization.load_pem_private_key(private_key_pem, password=None)
        self._client = httpx.Client(transport=transport, verify=verify, timeout=15.0)

    # ----------------------------------------------------------------- wire

    def _headers(self) -> dict:
        return {"authorization": self.token} if self.token else {}

    def alloc(self) -> str:
        """A fresh callback per call: the nonce separates findings and
        intents - who got hit where is the question the event must answer."""
        nonce = "".join(secrets.choice(ZBASE32_ALPHABET) for _ in range(NONCE_LEN))
        host = httpx.URL(self.base_url).host or ""
        return f"https://{self.correlation_id}{nonce}.{host}"

    def poll(self) -> list[OOBEvent]:
        """Take what the server has. Destructive there, durable here."""
        try:
            resp = self._client.get(
                f"{self.base_url}/poll",
                params={"id": self.correlation_id, "secret": self.secret_key},
                headers=self._headers(),
            )
        except httpx.HTTPError as exc:
            raise OASTError(f"poll failed: {exc}") from exc
        if resp.status_code != 200:
            raise OASTError(f"poll refused ({resp.status_code}): {resp.text[:200]}")
        doc = resp.json()
        events: list[OOBEvent] = []
        aes_key = doc.get("aes_key") or ""
        for item in doc.get("data") or []:
            try:
                events.append(
                    OOBEvent.from_interaction(_decrypt_event(self._priv, aes_key, item))
                )
            except OASTError:
                continue  # one undecryptable event must not lose the poll
        for item in (doc.get("extra") or []) + (doc.get("tlddata") or []):
            if item:
                events.append(OOBEvent.from_interaction(json.loads(item)))
        return events

    def deregister(self) -> None:
        """Close the session on the server. Best effort: a gone server has
        already forgotten us."""
        try:
            self._client.post(
                f"{self.base_url}/deregister",
                json={
                    "correlation-id": self.correlation_id,
                    "secret-key": self.secret_key,
                },
                headers=self._headers(),
            )
        except httpx.HTTPError:
            pass

    def reregister(self) -> None:
        """Re-announce this session. A server that still knows us refuses,
        and that is fine; one that forgot us (restart, eviction) takes us
        back - quietly, either way."""
        payload = {
            "public-key": _b64_pem_pubkey(self._priv.public_key()),
            "secret-key": self.secret_key,
            "correlation-id": self.correlation_id,
        }
        try:
            self._client.post(
                f"{self.base_url}/register", json=payload, headers=self._headers()
            )
        except httpx.HTTPError:
            pass

    def close(self) -> None:
        self._client.close()


def register(
    server: OASTServer,
    *,
    transport: httpx.BaseTransport | None = None,
    verify: bool = True,
) -> OASTSession:
    """A new session: keypair here, one POST, one callback namespace there."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    correlation_id = "".join(
        secrets.choice(XID_ALPHABET) for _ in range(CORRELATION_LEN)
    )
    secret_key = secrets.token_hex(16)
    payload = {
        "public-key": _b64_pem_pubkey(priv.public_key()),
        "secret-key": secret_key,
        "correlation-id": correlation_id,
    }
    client = httpx.Client(transport=transport, verify=verify, timeout=15.0)
    try:
        resp = client.post(
            f"{server.url.rstrip('/')}/register",
            json=payload,
            headers={"authorization": server.token} if server.token else {},
        )
    except httpx.HTTPError as exc:
        raise OASTError(f"registration failed: {exc}") from exc
    finally:
        client.close()
    doc = resp.json() if resp.status_code == 200 else {}
    if resp.status_code != 200 or doc.get("message") != "registration successful":
        raise OASTError(f"registration refused ({resp.status_code}): {resp.text[:200]}")
    pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return OASTSession(
        server.url,
        correlation_id,
        secret_key,
        pem,
        token=server.token,
        transport=transport,
        verify=verify,
    )


# --------------------------------------------------------------- persistence
# A session outlives a process: the callback stays alive while the engagement
# does. What is stored is workbench-generated polling material (like a claim
# lease token) - no user credential is involved.


def save_session(store, session: OASTSession) -> int:
    cur = store.db.execute(
        "INSERT OR IGNORE INTO oob_session"
        " (base_url, correlation_id, secret_key, private_key, token)"
        " VALUES (?,?,?,?,?)",
        (
            session.base_url,
            session.correlation_id,
            session.secret_key,
            session._priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode(),
            session.token,
        ),
    )
    store.db.commit()
    if cur.rowcount:
        return int(cur.lastrowid)
    row = store.db.execute(
        "SELECT id FROM oob_session WHERE correlation_id=?", (session.correlation_id,)
    ).fetchone()
    return int(row["id"])


def load_session(
    store,
    base_url: str,
    transport: httpx.BaseTransport | None = None,
    verify: bool = True,
) -> OASTSession | None:
    row = store.db.execute(
        "SELECT * FROM oob_session WHERE base_url=? ORDER BY id DESC",
        (base_url.rstrip("/"),),
    ).fetchone()
    if row is None:
        return None
    sess = OASTSession(
        row["base_url"],
        row["correlation_id"],
        row["secret_key"],
        row["private_key"].encode(),
        token=row["token"],
        transport=transport,
        verify=verify,
        db_id=int(row["id"]),
    )
    sess.reregister()
    return sess


class OASTPool:
    """Sessions per (project store, server name). Polling is destructive, so
    two projects must never share a session - events would land in whichever
    asked first."""

    def __init__(
        self,
        servers: dict[str, OASTServer] | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        verify: bool = True,
    ):
        self.servers = dict(servers or {"default": OASTServer()})
        self.transport = transport
        self.verify = verify
        self._sessions: dict[tuple, OASTSession] = {}
        self._lock = threading.Lock()

    def session(self, store, server: str = "default") -> OASTSession:
        try:
            cfg = self.servers[server]
        except KeyError:
            known = ", ".join(sorted(self.servers)) or "none configured"
            raise OASTError(f"no OAST server {server!r} (known: {known})") from None
        key = (str(store.path), server)
        with self._lock:
            have = self._sessions.get(key)
            if have is not None:
                return have
            sess = load_session(store, cfg.url, self.transport, self.verify)
            if sess is None:
                sess = register(cfg, transport=self.transport, verify=self.verify)
                sess.db_id = save_session(store, sess)
            self._sessions[key] = sess
            return sess

    def close(self) -> None:
        with self._lock:
            for sess in self._sessions.values():
                sess.close()
            self._sessions.clear()


_POOLS: dict[tuple, OASTPool] = {}
_POOLS_LOCK = threading.Lock()


def pool_for(cfg) -> OASTPool:
    """The pool for one project's ``[oast.<nick>]`` servers - public
    ``oast.pro`` when the config says nothing, which is the point: zero
    setup, any interactsh server allowed. Pools are shared between projects
    naming the same servers (sessions inside are keyed by store, so events
    never cross); an edited config gets a fresh pool."""
    servers = {
        nick: OASTServer(p.url or DEFAULT_OAST_URL, p.token)
        for nick, p in cfg.oast.items()
    } or {"default": OASTServer()}
    key = tuple(sorted(servers.items()))
    with _POOLS_LOCK:
        pool = _POOLS.get(key)
        if pool is None:
            pool = _POOLS[key] = OASTPool(servers)
        return pool
