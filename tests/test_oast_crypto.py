"""The envelope, from the inside: what a real interactsh event is made of.

The fake server proves our shapes; these prove the byte-level contract that
makes it interoperable: RSA-OAEP-SHA256 around the AES key, AES-256-CTR with
the IV prefixed to the ciphertext, base64 at both edges, and the trailing
whitespace trim that follows the reference implementation (a message body
keeps its newlines).
"""

import base64
import json
import secrets

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from buglight.oast import (
    NONCE_LEN,
    XID_ALPHABET,
    ZBASE32_ALPHABET,
    OASTError,
    OASTServer,
    OASTSession,
    OOBEvent,
    _b64_pem_pubkey,
    _decrypt_event,
    register,
)


def mk_keys():
    from cryptography.hazmat.primitives.asymmetric import rsa

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()


def seal(pub, interaction: dict, *, trim: bool = False) -> tuple[str, str]:
    """Wrap one event the way the server does: (aes_key, data), both base64."""
    aes_key = secrets.token_bytes(32)
    iv = secrets.token_bytes(16)
    enc = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor()
    body = json.dumps(interaction).encode()
    if trim:
        body = body.rstrip(b" \t\r\n")
    blob = base64.b64encode(iv + enc.update(body) + enc.finalize()).decode()
    wrapped = base64.b64encode(
        pub.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
            ),
        )
    ).decode()
    return wrapped, blob


def test_envelope_is_rsa_oaep_sha256_over_aes_ctr_with_prefixed_iv():
    priv, pub = mk_keys()
    wrapped, blob = seal(
        pub,
        {
            "protocol": "dns",
            "unique-id": "x",
            "raw-request": "GET / HTTP/1.1\nHost: a\n",
        },
    )
    out = _decrypt_event(priv, wrapped, blob)

    assert out["protocol"] == "dns"
    # a real message body keeps its newlines
    assert out["raw-request"] == "GET / HTTP/1.1\nHost: a\n"


def test_trailing_whitespace_is_trimmed_like_the_reference_client():
    priv, pub = mk_keys()
    wrapped, blob = seal(pub, {"protocol": "smtp", "unique-id": "x"}, trim=True)
    assert _decrypt_event(priv, wrapped, blob)["protocol"] == "smtp"


def test_an_undecryptable_event_is_skipped_not_fatal():
    priv, _ = mk_keys()
    _wrong_priv, wrong_pub = mk_keys()
    wrapped, blob = seal(wrong_pub, {"protocol": "dns", "unique-id": "x"})
    with pytest.raises(OASTError):
        _decrypt_event(priv, wrapped, blob)


def test_a_short_blob_is_an_error_not_an_accident():
    priv, pub = mk_keys()
    wrapped, _ = seal(pub, {"protocol": "dns", "unique-id": "x"})
    with pytest.raises(OASTError, match="IV block"):
        _decrypt_event(priv, wrapped, base64.b64encode(b"short").decode())


def test_event_maps_the_interaction_field_names():
    ev = OOBEvent.from_interaction(
        {
            "protocol": "http",
            "unique-id": "lab" + "n" * NONCE_LEN,
            "full-id": "lab.example.com",
            "q-type": "A",
            "raw-request": "GET /",
            "raw-response": "200",
            "remote-address": "1.2.3.4:53",
            "timestamp": "2026-01-01T00:00:00Z",
        }
    )
    assert (ev.protocol, ev.unique_id, ev.q_type) == (
        "http",
        "lab" + "n" * NONCE_LEN,
        "A",
    )
    assert ev.event_time == "2026-01-01T00:00:00Z"


def test_registration_wire_shape():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"message": "registration successful"})

    import httpx

    sess = register(
        OASTServer("https://oast.pro", token="tok"),
        transport=httpx.MockTransport(handler),
    )
    body = seen["body"]
    assert set(body) == {"public-key", "secret-key", "correlation-id"}
    assert len(body["correlation-id"]) == 20
    assert set(body["correlation-id"]) <= set(XID_ALPHABET)
    # wire format: base64 of the PKIX PEM, exactly the key we hold
    assert body["public-key"] == _b64_pem_pubkey(sess._priv.public_key())
    assert base64.b64decode(body["public-key"]).startswith(b"-----BEGIN")
    assert seen["auth"] == "tok"
    # the session's callbacks are its own correlation id plus fresh nonces
    assert len(sess.alloc().split("//")[1].split(".")[0]) == 20 + NONCE_LEN
    assert set(sess.alloc().split("//")[1].split(".")[0][20:]) <= set(ZBASE32_ALPHABET)


def test_a_refused_registration_names_the_refusal():
    import httpx

    def handler(request):
        return httpx.Response(403, text="nope")

    with pytest.raises(OASTError, match="403"):
        register(OASTServer("https://oast.pro"), transport=httpx.MockTransport(handler))


def test_load_pem_key_round_trip_is_stable():
    """What save/load put in the store must reopen as the same key."""
    from cryptography.hazmat.primitives import serialization

    priv, _ = mk_keys()
    pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    sess = OASTSession("https://oast.pro", XID_ALPHABET[:20], "s", pem)
    again = OASTSession(
        "https://oast.pro",
        XID_ALPHABET[:20],
        "s",
        sess._priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    assert sess._priv.private_numbers().d == again._priv.private_numbers().d
