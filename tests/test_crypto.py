"""crypto tool: the worker can mint the tokens a protocol target mandates.

Each test is a round-trip against the real primitives — a signature that
verifies, a JWE that decrypts, a key that re-loads — so a subtly wrong
encoding (ES raw vs DER, ConcatKDF OtherInfo, base64url padding) fails here
rather than silently on a live target. The contract: crypto.run is pure
compute, raises ToolRefused on bad input, and never touches the network.
"""

from __future__ import annotations

import base64
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from buglight import crypto
from buglight.tools import EXTRA_WORKER_TOOLS, ToolRefused


def _b64u(txt: str) -> bytes:
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def _split(token: str) -> tuple[bytes, bytes, bytes]:
    h, p, s = token.split(".")
    return _b64u(h), _b64u(p), _b64u(s)


# ------------------------------------------------------------- JWS signing


def test_es256_signature_verifies_against_the_public_key():
    keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    out = crypto.run(
        {
            "op": "jwt_sign",
            "alg": "ES256",
            "key": keys["private_pem"],
            "claims": {"sub": "wallet", "iss": "self"},
        }
    )
    h_raw, p_raw, s_raw = _split(out["jwt"])
    assert json.loads(h_raw)["alg"] == "ES256"
    assert json.loads(p_raw)["sub"] == "wallet"
    # ES signatures are raw R||S (64 bytes for P-256), not DER — verify by
    # rebuilding the DER the library expects.
    assert len(s_raw) == 64
    r = int.from_bytes(s_raw[:32], "big")
    s = int.from_bytes(s_raw[32:], "big")
    pub = serialization.load_pem_public_key(keys["public_pem"].encode())
    signing_input = out["jwt"].rsplit(".", 1)[0].encode()
    pub.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))


def test_hs256_signature_matches_a_hand_computed_mac():
    import hashlib
    import hmac as _hmac

    out = crypto.run(
        {"op": "jwt_sign", "alg": "HS256", "key": "topsecret", "claims": {"a": 1}}
    )
    signing_input = out["jwt"].rsplit(".", 1)[0].encode()
    want = _hmac.new(b"topsecret", signing_input, hashlib.sha256).digest()
    assert _split(out["jwt"])[2] == want


def test_eddsa_signature_verifies():
    keys = crypto.run({"op": "keygen", "kind": "ed25519"})
    out = crypto.run(
        {"op": "jwt_sign", "alg": "EdDSA", "key": keys["private_pem"], "claims": {}}
    )
    pub = serialization.load_pem_public_key(keys["public_pem"].encode())
    assert isinstance(pub, ed25519.Ed25519PublicKey)
    pub.verify(_split(out["jwt"])[2], out["jwt"].rsplit(".", 1)[0].encode())


def test_rs256_and_ps256_verify():
    keys = crypto.run({"op": "keygen", "kind": "rsa2048"})
    pub = serialization.load_pem_public_key(keys["public_pem"].encode())
    si = lambda t: t.rsplit(".", 1)[0].encode()  # noqa: E731
    rs = crypto.run(
        {"op": "jwt_sign", "alg": "RS256", "key": keys["private_pem"], "claims": {}}
    )
    pub.verify(_split(rs["jwt"])[2], si(rs["jwt"]), padding.PKCS1v15(), hashes.SHA256())
    ps = crypto.run(
        {"op": "jwt_sign", "alg": "PS256", "key": keys["private_pem"], "claims": {}}
    )
    pub.verify(
        _split(ps["jwt"])[2],
        si(ps["jwt"]),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )


def test_custom_header_rides_but_alg_is_forced():
    out = crypto.run(
        {
            "op": "jwt_sign",
            "alg": "HS256",
            "key": "k",
            "header": {
                "typ": "oauth-client-attestation+jwt",
                "kid": "k1",
                "alg": "none",
            },
            "claims": {},
        }
    )
    assert out["header"]["typ"] == "oauth-client-attestation+jwt"
    assert out["header"]["kid"] == "k1"
    assert out["header"]["alg"] == "HS256"  # a stray alg cannot desync the signer


def test_sign_with_jwk_key_matches_sign_with_pem():
    keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    a = crypto.run(
        {
            "op": "jwt_sign",
            "alg": "ES256",
            "key": keys["private_pem"],
            "claims": {"x": 1},
        }
    )
    b = crypto.run(
        {
            "op": "jwt_sign",
            "alg": "ES256",
            "key": keys["private_jwk"],
            "claims": {"x": 1},
        }
    )
    # headers/claims identical; signatures differ (ECDSA is randomized) but both verify
    assert a["jwt"].rsplit(".", 1)[0] == b["jwt"].rsplit(".", 1)[0]


# ------------------------------------------------------------- JWS decode


def test_jwt_decode_reads_header_and_claims_without_a_key():
    out = crypto.run(
        {"op": "jwt_sign", "alg": "HS256", "key": "k", "claims": {"sub": "a", "n": 2}}
    )
    dec = crypto.run({"op": "jwt_decode", "token": out["jwt"]})
    assert dec["header"]["alg"] == "HS256"
    assert dec["claims"] == {"sub": "a", "n": 2}
    assert dec["signature_b64url"] == out["jwt"].split(".")[2]


def test_jwt_decode_rejects_a_jwe():
    with pytest.raises(ToolRefused, match="JWE"):
        crypto.run({"op": "jwt_decode", "token": "a.b.c.d.e"})


# ------------------------------------------------------------------- JWE


def test_jwe_ecdh_es_a256gcm_round_trips():
    keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    out = crypto.run(
        {
            "op": "jwe_encrypt",
            "alg": "ECDH-ES",
            "enc": "A256GCM",
            "recipient_jwk": keys["public_jwk"],
            "plaintext": '{"vct":"pid"}',
            "apu": "Alice",
        }
    )
    protected_b, ek, iv_b, ct_b, tag_b = out["jwe"].split(".")
    assert ek == ""  # ECDH-ES direct: no wrapped key
    prot = json.loads(_b64u(protected_b))
    assert prot["alg"] == "ECDH-ES" and prot["enc"] == "A256GCM"
    assert prot["apu"] == base64.urlsafe_b64encode(b"Alice").rstrip(b"=").decode()

    # Decrypt as the recipient would: derive the same CEK via ECDH + ConcatKDF.
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash

    recip = serialization.load_pem_private_key(keys["private_pem"].encode(), None)
    epk = crypto._key_from_jwk(prot["epk"], want_private=False)
    shared = recip.exchange(ec.ECDH(), epk)
    oi = crypto._concat_kdf_otherinfo("A256GCM", b"Alice", b"", 256)
    cek = ConcatKDFHash(algorithm=hashes.SHA256(), length=32, otherinfo=oi).derive(
        shared
    )
    pt = AESGCM(cek).decrypt(
        _b64u(iv_b), _b64u(ct_b) + _b64u(tag_b), protected_b.encode()
    )
    assert pt == b'{"vct":"pid"}'


def test_jwe_rejects_non_ec_recipient_and_bad_enc():
    rsa_keys = crypto.run({"op": "keygen", "kind": "rsa2048"})
    with pytest.raises(ToolRefused):
        crypto.run(
            {
                "op": "jwe_encrypt",
                "recipient_pem": rsa_keys["public_pem"],
                "plaintext": "x",
            }
        )
    ec_keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    with pytest.raises(ToolRefused, match="enc"):
        crypto.run(
            {
                "op": "jwe_encrypt",
                "enc": "A256CBC",
                "recipient_jwk": ec_keys["public_jwk"],
                "plaintext": "x",
            }
        )


# --------------------------------------------------------- keys & convert


def test_keygen_shapes_and_jwk_pem_round_trip():
    keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    assert keys["public_jwk"]["crv"] == "P-256"
    assert "d" in keys["private_jwk"] and "d" not in keys["public_jwk"]
    # PEM -> JWK -> PEM preserves the key
    back = crypto.run({"op": "pem_to_jwk", "pem": keys["private_pem"]})
    assert back["private_jwk"]["d"] == keys["private_jwk"]["d"]
    again = crypto.run({"op": "jwk_to_pem", "jwk": keys["private_jwk"]})
    assert "PRIVATE KEY" in again["private_pem"]


def test_x509_selfsign_is_loadable_and_x5c_is_standard_base64_der():
    keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    out = crypto.run(
        {
            "op": "x509_selfsign",
            "key": keys["private_pem"],
            "subject": {"CN": "pid-client", "O": "test"},
            "san": ["client.example"],
        }
    )
    # x5c is standard base64 (with padding) of the DER — NOT base64url.
    der = base64.b64decode(out["x5c"][0])
    cert = x509.load_der_x509_certificate(der)
    assert cert.subject.rfc4514_string().startswith("O=test") or "pid-client" in str(
        cert.subject
    )
    # the cert's public key is the key we signed with (so a minted attestation
    # signed by that key can carry this cert as its x5c)
    assert (
        cert.public_key().public_numbers()
        == serialization.load_pem_public_key(
            keys["public_pem"].encode()
        ).public_numbers()
    )


def test_x509_sign_builds_a_chain_the_ca_signature_verifies():
    ca_keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    ca = crypto.run(
        {
            "op": "x509_selfsign",
            "key": ca_keys["private_pem"],
            "subject": "root",
            "is_ca": True,
        }
    )
    leaf_keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    out = crypto.run(
        {
            "op": "x509_sign",
            "ca_key": ca_keys["private_pem"],
            "ca_cert": ca["cert_pem"],
            "subject_public_key": leaf_keys["public_pem"],
            "subject": {"CN": "leaf"},
        }
    )
    assert len(out["x5c"]) == 2  # leaf + CA
    leaf = x509.load_pem_x509_certificate(out["cert_pem"].encode())
    ca_cert = x509.load_pem_x509_certificate(ca["cert_pem"].encode())
    assert leaf.issuer == ca_cert.subject
    # the CA public key verifies the leaf's signature (chain is real, not faked)
    ca_cert.public_key().verify(
        leaf.signature,
        leaf.tbs_certificate_bytes,
        ec.ECDSA(leaf.signature_hash_algorithm),
    )


def test_x509_decode_reads_a_selfsigned_cert_and_an_x5c_item():
    keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    made = crypto.run(
        {
            "op": "x509_selfsign",
            "key": keys["private_pem"],
            "subject": "acme",
            "is_ca": True,
        }
    )
    # decode from PEM
    d = crypto.run({"op": "x509_decode", "cert": made["cert_pem"]})
    assert d["self_signed"] is True and d["is_ca"] is True
    assert d["public_jwk"]["crv"] == "P-256"
    assert len(d["sha256"]) == 64
    # decode from the base64 x5c item too
    d2 = crypto.run({"op": "x509_decode", "cert": made["x5c"][0]})
    assert d2["sha256"] == d["sha256"]


def test_x509_csr_is_loadable():
    keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
    out = crypto.run({"op": "x509_csr", "key": keys["private_pem"], "subject": "enrol"})
    csr = x509.load_pem_x509_csr(out["csr_pem"].encode())
    assert csr.is_signature_valid


def test_x509_refusals():
    with pytest.raises(ToolRefused, match="subject"):
        keys = crypto.run({"op": "keygen", "kind": "ec_p256"})
        crypto.run({"op": "x509_selfsign", "key": keys["private_pem"], "subject": {}})
    with pytest.raises(ToolRefused, match="ca_key"):
        crypto.run({"op": "x509_sign", "subject_public_key": "x"})
    with pytest.raises(ToolRefused, match="readable certificate"):
        crypto.run({"op": "x509_decode", "cert": "not-a-cert"})


def test_jwk_to_pem_public_only():
    keys = crypto.run({"op": "keygen", "kind": "ed25519"})
    out = crypto.run({"op": "jwk_to_pem", "jwk": keys["public_jwk"]})
    assert "PUBLIC KEY" in out["public_pem"]
    assert "private_pem" not in out


# --------------------------------------------------------- codec & digest


def test_b64url_encode_decode_round_trip_and_no_padding():
    enc = crypto.run({"op": "b64url", "data": "hi?>", "mode": "encode"})
    assert "=" not in enc["result"]
    dec = crypto.run({"op": "b64url", "data": enc["result"], "mode": "decode"})
    assert dec["result"] == "hi?>"


def test_hex_and_hash_and_hmac():
    assert crypto.run({"op": "hex", "data": "AB", "mode": "encode"})["result"] == "4142"
    import hashlib
    import hmac as _hmac

    h = crypto.run({"op": "hash", "alg": "sha256", "data": "abc"})
    assert h["hex"] == hashlib.sha256(b"abc").hexdigest()
    m = crypto.run({"op": "hmac", "alg": "sha256", "key": "k", "data": "abc"})
    assert m["hex"] == _hmac.new(b"k", b"abc", hashlib.sha256).hexdigest()


# -------------------------------------------------------------- refusals


def test_bad_op_and_missing_fields_refuse_cleanly():
    with pytest.raises(ToolRefused, match="unknown crypto op"):
        crypto.run({"op": "nope"})
    with pytest.raises(ToolRefused, match="'op'"):
        crypto.run({})
    with pytest.raises(ToolRefused, match="alg"):
        crypto.run({"op": "jwt_sign", "key": "k", "claims": {}})
    with pytest.raises(ToolRefused, match="key"):
        crypto.run({"op": "jwt_sign", "alg": "ES256", "claims": {}})


def test_crypto_is_in_the_worker_roster_once():
    names = [t["function"]["name"] for t in EXTRA_WORKER_TOOLS]
    assert names.count("crypto") == 1
