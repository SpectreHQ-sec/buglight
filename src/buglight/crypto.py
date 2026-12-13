"""Local crypto compute for the worker - mint and inspect the tokens a
protocol target demands, without a second door out of the workbench.

The problem this module prevents: a worker facing an OAuth/OIDC/wallet
target (client attestations, DPoP, proof-of-possession, JWE request
objects) can *describe* the attack but cannot *execute* it - ES256/EdDSA
signatures and ECDH-ES key agreement are real curve maths, not something a
model produces by hand. Without this it is reduced to replaying documented
samples and tampering bytes, and every crypto-gated direction dead-ends at
"invalid signature". One compute tool closes that gap.

It is pure compute: every input is caller-supplied or generated here, and
nothing leaves the process. The one egress door stays `http_request`; this
module never touches the network, the store or the filesystem. That is why
it is safe to hand the worker directly, with no sandbox - there is no side
effect to contain. New operations are added as `op` branches, never as new
tools: the schema cost is paid once, the roster stays O(1).

Built on `cryptography` (already a dependency for the OAST envelopes), using
the hazmat primitives only - no new runtime dependency, no JWT library.

secp256k1/Ethereum ops (keygen, eth_sign/EIP-191, eth_sign_typed/EIP-712,
eth_recover) live in `eth.py`: keccak256 and the curve maths are pure stdlib,
because `cryptography` has no keccak and yields no recovery id (v), and the
canonical eth-account does not run on current Python.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac as _hmac
import json
import os
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.x509.oid import NameOID

from .tools import ToolRefused

# ----------------------------------------------------------------- base64url


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(txt: str) -> bytes:
    pad = "=" * (-len(txt) % 4)
    try:
        return base64.urlsafe_b64decode(txt + pad)
    except Exception as exc:  # malformed input is the caller's error
        raise ToolRefused(f"not valid base64url: {exc}") from exc


def _b64_std(raw: bytes) -> str:
    # x5c is base64 (RFC 4648 §4) with padding - NOT base64url (RFC 7515).
    return base64.b64encode(raw).decode("ascii")


def _int_to_b64u(value: int, size: int) -> str:
    return _b64u_encode(value.to_bytes(size, "big"))


def _b64u_to_int(txt: str) -> int:
    return int.from_bytes(_b64u_decode(txt), "big")


# ------------------------------------------------------------- curve tables

_EC_CURVES: dict[str, Any] = {
    "P-256": ec.SECP256R1(),
    "P-384": ec.SECP384R1(),
    "P-521": ec.SECP521R1(),
}
_EC_BY_SIZE = {256: "P-256", 384: "P-384", 521: "P-521"}
# JWS raw-signature component length and the ECDSA hash, per curve (RFC 7518).
_EC_SIG = {
    "P-256": (32, hashes.SHA256()),
    "P-384": (48, hashes.SHA384()),
    "P-521": (66, hashes.SHA512()),
}
_HASHES = {
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "sha1": hashlib.sha1,
    "sha3_256": hashlib.sha3_256,
    "sha3_512": hashlib.sha3_512,
}
_RSA_HASH = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
_GCM_KEYLEN = {"A128GCM": 16, "A192GCM": 24, "A256GCM": 32}


# ------------------------------------------------------------- JWK <-> key


def _curve_name(curve: ec.EllipticCurve) -> str:
    name = _EC_BY_SIZE.get(curve.key_size)
    if name is None:
        raise ToolRefused(f"unsupported EC curve (key_size {curve.key_size})")
    return name


def _ec_coord_size(crv: str) -> int:
    return _EC_SIG[crv][0]


def _public_jwk(key: Any) -> dict:
    if isinstance(key, ec.EllipticCurvePublicKey):
        crv = _curve_name(key.curve)
        nums = key.public_numbers()
        size = _ec_coord_size(crv)
        return {
            "kty": "EC",
            "crv": crv,
            "x": _int_to_b64u(nums.x, size),
            "y": _int_to_b64u(nums.y, size),
        }
    if isinstance(key, ed25519.Ed25519PublicKey):
        raw = key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return {"kty": "OKP", "crv": "Ed25519", "x": _b64u_encode(raw)}
    if isinstance(key, rsa.RSAPublicKey):
        nums = key.public_numbers()
        klen = (key.key_size + 7) // 8
        return {
            "kty": "RSA",
            "n": _int_to_b64u(nums.n, klen),
            "e": _int_to_b64u(nums.e, (nums.e.bit_length() + 7) // 8 or 1),
        }
    raise ToolRefused("unsupported key type for JWK export")


def _private_jwk(key: Any) -> dict:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        jwk = _public_jwk(key.public_key())
        size = _ec_coord_size(jwk["crv"])
        jwk["d"] = _int_to_b64u(key.private_numbers().private_value, size)
        return jwk
    if isinstance(key, ed25519.Ed25519PrivateKey):
        jwk = _public_jwk(key.public_key())
        raw = key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        jwk["d"] = _b64u_encode(raw)
        return jwk
    if isinstance(key, rsa.RSAPrivateKey):
        jwk = _public_jwk(key.public_key())
        pn = key.private_numbers()
        klen = (key.key_size + 7) // 8
        jwk.update(
            d=_int_to_b64u(pn.d, klen),
            p=_int_to_b64u(pn.p, klen),
            q=_int_to_b64u(pn.q, klen),
            dp=_int_to_b64u(pn.dmp1, klen),
            dq=_int_to_b64u(pn.dmq1, klen),
            qi=_int_to_b64u(pn.iqmp, klen),
        )
        return jwk
    raise ToolRefused("unsupported key type for JWK export")


def _key_from_jwk(jwk: dict, *, want_private: bool) -> Any:
    kty = jwk.get("kty")
    if kty == "EC":
        crv = jwk.get("crv")
        if crv not in _EC_CURVES:
            raise ToolRefused(f"unsupported EC crv {crv!r}")
        x, y = _b64u_to_int(jwk["x"]), _b64u_to_int(jwk["y"])
        pub = ec.EllipticCurvePublicNumbers(x, y, _EC_CURVES[crv])
        if want_private:
            if "d" not in jwk:
                raise ToolRefused("JWK has no private component 'd'")
            return ec.EllipticCurvePrivateNumbers(
                _b64u_to_int(jwk["d"]), pub
            ).private_key()
        return pub.public_key()
    if kty == "OKP":
        if jwk.get("crv") != "Ed25519":
            raise ToolRefused("only OKP crv Ed25519 is supported")
        if want_private:
            if "d" not in jwk:
                raise ToolRefused("JWK has no private component 'd'")
            return ed25519.Ed25519PrivateKey.from_private_bytes(_b64u_decode(jwk["d"]))
        return ed25519.Ed25519PublicKey.from_public_bytes(_b64u_decode(jwk["x"]))
    if kty == "RSA":
        e, n = _b64u_to_int(jwk["e"]), _b64u_to_int(jwk["n"])
        pub = rsa.RSAPublicNumbers(e, n)
        if want_private:
            for comp in ("d", "p", "q", "dp", "dq", "qi"):
                if comp not in jwk:
                    raise ToolRefused(f"RSA private JWK missing {comp!r}")
            return rsa.RSAPrivateNumbers(
                p=_b64u_to_int(jwk["p"]),
                q=_b64u_to_int(jwk["q"]),
                d=_b64u_to_int(jwk["d"]),
                dmp1=_b64u_to_int(jwk["dp"]),
                dmq1=_b64u_to_int(jwk["dq"]),
                iqmp=_b64u_to_int(jwk["qi"]),
                public_numbers=pub,
            ).private_key()
        return pub.public_key()
    raise ToolRefused(f"unsupported JWK kty {kty!r}")


def _load_private(key: Any) -> Any:
    """Accept a PEM string or a private JWK dict, return a key object."""
    if isinstance(key, dict):
        return _key_from_jwk(key, want_private=True)
    if isinstance(key, str):
        try:
            return serialization.load_pem_private_key(key.encode(), password=None)
        except Exception as exc:
            raise ToolRefused(f"not a readable PEM private key: {exc}") from exc
    raise ToolRefused("key must be a PEM string or a JWK object")


def _load_public(key: Any) -> Any:
    if isinstance(key, dict):
        return _key_from_jwk(key, want_private=False)
    if isinstance(key, str):
        try:
            return serialization.load_pem_public_key(key.encode())
        except Exception as exc:
            raise ToolRefused(f"not a readable PEM public key: {exc}") from exc
    raise ToolRefused("key must be a PEM string or a JWK object")


def _pem_private(key: Any) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def _pem_public(key: Any) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


# ------------------------------------------------------------------- JWS


def _sign(signing_input: bytes, alg: str, key: Any) -> bytes:
    if alg.startswith("HS"):
        secret = key.encode() if isinstance(key, str) else bytes(key)
        digest = _HASHES.get(f"sha{alg[2:]}")
        if digest is None:
            raise ToolRefused(f"unsupported HMAC alg {alg!r}")
        return _hmac.new(secret, signing_input, digest).digest()
    obj = _load_private(key)
    if alg.startswith(("RS", "PS")):
        if not isinstance(obj, rsa.RSAPrivateKey):
            raise ToolRefused(f"{alg} needs an RSA private key")
        hcls = _RSA_HASH.get(alg[2:])
        if hcls is None:
            raise ToolRefused(f"unsupported RSA alg {alg!r}")
        h = hcls()
        if alg.startswith("PS"):
            pad: Any = padding.PSS(
                mgf=padding.MGF1(h), salt_length=padding.PSS.DIGEST_LENGTH
            )
        else:
            pad = padding.PKCS1v15()
        return obj.sign(signing_input, pad, h)
    if alg.startswith("ES"):
        if not isinstance(obj, ec.EllipticCurvePrivateKey):
            raise ToolRefused("ES* needs an EC private key")
        crv = _curve_name(obj.curve)
        size, h = _EC_SIG[crv]
        der = obj.sign(signing_input, ec.ECDSA(h))
        r, s = decode_dss_signature(der)
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")
    if alg == "EdDSA":
        if not isinstance(obj, ed25519.Ed25519PrivateKey):
            raise ToolRefused("EdDSA needs an Ed25519 private key")
        return obj.sign(signing_input)
    raise ToolRefused(f"unsupported alg {alg!r}")


def _jwt_sign(args: dict) -> dict:
    alg = args.get("alg")
    if not isinstance(alg, str):
        raise ToolRefused("jwt_sign needs 'alg'")
    if "key" not in args:
        raise ToolRefused("jwt_sign needs 'key'")
    claims = args.get("claims", {})
    if not isinstance(claims, dict):
        raise ToolRefused("'claims' must be an object")
    extra = args.get("header", {})
    if not isinstance(extra, dict):
        raise ToolRefused("'header' must be an object")
    # extra may override typ (attestations use a custom typ); alg is forced
    # to the signing alg last so a stray header field cannot desync it.
    header = {"typ": "JWT", **extra, "alg": alg}
    header_b = _b64u_encode(json.dumps(header, separators=(",", ":")).encode())
    claims_b = _b64u_encode(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{header_b}.{claims_b}".encode()
    sig = _sign(signing_input, alg, args["key"])
    token = f"{header_b}.{claims_b}.{_b64u_encode(sig)}"
    return {"jwt": token, "header": header}


def _jwt_decode(args: dict) -> dict:
    token = args.get("token")
    if not isinstance(token, str):
        raise ToolRefused("jwt_decode needs 'token'")
    parts = token.split(".")
    if len(parts) == 5:
        raise ToolRefused("that is a JWE (5 parts), not a signed JWT")
    if len(parts) != 3:
        raise ToolRefused(f"a JWS has 3 dot-separated parts, got {len(parts)}")
    header = json.loads(_b64u_decode(parts[0]))
    try:
        claims: Any = json.loads(_b64u_decode(parts[1]))
    except Exception:
        claims = {"_raw": _b64u_decode(parts[1]).decode("utf-8", "replace")}
    return {"header": header, "claims": claims, "signature_b64url": parts[2]}


# ------------------------------------------------------------------- keys


def _keygen(args: dict) -> dict:
    kind = args.get("kind", "ec_p256")
    if kind.startswith("ec_"):
        name = {"ec_p256": "P-256", "ec_p384": "P-384", "ec_p521": "P-521"}.get(kind)
        if name is None:
            raise ToolRefused(f"unknown EC kind {kind!r}")
        key = ec.generate_private_key(_EC_CURVES[name])
    elif kind in ("rsa2048", "rsa3072", "rsa4096"):
        key = rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))
    elif kind == "ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
    elif kind == "secp256k1":
        from . import eth

        return eth.keygen()  # eth-style: private_key, public_key, address
    else:
        raise ToolRefused(f"unknown key kind {kind!r}")
    return {
        "private_pem": _pem_private(key),
        "public_pem": _pem_public(key.public_key()),
        "private_jwk": _private_jwk(key),
        "public_jwk": _public_jwk(key.public_key()),
    }


def _jwk_to_pem(args: dict) -> dict:
    jwk = args.get("jwk")
    if not isinstance(jwk, dict):
        raise ToolRefused("jwk_to_pem needs 'jwk' object")
    out: dict[str, str] = {}
    if "d" in jwk:
        priv = _key_from_jwk(jwk, want_private=True)
        out["private_pem"] = _pem_private(priv)
        out["public_pem"] = _pem_public(priv.public_key())
    else:
        out["public_pem"] = _pem_public(_key_from_jwk(jwk, want_private=False))
    return out


def _pem_to_jwk(args: dict) -> dict:
    pem = args.get("pem")
    if not isinstance(pem, str):
        raise ToolRefused("pem_to_jwk needs 'pem' string")
    data = pem.encode()
    try:
        priv = serialization.load_pem_private_key(data, password=None)
    except Exception:
        return {"public_jwk": _public_jwk(_load_public(pem))}
    return {
        "private_jwk": _private_jwk(priv),
        "public_jwk": _public_jwk(priv.public_key()),
    }


# ------------------------------------------------------------------- JWE


def _concat_kdf_otherinfo(enc: str, apu: bytes, apv: bytes, keybits: int) -> bytes:
    def part(b: bytes) -> bytes:
        return len(b).to_bytes(4, "big") + b

    return (
        part(enc.encode("ascii")) + part(apu) + part(apv) + keybits.to_bytes(4, "big")
    )


def _jwe_encrypt(args: dict) -> dict:
    enc = args.get("enc", "A256GCM")
    alg = args.get("alg", "ECDH-ES")
    if alg != "ECDH-ES":
        raise ToolRefused("only alg=ECDH-ES (direct) is supported")
    keylen = _GCM_KEYLEN.get(enc)
    if keylen is None:
        raise ToolRefused(f"unsupported enc {enc!r} (A128/192/256GCM)")
    recipient = args.get("recipient_jwk") or args.get("recipient_pem")
    if recipient is None:
        raise ToolRefused("jwe_encrypt needs 'recipient_jwk' or 'recipient_pem'")
    pub = _load_public(recipient)
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise ToolRefused("ECDH-ES recipient must be an EC public key")
    plaintext = args.get("plaintext")
    if not isinstance(plaintext, str):
        raise ToolRefused("jwe_encrypt needs 'plaintext' string")

    eph = ec.generate_private_key(pub.curve)
    shared = eph.exchange(ec.ECDH(), pub)
    apu = (args.get("apu") or "").encode()
    apv = (args.get("apv") or "").encode()
    cek = ConcatKDFHash(
        algorithm=hashes.SHA256(),
        length=keylen,
        otherinfo=_concat_kdf_otherinfo(enc, apu, apv, keylen * 8),
    ).derive(shared)

    extra = args.get("header", {})
    if not isinstance(extra, dict):
        raise ToolRefused("'header' must be an object")
    protected = {"alg": alg, "enc": enc, **extra, "epk": _public_jwk(eph.public_key())}
    if apu:
        protected["apu"] = _b64u_encode(apu)
    if apv:
        protected["apv"] = _b64u_encode(apv)
    protected_b = _b64u_encode(json.dumps(protected, separators=(",", ":")).encode())

    iv = os.urandom(12)
    ct_tag = AESGCM(cek).encrypt(iv, plaintext.encode(), protected_b.encode())
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    compact = ".".join(
        [protected_b, "", _b64u_encode(iv), _b64u_encode(ct), _b64u_encode(tag)]
    )
    return {"jwe": compact, "protected": protected}


# ------------------------------------------------------------------ x509

_NAME_OIDS = {
    "CN": NameOID.COMMON_NAME,
    "O": NameOID.ORGANIZATION_NAME,
    "OU": NameOID.ORGANIZATIONAL_UNIT_NAME,
    "C": NameOID.COUNTRY_NAME,
    "ST": NameOID.STATE_OR_PROVINCE_NAME,
    "L": NameOID.LOCALITY_NAME,
    "emailAddress": NameOID.EMAIL_ADDRESS,
    "serialNumber": NameOID.SERIAL_NUMBER,
}


def _name(value: Any) -> x509.Name:
    """A subject/issuer from {CN:..,O:..} or a bare string (taken as CN)."""
    if isinstance(value, str):
        value = {"CN": value}
    if not isinstance(value, dict) or not value:
        raise ToolRefused("subject must be a non-empty object or a CN string")
    attrs = []
    for k, v in value.items():
        oid = _NAME_OIDS.get(k)
        if oid is None:
            raise ToolRefused(f"unknown name field {k!r} ({', '.join(_NAME_OIDS)})")
        attrs.append(x509.NameAttribute(oid, str(v)))
    return x509.Name(attrs)


def _sig_hash(key: Any) -> Any:
    """The signature hash a key type takes; Ed25519 takes none (returns None)."""
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return None
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return _EC_SIG[_curve_name(key.curve)][1]
    if isinstance(key, rsa.RSAPrivateKey):
        return hashes.SHA256()
    raise ToolRefused("unsupported signing key type")


def _san(entries: Any) -> x509.SubjectAlternativeName:
    out = []
    for e in entries or []:
        out.append(x509.DNSName(str(e)))
    return x509.SubjectAlternativeName(out)


def _load_cert(value: Any) -> x509.Certificate:
    """A certificate from PEM text, or base64/base64url DER (e.g. an x5c item)."""
    if not isinstance(value, str):
        raise ToolRefused("certificate must be a PEM or base64-DER string")
    if "-----BEGIN" in value:
        return x509.load_pem_x509_certificate(value.encode())
    for dec in (lambda s: base64.b64decode(s + "=" * (-len(s) % 4)), _b64u_decode):
        try:
            return x509.load_der_x509_certificate(dec(value))
        except Exception:
            continue
    raise ToolRefused("not a readable certificate (PEM or base64 DER)")


def _build_cert(
    *,
    subject: x509.Name,
    subject_pub: Any,
    issuer: x509.Name,
    signer: Any,
    days: int,
    is_ca: bool,
    san: Any,
    serial: int | None,
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_pub)
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if san:
        b = b.add_extension(_san(san), critical=False)
    return b.sign(signer, _sig_hash(signer))


def _cert_out(cert: x509.Certificate, chain: list[x509.Certificate]) -> dict:
    der = cert.public_bytes(serialization.Encoding.DER)
    x5c = [_b64_std(der)] + [
        _b64_std(c.public_bytes(serialization.Encoding.DER)) for c in chain
    ]
    return {
        "cert_pem": cert.public_bytes(serialization.Encoding.PEM).decode(),
        "cert_der_b64": _b64_std(der),
        "x5c": x5c,
    }


def _x509_selfsign(args: dict) -> dict:
    key = _load_private(args.get("key"))
    name = _name(args.get("subject", "test"))
    cert = _build_cert(
        subject=name,
        subject_pub=key.public_key(),
        issuer=name,
        signer=key,
        days=int(args.get("days", 365)),
        is_ca=bool(args.get("is_ca", False)),
        san=args.get("san"),
        serial=args.get("serial"),
    )
    return _cert_out(cert, [])


def _x509_sign(args: dict) -> dict:
    """Issue a cert for subject_public_key, signed by a CA key/cert - a chain
    the server's x5c validation can be tested against."""
    if "ca_key" not in args or "ca_cert" not in args:
        raise ToolRefused("x509_sign needs 'ca_key' and 'ca_cert'")
    ca_key = _load_private(args["ca_key"])
    ca_cert = _load_cert(args["ca_cert"])
    pub_src = args.get("subject_public_key") or args.get("subject_jwk")
    if pub_src is None:
        raise ToolRefused("x509_sign needs 'subject_public_key' (PEM or JWK)")
    subject_pub = _load_public(pub_src)
    cert = _build_cert(
        subject=_name(args.get("subject", "leaf")),
        subject_pub=subject_pub,
        issuer=ca_cert.subject,
        signer=ca_key,
        days=int(args.get("days", 365)),
        is_ca=bool(args.get("is_ca", False)),
        san=args.get("san"),
        serial=args.get("serial"),
    )
    return _cert_out(cert, [ca_cert])


def _x509_csr(args: dict) -> dict:
    key = _load_private(args.get("key"))
    b = x509.CertificateSigningRequestBuilder().subject_name(
        _name(args.get("subject", "test"))
    )
    if args.get("san"):
        b = b.add_extension(_san(args["san"]), critical=False)
    csr = b.sign(key, _sig_hash(key))
    return {"csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode()}


def _x509_decode(args: dict) -> dict:
    cert = _load_cert(args.get("cert"))
    try:
        san = [
            g.value
            for g in cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
        ]
    except x509.ExtensionNotFound:
        san = []
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bc.ca
    except x509.ExtensionNotFound:
        is_ca = None
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": cert.serial_number,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "is_ca": is_ca,
        "san": san,
        "self_signed": cert.subject == cert.issuer,
        "sig_alg": cert.signature_algorithm_oid._name,
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "public_jwk": _public_jwk(cert.public_key()),
    }


# -------------------------------------------------------------- small ops


def _codec(op: str, args: dict) -> dict:
    data = args.get("data")
    if not isinstance(data, str):
        raise ToolRefused(f"{op} needs 'data' string")
    mode = args.get("mode", "encode")
    if mode not in ("encode", "decode"):
        raise ToolRefused("'mode' is encode or decode")
    if op == "hex":
        if mode == "encode":
            return {"result": data.encode().hex()}
        return {"result": bytes.fromhex(data).decode("utf-8", "replace")}
    # b64 / b64url
    url = op == "b64url"
    if mode == "encode":
        raw = data.encode()
        out = base64.urlsafe_b64encode(raw) if url else base64.b64encode(raw)
        res = out.decode("ascii")
        return {"result": res.rstrip("=") if url else res}
    raw = _b64u_decode(data) if url else base64.b64decode(data + "=" * (-len(data) % 4))
    return {"result": raw.decode("utf-8", "replace"), "hex": raw.hex()}


def _digest(op: str, args: dict) -> dict:
    alg = args.get("alg", "sha256")
    fn = _HASHES.get(alg)
    if fn is None:
        raise ToolRefused(f"unsupported hash {alg!r}")
    data = args.get("data")
    if not isinstance(data, str):
        raise ToolRefused(f"{op} needs 'data' string")
    if op == "hmac":
        key = args.get("key")
        if not isinstance(key, str):
            raise ToolRefused("hmac needs 'key' string")
        mac = _hmac.new(key.encode(), data.encode(), fn)
        return {"hex": mac.hexdigest(), "b64url": _b64u_encode(mac.digest())}
    d = fn(data.encode())
    return {"hex": d.hexdigest(), "b64url": _b64u_encode(d.digest())}


# ----------------------------------------------------------- ethereum ops


def _hexbytes(h: str) -> bytes:
    raw = h[2:] if h.lower().startswith("0x") else h
    try:
        return bytes.fromhex(raw)
    except ValueError as exc:
        raise ToolRefused(f"not valid hex: {exc}") from exc


def _eth_message(args: dict) -> bytes:
    if isinstance(args.get("message"), str):
        return args["message"].encode()
    if isinstance(args.get("message_hex"), str):
        return _hexbytes(args["message_hex"])
    raise ToolRefused("need 'message' (text) or 'message_hex'")


def _eth_sign(args: dict) -> dict:
    from . import eth

    key = args.get("key")
    if not isinstance(key, str):
        raise ToolRefused("eth_sign needs 'key' (hex private key)")
    return eth.personal_sign(key, _eth_message(args))


def _eth_sign_typed(args: dict) -> dict:
    from . import eth

    key = args.get("key")
    if not isinstance(key, str):
        raise ToolRefused("eth_sign_typed needs 'key' (hex private key)")
    typed = args.get("typed_data")
    if not isinstance(typed, dict):
        raise ToolRefused("eth_sign_typed needs 'typed_data' object")
    return eth.sign_typed(key, typed)


def _eth_recover(args: dict) -> dict:
    from . import eth

    sig = args.get("signature")
    if not isinstance(sig, str):
        raise ToolRefused("eth_recover needs 'signature' (hex)")
    if isinstance(args.get("digest_hex"), str):
        digest = _hexbytes(args["digest_hex"])
    elif isinstance(args.get("typed_data"), dict):
        digest = eth.eip712_digest(args["typed_data"])
    elif args.get("message") is not None or args.get("message_hex") is not None:
        digest = eth.eip191_digest(_eth_message(args))
    else:
        raise ToolRefused("eth_recover needs 'digest_hex', 'typed_data' or 'message'")
    return {"address": eth.recover(sig, digest)}


# --------------------------------------------------------------- dispatch

_OPS = {
    "jwt_sign": _jwt_sign,
    "jwt_decode": _jwt_decode,
    "jwe_encrypt": _jwe_encrypt,
    "keygen": _keygen,
    "jwk_to_pem": _jwk_to_pem,
    "pem_to_jwk": _pem_to_jwk,
    "x509_selfsign": _x509_selfsign,
    "x509_sign": _x509_sign,
    "x509_csr": _x509_csr,
    "x509_decode": _x509_decode,
    "eth_sign": _eth_sign,
    "eth_sign_typed": _eth_sign_typed,
    "eth_recover": _eth_recover,
}


def run(args: dict) -> dict:
    """Execute one crypto operation named by args['op']. Pure compute:
    raises ToolRefused on a bad op or bad input, never touches the wire."""
    op = (args or {}).get("op")
    if not isinstance(op, str):
        raise ToolRefused("crypto needs 'op'")
    if op in ("b64", "b64url", "hex"):
        return _codec(op, args)
    if op in ("hash", "hmac"):
        return _digest(op, args)
    handler = _OPS.get(op)
    if handler is None:
        raise ToolRefused(f"unknown crypto op {op!r}")
    return handler(args)
