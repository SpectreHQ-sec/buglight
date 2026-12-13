"""secp256k1 / Ethereum signing for the crypto compute tool.

The problem this prevents: a worker facing a web3 target - a validator or
bridge write route gated by an EIP-712 or personal_sign signature - can
describe the attack (replay, nonce reuse, domain binding) but cannot execute
it, because a valid secp256k1 signature over keccak256 is real curve maths the
model cannot produce by hand. `cryptography` has secp256k1 keys but gives no
recovery id (v) and no keccak256 (Ethereum uses keccak, not NIST SHA3), and
the canonical `eth-account` does not support current Python, so this is pure
stdlib curve + keccak code, pinned hard against eth-account's own vectors
(tests/test_eth.py). It is pure compute: nothing leaves the process.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from .tools import ToolRefused

# ---------------------------------------------------------------- keccak-256

_MASK = (1 << 64) - 1
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]  # fmt: skip
_R = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
    25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
]  # rotation offsets, lane index x + 5*y  # fmt: skip


def _rol(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _MASK


def _keccak_f(s: list[int]) -> None:
    for rc in _RC:
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(0, 25, 5):
                s[x + y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(s[x + 5 * y], _R[x + 5 * y])
        for y in range(0, 25, 5):
            t = [b[y + x] for x in range(5)]
            for x in range(5):
                s[y + x] = t[x] ^ ((~t[(x + 1) % 5]) & t[(x + 2) % 5])
        s[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Keccak-256 (Ethereum's hash, not NIST SHA3-256: the pad byte is 0x01)."""
    rate = 136
    state = [0] * 25
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate != 0:
        msg.append(0x00)
    msg[-1] ^= 0x80
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(msg[off + i * 8 : off + i * 8 + 8], "little")
        _keccak_f(state)
    out = bytearray()
    for i in range(4):
        out += state[i].to_bytes(8, "little")
    return bytes(out)


# --------------------------------------------------------------- secp256k1

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)

Point = tuple[int, int] | None


def _add(p: Point, q: Point) -> Point:
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p == q:
        m = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        m = (y2 - y1) * pow((x2 - x1) % _P, -1, _P) % _P
    x3 = (m * m - x1 - x2) % _P
    y3 = (m * (x1 - x3) - y1) % _P
    return (x3, y3)


def _mul(k: int, p: Point) -> Point:
    r: Point = None
    while k:
        if k & 1:
            r = _add(r, p)
        p = _add(p, p)
        k >>= 1
    return r


def _deterministic_k(msg_hash: bytes, priv: bytes) -> int:
    # The simplified RFC6979 variant eth-keys uses (feeds msg_hash directly, no
    # bits2octets, no retry loop) - must match it byte for byte to reproduce
    # eth-account signatures.
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + priv + msg_hash, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + priv + msg_hash, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    return int.from_bytes(hmac.new(k, v, hashlib.sha256).digest(), "big")


def _sign_hash(digest: bytes, priv_int: int) -> tuple[int, int, int]:
    """ECDSA over secp256k1 with low-s normalization. Returns (v, r, s) where v
    is the recovery id 0/1."""
    z = int.from_bytes(digest, "big")
    priv = priv_int.to_bytes(32, "big")
    k = _deterministic_k(digest, priv) % _N
    if k == 0:
        raise ToolRefused("degenerate nonce")
    point = _mul(k, _G)
    assert point is not None
    r = point[0] % _N
    if r == 0:
        raise ToolRefused("degenerate signature (r=0)")
    s = pow(k, -1, _N) * (z + r * priv_int) % _N
    rec = (point[1] & 1) ^ (0 if s * 2 < _N else 1)
    if s * 2 >= _N:
        s = _N - s
    return rec, r, s


def _recover(digest: bytes, v: int, r: int, s: int) -> tuple[int, int]:
    """Recover the signer's public point from (digest, v, r, s)."""
    rec = v - 27 if v >= 27 else v
    if rec not in (0, 1, 2, 3):
        raise ToolRefused(f"bad recovery id {v}")
    x = r + (_N if rec >= 2 else 0)
    if x >= _P:
        raise ToolRefused("recovery x out of range")
    alpha = (x * x * x + 7) % _P
    beta = pow(alpha, (_P + 1) // 4, _P)  # p == 3 mod 4
    y = beta if (beta & 1) == (rec & 1) else _P - beta
    big_r: Point = (x, y)
    z = int.from_bytes(digest, "big")
    r_inv = pow(r, -1, _N)
    q = _add(_mul(s, big_r), _mul((-z) % _N, _G))
    q = _mul(r_inv, q)
    if q is None:
        raise ToolRefused("point at infinity recovered")
    return q


# ----------------------------------------------------------- keys / address


def _priv_from_hex(key_hex: str) -> int:
    raw = key_hex[2:] if key_hex.lower().startswith("0x") else key_hex
    try:
        d = int(raw, 16)
    except ValueError as exc:
        raise ToolRefused(f"private key is not hex: {exc}") from exc
    if not (1 <= d < _N):
        raise ToolRefused("private key out of range [1, n)")
    return d


def _address_from_point(point: tuple[int, int]) -> str:
    raw = point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
    return _to_checksum(keccak256(raw)[12:])


def _to_checksum(addr20: bytes) -> str:
    body = addr20.hex()
    h = keccak256(body.encode("ascii")).hex()
    out = "".join(
        ch.upper() if ch.isalpha() and int(h[i], 16) >= 8 else ch
        for i, ch in enumerate(body)
    )
    return "0x" + out


def keygen() -> dict[str, str]:
    d = secrets.randbelow(_N - 1) + 1
    pub = _mul(d, _G)
    assert pub is not None
    pub_hex = pub[0].to_bytes(32, "big").hex() + pub[1].to_bytes(32, "big").hex()
    return {
        "private_key": "0x" + d.to_bytes(32, "big").hex(),
        "public_key": "0x" + pub_hex,
        "address": _address_from_point(pub),
    }


# ------------------------------------------------------------- EIP-191/712


def eip191_digest(message: bytes) -> bytes:
    prefix = b"\x19Ethereum Signed Message:\n" + str(len(message)).encode()
    return keccak256(prefix + message)


def _deps(types: dict[str, list], primary: str, acc: set[str]) -> None:
    for field in types.get(primary, []):
        base = field["type"].split("[")[0]
        if base in types and base not in acc:
            acc.add(base)
            _deps(types, base, acc)


def _encode_type(types: dict[str, list], primary: str) -> str:
    acc: set[str] = set()
    _deps(types, primary, acc)
    ordered = [primary] + sorted(acc)
    out = ""
    for name in ordered:
        fields = ",".join(f"{f['type']} {f['name']}" for f in types[name])
        out += f"{name}({fields})"
    return out


def _type_hash(types: dict[str, list], primary: str) -> bytes:
    return keccak256(_encode_type(types, primary).encode())


def _encode_value(types: dict[str, list], typ: str, value: Any) -> bytes:
    if typ.endswith("]"):
        base = typ[: typ.rindex("[")]
        inner = b"".join(_encode_value(types, base, v) for v in value)
        return keccak256(inner)
    if typ in types:
        return keccak256(_encode_data(types, typ, value))
    if typ == "string":
        return keccak256(value.encode() if isinstance(value, str) else bytes(value))
    if typ == "bytes":
        return keccak256(_as_bytes(value))
    if typ == "bool":
        return (1 if value else 0).to_bytes(32, "big")
    if typ == "address":
        return int(_strip0x(value), 16).to_bytes(32, "big")
    if typ.startswith("uint"):
        return (int(value) & ((1 << 256) - 1)).to_bytes(32, "big")
    if typ.startswith("int"):
        return (int(value) % (1 << 256)).to_bytes(32, "big")
    if typ.startswith("bytes"):  # bytesN, fixed, right-padded
        raw = _as_bytes(value)
        return raw + b"\x00" * (32 - len(raw))
    raise ToolRefused(f"unsupported EIP-712 type {typ!r}")


def _strip0x(v: str) -> str:
    return v[2:] if v.lower().startswith("0x") else v


def _as_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    return bytes.fromhex(_strip0x(value))


def _encode_data(types: dict[str, list], primary: str, data: dict) -> bytes:
    out = _type_hash(types, primary)
    for field in types[primary]:
        out += _encode_value(types, field["type"], data[field["name"]])
    return out


def _hash_struct(types: dict[str, list], primary: str, data: dict) -> bytes:
    return keccak256(_encode_data(types, primary, data))


def eip712_digest(typed: dict) -> bytes:
    types = typed["types"]
    primary = typed["primaryType"]
    domain_sep = _hash_struct(types, "EIP712Domain", typed["domain"])
    message = _hash_struct(types, primary, typed["message"])
    return keccak256(b"\x19\x01" + domain_sep + message)


# ------------------------------------------------------------------ public


def _sign_digest(digest: bytes, key_hex: str) -> dict[str, Any]:
    d = _priv_from_hex(key_hex)
    rec, r, s = _sign_hash(digest, d)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + rec])
    pub = _mul(d, _G)
    assert pub is not None
    return {
        "signature": "0x" + sig.hex(),
        "message_hash": "0x" + digest.hex(),
        "r": hex(r),
        "s": hex(s),
        "v": 27 + rec,
        "address": _address_from_point(pub),
    }


def personal_sign(key_hex: str, message: bytes) -> dict[str, Any]:
    return _sign_digest(eip191_digest(message), key_hex)


def sign_typed(key_hex: str, typed: dict) -> dict[str, Any]:
    out = _sign_digest(eip712_digest(typed), key_hex)
    return out


def recover(signature_hex: str, digest: bytes) -> str:
    raw = bytes.fromhex(_strip0x(signature_hex))
    if len(raw) != 65:
        raise ToolRefused("signature must be 65 bytes (r||s||v)")
    r = int.from_bytes(raw[0:32], "big")
    s = int.from_bytes(raw[32:64], "big")
    v = raw[64]
    return _address_from_point(_recover(digest, v, r, s))
