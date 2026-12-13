"""secp256k1/Ethereum crypto, pinned against eth-account's own output.

Each constant here was produced by eth-account (keccak256 KATs, a known
private key's address, EIP-191 personal_sign, and the canonical EIP-712 "Mail"
example). The pure-stdlib reimplementation in buglight.eth must reproduce them
byte for byte - that is what lets it stand in for a library that does not run
on current Python.
"""

from buglight import crypto, eth

PK = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
PK2 = "0xb25c7db31feed9122727bf0939dc769a96564b2de4c4726d035b36ecf1e5b364"
SIGNER2 = "0x5ce9454909639D2D17A3F753ce7d93fa0b9aB12E"

MAIL = {
    "types": {
        "EIP712Domain": [
            {"name": "name", "type": "string"},
            {"name": "version", "type": "string"},
            {"name": "chainId", "type": "uint256"},
            {"name": "verifyingContract", "type": "address"},
        ],
        "Person": [
            {"name": "name", "type": "string"},
            {"name": "wallet", "type": "address"},
        ],
        "Mail": [
            {"name": "from", "type": "Person"},
            {"name": "to", "type": "Person"},
            {"name": "contents", "type": "string"},
        ],
    },
    "primaryType": "Mail",
    "domain": {
        "name": "Ether Mail",
        "version": "1",
        "chainId": 1,
        "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC",
    },
    "message": {
        "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
        "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
        "contents": "Hello, Bob!",
    },
}


def test_keccak256_known_answers():
    assert (
        eth.keccak256(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert (
        eth.keccak256(b"abc").hex()
        == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )


def test_keygen_address_matches_known_key():
    d = eth._priv_from_hex(PK)
    pub = eth._mul(d, eth._G)
    assert eth._address_from_point(pub) == "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"


def test_eip191_personal_sign_reproduces_eth_account():
    out = eth.personal_sign(PK2, "I♥SF".encode())
    assert out["message_hash"] == (
        "0x1476abb745d423bf09273f1afd887d951181d25adc66c4834a70491911b7f750"
    )
    assert out["signature"] == (
        "0xe6ca9bba58c88611fad66a6ce8f996908195593807c4b38bd528d2cff09d4eb3"
        "3e5bfbbf4d3e39b1a2fd816a7680c19ebebaf3a141b239934ad43cb33fcec8ce1c"
    )
    assert out["v"] == 28
    assert out["address"] == SIGNER2
    assert eth.recover(out["signature"], eth.eip191_digest("I♥SF".encode())) == SIGNER2


def test_eip712_typed_data_reproduces_eth_account():
    assert (
        eth._hash_struct(MAIL["types"], "EIP712Domain", MAIL["domain"]).hex()
        == "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
    )
    assert (
        eth.eip712_digest(MAIL).hex()
        == "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
    )
    out = eth.sign_typed(PK2, MAIL)
    assert out["signature"] == (
        "0xab51a4752b3a4be57fd7a535782bdf98153b768f268c433546da6903406a3845"
        "1914194cfb86d1039a241a3c31afb0bf03b10ec56ff8f7cfeea653a1235efa391c"
    )
    assert eth.recover(out["signature"], eth.eip712_digest(MAIL)) == SIGNER2


def test_recover_detects_a_tampered_domain():
    """Domain binding: a signature over one domain must not recover the signer
    under a different domain - the primitive a domain-binding test relies on."""
    out = eth.sign_typed(PK2, MAIL)
    other = {**MAIL, "domain": {**MAIL["domain"], "chainId": 999}}
    assert eth.recover(out["signature"], eth.eip712_digest(other)) != SIGNER2


def test_crypto_dispatch_routes_eth_ops():
    kp = crypto.run({"op": "keygen", "kind": "secp256k1"})
    assert kp["address"].startswith("0x") and len(kp["private_key"]) == 66

    signed = crypto.run({"op": "eth_sign", "key": kp["private_key"], "message": "hi"})
    assert signed["address"] == kp["address"]
    rec = crypto.run(
        {"op": "eth_recover", "signature": signed["signature"], "message": "hi"}
    )
    assert rec["address"] == kp["address"]

    typed = crypto.run(
        {"op": "eth_sign_typed", "key": kp["private_key"], "typed_data": MAIL}
    )
    assert typed["address"] == kp["address"]
