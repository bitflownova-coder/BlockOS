"""TEST-CORE-010 (release digest + EIP-191 signing) and TEST-CORE-011 (agent request auth) vectors."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from blockos_core import agent_auth
from blockos_core.errors import SOLIDITY_ERROR_TO_BLK, VERIFY_CODE_TO_BLK, error_selectors, http_status
from blockos_core.hashing import keccak_text, to_hex
from blockos_core.signing import (
    ReleaseFields,
    address_of,
    create_keystore,
    ethereum_signed_hash,
    key_fingerprint,
    load_keystore,
    recover_digest_signer,
    release_digest,
    sign_digest,
)

ABI_DIR = Path(__file__).resolve().parents[3] / "packages" / "abi"


def test_core_010_release_digest_and_signatures(crypto_vectors: Any) -> None:
    for case in crypto_vectors["releaseDigest"]:
        i = case["inputs"]
        fields = ReleaseFields(
            i["softwareId"], i["releaseSequence"], i["version"], i["fileHash"], i["previousReleaseKey"]
        )
        digest = release_digest(i["chainId"], i["softwareRegistry"], fields)
        assert to_hex(digest) == case["digest"]
        assert ethereum_signed_hash(digest) == case["ethSignedMessageHash"]
        for sig in case["signatures"]:
            key = keccak_text(sig["keySeed"])
            assert address_of(key) == sig["address"]
            assert sign_digest(key, digest) == sig["signature"]  # RFC 6979: deterministic
            assert recover_digest_signer(digest, sig["signature"]) == sig["address"]
    # domain separation: a different registry or chain changes the digest
    i = crypto_vectors["releaseDigest"][0]["inputs"]
    fields = ReleaseFields(
        i["softwareId"], i["releaseSequence"], i["version"], i["fileHash"], i["previousReleaseKey"]
    )
    base = release_digest(i["chainId"], i["softwareRegistry"], fields)
    assert release_digest(1, i["softwareRegistry"], fields) != base
    assert release_digest(i["chainId"], "0x" + "11" * 20, fields) != base
    with pytest.raises(ValueError):
        recover_digest_signer(base, "0x1234")


def test_core_011_agent_request_auth(crypto_vectors: Any) -> None:
    for case in crypto_vectors["agentAuth"]:
        body = case["body"].encode()
        message = agent_auth.request_message(case["method"], case["path"], case["timestamp"], body)
        assert to_hex(message) == case["message"]
        key = keccak_text(case["keySeed"])
        assert (
            agent_auth.sign_request(key, case["method"], case["path"], case["timestamp"], body)
            == case["signature"]
        )
        signer = agent_auth.recover_request_signer(
            case["method"], case["path"], case["timestamp"], body, case["signature"]
        )
        assert signer == case["address"]
        tampered = agent_auth.recover_request_signer(
            case["method"], case["path"], case["timestamp"], body + b" ", case["signature"]
        )
        assert tampered != case["address"]


def test_keystore_round_trip_and_fingerprint() -> None:
    key = keccak_text("BlockOS LOCAL-TEST-ONLY keystore test")
    store = create_keystore(key, "pass-phrase")
    assert store["crypto"]["kdf"] == "scrypt"  # type: ignore[index]
    path = Path(__file__).parent / "_tmp_keystore.json"
    try:
        import json

        path.write_text(json.dumps(store), encoding="utf-8")
        assert load_keystore(path, "pass-phrase") == key
        with pytest.raises(ValueError):
            load_keystore(path, "wrong")
    finally:
        path.unlink(missing_ok=True)
    fp = key_fingerprint(key)
    assert len(fp) == 19 and fp.count("-") == 3 and fp == key_fingerprint(key)


def test_error_mappings_cover_abi() -> None:
    selectors = error_selectors(ABI_DIR)
    names = {name for name, _ in selectors.values()}
    assert names <= set(SOLIDITY_ERROR_TO_BLK), names - set(SOLIDITY_ERROR_TO_BLK)
    assert selectors["0x" + keccak_text("SequenceNotIncreasing(uint32,uint32)")[:4].hex()] == (
        "SequenceNotIncreasing",
        "BLK-CHAIN-124",
    )
    assert len(VERIFY_CODE_TO_BLK) == 11
    assert http_status("BLK-CHAIN-101") == 409 and http_status("BLK-VERIFY-010") == 503
    assert http_status("BLK-FORENSIC-001") == 500  # no API status defined
