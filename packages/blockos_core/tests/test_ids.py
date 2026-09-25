"""TEST-CORE-009: bytes32 identifiers and derived keys against the cross-language vectors."""

from __future__ import annotations

from typing import Any

import pytest
from blockos_core import ids
from blockos_core.enums import VERIFICATION_UNAVAILABLE, KeyStatus, VerificationCode
from blockos_core.hashing import from_hex, keccak_hex, sha256_file, to_hex


def test_core_009_ids_round_trip(crypto_vectors: Any) -> None:
    for item in crypto_vectors["ids"]:
        assert ids.to_bytes32_hex(item["text"]) == item["bytes32"]
        assert ids.from_bytes32(item["bytes32"]) == item["text"]
    for bad in ("", "x" * 32, "has space", "ünïcode", "a/b"):
        with pytest.raises(ValueError):
            ids.to_bytes32(bad)
    with pytest.raises(ValueError):
        ids.from_bytes32("0x" + "ff" * 32)


def test_core_009_derived_keys(crypto_vectors: Any) -> None:
    for item in crypto_vectors["releaseKey"]:
        assert ids.release_key(item["softwareIdText"], item["releaseSequence"]) == item["releaseKey"]
        assert ids.release_key(item["softwareId"], item["releaseSequence"]) == item["releaseKey"]
    for item in crypto_vectors["batchId"]:
        assert ids.batch_id(item["deviceIdText"], item["epoch"], item["firstSeq"]) == item["batchId"]
    for item in crypto_vectors["installationId"]:
        assert (
            ids.installation_id(item["deviceId"], item["releaseKey"], item["installNonce"])
            == item["installationId"]
        )


def test_hex_helpers_and_enums(tmp_path: Any) -> None:
    assert to_hex(b"\x01\xab") == "0x01ab"
    assert from_hex("0x01ab") == b"\x01\xab"
    with pytest.raises(ValueError):
        from_hex("01ab")
    with pytest.raises(ValueError):
        from_hex("0x01", length=2)
    assert keccak_hex(b"") == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    big = tmp_path / "blob.bin"
    big.write_bytes(b"a" * (3 * 1024 * 1024 + 7))  # spans several 1 MiB chunks
    assert sha256_file(big) == "0x" + __import__("hashlib").sha256(b"a" * (3 * 1024 * 1024 + 7)).hexdigest()
    assert VerificationCode.DOWNGRADE == 9 and KeyStatus.REVOKED == 1
    assert VERIFICATION_UNAVAILABLE not in VerificationCode.__members__
