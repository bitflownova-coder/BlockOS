"""Verification engine unit tests with an in-memory snapshot source.

M2 scope: TEST-CORE-020, 021, 022, 028, 033, 051. The remaining codes (023-027, 029-032) are M3 (F-M3-01).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.chain_reader import ChainSnapshot, KeyRecord, PublisherRecord, ReleaseRecord
from blockos_core.enums import KeyStatus, PublisherStatus, ReleaseStatus, RevocationReason
from blockos_core.hashing import keccak_text, sha256_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from blockos_core.verification import ObservedState, ReleaseManifest, evaluate, parse_manifest

CHAIN_ID = 31337
REGISTRY = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"
KEY_A = keccak_text("BlockOS LOCAL-TEST-ONLY vector key A")
SHADOW = keccak_text("BlockOS LOCAL-TEST-ONLY shadowware")
SW = ids.to_bytes32_hex("SW-001")
PUB = ids.to_bytes32_hex("PUB-001")
FILE = sha256_hex(b"NovaEditor-1.0.0 installer bytes")


def _release(status: ReleaseStatus = ReleaseStatus.APPROVED, key: bytes = KEY_A) -> ReleaseRecord:
    fields = ReleaseFields(SW, 1, "1.0.0", FILE, ids.ZERO32)
    sig = sign_digest(key, release_digest(CHAIN_ID, REGISTRY, fields))
    return ReleaseRecord(
        ids.release_key(SW, 1), SW, 1, "1.0.0", FILE, ids.ZERO32, PUB, address_of(key), sig, status,
        100, 110 if status == ReleaseStatus.APPROVED else 0, 0, RevocationReason.NONE,
    )  # fmt: skip


def _manifest(key: bytes = KEY_A, **overrides: Any) -> ReleaseManifest:
    fields = ReleaseFields(SW, 1, "1.0.0", overrides.get("file_hash", FILE), ids.ZERO32)
    base = ReleaseManifest(
        "PUB-001", "SW-001", 1, "1.0.0", "NovaEditor-1.0.0-setup.cmd", fields.file_hash, ids.ZERO32,
        ids.release_key(SW, 1), CHAIN_ID, REGISTRY, address_of(key), sign_digest(key, release_digest(CHAIN_ID, REGISTRY, fields)),
    )  # fmt: skip
    return replace(base, **{k: v for k, v in overrides.items() if k != "file_hash"})


class FakeSource:
    def __init__(self, release: ReleaseRecord | None, publisher_status: PublisherStatus = PublisherStatus.ACTIVE,
                 key_status: KeyStatus = KeyStatus.ACTIVE) -> None:  # fmt: skip
        self.release = release
        self.publisher = PublisherRecord(PUB, "NovaSoft Demo Ltd", ids.ZERO32, publisher_status, 1, 1)
        self.key_status = key_status
        self.calls: list[tuple[str | None, str]] = []

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        self.calls.append((release_key_hint, file_hash))
        rel = self.release
        if release_key_hint is None:
            key = rel.release_key if rel and rel.file_hash == file_hash else None
        else:
            key = release_key_hint
        found = rel if rel and key == rel.release_key else None
        signer_key = (
            KeyRecord(found.signer, PUB, self.key_status, 1, 0, RevocationReason.NONE, "0x" + "00" * 20)
            if found else None
        )  # fmt: skip
        return ChainSnapshot(
            42, CHAIN_ID, REGISTRY, key, found, self.publisher if found else None, signer_key,
            [found.signer] if found else [],
        )  # fmt: skip


def test_core_020_trusted_with_all_dimensions() -> None:
    res = evaluate(ObservedState(FILE, _manifest()), FakeSource(_release()))
    body = res.to_json()
    assert res.verdict == "TRUSTED" and res.blk_code == "BLK-VERIFY-000"
    assert body["dimensions"] == {
        "authenticity": "VALID",
        "currentTrust": {"publisherStatus": "ACTIVE", "keyStatus": "ACTIVE", "signer": address_of(KEY_A)},
        "approval": {"releaseStatus": "APPROVED"},
    }
    assert body["integrity"] == "MATCH" and body["chainBlockNumber"] == 42 and body["updateKind"] == "INSTALL"
    assert [c["step"] for c in body["checks"]] == ["1", "2", "3", "4", "5a", "5b", "6"]
    assert all(c["result"] == "PASS" for c in body["checks"])


def test_core_021_unknown_release() -> None:
    unknown = sha256_hex(b"some other file")
    res = evaluate(ObservedState(unknown), FakeSource(_release()))
    assert res.verdict == "UNKNOWN_RELEASE" and res.release_key is None and res.authenticity == "NOT_CHECKED"
    # ShadowWare manifest claims SW-001 #1 but nothing is registered at that key
    fake = _manifest(SHADOW, file_hash=unknown)
    res = evaluate(ObservedState(unknown, fake), FakeSource(None))
    assert res.verdict == "UNKNOWN_RELEASE" and res.authenticity == "INVALID"
    assert res.to_json()["dimensions"]["currentTrust"]["publisherStatus"] is None


def test_core_022_hash_mismatch() -> None:
    tampered = sha256_hex(b"NovaEditor-1.0.0 installer bytes + injected")
    res = evaluate(ObservedState(tampered, _manifest()), FakeSource(_release()))
    assert res.verdict == "HASH_MISMATCH" and res.integrity == "MISMATCH" and res.authenticity == "VALID"
    assert FILE in res.user_message and tampered in res.user_message


def test_core_028_not_approved_signature_valid_publisher_active_release_pending() -> None:
    res = evaluate(ObservedState(FILE, _manifest()), FakeSource(_release(ReleaseStatus.PENDING)))
    assert res.verdict == "NOT_APPROVED"
    assert (res.authenticity, res.publisher_status, res.release_status) == ("VALID", "ACTIVE", "PENDING")
    # later steps are still evaluated and recorded (docs/05 section 3)
    assert {c.step: c.result for c in res.checks}["5b"] == "PASS"


def test_core_033_absent_or_invalid_manifest_resolves_by_file_hash() -> None:
    source = FakeSource(_release())
    res = evaluate(ObservedState(FILE, None, manifest_invalid=True), source)
    assert res.verdict == "TRUSTED" and source.calls == [(None, FILE)]
    assert res.checks[0].detail and "BLK-VERIFY-011" in res.checks[0].detail
    assert res.authenticity == "VALID"


def test_core_051_manifest_schema() -> None:
    good = _manifest().to_json()
    assert parse_manifest(good) == _manifest()
    for mutate in (
        lambda d: d.pop("signature"),
        lambda d: d.update(extra="field"),
        lambda d: d.update(releaseSequence=0),
        lambda d: d.update(fileHash="0xABC"),
        lambda d: d.update(schema="other"),
        lambda d: d.update(releaseSequence=1.0),
    ):
        bad = dict(good)
        mutate(bad)
        with pytest.raises(ValueError):
            parse_manifest(bad)
