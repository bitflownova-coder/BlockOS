"""Verification engine unit tests with an in-memory snapshot source.

TEST-CORE-020 ... 033 and 051 (every VerificationCode, VERIFICATION_UNAVAILABLE, precedence and signer history).
On-chain conformance of the same rules is TEST-INT-010 (tests/integration/test_conformance.py).
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.chain_reader import (
    CONTRACT_NAMES,
    ChainReader,
    ChainSnapshot,
    ContractRef,
    Deployments,
    KeyRecord,
    PublisherRecord,
    ReleaseRecord,
)
from blockos_core.enums import (
    VERIFICATION_UNAVAILABLE,
    KeyStatus,
    PublisherStatus,
    ReleaseStatus,
    RevocationReason,
)
from blockos_core.errors import BlockOSError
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
FILE_V2 = sha256_hex(b"NovaEditor-1.1.0 installer bytes")
KEY_B = keccak_text("BlockOS LOCAL-TEST-ONLY vector key B")


def _release(status: ReleaseStatus = ReleaseStatus.APPROVED, key: bytes = KEY_A) -> ReleaseRecord:
    fields = ReleaseFields(SW, 1, "1.0.0", FILE, ids.ZERO32)
    sig = sign_digest(key, release_digest(CHAIN_ID, REGISTRY, fields))
    return ReleaseRecord(
        ids.release_key(SW, 1), SW, 1, "1.0.0", FILE, ids.ZERO32, PUB, address_of(key), sig, status,
        100, 110 if status == ReleaseStatus.APPROVED else 0, 0, RevocationReason.NONE,
    )  # fmt: skip


def _release_v2(key: bytes = KEY_A) -> ReleaseRecord:
    """SW-001 #2 (1.1.0), linked to #1."""
    prev = ids.release_key(SW, 1)
    fields = ReleaseFields(SW, 2, "1.1.0", FILE_V2, prev)
    sig = sign_digest(key, release_digest(CHAIN_ID, REGISTRY, fields))
    return ReleaseRecord(
        ids.release_key(SW, 2), SW, 2, "1.1.0", FILE_V2, prev, PUB, address_of(key), sig,
        ReleaseStatus.APPROVED, 120, 130, 0, RevocationReason.NONE,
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
                 key_status: KeyStatus = KeyStatus.ACTIVE, history: list[str] | None = None) -> None:  # fmt: skip
        self.release = release
        self.publisher = PublisherRecord(PUB, "NovaSoft Demo Ltd", ids.ZERO32, publisher_status, 1, 1)
        self.key_status = key_status
        self.history = history
        self.calls: list[tuple[str | None, str]] = []

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        self.calls.append((release_key_hint, file_hash))
        rel = self.release
        if release_key_hint is None:
            key = rel.release_key if rel and rel.file_hash == file_hash else None
        else:
            key = release_key_hint
        found = rel if rel and key == rel.release_key else None
        revoked = self.key_status == KeyStatus.REVOKED
        signer_key = (
            KeyRecord(found.signer, PUB, self.key_status, 1, 50 if revoked else 0,
                      RevocationReason.COMPROMISED if revoked else RevocationReason.NONE,
                      address_of(KEY_B) if revoked else "0x" + "00" * 20)
            if found else None
        )  # fmt: skip
        history = self.history if self.history is not None else ([found.signer] if found else [])
        return ChainSnapshot(
            42, CHAIN_ID, REGISTRY, key, found, self.publisher if found else None, signer_key,
            history if found else [],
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


def _steps(res: Any) -> dict[str, str]:
    return {c.step: c.result for c in res.checks}


def _detail(res: Any, step: str) -> str:
    return next(c for c in res.checks if c.step == step).detail or ""


def test_core_023_bad_signature() -> None:
    # (a) manifest metadata edited after signing (the version string)
    res = evaluate(ObservedState(FILE, _manifest(version="1.0.1")), FakeSource(_release()))
    assert res.verdict == "BAD_SIGNATURE" and res.authenticity == "INVALID"
    assert "version" in _detail(res, "5a")
    # (b) manifest signed by a key that is not in the release signer history
    res = evaluate(ObservedState(FILE, _manifest(SHADOW, signer=address_of(SHADOW))), FakeSource(_release()))
    assert res.verdict == "BAD_SIGNATURE" and "not in the release signer history" in _detail(res, "5a")
    # (c) on-chain signature inconsistent with the on-chain signer (mocked snapshot)
    forged = replace(_release(), signer=address_of(SHADOW))
    res = evaluate(ObservedState(FILE), FakeSource(forged, history=[address_of(SHADOW)]))
    assert res.verdict == "BAD_SIGNATURE" and "does not recover" in _detail(res, "5a")
    # (d) docs/05 section 8 row 3b: tampered file, manifest fileHash edited to match -> 5a precedes 5b
    tampered = sha256_hex(b"NovaEditor-1.0.0 installer bytes + injected")
    res = evaluate(ObservedState(tampered, _manifest(file_hash=tampered)), FakeSource(_release()))
    assert (res.verdict, res.authenticity, res.integrity) == ("BAD_SIGNATURE", "INVALID", "MISMATCH")


def test_core_024_key_revoked_authenticity_still_valid() -> None:
    res = evaluate(ObservedState(FILE, _manifest()), FakeSource(_release(), key_status=KeyStatus.REVOKED))
    assert res.verdict == "KEY_REVOKED" and res.blk_code == "BLK-VERIFY-004"
    assert (res.authenticity, res.publisher_status, res.key_status, res.release_status) == (
        "VALID", "ACTIVE", "REVOKED", "APPROVED",
    )  # fmt: skip
    assert "COMPROMISED" in _detail(res, "4") and address_of(KEY_B) in _detail(res, "4")


def test_core_025_publisher_suspended() -> None:
    res = evaluate(ObservedState(FILE, _manifest()), FakeSource(_release(), PublisherStatus.SUSPENDED))
    assert res.verdict == "PUBLISHER_SUSPENDED" and res.blk_code == "BLK-VERIFY-005"
    assert res.authenticity == "VALID" and res.publisher_status == "SUSPENDED"


def test_core_026_publisher_revoked() -> None:
    res = evaluate(
        ObservedState(FILE, _manifest()),
        FakeSource(_release(), PublisherStatus.REVOKED, key_status=KeyStatus.REVOKED),
    )
    assert res.verdict == "PUBLISHER_REVOKED" and res.blk_code == "BLK-VERIFY-006"
    assert _steps(res)["4"] == "FAIL"  # recorded even though step 3 decided the verdict


def test_core_027_release_revoked() -> None:
    res = evaluate(ObservedState(FILE, _manifest()), FakeSource(_release(ReleaseStatus.REVOKED)))
    assert res.verdict == "RELEASE_REVOKED" and res.blk_code == "BLK-VERIFY-008"
    assert res.release_status == "REVOKED" and res.integrity == "MATCH"


def test_core_029_downgrade_reinstall_update() -> None:
    v1 = FakeSource(_release())
    res = evaluate(ObservedState(FILE, _manifest(), installed_sequence=2), v1)
    assert res.verdict == "DOWNGRADE" and res.update_kind == "DOWNGRADE" and res.blk_code == "BLK-VERIFY-009"
    assert "sequence 2 to 1" in res.user_message
    res = evaluate(ObservedState(FILE, _manifest(), installed_sequence=1), v1)
    assert res.verdict == "TRUSTED" and res.update_kind == "REINSTALL"
    res = evaluate(ObservedState(FILE_V2, None, installed_sequence=1), FakeSource(_release_v2()))
    assert res.verdict == "TRUSTED" and res.update_kind == "UPDATE" and res.release_sequence == 2


class _Failing:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        raise self.exc


def test_core_030_verification_unavailable_fails_closed() -> None:
    for code in ("BLK-CHAIN-001", "BLK-CHAIN-002"):  # refused / timeout
        res = evaluate(ObservedState(FILE, _manifest()), _Failing(BlockOSError(code, "down")))
        assert res.verdict == VERIFICATION_UNAVAILABLE and res.blk_code == "BLK-VERIFY-010"
        assert (res.authenticity, res.integrity, res.chain_block_number) == (
            "NOT_CHECKED",
            "NOT_CHECKED",
            None,
        )
        assert res.checks[-1].step == "0" and code in (res.checks[-1].detail or "")
        assert res.release_key == ids.release_key(SW, 1)  # the claimed key is still reported
    # an unexpected exception is a bug: BLK-VERIFY-012, never TRUSTED
    res = evaluate(ObservedState(FILE), _Failing(RuntimeError("boom")))
    assert res.verdict == VERIFICATION_UNAVAILABLE and res.blk_code == "BLK-VERIFY-012"
    # a real ChainReader against a closed port reports BLK-CHAIN-001
    refs = {name: ContractRef(REGISTRY, 1) for name in CONTRACT_NAMES}
    reader = ChainReader("http://127.0.0.1:1", Deployments(CHAIN_ID, "1.0.0", refs, Path("unused.json")))
    res = evaluate(ObservedState(FILE), reader)
    assert res.verdict == VERIFICATION_UNAVAILABLE and "BLK-CHAIN-001" in (res.checks[-1].detail or "")


TAMPERED = sha256_hex(b"tampered")


@pytest.mark.parametrize(
    ("release_status", "publisher_status", "key_status", "file_hash", "installed", "expected"),
    [
        (ReleaseStatus.REVOKED, PublisherStatus.SUSPENDED, KeyStatus.REVOKED, TAMPERED, 5, "RELEASE_REVOKED"),
        (ReleaseStatus.PENDING, PublisherStatus.ACTIVE, KeyStatus.REVOKED, TAMPERED, 0, "NOT_APPROVED"),
        (ReleaseStatus.APPROVED, PublisherStatus.REVOKED, KeyStatus.REVOKED, FILE, 0, "PUBLISHER_REVOKED"),
        (
            ReleaseStatus.APPROVED,
            PublisherStatus.SUSPENDED,
            KeyStatus.REVOKED,
            FILE,
            5,
            "PUBLISHER_SUSPENDED",
        ),
        (ReleaseStatus.APPROVED, PublisherStatus.ACTIVE, KeyStatus.REVOKED, TAMPERED, 5, "KEY_REVOKED"),
        (ReleaseStatus.APPROVED, PublisherStatus.ACTIVE, KeyStatus.ACTIVE, TAMPERED, 5, "HASH_MISMATCH"),
        (ReleaseStatus.APPROVED, PublisherStatus.ACTIVE, KeyStatus.ACTIVE, FILE, 5, "DOWNGRADE"),
    ],
)
def test_core_031_check_order_precedence(
    release_status: ReleaseStatus, publisher_status: PublisherStatus, key_status: KeyStatus,
    file_hash: str, installed: int, expected: str,
) -> None:  # fmt: skip
    # The genuine manifest identifies the release, so every step has inputs even for a tampered file.
    res = evaluate(
        ObservedState(file_hash, _manifest(), installed_sequence=installed),
        FakeSource(_release(release_status), publisher_status, key_status),
    )
    assert res.verdict == expected
    assert [c.step for c in res.checks] == ["1", "2", "3", "4", "5a", "5b", "6"]


def test_core_031_all_failing_checks_are_recorded() -> None:
    res = evaluate(
        ObservedState(TAMPERED, _manifest(), installed_sequence=5),
        FakeSource(_release(ReleaseStatus.REVOKED), PublisherStatus.SUSPENDED, KeyStatus.REVOKED),
    )
    assert res.verdict == "RELEASE_REVOKED"
    assert _steps(res) == {
        "1": "PASS",
        "2": "FAIL",
        "3": "FAIL",
        "4": "FAIL",
        "5a": "PASS",
        "5b": "FAIL",
        "6": "FAIL",
    }


def test_core_032_manifest_from_earlier_signer_accepted_after_resign() -> None:
    # Re-signed by KEY-B: the current signer is B and the history is [A, B]; the artefact keeps KEY-A's manifest.
    fields = ReleaseFields(SW, 1, "1.0.0", FILE, ids.ZERO32)
    resigned = replace(_release(), signer=address_of(KEY_B),
                       signature=sign_digest(KEY_B, release_digest(CHAIN_ID, REGISTRY, fields)))  # fmt: skip
    history = [address_of(KEY_A), address_of(KEY_B)]
    res = evaluate(ObservedState(FILE, _manifest(KEY_A)), FakeSource(resigned, history=history))
    assert res.verdict == "TRUSTED" and res.authenticity == "VALID" and res.signer == address_of(KEY_B)
    # a re-signed release is PENDING again until re-approved (docs/05 section 8 row 6b)
    pending = replace(resigned, status=ReleaseStatus.PENDING)
    res = evaluate(ObservedState(FILE, _manifest(KEY_A)), FakeSource(pending, history=history))
    assert res.verdict == "NOT_APPROVED" and res.authenticity == "VALID"


def test_trust_only_reevaluation_does_not_rehash() -> None:
    from blockos_core.verification import evaluate_trust_only

    rk = ids.release_key(SW, 1)
    res = evaluate_trust_only(rk, FakeSource(_release()))
    assert res.verdict == "TRUSTED" and res.integrity == "NOT_CHECKED" and res.installed_sequence == 0
    assert _steps(res)["5b"] == "NOT_CHECKED"
    res = evaluate_trust_only(rk, FakeSource(_release(), key_status=KeyStatus.REVOKED))
    assert res.verdict == "KEY_REVOKED" and res.authenticity == "VALID"
    assert evaluate_trust_only(ids.release_key(SW, 9), FakeSource(_release())).verdict == "UNKNOWN_RELEASE"
    res = evaluate_trust_only(rk, _Failing(BlockOSError("BLK-CHAIN-001", "down")))
    assert res.verdict == VERIFICATION_UNAVAILABLE
