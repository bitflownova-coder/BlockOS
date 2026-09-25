"""Verdict evaluation (docs/05): the ONLY implementation of the BlockOS trust decision.

evaluate(observed, source) reads a ChainSnapshot pinned to one block and applies the frozen check order:
  0 chain availability -> VERIFICATION_UNAVAILABLE (API/UI status only)
  1 release exists     -> UNKNOWN_RELEASE
  2 release status     -> RELEASE_REVOKED / NOT_APPROVED
  3 publisher status   -> PUBLISHER_REVOKED / PUBLISHER_SUSPENDED
  4 signing-key status -> KEY_REVOKED
  5a authenticity      -> BAD_SIGNATURE   (off-chain only, A-07)
  5b integrity         -> HASH_MISMATCH
  6 downgrade          -> DOWNGRADE
The verdict is the first failing step; every step with inputs is still evaluated and recorded.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

import jsonschema

from . import canonical, ids
from .chain_reader import ChainSnapshot
from .enums import VERIFICATION_UNAVAILABLE, KeyStatus, PublisherStatus, ReleaseStatus
from .errors import VERIFY_CODE_TO_BLK, BlockOSError
from .signing import ReleaseFields, recover_digest_signer, release_digest

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"
MANIFEST_SCHEMA = "blockos.manifest.v1"

USER_MESSAGES = {
    "TRUSTED": "Verified against the BlockOS ledger. Run `blockos install` to install.",
    "UNKNOWN_RELEASE": "This release does not exist in the trusted release registry. Installation blocked.",
    "RELEASE_REVOKED": "This release was revoked by the security administrator. Installation blocked.",
    "NOT_APPROVED": "Release is registered but not yet approved. Held until approval.",
    "PUBLISHER_REVOKED": "The publisher's trust has been permanently revoked. Installation blocked.",
    "PUBLISHER_SUSPENDED": "The publisher is suspended. Held until reinstated.",
    "KEY_REVOKED": "The signature is valid, but the signing key was revoked. Installation blocked.",
    "BAD_SIGNATURE": "The release signature does not match the trusted record. Installation blocked.",
    "HASH_MISMATCH": "File integrity check failed. Expected {expected}, got {actual}. Installation blocked.",
    "DOWNGRADE": "This would downgrade the installed release (sequence {installed} to {candidate}). Installation blocked.",
    VERIFICATION_UNAVAILABLE: "The trust ledger is unreachable. The file is held until verification is possible.",
}


def user_message(verdict: str, *, expected: str | None = None, actual: str | None = None,
                 installed: int | None = None, candidate: int | None = None) -> str:  # fmt: skip
    """The user-facing message for a verdict (docs/05 section 4); the single source for agent, API and UI."""
    template = USER_MESSAGES[verdict]
    if verdict == "HASH_MISMATCH":
        return template.format(expected=expected or "?", actual=actual or "?")
    if verdict == "DOWNGRADE":
        return template.format(installed="?" if installed is None else installed,
                               candidate="?" if candidate is None else candidate)  # fmt: skip
    return template


class SnapshotSource(Protocol):
    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot: ...


@dataclass(frozen=True)
class ReleaseManifest:
    publisher_id: str
    software_id: str
    release_sequence: int
    version: str
    file_name: str
    file_hash: str
    previous_release_key: str
    release_key: str
    chain_id: int
    software_registry: str
    signer: str
    signature: str

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": MANIFEST_SCHEMA,
            "publisherId": self.publisher_id,
            "softwareId": self.software_id,
            "releaseSequence": self.release_sequence,
            "version": self.version,
            "fileName": self.file_name,
            "fileHash": self.file_hash,
            "previousReleaseKey": self.previous_release_key,
            "releaseKey": self.release_key,
            "chainId": self.chain_id,
            "softwareRegistry": self.software_registry,
            "signer": self.signer,
            "signature": self.signature,
        }


@lru_cache(maxsize=1)
def _manifest_validator() -> jsonschema.Draft202012Validator:
    schema = json.loads((SCHEMA_DIR / "manifest.v1.json").read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(schema)


def parse_manifest(data: Any) -> ReleaseManifest:
    """Validate against schemas/manifest.v1.json. Raises ValueError (BLK-VERIFY-011) when invalid."""
    errors = sorted(_manifest_validator().iter_errors(data), key=lambda e: list(e.path))
    if errors:
        raise ValueError(f"invalid manifest: {errors[0].message}")
    for name in ("releaseSequence", "chainId"):
        if type(data[name]) is not int:  # JSON Schema accepts 1.0 as an integer; canonical data never does
            raise ValueError(f"invalid manifest: {name} must be an integer")
    return ReleaseManifest(
        data["publisherId"], data["softwareId"], data["releaseSequence"], data["version"], data["fileName"],
        data["fileHash"], data["previousReleaseKey"], data["releaseKey"], data["chainId"], data["softwareRegistry"],
        data["signer"], data["signature"],
    )  # fmt: skip


def load_manifest(path: Path) -> ReleaseManifest | None:
    """Parse a sidecar manifest; an unreadable or invalid manifest counts as absent (docs/05 section 1.2)."""
    try:
        return parse_manifest(canonical.loads(path.read_bytes()))
    except (OSError, ValueError):
        return None


@dataclass(frozen=True)
class ObservedState:
    file_hash: str
    manifest: ReleaseManifest | None = None
    installed_sequence: int = 0
    device_id: str | None = None
    manifest_invalid: bool = False


@dataclass
class Check:
    step: str
    name: str
    result: str  # PASS | FAIL | NOT_CHECKED | INFO
    detail: str | None = None


@dataclass
class VerificationResult:
    result_id: str
    correlation_id: str
    verdict: str
    blk_code: str
    release_key: str | None
    software_id: str | None
    release_sequence: int | None
    version: str | None
    authenticity: str
    publisher_status: str | None
    key_status: str | None
    signer: str | None
    release_status: str | None
    integrity: str
    installed_sequence: int
    update_kind: str | None
    chain_block_number: int | None
    evaluated_at: str
    user_message: str
    checks: list[Check] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        """API shape (docs/05 section 3.1)."""
        return {
            "resultId": self.result_id,
            "correlationId": self.correlation_id,
            "verdict": self.verdict,
            "blkCode": self.blk_code,
            "releaseKey": self.release_key,
            "softwareId": self.software_id,
            "releaseSequence": self.release_sequence,
            "version": self.version,
            "dimensions": {
                "authenticity": self.authenticity,
                "currentTrust": {
                    "publisherStatus": self.publisher_status,
                    "keyStatus": self.key_status,
                    "signer": self.signer,
                },
                "approval": {"releaseStatus": self.release_status},
            },
            "integrity": self.integrity,
            "installedSequence": self.installed_sequence,
            "updateKind": self.update_kind,
            "chainBlockNumber": self.chain_block_number,
            "evaluatedAt": self.evaluated_at,
            "checks": [asdict(c) for c in self.checks],
            "userMessage": self.user_message,
        }


def _authenticity(snap: ChainSnapshot, manifest: ReleaseManifest | None) -> tuple[str, str | None]:
    rel = snap.release
    if rel is None:
        return (
            ("INVALID", "manifest signer is not in any signer history") if manifest else ("NOT_CHECKED", None)
        )
    fields = ReleaseFields(
        rel.software_id, rel.release_sequence, rel.version, rel.file_hash, rel.previous_release_key
    )
    digest = release_digest(snap.chain_id, snap.software_registry, fields)
    try:
        if recover_digest_signer(digest, rel.signature) != rel.signer:
            return "INVALID", "on-chain signature does not recover to the on-chain signer"
    except ValueError:
        return "INVALID", "on-chain signature malformed"
    if manifest is None:
        return "VALID", "on-chain signature verified (no manifest)"
    mismatches = [
        name
        for name, ours, theirs in (
            ("softwareId", ids.to_bytes32_hex(manifest.software_id), rel.software_id),
            ("publisherId", ids.to_bytes32_hex(manifest.publisher_id), rel.publisher_id),
            ("releaseSequence", manifest.release_sequence, rel.release_sequence),
            ("version", manifest.version, rel.version),
            ("fileHash", manifest.file_hash, rel.file_hash),
            ("previousReleaseKey", manifest.previous_release_key, rel.previous_release_key),
            ("releaseKey", manifest.release_key, rel.release_key),
            ("chainId", manifest.chain_id, snap.chain_id),
            ("softwareRegistry", manifest.software_registry.lower(), snap.software_registry.lower()),
        )
        if ours != theirs
    ]
    if mismatches:
        return "INVALID", "manifest metadata differs from chain: " + ", ".join(mismatches)
    try:
        manifest_signer = recover_digest_signer(digest, manifest.signature)
    except ValueError:
        return "INVALID", "manifest signature malformed"
    if manifest_signer not in snap.signer_history:
        return "INVALID", f"manifest signer {manifest_signer} is not in the release signer history"
    return "VALID", None


def evaluate(
    observed: ObservedState,
    source: SnapshotSource,
    *,
    result_id: str | None = None,
    correlation_id: str | None = None,
) -> VerificationResult:
    """Apply the frozen check order. Never raises: failures become VERIFICATION_UNAVAILABLE (fail closed)."""
    rid = result_id or str(uuid.uuid4())
    cid = correlation_id or str(uuid.uuid4())
    manifest = observed.manifest
    hint = ids.release_key(manifest.software_id, manifest.release_sequence) if manifest else None
    checks: list[Check] = []
    if observed.manifest_invalid:
        checks.append(Check("0b", "manifest", "INFO", "BLK-VERIFY-011 manifest absent or invalid"))
    try:
        snap = source.snapshot(hint, observed.file_hash)
    except BlockOSError as exc:
        return _unavailable(rid, cid, observed, checks, exc.code, exc.message)
    except Exception as exc:  # docs/05 section 3 note 5: a bug must never produce TRUSTED
        return _unavailable(
            rid, cid, observed, checks, "BLK-VERIFY-012", f"internal verification error: {exc}"
        )

    rel, pub, key = snap.release, snap.publisher, snap.signer_key
    failures: list[str] = []

    def record(step: str, name: str, ok: bool | None, detail: str | None, verdict: str | None = None) -> None:
        result = "NOT_CHECKED" if ok is None else ("PASS" if ok else "FAIL")
        checks.append(Check(step, name, result, detail))
        if ok is False and verdict:
            failures.append(verdict)

    record("1", "release_exists", rel is not None, snap.resolved_release_key, "UNKNOWN_RELEASE")
    if rel is not None:
        status_verdict = {ReleaseStatus.REVOKED: "RELEASE_REVOKED", ReleaseStatus.PENDING: "NOT_APPROVED"}
        record("2", "release_status", rel.status == ReleaseStatus.APPROVED, rel.status.name,
               status_verdict.get(rel.status))  # fmt: skip
        pub_ok = pub is not None and pub.status == PublisherStatus.ACTIVE
        pub_verdict = (
            "PUBLISHER_SUSPENDED" if pub and pub.status == PublisherStatus.SUSPENDED else "PUBLISHER_REVOKED"
        )
        record("3", "publisher_status", pub_ok, pub.status.name if pub else "MISSING", pub_verdict)
        key_ok = key is not None and key.status == KeyStatus.ACTIVE
        key_detail = key.status.name if key else "MISSING"
        if key and key.status == KeyStatus.REVOKED:
            key_detail = f"REVOKED ({key.reason.name}) replaced by {key.replacement}"
        record("4", "key_status", key_ok, key_detail, "KEY_REVOKED")
    authenticity, auth_detail = _authenticity(snap, manifest)
    record("5a", "authenticity", None if authenticity == "NOT_CHECKED" else authenticity == "VALID", auth_detail,
           "BAD_SIGNATURE" if rel is not None else None)  # fmt: skip
    integrity = "NOT_CHECKED"
    update_kind: str | None = None
    if rel is not None:
        integrity = "MATCH" if observed.file_hash.lower() == rel.file_hash else "MISMATCH"
        record("5b", "integrity", integrity == "MATCH", f"expected {rel.file_hash}, got {observed.file_hash.lower()}",
               "HASH_MISMATCH")  # fmt: skip
        installed = observed.installed_sequence
        update_kind = (
            "INSTALL" if installed == 0 else "REINSTALL" if installed == rel.release_sequence
            else "UPDATE" if installed < rel.release_sequence else "DOWNGRADE"
        )  # fmt: skip
        record("6", "downgrade", installed <= rel.release_sequence,
               f"{update_kind} {installed} -> {rel.release_sequence}", "DOWNGRADE")  # fmt: skip

    verdict = failures[0] if failures else "TRUSTED"
    message = user_message(
        verdict, expected=rel.file_hash if rel else None, actual=observed.file_hash.lower(),
        installed=observed.installed_sequence, candidate=rel.release_sequence if rel else None,
    )  # fmt: skip
    return VerificationResult(
        result_id=rid,
        correlation_id=cid,
        verdict=verdict,
        blk_code=VERIFY_CODE_TO_BLK[verdict],
        release_key=snap.resolved_release_key,
        software_id=ids.from_bytes32(rel.software_id)
        if rel
        else (manifest.software_id if manifest else None),
        release_sequence=rel.release_sequence if rel else (manifest.release_sequence if manifest else None),
        version=rel.version if rel else (manifest.version if manifest else None),
        authenticity=authenticity,
        publisher_status=pub.status.name if pub else None,
        key_status=key.status.name if key else None,
        signer=rel.signer if rel else None,
        release_status=rel.status.name if rel else None,
        integrity=integrity,
        installed_sequence=observed.installed_sequence,
        update_kind=update_kind,
        chain_block_number=snap.block_number,
        evaluated_at=canonical.now(),
        user_message=message,
        checks=checks,
    )


def _unavailable(
    rid: str, cid: str, observed: ObservedState, checks: list[Check], code: str, detail: str
) -> VerificationResult:
    checks.append(Check("0", "chain_availability", "FAIL", f"{code} {detail}"))
    manifest = observed.manifest
    return VerificationResult(
        result_id=rid,
        correlation_id=cid,
        verdict=VERIFICATION_UNAVAILABLE,
        blk_code="BLK-VERIFY-012"
        if code == "BLK-VERIFY-012"
        else VERIFY_CODE_TO_BLK[VERIFICATION_UNAVAILABLE],
        release_key=ids.release_key(manifest.software_id, manifest.release_sequence) if manifest else None,
        software_id=manifest.software_id if manifest else None,
        release_sequence=manifest.release_sequence if manifest else None,
        version=manifest.version if manifest else None,
        authenticity="NOT_CHECKED",
        publisher_status=None,
        key_status=None,
        signer=None,
        release_status=None,
        integrity="NOT_CHECKED",
        installed_sequence=observed.installed_sequence,
        update_kind=None,
        chain_block_number=None,
        evaluated_at=canonical.now(),
        user_message=USER_MESSAGES[VERIFICATION_UNAVAILABLE],
        checks=checks,
    )


class _FixedSnapshot:
    def __init__(self, snap: ChainSnapshot) -> None:
        self.snap = snap

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        return self.snap


class _Failed:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        raise self.exc


def evaluate_trust_only(
    release_key: str, source: SnapshotSource, *, correlation_id: str | None = None
) -> VerificationResult:
    """Trust-only re-evaluation of an installed release (docs/05 section 6, FR-044).

    The same frozen check order, with the observed hash set to the on-chain fileHash: files already on disk are
    not re-hashed (a documented limitation), so integrity is NOT_CHECKED and installed_sequence is 0."""
    try:
        snap = source.snapshot(release_key, ids.ZERO32)
    except Exception as exc:  # evaluate() maps it to VERIFICATION_UNAVAILABLE (fail closed)
        return evaluate(ObservedState(ids.ZERO32), _Failed(exc), correlation_id=correlation_id)
    file_hash = snap.release.file_hash if snap.release else ids.ZERO32
    result = evaluate(ObservedState(file_hash), _FixedSnapshot(snap), correlation_id=correlation_id)
    result.integrity = "NOT_CHECKED"
    for check in result.checks:
        if check.step == "5b":
            check.result = "NOT_CHECKED"
            check.detail = "trust-only re-evaluation: the installed file is not re-hashed"
    return result
