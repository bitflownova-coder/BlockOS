"""Gatekeeper (docs/06 section 5, docs/05 section 4, installer state machine docs/15 section 6.5).

watch -> stable 2 s -> manifest pairing (<= 5 s) -> DETECTED -> STAGING (move, read-only, placeholder) ->
VERIFYING (sha256 + evaluate) -> TRUSTED | HELD | PENDING_CHAIN | QUARANTINED.
The verdict itself comes only from blockos_core.verification.evaluate() against the chain.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import stat
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from blockos_core import canonical
from blockos_core.chain_reader import ChainSnapshot
from blockos_core.enums import VERIFICATION_UNAVAILABLE
from blockos_core.errors import BlockOSError
from blockos_core.hashing import sha256_file
from blockos_core.verification import (
    ObservedState,
    ReleaseManifest,
    VerificationResult,
    evaluate,
    parse_manifest,
)

from .config import IGNORED_SUFFIXES, MANIFEST_SUFFIX, MAX_INSTALLER_BYTES, PLACEHOLDER_SUFFIX, AgentConfig
from .spool import Spool, StagedFile

log = logging.getLogger("blockos.agent.gatekeeper")

HOLDS = frozenset({"NOT_APPROVED", "PUBLISHER_SUSPENDED"})
CRITICAL_VERDICTS = frozenset({"HASH_MISMATCH", "BAD_SIGNATURE"})
REVERIFY_STATES = ("HELD", "PENDING_CHAIN")


class Source(Protocol):
    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot: ...

    def block_number(self) -> int: ...


def installer_state(verdict: str) -> str:
    """Decision matrix (docs/05 section 4): verdict -> installer state."""
    if verdict == "TRUSTED":
        return "TRUSTED"
    if verdict in HOLDS:
        return "HELD"
    if verdict == VERIFICATION_UNAVAILABLE:
        return "PENDING_CHAIN"
    return "QUARANTINED"


def event_severity(verdict: str) -> str:
    """VERIFICATION_RESULT severity (docs/16 section 3.5)."""
    if verdict == "TRUSTED":
        return "INFO"
    if verdict in HOLDS or verdict == VERIFICATION_UNAVAILABLE:
        return "WARNING"
    return "CRITICAL" if verdict in CRITICAL_VERDICTS else "HIGH"


def is_installer_candidate(path: Path, cfg: AgentConfig) -> bool:
    name = path.name.lower()
    if name.startswith("~$") or name.endswith(IGNORED_SUFFIXES) or name.endswith(MANIFEST_SUFFIX):
        return False
    if name.endswith(PLACEHOLDER_SUFFIX) or path.suffix.lower() not in cfg.installer_extensions:
        return False
    try:  # never re-detect our own staging or quarantine folders
        resolved = path.resolve()
        return not any(resolved.is_relative_to(d.resolve()) for d in (cfg.staging_dir, cfg.quarantine_dir))
    except OSError:
        return False


def can_open_exclusively(path: Path) -> bool:
    """The file is complete when no other process holds it (docs/06 section 5.1)."""
    try:
        import win32file

        handle = win32file.CreateFile(
            str(path), win32file.GENERIC_READ, 0, None, win32file.OPEN_EXISTING, 0, None
        )
        handle.Close()
        return True
    except ImportError:  # non-Windows development hosts
        try:
            with path.open("rb"):
                return True
        except OSError:
            return False
    except Exception:  # pywintypes.error: sharing violation, access denied, vanished
        return False


@dataclass
class _Candidate:
    size: int
    mtime: float
    unchanged_since: float
    stable_at: float | None = None


class Gatekeeper:
    def __init__(self, cfg: AgentConfig, spool: Spool, source: Source,
                 clock: Callable[[], float] = time.monotonic) -> None:  # fmt: skip
        self.cfg = cfg
        self.spool = spool
        self.source = source
        self.clock = clock
        self.t = cfg.timings
        self._lock = threading.RLock()
        self._candidates: dict[Path, _Candidate] = {}
        self._last_verified: dict[str, float] = {}
        self._last_block: int | None = None
        self._next_block_poll = 0.0
        self._handled_reverify_request = spool.get("reverify_requested")

    # -- detection --------------------------------------------------------------------------------------
    def notice(self, path: Path) -> None:
        """Called by the watcher (any thread) for created/modified/moved-in files."""
        if not is_installer_candidate(path, self.cfg):
            return
        with self._lock:
            self._candidates.pop(path, None)  # any change restarts the stability window
            try:
                st = path.stat()
            except OSError:
                return
            self._candidates[path] = _Candidate(st.st_size, st.st_mtime, self.clock())

    def _check_candidates(self) -> list[tuple[Path, Path | None]]:
        ready: list[tuple[Path, Path | None]] = []
        now = self.clock()
        with self._lock:
            for path, cand in list(self._candidates.items()):
                try:
                    st = path.stat()
                except OSError:
                    del self._candidates[path]  # vanished (moved away or deleted)
                    continue
                if (st.st_size, st.st_mtime) != (cand.size, cand.mtime):
                    self._candidates[path] = _Candidate(st.st_size, st.st_mtime, now)
                    continue
                if cand.stable_at is None:
                    if now - cand.unchanged_since < self.t.stability_s or not can_open_exclusively(path):
                        continue
                    if st.st_size == 0 or st.st_size > MAX_INSTALLER_BYTES:
                        del self._candidates[
                            path
                        ]  # ignored (docs/06 section 5.1); a later write re-notices it
                        continue
                    cand.stable_at = now
                manifest = path.with_name(path.name + MANIFEST_SUFFIX)
                manifest_ready = manifest.is_file() and _read_manifest(manifest)[1] is not None
                if manifest_ready or now - cand.stable_at >= self.t.manifest_wait_s:
                    del self._candidates[path]
                    ready.append((path, manifest if manifest.is_file() else None))
        return ready

    # -- staging ------------------------------------------------------------------------------------------
    def stage(self, path: Path, manifest: Path | None) -> str | None:
        """DETECTED -> STAGING -> VERIFYING. Returns the stagingId (None if the move failed: BLK-AGENT-007)."""
        staging_id = str(uuid.uuid4())
        target_dir = self.cfg.staging_dir / staging_id
        size = path.stat().st_size
        self.spool.add_staged({
            "staging_id": staging_id, "original_path": str(path), "staged_path": str(target_dir / path.name),
            "file_name": path.name, "file_size": size, "state": "DETECTED",
        })  # fmt: skip
        self.spool.append_event("INSTALLER_DETECTED", "gatekeeper", "INFO", {
            "stagingId": staging_id, "originalPath": str(path), "fileName": path.name, "sizeBytes": size,
            "manifestPresent": manifest is not None,
        })  # fmt: skip
        self.spool.update_staged(staging_id, state="STAGING")
        target_dir.mkdir(parents=True, exist_ok=True)
        staged = target_dir / path.name
        for attempt in range(self.t.move_retries + 1):
            try:
                shutil.move(str(path), str(staged))
                break
            except OSError as exc:
                if attempt == self.t.move_retries:
                    log.warning(
                        "staging move failed",
                        extra={"code": "BLK-AGENT-007", "path": str(path), "error": str(exc)},
                    )
                    shutil.rmtree(target_dir, ignore_errors=True)
                    self.spool.update_staged(staging_id, staged_path=str(path))
                    return None  # left in place; direct execution is detected in M5 (ALR-11)
                time.sleep(self.t.move_retry_delay_s)
        manifest_text = None
        if manifest is not None:
            manifest_text = manifest.read_text(encoding="utf-8", errors="replace")
            shutil.move(str(manifest), str(target_dir / manifest.name))
        os.chmod(staged, stat.S_IREAD)
        _write_placeholder(path, staging_id)
        parsed = _read_manifest_text(manifest_text)
        self.spool.update_staged(
            staging_id, manifest_json=manifest_text,
            claimed_release_key=parsed.release_key if parsed else None,
        )  # fmt: skip
        return staging_id

    # -- verification ------------------------------------------------------------------------------------------
    def verify(self, staging_id: str) -> VerificationResult:
        """VERIFYING -> matrix state; appends VERIFICATION_RESULT and queues the result for upload."""
        row = self.spool.staged(staging_id)
        if row is None:
            raise LookupError(f"unknown staging id {staging_id}")
        self.spool.update_staged(staging_id, state="VERIFYING")
        staged = Path(row.staged_path)
        file_hash = sha256_file(staged)
        result = self.evaluate_file(file_hash, row.manifest_json)
        state = installer_state(result.verdict)
        fields: dict[str, Any] = {"state": state, "verdict": result.verdict, "file_hash": file_hash,
                                  "result_json": json.dumps(result.to_json()), "verify_attempts": row.verify_attempts + 1}  # fmt: skip
        if state == "QUARANTINED":
            fields["staged_path"] = str(self.quarantine(row, result))
        self.spool.update_staged(staging_id, **fields)
        self._last_verified[staging_id] = self.clock()
        self.record_result(staging_id, row.file_name, file_hash, result, state)
        return result

    def evaluate_file(self, file_hash: str, manifest_json: str | None) -> VerificationResult:
        manifest = _read_manifest_text(manifest_json)
        invalid = manifest_json is not None and manifest is None
        installed = self.spool.installed_sequence(manifest.software_id) if manifest else 0
        result = evaluate(
            ObservedState(file_hash, manifest, installed, self.cfg.device_id, invalid), self.source
        )
        if manifest is None and result.software_id:
            # Resolved by hash: the downgrade input is the installed sequence of the resolved software (05 note 4).
            installed = self.spool.installed_sequence(result.software_id)
            if installed:
                result = evaluate(
                    ObservedState(file_hash, None, installed, self.cfg.device_id, invalid), self.source
                )
        return result

    def record_result(self, staging_id: str, file_name: str, file_hash: str, result: VerificationResult,
                      state: str) -> None:  # fmt: skip
        body = result.to_json()
        self.spool.append_event("VERIFICATION_RESULT", "gatekeeper", event_severity(result.verdict), {
            "resultId": result.result_id, "stagingId": staging_id, "fileName": file_name, "fileHash": file_hash,
            "releaseKey": result.release_key, "verdict": result.verdict, "authenticity": result.authenticity,
            "publisherStatus": result.publisher_status, "keyStatus": result.key_status,
            "releaseStatus": result.release_status, "integrity": result.integrity,
            "installedSequence": result.installed_sequence, "chainBlockNumber": result.chain_block_number,
            "installerState": state,
        })  # fmt: skip
        self.spool.enqueue("VERIFICATION", result.result_id, {
            **body, "deviceId": self.cfg.device_id, "stagingId": staging_id, "fileName": file_name,
            "fileHash": file_hash, "installerState": state,
        })  # fmt: skip
        log.info("verdict", extra={"stagingId": staging_id, "verdict": result.verdict, "installerState": state,
                                   "releaseKey": result.release_key, "correlationId": result.correlation_id,
                                   "deviceId": self.cfg.device_id})  # fmt: skip

    def quarantine(self, row: StagedFile, result: VerificationResult) -> Path:
        source_dir = Path(row.staged_path).parent
        target_dir = self.cfg.quarantine_dir / row.staging_id
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source_dir), str(target_dir))
        (target_dir / "quarantine.json").write_text(json.dumps(result.to_json(), indent=2), encoding="utf-8")
        return target_dir / row.file_name

    # -- scheduling ------------------------------------------------------------------------------------------
    def request_reverify(self) -> None:
        """Operator trigger (`blockos-agent status --reverify`), picked up by the running agent."""
        self.spool.set(reverify_requested=canonical.now())

    def due_for_reverify(self) -> list[str]:
        now = self.clock()
        pending = self.spool.staged_in(*REVERIFY_STATES)
        if not pending:
            return []
        operator = self.spool.get("reverify_requested")
        forced = operator is not None and operator != self._handled_reverify_request
        if forced:
            self._handled_reverify_request = operator
        block_changed = False
        if any(r.state == "HELD" for r in pending) and now >= self._next_block_poll:
            self._next_block_poll = now + self.t.block_poll_s
            try:
                block = self.source.block_number()
                block_changed = self._last_block is not None and block > self._last_block
                self._last_block = block
            except BlockOSError:
                pass
        due = []
        for r in pending:
            last = self._last_verified.get(r.staging_id)
            interval = self.t.reverify_held_s if r.state == "HELD" else self.t.reverify_pending_s
            if forced or last is None or now - last >= interval or (r.state == "HELD" and block_changed):
                due.append(r.staging_id)
        return due

    def tick(self) -> None:
        for path, manifest in self._check_candidates():
            try:
                staging_id = self.stage(path, manifest)
                if staging_id:
                    self.verify(staging_id)
            except Exception:
                log.exception("gatekeeper failed on %s", path, extra={"code": "BLK-AGENT-012"})
        for staging_id in self.due_for_reverify():
            try:
                self.verify(staging_id)
            except Exception:
                log.exception("re-verification failed for %s", staging_id, extra={"code": "BLK-AGENT-012"})


def _read_manifest(path: Path) -> tuple[str | None, ReleaseManifest | None]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None, None
    return text, _read_manifest_text(text)


def _read_manifest_text(text: str | None) -> ReleaseManifest | None:
    """Missing, unreadable or schema-invalid manifests count as absent (docs/05 section 1.2)."""
    if text is None:
        return None
    try:
        return parse_manifest(canonical.loads(text))
    except (ValueError, TypeError):
        return None


def _write_placeholder(original: Path, staging_id: str) -> None:
    note = original.with_name(original.name + PLACEHOLDER_SUFFIX)
    try:
        note.write_text(
            f"BlockOS held '{original.name}' for verification before installation.\n"
            f"Staging id: {staging_id}\n"
            "Check its status with:  blockos-agent status\n"
            f"Install it (only if TRUSTED) with:  blockos install {staging_id}\n",
            encoding="utf-8",
        )
    except OSError:
        log.warning("could not write placeholder for %s", original, extra={"code": "BLK-AGENT-007"})
