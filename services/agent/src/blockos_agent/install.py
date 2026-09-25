"""`blockos install <stagingId|path>` (docs/06 section 5.3): re-verify at a fresh block, launch only TRUSTED,
record the installation on chain with the device key.

Exit codes: 0 installed; 1 the installer ran but failed (INSTALL_FAILED); 2 refused (not TRUSTED); 3 usage error.
"""

from __future__ import annotations

import logging
import os
import secrets
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from blockos_core import canonical
from blockos_core.enums import VERIFICATION_UNAVAILABLE, VerificationCode
from blockos_core.errors import BlockOSError
from blockos_core.hashing import sha256_file, to_hex
from blockos_core.verification import VerificationResult

from .chain import AgentChain, InstallRecord
from .gatekeeper import Gatekeeper, installer_state
from .spool import Spool, StagedFile

log = logging.getLogger("blockos.agent.install")

EXIT_INSTALLED, EXIT_FAILED, EXIT_REFUSED, EXIT_USAGE = 0, 1, 2, 3
INSTALLABLE_STATES = ("TRUSTED", "INSTALL_FAILED")


@dataclass
class InstallOutcome:
    exit_code: int
    message: str
    staging_id: str | None = None
    result: VerificationResult | None = None
    record: InstallRecord | None = None
    installer_exit_code: int | None = None


def launch_command(path: Path) -> list[str] | None:
    """Launch by extension (docs/06 section 5.3). None means ShellExecute (no exit code to wait for)."""
    ext = path.suffix.lower()
    if ext == ".msi":
        return ["msiexec", "/i", str(path)]
    if ext in (".cmd", ".bat"):
        return ["cmd", "/c", str(path)]
    if ext == ".ps1":  # process-scoped only; system policy is never changed
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)]
    if ext == ".exe":
        return [str(path)]
    return None


def run_installer(path: Path, on_start: Callable[[int], None] | None = None) -> int:
    command = launch_command(path)
    if command is None:  # .msix / .appx: handed to the shell; completion cannot be observed
        os.startfile(str(path))  # noqa: S606
        return 0
    proc = subprocess.Popen(command, cwd=path.parent)  # noqa: S603
    if (
        on_start is not None
    ):  # register the child PID before it can be observed (UNVERIFIED_EXECUTION exclusion)
        on_start(proc.pid)
    return proc.wait()


def register_install_pid(spool: Spool, pid: int) -> None:
    """docs/06 section 4: processes launched by `blockos install` are excluded from UNVERIFIED_EXECUTION."""
    import json

    pids = json.loads(spool.get("install_pids") or "[]")
    spool.set(install_pids=json.dumps([*pids[-49:], pid]))


class Installer:
    def __init__(self, gatekeeper: Gatekeeper, chain: AgentChain | None, device_key: bytes,
                 runner: Callable[[Path], int] = run_installer) -> None:  # fmt: skip
        self.gk = gatekeeper
        self.spool = gatekeeper.spool
        self.chain = chain
        self.key = device_key
        self.runner = runner

    def resolve(self, target: str) -> StagedFile:
        """A stagingId, a staged path, or a path outside staging (staged first, docs/06 section 5.3 step 1)."""
        row = self.spool.staged(target)
        if row is not None:
            return row
        path = Path(target)
        if not path.is_file():
            raise LookupError(f"no staged file or file named {target}")
        row = self.spool.staged_by_path(str(path.resolve()))
        if row is not None:
            return row
        manifest = path.with_name(path.name + ".blockos.json")
        staging_id = self.gk.stage(path.resolve(), manifest if manifest.is_file() else None)
        if staging_id is None:
            raise LookupError(f"{target} could not be moved to staging (BLK-AGENT-007)")
        self.gk.verify(staging_id)
        staged = self.spool.staged(staging_id)
        if staged is None:
            raise LookupError(f"staging row {staging_id} vanished")
        return staged

    def _record(self, release_key: str, verdict: str, nonce: str) -> InstallRecord | None:
        if self.chain is None:
            return None
        code = VerificationCode[verdict]
        return self.chain.record_installation(self.key, self.gk.cfg.device_id, release_key, int(code), nonce)

    def install(self, target: str) -> InstallOutcome:
        try:
            row = self.resolve(target)
        except LookupError as exc:
            return InstallOutcome(EXIT_USAGE, str(exc))
        if row.state not in INSTALLABLE_STATES:
            stored = row.result or {}
            message = (
                stored.get("userMessage") or f"The file is {row.state}; only TRUSTED files can be installed."
            )
            return InstallOutcome(EXIT_REFUSED, f"{row.state}: {message}", row.staging_id)

        # step 3: re-run evaluate() at a fresh block (the TRUSTED state may be stale)
        self.spool.update_staged(row.staging_id, state="VERIFYING")
        file_hash = sha256_file(Path(row.staged_path))
        result = self.gk.evaluate_file(file_hash, row.manifest_json)
        nonce = to_hex(secrets.token_bytes(32))
        if result.verdict != "TRUSTED":
            return self._refuse(row, file_hash, result, nonce)

        # steps 6-9
        self.gk.record_result(row.staging_id, row.file_name, file_hash, result, "INSTALLING")
        self.spool.update_staged(
            row.staging_id, state="INSTALLING", verdict=result.verdict, file_hash=file_hash
        )
        if not (result.release_key and result.software_id and result.release_sequence):
            raise RuntimeError("a TRUSTED result always identifies its release")  # evaluate() invariant
        self.spool.add_installation({
            "install_nonce": nonce, "staging_id": row.staging_id, "software_id": result.software_id,
            "release_key": result.release_key, "release_sequence": result.release_sequence, "verdict": "TRUSTED",
            "state": "INSTALLING", "started_at": canonical.now(),
        })  # fmt: skip
        try:
            if self.runner is run_installer:
                exit_code = run_installer(
                    Path(row.staged_path), lambda pid: register_install_pid(self.spool, pid)
                )
            else:
                exit_code = self.runner(Path(row.staged_path))
        except OSError as exc:
            log.error("launch failed: %s", exc, extra={"code": "BLK-AGENT-012"})
            exit_code = -1
        record: InstallRecord | None = None
        try:
            record = self._record(result.release_key, "TRUSTED", nonce)
        except (
            BlockOSError
        ) as exc:  # the install result is still recorded locally; the record is retried later
            log.warning(
                "recordInstallation failed", extra={"code": exc.code, "releaseKey": result.release_key}
            )
        final = "INSTALLED" if exit_code == 0 else "INSTALL_FAILED"
        self.spool.update_installation(
            nonce, state=final, exit_code=exit_code, finished_at=canonical.now(),
            tx_hash=record.tx_hash if record else None, installation_id=record.installation_id if record else None,
        )  # fmt: skip
        self.spool.update_staged(row.staging_id, state=final)
        if final == "INSTALLED":
            self.spool.set_installed(result.software_id, result.release_key, result.release_sequence)
        self.spool.append_event("INSTALL_EXECUTED", "gatekeeper", "INFO" if exit_code == 0 else "HIGH", {
            "stagingId": row.staging_id, "releaseKey": result.release_key, "softwareId": result.software_id,
            "releaseSequence": result.release_sequence, "version": result.version, "installNonce": nonce,
            "exitCode": exit_code, "installationId": record.installation_id if record else None,
            "recordTxHash": record.tx_hash if record else None,
        })  # fmt: skip
        if final == "INSTALLED":
            message = f"{result.software_id} {result.version} installed."
            code = EXIT_INSTALLED
        else:
            message = f"Install failed (exit {exit_code})."
            code = EXIT_FAILED
        if record:
            message += f" recordInstallation tx {record.tx_hash}"
        return InstallOutcome(code, message, row.staging_id, result, record, exit_code)

    def _refuse(
        self, row: StagedFile, file_hash: str, result: VerificationResult, nonce: str
    ) -> InstallOutcome:
        """Step 5: record the refusal on chain when a releaseKey is known, then apply the decision matrix."""
        state = installer_state(result.verdict)
        fields = {"state": state, "verdict": result.verdict, "file_hash": file_hash}
        if state == "QUARANTINED":
            fields["staged_path"] = str(self.gk.quarantine(row, result))
        self.spool.update_staged(row.staging_id, **fields)
        self.gk.record_result(row.staging_id, row.file_name, file_hash, result, state)
        record: InstallRecord | None = None
        if result.release_key and result.verdict != VERIFICATION_UNAVAILABLE:
            try:
                record = self._record(result.release_key, result.verdict, nonce)
            except BlockOSError as exc:
                log.warning("recordInstallation (refusal) failed", extra={"code": exc.code})
        if result.release_key and result.software_id and result.release_sequence:
            self.spool.add_installation({
                "install_nonce": nonce, "staging_id": row.staging_id, "software_id": result.software_id,
                "release_key": result.release_key, "release_sequence": result.release_sequence,
                "verdict": result.verdict, "state": "REFUSED", "started_at": canonical.now(),
            })  # fmt: skip
            self.spool.update_installation(nonce, finished_at=canonical.now(),
                                           tx_hash=record.tx_hash if record else None,
                                           installation_id=record.installation_id if record else None)  # fmt: skip
        return InstallOutcome(
            EXIT_REFUSED, f"{result.verdict}: {result.user_message}", row.staging_id, result, record
        )
