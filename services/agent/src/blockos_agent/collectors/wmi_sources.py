"""WMI collectors (docs/06 section 4, docs/16 section 3.3).

UsbCollector: Win32_VolumeChangeEvent (EventType = 2, arrival) + Win32_LogicalDisk (DriveType = 2) -> USB_INSERTED.
ProcessCollector (Administrator): Win32_ProcessStartTrace -> PROCESS_STARTED for scoped paths, and
UNVERIFIED_EXECUTION when a scoped process
  (a) has the SHA-256 of a QUARANTINED / HELD / PENDING_CHAIN staged file  (QUARANTINED_HASH / HELD_HASH), or
  (b) is an installer with no TRUSTED verification and was not launched by `blockos install`  (UNVERIFIED_INSTALLER).
Scope and classification are pure functions (tested with fixtures); only the WMI subscription needs a live system.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blockos_core.hashing import sha256_file

from ..config import INSTALLER_EXTENSIONS
from ..spool import Spool
from . import DISABLED_NO_PRIVILEGE, ENABLED, FAILED, ThreadedCollector

log = logging.getLogger("blockos.agent.wmi")
SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe", "msiexec.exe")
MAX_CMDLINE = 1024


def scope_roots(staging: Path, quarantine: Path) -> list[str]:
    home = Path(os.environ.get("USERPROFILE", str(Path.home())))
    roots = [home / "Downloads", home / "Desktop", Path(os.environ.get("TEMP", home / "AppData/Local/Temp")),
             Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local")), staging, quarantine]  # fmt: skip
    return [os.path.normpath(str(r)).lower() for r in roots]


def in_scope(path: str | None, command_line: str | None, process_name: str, roots: list[str]) -> bool:
    """docs/06 section 4 "Process scope" (RISK-003): bounded to user-writable and BlockOS folders."""
    if path and os.path.normpath(path).lower().startswith(tuple(roots)):
        return True
    if process_name.lower() in SHELLS and command_line:
        lowered = command_line.lower()
        return any(root in lowered for root in roots)
    return False


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    parent_pid: int | None
    name: str
    path: str | None
    command_line: str | None
    sha256: str | None
    user: str | None


def launched_by_blockos(spool: Spool, info: ProcessInfo) -> bool:
    """`blockos install` registers the PIDs it launches (agent_state install_pids)."""
    pids = set(json.loads(spool.get("install_pids") or "[]"))
    return info.pid in pids or (info.parent_pid is not None and info.parent_pid in pids)


def classify(spool: Spool, info: ProcessInfo) -> dict[str, Any] | None:
    """UNVERIFIED_EXECUTION payload, or None when the execution is not unverified."""
    target = info.path
    if (
        info.name.lower() in SHELLS and info.command_line
    ):  # the script run by a shell counts as the executable
        for quoted, bare in re.findall(
            r'"([^"]+)"|(\S+)', info.command_line
        ):  # quoted paths may contain spaces
            token = quoted or bare
            if token.lower().endswith(INSTALLER_EXTENSIONS) and os.path.isfile(token):
                target = token
                break
    digest = info.sha256
    if target and target != info.path:
        try:
            digest = sha256_file(Path(target))
        except OSError:
            digest = None
    base = {"pid": info.pid, "path": target or info.path or info.name, "sha256": digest,
            "commandLine": (info.command_line or None) and info.command_line[:MAX_CMDLINE]}  # fmt: skip
    if digest:
        for row in spool.staged_in("QUARANTINED", "HELD", "PENDING_CHAIN"):
            if row.file_hash == digest:
                reason = "QUARANTINED_HASH" if row.state == "QUARANTINED" else "HELD_HASH"
                return {
                    **base,
                    "matchedStagingId": row.staging_id,
                    "matchedState": row.state,
                    "reason": reason,
                }
    is_installer = bool(target) and str(target).lower().endswith(INSTALLER_EXTENSIONS)
    if is_installer and not launched_by_blockos(spool, info):
        trusted = digest is not None and any(r.file_hash == digest for r in spool.staged_in(
            "TRUSTED", "INSTALLING", "INSTALLED"))  # fmt: skip
        if not trusted:
            return {**base, "matchedStagingId": None, "matchedState": None, "reason": "UNVERIFIED_INSTALLER"}
    return None


class ProcessCollector(ThreadedCollector):
    name = "process"

    def __init__(self, spool: Spool, submit: Callable[..., bool], roots: list[str]) -> None:
        super().__init__()
        self.spool = spool
        self.submit = submit
        self.roots = roots
        self.status = self.probe()

    @staticmethod
    def probe() -> str:
        """Win32_ProcessStartTrace requires Administrator (docs/06 section 4)."""
        try:
            import ctypes

            return ENABLED if ctypes.windll.shell32.IsUserAnAdmin() else DISABLED_NO_PRIVILEGE
        except (AttributeError, OSError):
            return DISABLED_NO_PRIVILEGE

    def handle(self, info: ProcessInfo) -> None:
        if not in_scope(info.path, info.command_line, info.name, self.roots):
            return
        self.submit("PROCESS_STARTED", "wmi_process", "INFO", {
            "processName": info.name, "pid": info.pid, "parentPid": info.parent_pid, "path": info.path,
            "pathResolved": info.path is not None, "commandLine": info.command_line and info.command_line[:MAX_CMDLINE],
            "sha256": info.sha256, "user": info.user,
        })  # fmt: skip
        unverified = classify(self.spool, info)
        if unverified is not None:
            self.submit("UNVERIFIED_EXECUTION", "wmi_process", "HIGH", unverified)

    def run(self, stop: threading.Event) -> None:  # pragma: no cover - admin tier (live WMI)
        import psutil
        import pythoncom
        import wmi

        pythoncom.CoInitialize()
        connection: Any = None
        watcher: Any = None
        event: Any = None
        try:
            connection = wmi.WMI()
            watcher = connection.Win32_ProcessStartTrace.watch_for()
            while not stop.is_set():
                try:
                    event = watcher(timeout_ms=1000)
                except wmi.x_wmi_timed_out:
                    continue
                pid = int(event.ProcessID)
                path = cmd = user = digest = None
                try:  # the process may already have exited: path unresolved (docs/06 section 4)
                    proc = psutil.Process(pid)
                    path, cmd = proc.exe(), " ".join(proc.cmdline())
                    user = proc.username()
                    digest = (
                        sha256_file(Path(path))
                        if path and os.path.getsize(path) <= 50 * 1024 * 1024
                        else None
                    )
                except (psutil.Error, OSError):
                    pass
                self.handle(
                    ProcessInfo(
                        pid, int(event.ParentProcessID), str(event.ProcessName), path, cmd, digest, user
                    )
                )
        except Exception:
            self.status = FAILED
            raise
        finally:
            # release the COM objects on this thread BEFORE uninitialising COM: releasing them later (garbage
            # collection on another thread) is an access violation
            event = watcher = connection = None  # the last event too, or it is released after uninit
            pythoncom.CoUninitialize()


def usb_payload(
    drive_letter: str, volume_name: str | None, serial: str | None, fs: str | None
) -> dict[str, Any]:
    letter = drive_letter.strip().rstrip("\\").upper()
    return {"driveLetter": letter if letter.endswith(":") else f"{letter}:", "volumeName": volume_name or None,
            "volumeSerial": serial or None, "fileSystem": fs or None}  # fmt: skip


class UsbCollector(ThreadedCollector):
    name = "usb"

    def __init__(self, submit: Callable[..., bool]) -> None:
        super().__init__()
        self.submit = submit

    def run(self, stop: threading.Event) -> None:  # pragma: no cover - windows tier (needs a real device)
        import pythoncom
        import wmi

        pythoncom.CoInitialize()
        try:
            conn = wmi.WMI()
            watcher = conn.Win32_VolumeChangeEvent.watch_for(EventType=2)
            while not stop.is_set():
                try:
                    event = watcher(timeout_ms=1000)
                except wmi.x_wmi_timed_out:
                    continue
                drive = str(event.DriveName)
                for disk in conn.Win32_LogicalDisk(DeviceID=drive.rstrip("\\"), DriveType=2):
                    self.submit("USB_INSERTED", "wmi_usb", "WARNING",
                                usb_payload(drive, disk.VolumeName, disk.VolumeSerialNumber, disk.FileSystem))  # fmt: skip
        finally:
            pythoncom.CoUninitialize()
