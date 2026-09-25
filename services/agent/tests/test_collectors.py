"""Collector tests (docs/19): TEST-AGENT-020 ... 026, 030, 032.

Tiers (docs/19 section 1): recorded fixtures / mocks run everywhere; `windows` runs against live Windows APIs a
standard user may use; `admin` needs an elevated session (skipped otherwise, reported by verify_all)."""

from __future__ import annotations

import ctypes
import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from blockos_agent.api import AgentApi
from blockos_agent.audit_queue import AuditWriter
from blockos_agent.collectors import DISABLED_NO_PRIVILEGE, ENABLED
from blockos_agent.collectors.eventlog import (
    SecurityLogCollector,
    SystemLogCollector,
    normalise_image_path,
    parse_security,
    parse_system,
)
from blockos_agent.collectors.files import WatchdogCollector, normalise_path
from blockos_agent.collectors.registry import Entry, RegistryInventoryCollector, read_uninstall_entries
from blockos_agent.collectors.wmi_sources import (
    ProcessCollector,
    ProcessInfo,
    classify,
    in_scope,
    usb_payload,
)
from blockos_agent.heartbeat import Heartbeater, build_payload
from blockos_agent.install import register_install_pid
from blockos_agent.spool import Spool
from blockos_core.events import validate_payload
from blockos_core.hashing import sha256_hex

ELEVATED = bool(ctypes.windll.shell32.IsUserAnAdmin()) if hasattr(ctypes, "windll") else False


class Sink:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, str, dict[str, Any]]] = []

    def __call__(self, event_type: str, source: str, severity: str, payload: dict[str, Any],
                 occurred_at: str | None = None) -> bool:  # fmt: skip
        validate_payload(event_type, payload)  # every collector output satisfies its v1 schema
        self.events.append((event_type, source, severity, payload))
        return True


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


# ---------------------------------------------------------------- TEST-AGENT-020 watchdog + debounce
def test_agent_020_watchdog_debounce_and_normalisation(tmp_path: Path) -> None:
    sink, clock = Sink(), Clock()
    w = WatchdogCollector([tmp_path], sink, clock=clock)
    f = tmp_path / "report.txt"
    f.write_text("hello", encoding="utf-8")
    w.record("FILE_CREATED", str(f))
    clock.now += 0.1
    w.record("FILE_MODIFIED", str(f))  # a create followed by writes within 500 ms is one creation
    w.record("FILE_MODIFIED", str(f))
    assert w.flush() == 0  # still inside the debounce window
    clock.now += 0.6
    assert w.flush() == 1
    kind, source, severity, payload = sink.events[0]
    assert (kind, source, severity) == ("FILE_CREATED", "watchdog", "INFO")
    assert payload == {"path": normalise_path(str(f)), "isDirectory": False, "sizeBytes": 5,
                       "sha256": sha256_hex(b"hello")}  # fmt: skip
    w.record("FILE_MODIFIED", str(f))
    w.record("FILE_MODIFIED", str(f))
    clock.now += 0.6
    w.record("FILE_DELETED", str(tmp_path / "gone.txt"))
    clock.now += 0.6
    w.flush()
    assert [e[0] for e in sink.events] == ["FILE_CREATED", "FILE_MODIFIED", "FILE_DELETED"]
    assert sink.events[2][2] == "WARNING"
    assert normalise_path("c:\\Users\\x\\..\\y.txt") == "C:\\Users\\y.txt"


@pytest.mark.windows
def test_agent_020_watchdog_live(tmp_path: Path) -> None:
    sink = Sink()
    w = WatchdogCollector([tmp_path], sink, debounce_s=0.2)
    stop = threading.Event()
    w.start(stop)
    time.sleep(0.5)
    (tmp_path / "live.txt").write_text("x", encoding="utf-8")
    deadline = time.monotonic() + 10
    while not sink.events and time.monotonic() < deadline:
        time.sleep(0.1)
    stop.set()
    assert w.status == ENABLED and sink.events and sink.events[0][3]["path"].endswith("live.txt")


# ---------------------------------------------------------------- TEST-AGENT-021 security log parsing
def _4624(user: str, logon_type: int) -> list[str]:
    values = ["S-1-5-18", "WS$", "WORKGROUP", "0x3e7", "S-1-5-21-1", user, "LAB", "0x1a2b", str(logon_type),
              "User32", "Negotiate", "LAB-PC-01", "{0}", "-", "-", "0", "0x2f0", "C:\\winlogon.exe", "10.0.0.5", "0"]  # fmt: skip
    return values


def test_agent_021_security_log_parsing_and_filters() -> None:
    kind, severity, p = parse_security(4624, 991, _4624("alice", 2))  # type: ignore[misc]
    assert (kind, severity) == ("USER_LOGON", "INFO")
    assert p == {"windowsEventId": 4624, "recordId": 991, "targetUser": "alice", "targetDomain": "LAB", "logonType": 2,
                 "sourceIp": "10.0.0.5", "logonId": "0x1a2b"}  # fmt: skip
    validate_payload(kind, p)
    assert parse_security(4624, 992, _4624("alice", 3)) is None  # network logon: filtered
    assert parse_security(4624, 993, _4624("LAB-PC-01$", 2)) is None  # machine account: filtered
    for kept in (7, 10, 11):
        assert parse_security(4624, 994, _4624("bob", kept)) is not None
    kind, severity, p = parse_security(4672, 995, ["S-1-5-21", "admin", "LAB", "0x55",  # type: ignore[misc]
                                                   "SeDebugPrivilege\n\t\tSeBackupPrivilege"])  # fmt: skip
    assert (kind, severity, p["privileges"]) == (
        "ADMIN_LOGON",
        "HIGH",
        ["SeBackupPrivilege", "SeDebugPrivilege"],
    )
    validate_payload(kind, p)
    kind, severity, p = parse_security(4719, 996, ["S-1-5-18", "SYSTEM", "NT AUTHORITY", "0x3e7",  # type: ignore[misc]
                                                   "%%8274", "%%12544", "{0cce922b}", "%%8448"])  # fmt: skip
    assert (kind, severity, p["subcategoryGuid"]) == ("AUDIT_POLICY_CHANGED", "CRITICAL", "{0cce922b}")
    validate_payload(kind, p)
    assert parse_security(4688, 997, []) is None  # not collected


@pytest.mark.admin
@pytest.mark.skipif(not ELEVATED, reason="admin tier: needs an elevated session")
def test_agent_021_security_log_live(tmp_path: Path) -> None:
    state: dict[str, str] = {}
    c = SecurityLogCollector(Sink(), state.get, state.__setitem__)
    assert c.status == ENABLED
    assert c.poll_once() == 0 and "bookmark_security_log" in state  # the first poll only sets the bookmark
    c.poll_once()


# ---------------------------------------------------------------- TEST-AGENT-022 system log
def test_agent_022_system_log_7045_parsing() -> None:
    kind, severity, p = parse_system(7045, 42, ["EvilSvc", '"C:\\Program Files\\Evil\\svc.exe" -k run',  # type: ignore[misc]
                                                "user mode service", "auto start", "LocalSystem"])  # fmt: skip
    assert (kind, severity) == ("SERVICE_INSTALLED", "HIGH")
    assert p["imagePath"] == "C:\\Program Files\\Evil\\svc.exe" and p["imagePathRaw"].startswith('"C:')
    validate_payload(kind, p)
    assert normalise_image_path("C:\\Windows\\drv.sys /x") == "C:\\Windows\\drv.sys"
    assert parse_system(7036, 43, []) is None


@pytest.mark.windows
def test_agent_022_system_log_live() -> None:
    state: dict[str, str] = {}
    c = SystemLogCollector(Sink(), state.get, state.__setitem__)
    assert c.status == ENABLED  # readable by a standard user
    assert c.poll_once() == 0 and int(state["bookmark_system_log"]) > 0
    assert c.poll_once() >= 0  # forward read from the bookmark


# ---------------------------------------------------------------- TEST-AGENT-023 USB (mocked)
def test_agent_023_usb_payload_mocked() -> None:
    p = usb_payload("e:\\", "BACKUP", "A1B2C3D4", "FAT32")
    assert p == {
        "driveLetter": "E:",
        "volumeName": "BACKUP",
        "volumeSerial": "A1B2C3D4",
        "fileSystem": "FAT32",
    }
    validate_payload("USB_INSERTED", p)
    assert usb_payload("F:", "", None, None)["volumeName"] is None
    # windows tier: plugging a real USB stick is a documented manual check (docs/19 TEST-AGENT-023)


# ---------------------------------------------------------------- TEST-AGENT-024 process scope + UNVERIFIED_EXECUTION
def test_agent_024_process_scope_and_unverified_execution(spool: Spool, tmp_path: Path) -> None:
    roots = [str(tmp_path).lower()]
    assert in_scope(str(tmp_path / "setup.exe"), None, "setup.exe", roots)
    assert not in_scope("C:\\Windows\\notepad.exe", None, "notepad.exe", roots)
    assert in_scope("C:\\Windows\\System32\\cmd.exe", f'cmd /c "{tmp_path}\\x.cmd"', "cmd.exe", roots)
    quarantined = tmp_path / "evil.cmd"
    quarantined.write_bytes(b"@echo evil\r\n")
    digest = sha256_hex(quarantined.read_bytes())
    for sid, state in (
        ("11111111-1111-4111-8111-111111111111", "QUARANTINED"),
        ("22222222-2222-4222-8222-222222222222", "HELD"),
    ):
        spool.add_staged({"staging_id": sid, "original_path": "x", "staged_path": str(quarantined), "file_name": "x",
                          "file_size": 1, "state": state})  # fmt: skip
    spool.update_staged("11111111-1111-4111-8111-111111111111", file_hash=digest)
    hit = classify(spool, ProcessInfo(10, 1, "cmd.exe", "C:\\Windows\\System32\\cmd.exe", f'cmd /c "{quarantined}"',
                                      None, "u"))  # fmt: skip
    assert hit is not None and (hit["reason"], hit["matchedState"], hit["matchedStagingId"]) == (
        "QUARANTINED_HASH", "QUARANTINED", "11111111-1111-4111-8111-111111111111")  # fmt: skip
    validate_payload("UNVERIFIED_EXECUTION", hit)
    spool.update_staged("11111111-1111-4111-8111-111111111111", file_hash=None)
    spool.update_staged("22222222-2222-4222-8222-222222222222", file_hash=digest)
    held = classify(spool, ProcessInfo(11, 1, "evil.cmd", str(quarantined), None, digest, None))
    assert held is not None and (held["reason"], held["matchedState"]) == ("HELD_HASH", "HELD")
    spool.update_staged("22222222-2222-4222-8222-222222222222", file_hash=None)
    loose = tmp_path / "unknown-setup.exe"
    loose.write_bytes(b"MZ unknown")
    info = ProcessInfo(12, 1, "unknown-setup.exe", str(loose), None, sha256_hex(b"MZ unknown"), None)
    assert classify(spool, info)["reason"] == "UNVERIFIED_INSTALLER"  # type: ignore[index]
    register_install_pid(spool, 12)  # launched by `blockos install` -> excluded
    assert classify(spool, info) is None
    sink = Sink()
    ProcessCollector(spool, sink, roots).handle(ProcessInfo(13, 12, "unknown-setup.exe", str(loose), None,
                                                            sha256_hex(b"MZ unknown"), "u"))  # fmt: skip
    assert [e[0] for e in sink.events] == ["PROCESS_STARTED"]  # a child of a blockos install: not unverified


@pytest.mark.admin
@pytest.mark.skipif(not ELEVATED, reason="admin tier: needs an elevated session")
def test_agent_024_process_collector_live(spool: Spool, tmp_path: Path) -> None:
    import subprocess

    sink = Sink()
    c = ProcessCollector(spool, sink, [str(tmp_path).lower()])
    assert c.status == ENABLED
    stop = threading.Event()
    c.start(stop)
    time.sleep(2)
    script = tmp_path / "probe.cmd"
    # the script stays alive ~2 s so its command line can still be read when the start event is handled
    script.write_text("@echo off\r\nping -n 3 127.0.0.1 >nul\r\nexit /b 0\r\n", encoding="utf-8")
    try:
        subprocess.run(["cmd", "/c", str(script)], check=False)  # noqa: S603, S607
        deadline = time.monotonic() + 15
        while not any(e[0] == "UNVERIFIED_EXECUTION" for e in sink.events) and time.monotonic() < deadline:
            time.sleep(0.2)
    finally:
        stop.set()
        if c._thread is not None:
            c._thread.join(timeout=5)  # the WMI thread releases its COM objects before the next test
    assert any(e[0] == "PROCESS_STARTED" for e in sink.events)
    hit = next(e[3] for e in sink.events if e[0] == "UNVERIFIED_EXECUTION")
    assert hit["reason"] == "UNVERIFIED_INSTALLER" and hit["path"].lower().endswith("probe.cmd")


# ---------------------------------------------------------------- TEST-AGENT-025 / 030 registry inventory, baseline
def test_agent_025_030_registry_diff_and_baseline(spool: Spool) -> None:
    entries = {e.software_key: e for e in (
        Entry("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Tool", "Tool", "1.0", "ACME", None),
        Entry("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{GUID}", "Office", "16", "MS", "C:\\O"),
    )}  # fmt: skip
    sink = Sink()
    reg = RegistryInventoryCollector(spool, sink, reader=lambda: dict(entries))
    assert reg.poll_once() == (2, 0)  # TEST-AGENT-030: the first snapshot after enrolment is the baseline
    assert all(e[3]["baseline"] and e[2] == "INFO" for e in sink.events) and spool.get("baseline_captured_at")
    assert reg.poll_once() == (0, 0)  # no change, no event
    new = Entry("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NovaEditor", "NovaEditor", "1.0.0",
                "NovaSoft Demo Ltd", None)  # fmt: skip
    entries[new.software_key] = new
    removed = next(k for k, e in entries.items() if e.display_name == "Tool")
    del entries[removed]
    assert reg.poll_once() == (1, 1)
    installed = [e for e in sink.events if e[0] == "SOFTWARE_INSTALLED"][-1]
    assert (
        installed[3]["baseline"] is False
        and installed[2] == "WARNING"
        and installed[3]["displayName"] == "NovaEditor"
    )
    gone = [e for e in sink.events if e[0] == "SOFTWARE_REMOVED"][-1][3]
    assert gone["softwareKey"] == removed and gone["registryPath"].endswith("\\Tool")


@pytest.mark.windows
def test_agent_025_registry_live_read() -> None:
    entries = read_uninstall_entries()
    assert entries and all(len(k) == 64 and e.display_name for k, e in entries.items())


# ---------------------------------------------------------------- TEST-AGENT-026 privilege matrix, overflow counter
def test_agent_026_privilege_detection_matrix_and_overflow(spool: Spool) -> None:
    state: dict[str, str] = {}
    security = SecurityLogCollector(Sink(), state.get, state.__setitem__)
    process_status = ProcessCollector.probe()
    if ELEVATED:
        assert security.status == ENABLED and process_status == ENABLED
    else:  # this is what a standard-user agent reports (FR-076)
        assert security.status == DISABLED_NO_PRIVILEGE and process_status == DISABLED_NO_PRIVILEGE
    writer = AuditWriter(spool, max_queue=1)
    writer.submit("FILE_DELETED", "watchdog", "WARNING", {"path": "a", "isDirectory": False})
    writer.submit("FILE_DELETED", "watchdog", "WARNING", {"path": "b", "isDirectory": False})
    matrix = {"watchdog": ENABLED, "security_log": security.status, "process": process_status}
    payload = build_payload(spool, matrix, {"queueDepth": writer.depth, "outboxDepth": 0,
                                            "overflowDropped": writer.overflow_dropped, "pendingAnchor": 0}, True)  # fmt: skip
    assert payload["collectors"] == matrix and payload["counters"]["overflowDropped"] == 1
    assert payload["status"] == ("RUNNING" if ELEVATED else "DEGRADED")


# ---------------------------------------------------------------- TEST-AGENT-032 heartbeat
def test_agent_032_heartbeat_interval_and_payload(spool: Spool) -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/agent/heartbeat"
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"serverTime": "x", "lastIngestedSeq": 0})

    api = AgentApi("http://backend.test", "LAB-TEST-01", b"\x05" * 32, transport=httpx.MockTransport(handler))
    clock = Clock()
    hb = Heartbeater(spool, api, lambda: build_payload(spool, {"watchdog": ENABLED}, {"queueDepth": 0}, False),
                     clock=clock)  # fmt: skip
    assert hb.tick() and not hb.tick()  # sent, then not again inside 30 s
    clock.now += 29.9
    assert not hb.tick()
    clock.now += 0.2
    assert hb.tick() and len(seen) == 2
    body = seen[0]
    assert set(body) == {"deviceId", "epoch", "lastSeq", "lastBatchId", "lastAnchoredSeq", "agentVersion", "status",
                         "collectors", "counters", "chainReachable", "sentAt"}  # fmt: skip
    assert (body["deviceId"], body["epoch"], body["status"], body["chainReachable"]) == (
        "LAB-TEST-01",
        1,
        "RUNNING",
        False,
    )


def test_agent_020_debounce_window_is_exact_regardless_of_flush_timing(tmp_path: Path) -> None:
    """DEMO-7 regression: a write 600 ms after a creation is its own FILE_MODIFIED, even when the periodic flush has
    not run yet (the 500 ms window had already closed)."""
    sink, clock = Sink(), Clock()
    w = WatchdogCollector([tmp_path], sink, clock=clock)
    f = tmp_path / "demo-006.txt"
    f.write_text("created", encoding="utf-8")
    w.record("FILE_CREATED", str(f))
    w.record("FILE_MODIFIED", str(f))  # the OS reports the initial write too
    clock.now += 0.6  # no flush in between
    w.record("FILE_MODIFIED", str(f))
    clock.now += 0.6
    w.flush()
    assert [e[0] for e in sink.events] == ["FILE_CREATED", "FILE_MODIFIED"]


def test_agent_024_script_path_with_spaces_is_found(spool: Spool, tmp_path: Path) -> None:
    folder = tmp_path / "College Project"
    folder.mkdir()
    script = folder / "setup.cmd"
    script.write_bytes(b"@echo installer\r\n")
    hit = classify(spool, ProcessInfo(20, 1, "cmd.exe", "C:\Windows\System32\cmd.exe", f'cmd /c "{script}"',
                                      None, None))  # fmt: skip
    assert hit is not None and hit["path"] == str(script) and hit["reason"] == "UNVERIFIED_INSTALLER"
