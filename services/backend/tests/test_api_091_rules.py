"""TEST-API-091: rules-engine sweep. Event-driven rules (ALR-11, 18, 19, 20, 21, 24 unclean stop) and ALR-16 are
exercised end to end through the real agent pipeline (spool -> upload -> ingest -> rules after commit): creation,
severity, dedupe key, dedupe counting and, where defined, auto-resolve with the "auto: " prefix (docs/16 section 4.3).
The remaining rules have dedicated tests; `test_every_rule_has_a_test` keeps that mapping honest."""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_agent.batching import report_batch, retry_failed
from blockos_agent.collectors.eventlog import parse_security, parse_system
from blockos_agent.collectors.wmi_sources import usb_payload

from .agent_flow import endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

pytestmark = [pytest.mark.db, pytest.mark.chain]
DEVICE = "LAB-PC-01"
SHA = "0x" + "ab" * 32


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def by_rule(api: Api) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for a in api.sql("SELECT * FROM alerts ORDER BY first_seen_at"):
        out.setdefault(a["rule"], []).append(a)
    return out


def test_api_091_event_rules_create_dedupe_and_auto_resolve(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    add = ep.spool.append_event
    unverified = {"pid": 4242, "path": "C:\\Users\\demo\\Downloads\\setup.exe", "commandLine": None, "sha256": SHA,
                  "reason": "UNVERIFIED_INSTALLER", "matchedStagingId": None, "matchedState": None}  # fmt: skip
    add("UNVERIFIED_EXECUTION", "wmi_process", "HIGH", unverified)
    add("UNVERIFIED_EXECUTION", "wmi_process", "HIGH", dict(unverified, pid=4243))  # same hash: one alert, x2
    kind, sev, p = parse_security(4719, 77, ["S-1-5-18", "SYSTEM", "NT AUTHORITY", "0x3e7", "%%8274", "%%12544",  # type: ignore[misc]
                                             "{0cce922b}", "%%8448"])  # fmt: skip
    add(kind, "security_log", sev, p)
    kind, sev, p = parse_system(7045, 78, ["EvilSvc", "C:\\evil\\svc.exe", "user mode service", "auto start",  # type: ignore[misc]
                                           "LocalSystem"])  # fmt: skip
    add(kind, "system_log", sev, p)
    add(kind, "system_log", sev, dict(p, recordId=79))  # the same service name again: deduped
    kind, sev, p = parse_security(4672, 80, ["S-1-5-21", "admin", "LAB", "0x55", "SeDebugPrivilege"])  # type: ignore[misc]
    add(kind, "security_log", sev, p)
    add("USB_INSERTED", "wmi_usb", "WARNING", usb_payload("E:", "BACKUP", "A1B2C3D4", "FAT32"))
    add("AGENT_STARTED", "agent", "INFO", {"agentVersion": "1.0.0", "collectors": {"watchdog": "ENABLED"},
                                           "pid": 1, "elevated": False, "previousShutdownClean": False})  # fmt: skip
    add("AGENT_STARTED", "agent", "INFO", {"agentVersion": "1.0.0", "collectors": {"watchdog": "ENABLED"},
                                           "pid": 2, "elevated": False, "previousShutdownClean": True})  # fmt: skip
    ep.upload()
    alerts = by_rule(api)
    expected = {
        "ALR-11": ("HIGH", f"{DEVICE}|{SHA}", 2),
        "ALR-18": ("CRITICAL", None, 1),
        "ALR-19": ("HIGH", f"{DEVICE}|EvilSvc", 2),
        "ALR-20": ("WARNING", None, 1),
        "ALR-21": ("WARNING", None, 1),
        "ALR-24": ("WARNING", f"{DEVICE}|unclean stop", 1),  # the clean restart raises nothing
    }
    for rule, (severity, key, count) in expected.items():
        assert len(alerts[rule]) == 1, rule
        a = alerts[rule][0]
        assert (a["severity"], a["occurrence_count"], a["status"], a["device_id"]) == (
            severity,
            count,
            "OPEN",
            DEVICE,
        )
        if key:
            assert a["dedupe_key"] == key, rule
        assert all(r["deviceId"] == DEVICE and r["epoch"] == 1 for r in a["related_events"]), rule
    assert alerts["ALR-20"][0]["dedupe_key"].startswith(f"{DEVICE}|admin|")
    assert alerts["ALR-21"][0]["dedupe_key"].startswith(f"{DEVICE}|A1B2C3D4|")
    assert len(alerts["ALR-11"][0]["related_events"]) == 2
    before = {a["id"]: a["occurrence_count"] for rows in alerts.values() for a in rows}
    ep.upload()  # re-sending already-ingested events never counts twice (rules run for newly stored events only)
    assert {a["id"]: a["occurrence_count"] for rows in by_rule(api).values() for a in rows} == before

    # ALR-16: a FAILED_ANCHOR batch report raises HIGH; the batch becoming ANCHORED auto-resolves it
    batch = ep.sealer.seal()
    assert batch is not None
    with ep.spool.tx() as conn:
        conn.execute("UPDATE batches SET state = 'FAILED_ANCHOR', last_error_code = 'BLK-ANCHOR-007' WHERE batch_id = ?",
                     (batch["batch_id"],))  # fmt: skip
    report_batch(ep.spool, batch["batch_id"])
    ep.upload()
    failed = by_rule(api)["ALR-16"][0]
    assert (failed["severity"], failed["dedupe_key"], failed["error_code"]) == (
        "HIGH", batch["batch_id"], "BLK-ANCHOR-007")  # fmt: skip
    assert retry_failed(ep.spool, batch["batch_id"])
    assert ep.anchorer.tick()[-1] == "ANCHORED"
    ep.upload()
    resolved = by_rule(api)["ALR-16"][0]
    assert (resolved["status"], resolved["resolution"], resolved["resolved_by"]) == (
        "RESOLVED", "auto: batch anchored", None)  # fmt: skip
    # every system resolution carries the prefix (docs/16 section 4.3)
    assert all(a["resolution"].startswith("auto: ") for a in api.sql(
        "SELECT resolution FROM alerts WHERE status = 'RESOLVED' AND resolved_by IS NULL"))  # fmt: skip


def test_every_rule_has_a_test() -> None:
    """Traceability for the sweep: each ALR-01...24 is asserted by at least one backend test module."""
    tests = Path(__file__).parent
    text = "\n".join(p.read_text(encoding="utf-8") for p in tests.glob("test_*.py"))
    covered = {int(n) for n in re.findall(r"ALR-(\d\d)\b", text)}
    assert set(range(1, 25)) <= covered, sorted(set(range(1, 25)) - covered)
