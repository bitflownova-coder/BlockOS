"""TEST-API-072 (heartbeat last-write-wins), TEST-API-073 (health derivation ONLINE / WARNING / OFFLINE, start grace
period, ALR-13/14), plus the heartbeat-driven ALR-22 (a) sequence gap and ALR-24 degraded rules, and API-DEV-07/08."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from app.health import GRACE_S, HealthMonitor
from blockos_agent.api import BackendError
from blockos_agent.heartbeat import build_payload
from blockos_core import canonical

from .agent_flow import Endpoint, endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

pytestmark = [pytest.mark.db, pytest.mark.chain]
MATRIX = {"watchdog": "ENABLED", "security_log": "DISABLED_NO_PRIVILEGE", "system_log": "ENABLED",
          "usb": "ENABLED", "process": "DISABLED_NO_PRIVILEGE", "registry": "ENABLED"}  # fmt: skip
COUNTERS = {"queueDepth": 0, "outboxDepth": 0, "overflowDropped": 0, "pendingAnchor": 0}


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def beat(ep: Endpoint, sent_at: str | None = None, collectors: dict[str, str] | None = None,
         counters: dict[str, int] | None = None) -> Any:  # fmt: skip
    body = build_payload(ep.spool, collectors or MATRIX, counters or COUNTERS, True)
    if sent_at:
        body["sentAt"] = sent_at
    return ep.api.request("POST", "/agent/heartbeat", body)


def age(api: Api, device_id: str, seconds: int) -> None:
    api.sql("UPDATE devices SET last_heartbeat_at = now() - make_interval(secs => :s) WHERE device_id = :d",
            s=seconds, d=device_id)  # fmt: skip


def alerts(api: Api, rule: str) -> list[dict[str, Any]]:
    return api.sql("SELECT * FROM alerts WHERE rule = :r ORDER BY first_seen_at", r=rule)


def test_api_072_heartbeat_last_write_wins(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    ep.file_events(3)
    out = beat(ep, sent_at="2026-09-25T10:00:30.000000Z")
    assert out["lastIngestedSeq"] is None and canonical.parse_timestamp(out["serverTime"])
    device = api.sql("SELECT * FROM devices WHERE device_id = 'LAB-PC-01'")[0]
    assert (device["last_reported_seq"], device["collectors"], device["agent_version"]) == (
        3,
        MATRIX,
        "1.0.0",
    )
    ep.file_events(2, start=3)  # a delayed, OLDER heartbeat must not overwrite the newer state
    beat(ep, sent_at="2026-09-25T10:00:00.000000Z")
    assert (
        api.sql("SELECT last_reported_seq FROM devices WHERE device_id = 'LAB-PC-01'")[0]["last_reported_seq"]
        == 3
    )
    assert api.sql("SELECT count(*) AS n FROM heartbeats")[0]["n"] == 1
    beat(ep, sent_at="2026-09-25T10:01:00.000000Z")
    assert (
        api.sql("SELECT last_reported_seq FROM devices WHERE device_id = 'LAB-PC-01'")[0]["last_reported_seq"]
        == 5
    )
    ep.upload()
    assert beat(ep)["lastIngestedSeq"] == 5
    body = build_payload(ep.spool, MATRIX, COUNTERS, True)
    body["sentAt"] = "yesterday"
    with pytest.raises(BackendError) as err:
        ep.api.request("POST", "/agent/heartbeat", body)
    assert (err.value.status, err.value.code) == (422, "BLK-INGEST-003")
    body = build_payload(ep.spool, MATRIX, COUNTERS, True)
    body["deviceId"] = "LAB-PC-02"
    with pytest.raises(BackendError) as err:
        ep.api.request("POST", "/agent/heartbeat", body)
    assert err.value.code == "BLK-INGEST-005"
    beats = api.client.get(
        "/api/v1/devices/LAB-PC-01/heartbeats", headers=api.headers("SYSTEM_ADMINISTRATOR")
    )
    assert beats.status_code == 200 and [b["lastSeq"] for b in beats.json()["items"]] == [5, 5, 3]
    denied = api.client.get(
        "/api/v1/devices/LAB-PC-01/heartbeats", headers=api.headers("FORENSIC_INVESTIGATOR")
    )
    assert denied.status_code == 403  # API-DEV-08 is SYS only


def test_api_073_health_derivation_grace_and_alr_13_14(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    clock = Clock()
    published: list[tuple[str, str, Any]] = []
    monitor = HealthMonitor(api.client.app.state.db, lambda c, t, d, _cid: published.append((c, t, d)),  # type: ignore[attr-defined]
                            clock=clock)  # fmt: skip

    def health() -> str:
        return str(
            api.sql("SELECT health_status FROM devices WHERE device_id = 'LAB-PC-01'")[0]["health_status"]
        )

    monitor.step()
    assert health() == "UNKNOWN"  # never heard from: no derivation
    beat(ep)
    monitor.step()
    assert health() == "ONLINE"
    assert ("devices", "device.health") in [(c, t) for c, t, _ in published]
    age(api, "LAB-PC-01", 700)  # 11+ minutes silent, but the backend only just started: grace, no OFFLINE
    monitor.step()
    assert health() == "WARNING" and not alerts(api, "ALR-14")
    assert [a["dedupe_key"] for a in alerts(api, "ALR-13")] == ["LAB-PC-01|late"]
    clock.now += GRACE_S + 1  # grace over
    monitor.step()
    assert health() == "OFFLINE"
    offline = alerts(api, "ALR-14")
    assert (
        len(offline) == 1 and offline[0]["severity"] == "HIGH" and offline[0]["error_code"] == "BLK-AGENT-003"
    )
    beat(ep)  # the agent returns
    monitor.step()
    assert health() == "ONLINE"
    late = alerts(api, "ALR-13")[0]
    assert late["status"] == "RESOLVED" and late["resolution"].startswith("auto: ")
    assert alerts(api, "ALR-14")[0]["status"] == "OPEN"  # ALR-14 is never auto-resolved (a forensic gap)
    age(api, "LAB-PC-01", 90)  # 60 s <= age < 10 min
    monitor.step()
    assert health() == "WARNING" and len(alerts(api, "ALR-13")) == 2
    beat(ep)
    monitor.step()
    monitor.step()  # idempotent: no duplicate alerts or transitions
    assert health() == "ONLINE" and len(alerts(api, "ALR-13")) == 2


def test_heartbeat_sequence_gap_alr_22a_and_degraded_alr_24(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    monitor = HealthMonitor(api.client.app.state.db, lambda *_: None)  # type: ignore[attr-defined]
    ep.file_events(4)
    beat(ep)  # reports lastSeq 4, nothing ingested yet
    monitor.step()
    assert not alerts(api, "ALR-22")  # the gap has not persisted for 10 minutes
    api.sql("UPDATE heartbeats SET received_at = received_at - interval '11 minutes'")
    monitor.step()
    gap = alerts(api, "ALR-22")
    assert [(a["dedupe_key"], a["severity"], a["status"]) for a in gap] == [("LAB-PC-01|1|1", "HIGH", "OPEN")]
    detail = api.client.get("/api/v1/devices/LAB-PC-01", headers=api.headers("SECURITY_ADMINISTRATOR")).json()
    assert detail["continuity"]["gaps"] == [{"epoch": 1, "fromSeq": 1, "toSeq": 4, "kind": "NOT_INGESTED"}]
    ep.upload()
    monitor.step()
    assert alerts(api, "ALR-22")[0]["status"] == "RESOLVED"
    # ALR-24: overflow increase and an ENABLED -> FAILED collector; the initial DISABLED_NO_PRIVILEGE is not a change
    beat(ep, counters=dict(COUNTERS, overflowDropped=3), collectors=dict(MATRIX, watchdog="FAILED"))
    keys = sorted(a["dedupe_key"] for a in alerts(api, "ALR-24"))
    assert keys == ["LAB-PC-01|collector watchdog FAILED", "LAB-PC-01|event queue overflow"]
    beat(ep, counters=dict(COUNTERS, overflowDropped=3))  # clean: no new drops, collector recovered
    api.sql("UPDATE alerts SET last_seen_at = last_seen_at - interval '11 minutes' WHERE rule = 'ALR-24'")
    monitor.step()
    assert {a["status"] for a in alerts(api, "ALR-24")} == {"RESOLVED"}
    software = api.client.get("/api/v1/devices/LAB-PC-01/software?includeBaseline=true",
                              headers=api.headers("FORENSIC_INVESTIGATOR"))  # fmt: skip
    assert software.status_code == 200 and software.json()["items"] == []
