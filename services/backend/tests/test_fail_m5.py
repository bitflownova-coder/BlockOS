"""M5 failure scenarios (docs/17) driven through the real agent runner and backend.

TEST-FAIL-004: agent killed -> WARNING/ALR-13, OFFLINE/ALR-14, restart with previousShutdownClean=false -> ALR-24 and
the unmonitored interval in API-DEV-02; a clean stop is reported as a clean unmonitored interval. The health monitor
uses an injected clock instead of the docs/17 "thresholds scaled x0.1" (same derivation, no waiting).
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from app.health import GRACE_S, HealthMonitor
from blockos_agent.api import AgentApi
from blockos_agent.config import AgentConfig, Timings
from blockos_agent.runner import AgentRunner
from eth_account import Account

from .agent_flow import endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

pytestmark = [pytest.mark.db, pytest.mark.chain]
DEVICE = "LAB-PC-01"
PASS = "fail-m5-test"  # LOCAL-TEST-ONLY passphrase for a throwaway keystore in tmp_path
SYSTEM_COLLECTORS = ("security_log", "system_log", "usb", "process", "registry")  # never touch the real host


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


def agent_config(api: Api, tmp_path: Path, key: bytes) -> AgentConfig:
    cfg = AgentConfig(DEVICE, tmp_path / f"agent-{DEVICE}", [tmp_path / "dl"], "http://127.0.0.1:8545",
                      "http://testserver", api.chain.deployments_path, PASS, timings=Timings(),
                      file_watch_paths=[tmp_path / "watched"], disabled_collectors=SYSTEM_COLLECTORS)  # fmt: skip
    for path in (*cfg.watch_paths, *cfg.file_watch_paths):
        path.mkdir(parents=True, exist_ok=True)
    cfg.keystore_path.parent.mkdir(parents=True, exist_ok=True)
    store = Account.encrypt(key, PASS, kdf="scrypt", iterations=2**10)  # low cost: tests only
    cfg.keystore_path.write_text(json.dumps(store), encoding="utf-8")
    return cfg


def runner(api: Api, cfg: AgentConfig, key: bytes) -> AgentRunner:
    r = AgentRunner(cfg)
    r.uploader.api = AgentApi(
        "http://testserver", DEVICE, key, transport=api.client._transport
    )  # the TestClient
    r.heartbeater.api = r.uploader.api
    return r


def kill(r: AgentRunner) -> None:
    """What `Stop-Process -Force` leaves behind: no AGENT_STOPPED, clean_shutdown stays 0, the lock file stays."""
    r.stop_event.set()
    r.observer.stop()
    r.observer.join(timeout=5)
    r.spool.close()


def age(api: Api, seconds: int) -> None:
    api.sql("UPDATE devices SET last_heartbeat_at = now() - make_interval(secs => :s) WHERE device_id = :d",
            s=seconds, d=DEVICE)  # fmt: skip


def alerts(api: Api, rule: str) -> list[dict[str, Any]]:
    return api.sql("SELECT * FROM alerts WHERE rule = :r ORDER BY first_seen_at", r=rule)


def test_fail_004_agent_killed_detected_and_unmonitored_interval_exposed(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)  # enrols LAB-PC-01 (epoch 1) and initialises its spool
    ep.spool.close()
    cfg = agent_config(api, tmp_path, ep.key)
    clock = Clock()
    monitor = HealthMonitor(api.client.app.state.db, lambda *_: None, clock=clock)  # type: ignore[attr-defined]

    first = runner(api, cfg, ep.key)
    first.start()
    (tmp_path / "watched" / "note.txt").write_text("evidence", encoding="utf-8")
    first.run_once()
    monitor.step()
    assert (
        api.sql("SELECT health_status FROM devices WHERE device_id = :d", d=DEVICE)[0]["health_status"]
        == "ONLINE"
    )
    kill(first)

    age(api, 90)  # >= 60 s without a heartbeat
    monitor.step()
    assert [a["status"] for a in alerts(api, "ALR-13")] == ["OPEN"]
    age(api, 700)  # >= 10 min, after the start grace period
    clock.now += GRACE_S + 1
    monitor.step()
    assert [a["severity"] for a in alerts(api, "ALR-14")] == ["HIGH"]

    second = runner(api, cfg, ep.key)  # the operator restarts the killed agent
    second.start()
    second.run_once()
    second.uploader.events_backoff_until = 0.0
    second.uploader.flush()
    monitor.step()
    started = api.sql("SELECT seq, payload FROM audit_events WHERE event_type = 'AGENT_STARTED' ORDER BY seq")
    assert [s["payload"]["previousShutdownClean"] for s in started] == [True, False]
    assert [a["dedupe_key"] for a in alerts(api, "ALR-24")] == [f"{DEVICE}|unclean stop"]
    assert alerts(api, "ALR-13")[0]["status"] == "RESOLVED" and alerts(api, "ALR-14")[0]["status"] == "OPEN"
    detail = api.client.get(f"/api/v1/devices/{DEVICE}", headers=api.headers("FORENSIC_INVESTIGATOR")).json()
    gap = detail["continuity"]["unmonitored"]
    assert len(gap) == 1 and gap[0]["cleanStop"] is False and gap[0]["afterSeq"] == started[1]["seq"] - 1

    second.stop("OPERATOR")  # a clean stop: AGENT_STOPPED, then the next start reports a clean interval
    third = runner(api, cfg, ep.key)
    third.start()
    third.stop("OPERATOR")
    detail = api.client.get(f"/api/v1/devices/{DEVICE}", headers=api.headers("FORENSIC_INVESTIGATOR")).json()
    assert [g["cleanStop"] for g in detail["continuity"]["unmonitored"]] == [False, True]
    assert len(alerts(api, "ALR-24")) == 1  # the clean restart raises nothing new
