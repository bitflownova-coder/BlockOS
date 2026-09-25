"""M5 failure scenarios (docs/17) driven through the real agent runner and backend.

TEST-FAIL-004: agent killed -> WARNING/ALR-13, OFFLINE/ALR-14, restart with previousShutdownClean=false -> ALR-24 and
the unmonitored interval in API-DEV-02; a clean stop is reported as a clean unmonitored interval. The health monitor
uses an injected clock instead of the docs/17 "thresholds scaled x0.1" (same derivation, no waiting).
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from app.health import GRACE_S, HealthMonitor
from blockos_agent.api import AgentApi
from blockos_agent.config import AgentConfig, Timings
from blockos_agent.runner import AgentRunner
from blockos_core import canonical, ids
from blockos_core.hashing import sha256_hex
from blockos_core.signing import address_of, key_fingerprint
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


# ---------------------------------------------------------------- TEST-FAIL-001 PostgreSQL down
@pytest.fixture()
def pg_proxy() -> Iterator[Any]:
    from urllib.parse import urlsplit

    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    from rpc_proxy import RpcProxy

    from .api_support import BASE_URL

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    proxy = RpcProxy(listen_port=port, target_port=urlsplit(BASE_URL).port or 5432).start()
    yield proxy
    proxy.stop()


def test_fail_001_postgres_down_agent_keeps_working_and_replays_once(tmp_path: Path, pg_proxy: Any) -> None:
    from blockos_agent.gatekeeper import Gatekeeper
    from blockos_core.chain_reader import ChainReader, load_deployments

    from .test_fail_m3 import Clock as GkClock
    from .test_fail_m3 import _drop, _publish

    gen = make_api(tmp_path, db_url=db_url_for_tests(pg_proxy.listen_port))
    api = next(gen)
    try:
        ep = endpoint(api, tmp_path)
        _rk, content, manifest = _publish(api, "PG", approve=True)
        cfg = AgentConfig(DEVICE, tmp_path / f"agent-{DEVICE}", [tmp_path / "dl"], "http://127.0.0.1:8545",
                          "http://testserver", api.chain.deployments_path, "x", timings=Timings(move_retries=0))  # fmt: skip
        cfg.watch_paths[0].mkdir(parents=True, exist_ok=True)
        clock = GkClock()
        gk = Gatekeeper(cfg, ep.spool, ChainReader("http://127.0.0.1:8545", load_deployments(cfg.deployments)),
                        clock=clock)  # fmt: skip

        pg_proxy.pause()  # --- PostgreSQL is unreachable
        ready = api.client.get("/api/v1/health/ready")
        assert ready.status_code == 503 and ready.json()["db"] != "ok"
        down = api.client.get("/api/v1/devices", headers=api.headers("SYSTEM_ADMINISTRATOR"))
        assert (down.status_code, down.json()["code"]) == (503, "BLK-DB-001")
        trusted = _drop(gk, clock, "ok.cmd", content, manifest)
        tampered = _drop(gk, clock, "bad.cmd", content + "REM injected\r\n", manifest)
        states = {s.staging_id: (s.state, s.verdict) for s in gk.spool.all_staged()}
        assert states[trusted][1] == "TRUSTED" and states[tampered] == ("QUARANTINED", "HASH_MISMATCH")
        batch = ep.sealer.seal()
        assert batch is not None and ep.anchorer.tick()[-1] == "ANCHORED"  # anchoring never needs the backend
        ep.upload()
        assert ep.spool.outbox_depth() > 0
        assert all(e["uploaded_at"] is None for e in ep.spool.events(1))

        pg_proxy.resume()  # --- recovery: replay in seq order, idempotent, rules run on the replayed rows
        deadline = time.monotonic() + 60
        while (ep.spool.outbox_depth() or any(e["uploaded_at"] is None for e in ep.spool.events(1))) and (
            time.monotonic() < deadline
        ):
            ep.uploader.events_backoff_until = 0.0
            with ep.spool.tx() as conn:  # the test does not wait out the agent's exponential backoff
                conn.execute("UPDATE outbox SET next_attempt_at = '2000-01-01T00:00:00.000000Z'")
            ep.upload()
            time.sleep(0.5)
        assert ep.spool.outbox_depth() == 0
        last_seq = int(ep.spool.get("last_seq"))
        stored = api.sql("SELECT seq FROM audit_events WHERE device_id = :d ORDER BY seq", d=DEVICE)
        assert [r["seq"] for r in stored] == list(range(1, last_seq + 1))  # every event exactly once
        assert len(api.sql("SELECT 1 FROM audit_batches WHERE batch_id = :b", b=batch["batch_id"])) == 1
        verdicts = sorted(
            r["verdict"] for r in api.sql("SELECT verdict FROM verification_results WHERE source = 'AGENT'")
        )
        assert verdicts == ["HASH_MISMATCH", "TRUSTED"]
        assert len(alerts(api, "ALR-01")) == 1
        api.wait_indexed(
            "SELECT 1 FROM audit_batches WHERE batch_id = :b AND chain_confirmed", b=batch["batch_id"]
        )
    finally:
        gen.close()


# ---------------------------------------------------------------- TEST-FAIL-002 backend down
def heartbeat_body() -> dict[str, Any]:
    return {"deviceId": DEVICE, "epoch": 1, "lastSeq": 0, "lastBatchId": None, "lastAnchoredSeq": 0,
            "agentVersion": "1.0.0", "status": "RUNNING", "collectors": {"watchdog": "ENABLED"},
            "counters": {"overflowDropped": 0}, "chainReachable": True, "sentAt": canonical.now()}  # fmt: skip


def test_fail_002_backend_down_catch_up_and_no_offline_alert_in_grace(tmp_path: Path) -> None:
    from app.main import create_app
    from fastapi.testclient import TestClient

    from .test_api_m2 import publish_release, register_publisher

    gen = make_api(tmp_path)
    api = next(gen)
    ep = endpoint(api, tmp_path)
    key, _ = register_publisher(api)
    publish_release(api, key)  # release #1, indexed
    ep.api.request("POST", "/agent/heartbeat", heartbeat_body())
    settings = api.settings
    gen.close()  # --- the backend process is gone (workers stopped, API unreachable)

    # the publisher CLI talks to the chain directly while the backend is down
    rk2 = api.chain.register_release(
        key, "SW-001", 2, "1.1.0", sha256_hex(b"SW-001-2"), ids.release_key("SW-001", 1)
    )
    app = create_app(settings, start_workers=True)  # --- restart
    app.state.health.poll_interval = 3600.0
    with TestClient(app) as client:
        api2 = type(api)(client, api.chain, api.relayer_key, settings, {})
        api2.wait_indexed("SELECT 1 FROM releases WHERE release_key = :k AND status = 'PENDING'", k=rk2)
        clock = Clock()
        monitor = HealthMonitor(
            app.state.db, lambda *_: None, clock=clock
        )  # started now: in the grace period
        age(api2, 700)  # the agent could not reach the backend for > 10 minutes
        monitor.step()
        assert alerts(api2, "ALR-14") == []  # backend downtime is not reported as the agent going offline
        heartbeat = AgentApi("http://testserver", DEVICE, ep.key, transport=client._transport)
        heartbeat.request("POST", "/agent/heartbeat", heartbeat_body())
        clock.now += GRACE_S + 1
        monitor.step()
        health = api2.sql("SELECT health_status FROM devices WHERE device_id = :d", d=DEVICE)[0][
            "health_status"
        ]
        assert health == "ONLINE" and alerts(api2, "ALR-14") == []


# ---------------------------------------------------------------- TEST-FAIL-006 anchor revert, relayer revert
def test_fail_006_anchor_reverts_failed_anchor_and_relayer_simulation(api: Api, tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from .test_api_m2 import publish_release, register_publisher
    from .test_api_m3_devices import approve, request_enrolment
    from .test_api_m5_reenrol import disable
    from .test_tamper_m5 import forensic_run, statuses

    ep = endpoint(api, tmp_path)
    ep.file_events(3)
    first = ep.seal_anchor_upload()
    api.wait_action(disable(api).json()["id"])  # 1. unenrolled: every later anchor reverts
    now = [datetime.now(UTC)]
    ep.anchorer.clock = lambda: now[0]
    ep.file_events(2, start=3)
    failed = ep.sealer.seal()
    assert failed is not None
    outcomes: list[str] = []
    for _ in range(8):  # 2. the attempt and retries at 10 s, 30 s and 90 s, then FAILED_ANCHOR
        now[0] += timedelta(seconds=100)
        outcomes += ep.anchorer.tick()
        if outcomes and outcomes[-1].startswith("FAILED_ANCHOR"):
            break
    assert [o.split()[0] for o in outcomes] == ["RETRY", "RETRY", "RETRY", "FAILED_ANCHOR"]
    assert "BLK-AUTH-006" in outcomes[0]  # the AGENT role check precedes DeviceNotActive (docs/23 note)
    ep.file_events(1, start=5)
    later = ep.sealer.seal()
    assert later is not None and ep.anchorer.tick() == [f"blocked by FAILED_ANCHOR {failed['batch_id']}"]
    dev = api.chain.reader.call("AuditAnchor", "getDevice", ids.to_bytes32(DEVICE))
    assert int(dev[8]) == first["last_seq"]  # nothing after the first batch reached the chain

    # 3. re-enrol (new key; this spool is kept) -> the FAILED report arrives, ALR-16, forensic NOT_ANCHORED gap
    new_key = bytes(Account.create().key)
    created = request_enrolment(api, new_key, DEVICE)
    assert approve(api, created["requestId"], key_fingerprint(new_key))["status"] == "CONFIRMED"
    ep.spool.initialise_epoch(DEVICE, 2, address_of(new_key))
    ep.uploader.api = AgentApi("http://testserver", DEVICE, new_key, transport=api.client._transport)
    ep.upload()
    alr16 = alerts(api, "ALR-16")
    assert [(a["dedupe_key"], a["error_code"]) for a in alr16] == [(failed["batch_id"], "BLK-ANCHOR-007")]
    run = forensic_run(api)
    st = statuses(run)
    assert all(st[s] == "VERIFIED" for s in range(1, first["last_seq"] + 1))
    # NOT_ANCHORED is a batch-level finding (docs/07 step 4; event results have no such status): the gap is reported
    by_batch = {b["batchId"]: b["status"] for b in run["batches"]}
    assert by_batch[first["batch_id"]] == "VERIFIED" and by_batch[failed["batch_id"]] == "NOT_ANCHORED"
    assert run["run"]["overallStatus"] == "INCOMPLETE"

    # 4. relayer: approving an APPROVED release fails in simulation, no transaction is sent
    key, _ = register_publisher(api)
    rk, _hash = publish_release(api, key)
    ok = api.client.post(f"/api/v1/releases/{rk}/approve", headers=api.write_headers())
    assert api.wait_action(ok.json()["id"])["status"] == "CONFIRMED"
    again = api.client.post(f"/api/v1/releases/{rk}/approve", headers=api.write_headers())
    assert (again.status_code, again.json()["code"]) == (409, "BLK-CHAIN-130")
    action = again.json()["details"]["chainAction"]
    assert (action["status"], action["errorCode"], action["txHash"]) == ("FAILED", "BLK-CHAIN-130", None)


# ---------------------------------------------------------------- TEST-FAIL-012 agent reinstalled
def test_fail_012_reinstall_new_epoch_and_old_epoch_still_verifies(api: Api, tmp_path: Path) -> None:
    import shutil

    from .test_api_m5_reenrol import disable, reenrol
    from .test_tamper_m5 import batch_status, forensic_run, statuses

    old = endpoint(api, tmp_path)
    for start in (0, 4):
        old.file_events(4, start=start)
        batch = old.seal_anchor_upload()
        api.wait_indexed(
            "SELECT 1 FROM audit_batches WHERE batch_id = :b AND chain_confirmed", b=batch["batch_id"]
        )
    api.wait_action(disable(api).json()["id"])
    old.spool.close()
    shutil.rmtree(tmp_path / f"agent-{DEVICE}")  # the reinstall lost the spool and the key
    key = reenrol(api)
    new = endpoint(api, tmp_path, key=key, data_name=f"agent-{DEVICE}")
    assert json.loads(new.spool.events(2)[0]["canonical_json"])["eventType"] == "SEQUENCE_RESET"
    new.seal_anchor_upload()
    assert [a["dedupe_key"] for a in alerts(api, "ALR-15")] == [f"{DEVICE}|2"]
    run = forensic_run(api)  # epoch 1 evidence is intact and still verifies against its anchors
    assert set(statuses(run).values()) == {"VERIFIED"} and set(batch_status(run)) == {"VERIFIED"}


# ---------------------------------------------------------------- TEST-FAIL-014 direct execution
@pytest.mark.windows
def test_fail_014_direct_execution_without_admin_only_alr12(api: Api, tmp_path: Path) -> None:
    import winreg

    from blockos_agent.collectors import DISABLED_NO_PRIVILEGE
    from blockos_agent.collectors.registry import RegistryInventoryCollector
    from blockos_agent.collectors.wmi_sources import ProcessCollector

    if ProcessCollector.probe() != DISABLED_NO_PRIVILEGE:
        pytest.skip("elevated session: the admin tier (UNVERIFIED_EXECUTION + ALR-11) applies instead")
    name = f"BlockOS-FAIL014-{tmp_path.name}"[:60]
    ep = endpoint(api, tmp_path)
    inventory = RegistryInventoryCollector(ep.spool, ep.spool.append_event)
    inventory.poll_once()  # baseline
    installer = tmp_path / "Desktop" / "setup.cmd"  # a copy run directly, outside `blockos install`
    installer.parent.mkdir()
    sub = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + name
    installer.write_text(f'@reg add "HKCU\\{sub}" /v DisplayName /d "{name}" /f >nul\r\n', encoding="utf-8")
    try:
        subprocess.run(["cmd", "/c", str(installer)], check=True)  # noqa: S603, S607
        assert inventory.poll_once() == (1, 0)
        ep.upload()
        alr12 = [a for a in alerts(api, "ALR-12") if name in a["title"]]
        assert len(alr12) == 1 and alr12[0]["severity"] == "HIGH"
        assert (
            alerts(api, "ALR-11") == []
        )  # no ProcessCollector without admin: reduced coverage, as documented
    finally:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)


@pytest.mark.admin
def test_fail_014_admin_tier_unverified_execution(api: Api, tmp_path: Path) -> None:
    """docs/17 FAIL-14 steps 1-3 (admin tier): a quarantined installer copied to the Desktop and run with `cmd /c`
    -> UNVERIFIED_EXECUTION (matchedState=QUARANTINED) and ALR-11; its registry entry -> SOFTWARE_INSTALLED, ALR-12."""
    import ctypes
    import shutil
    import threading
    import winreg

    from blockos_agent.collectors import ENABLED
    from blockos_agent.collectors.registry import RegistryInventoryCollector
    from blockos_agent.collectors.wmi_sources import ProcessCollector
    from blockos_agent.gatekeeper import Gatekeeper
    from blockos_core.chain_reader import ChainReader, load_deployments

    from .test_fail_m3 import Clock as GkClock

    if not ctypes.windll.shell32.IsUserAnAdmin():  # type: ignore[attr-defined]
        pytest.skip(
            "admin tier: needs an elevated session (UNVERIFIED_EXECUTION matchedState=QUARANTINED, ALR-11)"
        )
    ep = endpoint(api, tmp_path)
    cfg = AgentConfig(DEVICE, tmp_path / f"agent-{DEVICE}", [tmp_path / "dl"], "http://127.0.0.1:8545",
                      "http://testserver", api.chain.deployments_path, "x", timings=Timings(move_retries=0))  # fmt: skip
    cfg.watch_paths[0].mkdir(parents=True, exist_ok=True)
    clock = GkClock()
    gk = Gatekeeper(cfg, ep.spool, ChainReader("http://127.0.0.1:8545", load_deployments(cfg.deployments)),
                    clock=clock)  # fmt: skip
    name = f"BlockOS-FAIL014A-{tmp_path.name}"[:60]
    sub = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + name
    download = cfg.watch_paths[0] / "setup.cmd"  # no manifest: UNKNOWN_RELEASE -> QUARANTINED
    download.write_bytes(f'@reg add "HKCU\\{sub}" /v DisplayName /d "{name}" /f >nul\r\n'
                         "@ping -n 3 127.0.0.1 >nul\r\n".encode())  # fmt: skip
    gk.notice(download)
    clock.now += 2.1
    gk.tick()  # stable for 2 s
    clock.now += 5.1
    gk.tick()  # no manifest within 5 s -> staged and verified (UNKNOWN_RELEASE)
    staged = ep.spool.all_staged()[-1]
    assert staged.state == "QUARANTINED", staged
    inventory = RegistryInventoryCollector(ep.spool, ep.spool.append_event)
    inventory.poll_once()  # baseline
    desktop = tmp_path / "Desktop"
    desktop.mkdir()
    copy = desktop / "setup.cmd"  # 1. the user copies the quarantined file out and runs it directly
    shutil.copyfile(staged.staged_path, copy)
    collector = ProcessCollector(ep.spool, ep.spool.append_event, [str(desktop).lower()])
    assert collector.status == ENABLED
    stop = threading.Event()
    collector.start(stop)
    try:
        time.sleep(2)  # the WMI subscription is live
        subprocess.run(["cmd", "/c", str(copy)], check=True)  # noqa: S603, S607
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not any(
            json.loads(e["canonical_json"])["eventType"] == "UNVERIFIED_EXECUTION" for e in ep.spool.events(1)
        ):
            time.sleep(0.2)
        stop.set()
        assert inventory.poll_once() == (1, 0)  # 3. the installer's registry entry
        ep.upload()
        unverified = [json.loads(e["canonical_json"])["payload"] for e in ep.spool.events(1)
                      if json.loads(e["canonical_json"])["eventType"] == "UNVERIFIED_EXECUTION"]  # fmt: skip
        assert unverified and unverified[0]["matchedState"] == "QUARANTINED"  # 2.
        assert unverified[0]["matchedStagingId"] == staged.staging_id
        assert len(alerts(api, "ALR-11")) == 1
        assert [a for a in alerts(api, "ALR-12") if name in a["title"]]
    finally:
        stop.set()
        if collector._thread is not None:
            collector._thread.join(timeout=5)
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
        except OSError:
            pass


# ---------------------------------------------------------------- TEST-FAIL-005 sealing fault
def test_fail_005_seal_fault_rolls_back_and_the_retry_is_identical(
    api: Api, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from blockos_agent.faults import InjectedFault
    from blockos_core.merkle import merkle_root

    ep = endpoint(api, tmp_path)
    ep.file_events(5)
    monkeypatch.setenv("BLOCKOS_TEST_FAULT", "seal_after_merkle")  # after the root, before commit
    with pytest.raises(InjectedFault):
        ep.sealer.seal()
    assert all(e["batch_id"] is None for e in ep.spool.events(1))  # nothing of the failed seal survived
    monkeypatch.delenv("BLOCKOS_TEST_FAULT")
    batch = ep.seal_anchor_upload()
    assert batch["batch_id"] == ids.batch_id(DEVICE, 1, 1)
    assert batch["merkle_root"] == merkle_root([e["event_hash"] for e in ep.spool.events(1)])
    api.wait_indexed(
        "SELECT 1 FROM audit_batches WHERE batch_id = :b AND chain_confirmed", b=batch["batch_id"]
    )
    stored = api.sql("SELECT batch_id FROM audit_batches WHERE device_id = :d", d=DEVICE)
    assert [r["batch_id"] for r in stored] == [batch["batch_id"]]  # exactly one batch
    seqs = [
        r["seq"] for r in api.sql("SELECT seq FROM audit_events WHERE device_id = :d ORDER BY seq", d=DEVICE)
    ]
    assert seqs == [1, 2, 3, 4, 5]  # no gaps
    assert alerts(api, "ALR-16") == []


# ---------------------------------------------------------------- TEST-FAIL-007 duplicate batch
def test_fail_007_duplicate_anchor_is_idempotent_and_a_forged_root_is_critical(
    api: Api, tmp_path: Path
) -> None:
    ep = endpoint(api, tmp_path)
    ep.file_events(3)
    batch = ep.seal_anchor_upload()
    bid = batch["batch_id"]
    with ep.spool.tx() as conn:  # the receipt was lost: the agent sends the same anchor again
        conn.execute(
            "UPDATE batches SET state = 'PENDING_ANCHOR', anchor_tx_hash = NULL WHERE batch_id = ?", (bid,)
        )
    assert ep.anchorer.tick() == ["ANCHORED"]
    onchain = api.chain.reader.call("AuditAnchor", "batchesOf", ids.to_bytes32(DEVICE), 1)
    assert len(onchain) == 1  # a single on-chain batch
    ep.upload()
    assert [r["state"] for r in api.sql("SELECT state FROM audit_batches WHERE batch_id = :b", b=bid)] == [
        "ANCHORED"
    ]
    assert alerts(api, "ALR-16") == []
    with ep.spool.tx() as conn:  # a different root claimed for the same batchId (spool tampering or a bug)
        conn.execute("UPDATE batches SET state = 'PENDING_ANCHOR', merkle_root = ? WHERE batch_id = ?",
                     ("0x" + "66" * 32, bid))  # fmt: skip
    assert ep.anchorer.tick() == ["FAILED_ANCHOR BLK-ANCHOR-002"]
    ep.upload()
    alr16 = alerts(api, "ALR-16")
    assert [(a["severity"], a["dedupe_key"]) for a in alr16] == [("CRITICAL", bid)]
    assert len(api.chain.reader.call("AuditAnchor", "batchesOf", ids.to_bytes32(DEVICE), 1)) == 1
