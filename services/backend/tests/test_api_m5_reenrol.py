"""TEST-API-062 (disable device -> unenrollDevice), TEST-API-063 (re-enrolment -> new epoch, SEQUENCE_RESET first,
ALR-15), and ALR-22 (b) (BLK-INGEST-002 repeated x3, auto-resolved when ingest catches up). docs/06 section 8.1,
docs/17 FAIL-12, docs/16."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_agent.api import BackendError
from blockos_core import hashchain, ids
from blockos_core.hashing import to_hex
from blockos_core.signing import key_fingerprint
from eth_account import Account

from .agent_flow import Endpoint, endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m3_devices import approve, request_enrolment

pytestmark = [pytest.mark.db, pytest.mark.chain]
DEVICE = "LAB-PC-01"


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def device_row(api: Api) -> dict[str, Any]:
    return api.sql("SELECT * FROM devices WHERE device_id = :d", d=DEVICE)[0]


def chain_device(api: Api) -> Any:
    return api.chain.reader.call("AuditAnchor", "getDevice", ids.to_bytes32(DEVICE))


def disable(api: Api, confirm: str = DEVICE) -> Any:
    return api.client.post(f"/api/v1/devices/{DEVICE}/disable", headers=api.write_headers("SYSTEM_ADMINISTRATOR"),
                           json={"confirmDeviceId": confirm, "reason": "agent reinstalled"})  # fmt: skip


def test_api_062_disable_device_unenrolls_on_chain(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    ep.file_events(3)
    ep.seal_anchor_upload()
    assert (
        disable(api, confirm="LAB-PC-02").json()["code"] == "BLK-DB-007"
    )  # the typed confirmation must match
    denied = api.client.post(f"/api/v1/devices/{DEVICE}/disable", headers=api.write_headers("SECURITY_ADMINISTRATOR"),
                             json={"confirmDeviceId": DEVICE, "reason": "x"})  # fmt: skip
    assert denied.status_code == 403  # API-DEV-06 is SYSTEM_ADMINISTRATOR only
    resp = disable(api)
    assert resp.status_code == 202 and resp.json()["action"] == "unenrollDevice"
    action = api.wait_action(resp.json()["id"])
    assert action["status"] == "CONFIRMED", (
        action
    )  # receipt + DeviceUnenrolled + getter + indexer (4-part rule)
    dev = chain_device(api)
    assert (bool(dev[0]), int(dev[3]), int(dev[4])) == (True, 1, 1)  # exists, UNENROLLED, epoch 1
    row = device_row(api)
    assert row["lifecycle_status"] == "DISABLED" and row["disabled_tx_hash"] == action["txHash"]
    again = disable(api)
    assert (again.status_code, again.json()["code"]) == (409, "BLK-ANCHOR-012")
    # the old agent key lost its AGENT role and its device is no longer active for ingest
    ep.file_events(1, start=3)
    assert ep.sealer.seal() is not None
    assert ep.anchorer.tick()[-1] != "ANCHORED"
    with pytest.raises(BackendError) as err:
        ep.api.request("POST", "/ingest/events", {"deviceId": DEVICE, "epoch": 1, "events": [{
            "seq": 4, "canonicalJson": "{}", "eventHash": "0x" + "00" * 32, "chainHash": "0x" + "00" * 32}]})  # fmt: skip
    assert err.value.code == "BLK-INGEST-004"


def reenrol(api: Api) -> bytes:
    key = bytes(
        Account.create().key
    )  # a reinstalled agent has a new key (the old address stays bound on chain)
    created = request_enrolment(api, key, DEVICE)
    assert created["status"] == "PENDING_ENROLMENT"
    action = approve(api, created["requestId"], key_fingerprint(key))
    assert action["status"] == "CONFIRMED", action
    return key


def test_api_063_reenrolment_new_epoch_sequence_reset_alr15(api: Api, tmp_path: Path) -> None:
    old = endpoint(api, tmp_path)
    old.file_events(3)
    old.seal_anchor_upload()
    api.wait_action(disable(api).json()["id"])
    key = reenrol(api)
    dev = chain_device(api)
    assert (int(dev[3]), int(dev[4]), int(dev[8])) == (0, 2, 0)  # ACTIVE, epoch 2, lastSeq reset on chain
    row = device_row(api)
    assert (row["lifecycle_status"], row["epoch"], row["key_fingerprint"]) == (
        "ACTIVE",
        2,
        key_fingerprint(key),
    )
    assert (row["last_ingested_seq"], row["health_status"]) == (None, "UNKNOWN")  # per-epoch columns reset
    alr15 = api.sql("SELECT * FROM alerts WHERE rule = 'ALR-15'")
    assert [(a["dedupe_key"], a["severity"]) for a in alr15] == [(f"{DEVICE}|2", "HIGH")]

    new: Endpoint = endpoint(api, tmp_path, key=key, data_name="reinstalled")  # empty spool, epoch 2
    first = new.spool.events(2)[0]
    assert (first["seq"], first["event_type"]) == (1, "SEQUENCE_RESET")
    assert json.loads(first["canonical_json"])["prevHash"] == to_hex(hashchain.genesis(DEVICE, 2))
    new.file_events(2)
    batch = new.seal_anchor_upload()  # firstSeq 1 and a zero previousBatchRoot are accepted for the new epoch
    assert (batch["epoch"], batch["first_seq"], batch["last_seq"]) == (2, 1, 3)
    stored = api.sql("SELECT seq, event_type, payload FROM audit_events WHERE device_id = :d AND epoch = 2"
                     " ORDER BY seq", d=DEVICE)  # fmt: skip
    assert stored[0]["event_type"] == "SEQUENCE_RESET"
    assert stored[0]["payload"] == {"previousEpoch": 1, "newEpoch": 2, "reason": "REENROLLED"}
    assert [
        e["seq"]
        for e in api.sql(
            "SELECT seq FROM audit_events WHERE device_id = :d AND epoch = 1 ORDER BY seq", d=DEVICE
        )
    ] == [
        1,
        2,
        3,
    ]
    alr15 = api.sql("SELECT * FROM alerts WHERE rule = 'ALR-15'")
    assert len(alr15) == 1 and alr15[0]["occurrence_count"] == 2  # indexer + SEQUENCE_RESET event, one alert
    api.wait_indexed("SELECT 1 FROM audit_batches WHERE epoch = 2 AND chain_confirmed")
    assert device_row(api)["last_ingested_seq"] == 3


def test_alr_22b_repeated_continuity_violation(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    ep.file_events(4)
    rows = ep.spool.events(1)
    ev = [{"seq": r["seq"], "canonicalJson": r["canonical_json"], "eventHash": r["event_hash"],
           "chainHash": r["chain_hash"]} for r in rows]  # fmt: skip
    ep.api.request("POST", "/ingest/events", {"deviceId": DEVICE, "epoch": 1, "events": ev[:1]})
    for attempt in range(3):  # seq 3 while the backend holds 1: a gap, three times in a row
        with pytest.raises(BackendError) as err:
            ep.api.request("POST", "/ingest/events", {"deviceId": DEVICE, "epoch": 1, "events": ev[2:3]})
        assert err.value.code == "BLK-INGEST-002"
        assert len(api.sql("SELECT 1 FROM alerts WHERE rule = 'ALR-22'")) == (1 if attempt == 2 else 0)
    alert = api.sql("SELECT * FROM alerts WHERE rule = 'ALR-22'")[0]
    assert (alert["severity"], alert["dedupe_key"], alert["error_code"]) == (
        "HIGH",
        f"{DEVICE}|1|2",
        "BLK-INGEST-002",
    )
    ep.api.request("POST", "/ingest/events", {"deviceId": DEVICE, "epoch": 1, "events": ev[1:]})
    alert = api.sql("SELECT * FROM alerts WHERE rule = 'ALR-22'")[0]
    assert alert["status"] == "RESOLVED" and alert["resolution"] == "auto: ingest caught up to seq 4"
