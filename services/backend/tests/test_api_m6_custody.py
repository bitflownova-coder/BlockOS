"""TEST-API-083 (part 1): the CUSTODY-LOG device — custody key, enrolment through the relayer, chaining, sealing,
anchoring with the custody key, and verification with the forensic engine (docs/07 section 9)."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from app.custody import DEVICE, record
from blockos_core import canonical, ids

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

pytestmark = [pytest.mark.db, pytest.mark.chain]


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def custody_active(api: Api, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = api.client.get("/api/v1/chain/status", headers=api.headers("SECURITY_ADMINISTRATOR")).json()
        if status["custodyDeviceStatus"] == "ACTIVE":
            api.wait_indexed(
                "SELECT 1 FROM devices WHERE device_id = :d AND lifecycle_status = 'ACTIVE'", d=DEVICE
            )
            return
        time.sleep(0.3)
    raise AssertionError(f"CUSTODY-LOG not enrolled: {status}")


def verify_custody(api: Api) -> dict[str, Any]:
    now = datetime.now(UTC)
    body = {"deviceId": DEVICE, "epoch": 1, "windowStart": canonical.format_timestamp(now - timedelta(hours=1)),
            "windowEnd": canonical.format_timestamp(now + timedelta(minutes=5))}  # fmt: skip
    run_id = api.client.post("/api/v1/forensics/verify", headers=api.headers("FORENSIC_INVESTIGATOR"),
                             json=body).json()["runId"]  # fmt: skip
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        run = api.client.get(
            f"/api/v1/forensic-runs/{run_id}", headers=api.headers("FORENSIC_INVESTIGATOR")
        ).json()
        if run["run"]["completedAt"]:
            return dict(run)
        time.sleep(0.2)
    raise AssertionError("forensic run did not complete")


def test_api_083_custody_log_chained_anchored_and_verifiable(api: Api) -> None:
    custody = api.client.app.state.custody  # type: ignore[attr-defined]
    custody_active(api)
    device = api.sql("SELECT * FROM devices WHERE device_id = :d", d=DEVICE)[0]
    assert device["is_virtual"] is True and device["agent_address"] == custody.address.lower()
    assert custody.address.lower() != api.client.app.state.chain.relayer_address().lower()  # type: ignore[attr-defined]
    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        seqs = [
            record(conn, "USER_UPDATED", "user", f"u-{i}", details={"field": "displayName"}) for i in range(3)
        ]
    events = api.sql("SELECT * FROM audit_events WHERE device_id = :d ORDER BY seq", d=DEVICE)
    assert [e["seq"] for e in events][-3:] == seqs and all(
        e["event_type"] == "CUSTODY_ACTION" for e in events
    )
    batches = custody.seal_and_anchor()
    onchain = api.chain.reader.call("AuditAnchor", "batchesOf", ids.to_bytes32(DEVICE), 1)
    assert len(onchain) == len(batches) >= 1
    api.wait_indexed("SELECT 1 FROM audit_batches WHERE device_id = :d AND chain_confirmed", d=DEVICE)
    run = verify_custody(api)
    assert run["run"]["overallStatus"] == "VERIFIED"
    assert {e["status"] for e in run["events"]["items"]} == {"VERIFIED"}


def custody_actions(api: Api) -> list[dict[str, Any]]:
    return [e["payload"] for e in api.sql("SELECT payload FROM audit_events WHERE device_id = :d ORDER BY seq",
                                          d=DEVICE)]  # fmt: skip


def test_api_083_custody_action_types_across_the_api(api: Api, tmp_path: Path) -> None:
    from app.alerts import auto_resolve, raise_alert
    from eth_account import Account

    from .test_api_m2 import register_publisher
    from .test_api_m3_devices import approve, key_fingerprint, request_enrolment
    from .test_tamper_m5 import forensic_run

    # login: success (the harness logs every role in) and a failure
    api.headers("SECURITY_ADMINISTRATOR")
    bad = api.client.post("/api/v1/auth/login", json={"username": "sec", "password": "wrong-password-123"})
    assert bad.status_code == 401
    # users: create and update
    created = api.client.post("/api/v1/users", headers=api.headers("SYSTEM_ADMINISTRATOR"), json={
        "username": "analyst", "displayName": "Analyst", "password": "Analyst-Pass-2026", "role": "FORENSIC_INVESTIGATOR"})  # fmt: skip
    assert created.status_code in (200, 201), created.text
    uid = created.json()["id"]
    assert api.client.patch(f"/api/v1/users/{uid}", headers=api.headers("SYSTEM_ADMINISTRATOR"),
                            json={"displayName": "Senior analyst"}).status_code == 200  # fmt: skip
    # chain actions: requested + confirmed, and a failed simulation
    register_publisher(api)
    key = api.chain.new_key()
    dup = api.client.post("/api/v1/publishers", headers=api.write_headers(), json={
        "publisherId": "PUB-001", "name": "Dup", "initialKey": address_of_key(key)})  # fmt: skip
    assert dup.status_code == 409
    # enrolment: approved and rejected
    device_key = bytes(Account.create().key)
    approve(api, request_enrolment(api, device_key, "LAB-PC-01")["requestId"], key_fingerprint(device_key))
    other = bytes(Account.create().key)
    rid = request_enrolment(api, other, "LAB-PC-02")["requestId"]
    assert api.client.post(f"/api/v1/devices/enrollment-requests/{rid}/reject",
                           headers=api.headers("SYSTEM_ADMINISTRATOR"), json={"reason": "unknown host"}).status_code == 200  # fmt: skip
    # alerts: acknowledge, resolve, false positive (users) and an auto-resolution (system)
    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        ids_ = [raise_alert(conn, rule="ALR-19", severity="HIGH", title=f"t{i}", description="d",
                            dedupe_key=f"LAB-PC-01|svc{i}", device_id="LAB-PC-01")[0]["id"] for i in range(3)]  # fmt: skip
        raise_alert(
            conn, rule="ALR-23", severity="WARNING", title="chain", description="d", dedupe_key="chain|x"
        )
    sec = api.headers("SECURITY_ADMINISTRATOR")
    assert api.client.post(f"/api/v1/alerts/{ids_[0]}/acknowledge", headers=sec, json={}).status_code == 200
    assert (
        api.client.post(
            f"/api/v1/alerts/{ids_[1]}/resolve", headers=sec, json={"resolution": "fixed"}
        ).status_code
        == 200
    )
    assert api.client.post(f"/api/v1/alerts/{ids_[2]}/false-positive", headers=sec,
                           json={"reason": "lab test"}).status_code == 200  # fmt: skip
    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        auto_resolve(conn, "ALR-23", "chain reachable again")
    # a forensic run
    forensic_run(api)

    actions = custody_actions(api)
    kinds = {a["action"] for a in actions}
    assert {"LOGIN_SUCCEEDED", "LOGIN_FAILED", "USER_CREATED", "USER_UPDATED", "CHAIN_ACTION_REQUESTED",
            "CHAIN_ACTION_CONFIRMED", "CHAIN_ACTION_FAILED", "ENROLMENT_APPROVED", "ENROLMENT_REJECTED",
            "ALERT_ACKNOWLEDGED", "ALERT_RESOLVED", "ALERT_FALSE_POSITIVE", "FORENSIC_RUN"} <= kinds  # fmt: skip
    failed_login = next(a for a in actions if a["action"] == "LOGIN_FAILED")
    assert failed_login["details"] == {"code": "BLK-AUTH-003"} and "wrong" not in str(
        failed_login
    )  # no secrets
    auto = next(a for a in actions if a["action"] == "ALERT_RESOLVED" and a["actorUsername"] == "system")
    assert auto["details"]["resolution"].startswith("auto: ") and auto["actorUserId"] is None
    updated = next(a for a in actions if a["action"] == "USER_UPDATED")
    assert updated["actorUsername"] == "sys" and updated["details"] == {"fields": "display_name"}
    confirmed = [
        a for a in actions if a["action"] == "CHAIN_ACTION_CONFIRMED" and a["targetType"] == "publisher"
    ]
    assert confirmed and confirmed[0]["txHash"] and confirmed[0]["chainActionId"]
    # the whole custody trail is anchored and verifies
    api.client.app.state.custody.seal_and_anchor()  # type: ignore[attr-defined]
    api.wait_indexed("SELECT 1 FROM audit_batches WHERE device_id = :d AND chain_confirmed AND last_seq = :s", d=DEVICE,
                     s=max(e["seq"] for e in api.sql("SELECT seq FROM audit_events WHERE device_id = :d", d=DEVICE)))  # fmt: skip
    assert verify_custody(api)["run"]["overallStatus"] == "VERIFIED"


def address_of_key(key: bytes) -> str:
    from blockos_core.signing import address_of

    return address_of(key)
