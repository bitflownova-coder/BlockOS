"""M3 alert tests: TEST-API-090 (verdict rules ALR-01...09, dedupe, auto-resolve, idempotent ingest),
TEST-API-092 (alert lifecycle and required fields), TEST-API-093 (WebSocket channels, role filtering, envelope)."""

from __future__ import annotations

import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_core import canonical
from blockos_core.errors import VERIFY_CODE_TO_BLK
from eth_account import Account

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m3_devices import device_call, enrol_device

pytestmark = [pytest.mark.db, pytest.mark.chain]
DEVICE = "LAB-PC-01"


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def result(verdict: str, *, staging_id: str | None = None, file_hash: str | None = None,
           release_key: str | None = "0x" + "11" * 32, state: str = "QUARANTINED", **extra: Any) -> dict[str, Any]:  # fmt: skip
    unavailable = verdict == "VERIFICATION_UNAVAILABLE"
    body = {
        "resultId": str(uuid.uuid4()), "correlationId": str(uuid.uuid4()), "verdict": verdict,
        "blkCode": VERIFY_CODE_TO_BLK[verdict], "releaseKey": release_key, "softwareId": "SW-001",
        "releaseSequence": 1, "version": "1.0.0",
        "dimensions": {"authenticity": "NOT_CHECKED" if unavailable else "VALID",
                       "currentTrust": {"publisherStatus": None if unavailable else "ACTIVE",
                                        "keyStatus": None if unavailable else "ACTIVE", "signer": None},
                       "approval": {"releaseStatus": None if unavailable else "APPROVED"}},
        "integrity": "NOT_CHECKED" if unavailable else "MATCH", "installedSequence": 0, "updateKind": None,
        "chainBlockNumber": None if unavailable else 7, "evaluatedAt": canonical.now(),
        "checks": [{"step": "1", "name": "release_exists", "result": "PASS", "detail": None}],
        "userMessage": f"user message for {verdict}", "deviceId": DEVICE,
        "stagingId": staging_id or str(uuid.uuid4()), "fileName": "NovaEditor-1.0.0-setup.cmd",
        "fileHash": file_hash or "0x" + uuid.uuid4().hex * 2, "installerState": state,
    }  # fmt: skip
    body.update(extra)
    return body


def ingest(api: Api, key: bytes, body: dict[str, Any]) -> dict[str, Any]:
    resp = device_call(api, key, DEVICE, "POST", "/ingest/verification-results", body)
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def alerts(api: Api, **query: str) -> list[dict[str, Any]]:
    qs = "&".join(f"{k}={v}" for k, v in query.items())
    resp = api.client.get(f"/api/v1/alerts?{qs}", headers=api.headers("SECURITY_ADMINISTRATOR"))
    assert resp.status_code == 200, resp.text
    return list(resp.json()["items"])


EXPECTED = {
    "HASH_MISMATCH": ("ALR-01", "CRITICAL", "Tampered installer: NovaEditor-1.0.0-setup.cmd"),
    "BAD_SIGNATURE": (
        "ALR-02",
        "CRITICAL",
        "Forged or altered release signature: NovaEditor-1.0.0-setup.cmd",
    ),
    "UNKNOWN_RELEASE": ("ALR-03", "HIGH", "Unregistered software/update: NovaEditor-1.0.0-setup.cmd"),
    "KEY_REVOKED": ("ALR-04", "HIGH", "Installer signed by revoked key: NovaEditor-1.0.0-setup.cmd"),
    "PUBLISHER_REVOKED": ("ALR-05", "HIGH", "Installer from revoked publisher: NovaEditor-1.0.0-setup.cmd"),
    "RELEASE_REVOKED": ("ALR-06", "HIGH", "Revoked release blocked: SW-001 1.0.0"),
    "DOWNGRADE": ("ALR-07", "HIGH", "Downgrade attempt blocked: SW-001 2→1"),
    "NOT_APPROVED": ("ALR-08", "WARNING", "Installer held: NovaEditor-1.0.0-setup.cmd (NOT_APPROVED)"),
    "PUBLISHER_SUSPENDED": (
        "ALR-08",
        "WARNING",
        "Installer held: NovaEditor-1.0.0-setup.cmd (PUBLISHER_SUSPENDED)",
    ),
    "VERIFICATION_UNAVAILABLE": ("ALR-09", "WARNING", f"Trust ledger unreachable from {DEVICE}"),
}


def test_api_090_verdict_alert_rules(api: Api) -> None:
    key = enrol_device(api, DEVICE)
    for verdict, (rule, severity, title) in EXPECTED.items():
        state = {
            "NOT_APPROVED": "HELD",
            "PUBLISHER_SUSPENDED": "HELD",
            "VERIFICATION_UNAVAILABLE": "PENDING_CHAIN",
        }
        body = result(verdict, state=state.get(verdict, "QUARANTINED"),
                      installedSequence=2 if verdict == "DOWNGRADE" else 0)  # fmt: skip
        ingest(api, key, body)
        found = [a for a in alerts(api, rule=rule) if a["relatedVerificationId"] == body["resultId"]]
        assert len(found) == 1, verdict
        a = found[0]
        assert (a["severity"], a["title"], a["status"], a["deviceId"]) == (severity, title, "OPEN", DEVICE)
        assert (
            a["errorCode"] == VERIFY_CODE_TO_BLK[verdict]
            and a["description"] == f"user message for {verdict}"
        )
    assert len(alerts(api)) == 10  # ALR-08 twice (different staging items)
    # a TRUSTED result raises nothing
    ingest(api, key, result("TRUSTED", state="TRUSTED"))
    assert len(alerts(api)) == 10


def test_api_090_dedupe_idempotency_and_auto_resolve(api: Api) -> None:
    key = enrol_device(api, DEVICE)
    same_file = "0x" + "ab" * 32
    first = result("HASH_MISMATCH", file_hash=same_file)
    ingest(api, key, first)
    assert ingest(api, key, first)["duplicate"] is True  # the same resultId is a no-op...
    ingest(api, key, result("HASH_MISMATCH", file_hash=same_file))  # ...a new occurrence counts
    (alr01,) = alerts(api, rule="ALR-01")
    assert alr01["occurrenceCount"] == 2 and alr01["dedupeKey"] == f"{DEVICE}|{same_file}"
    assert api.sql("SELECT count(*) AS n FROM verification_results")[0]["n"] == 2

    # ALR-08 auto-resolves when the same staging item later becomes TRUSTED
    staging = str(uuid.uuid4())
    ingest(api, key, result("NOT_APPROVED", staging_id=staging, state="HELD"))
    ingest(api, key, result("NOT_APPROVED", staging_id=staging, state="HELD"))
    (held,) = alerts(api, rule="ALR-08")
    assert held["occurrenceCount"] == 2 and held["dedupeKey"] == f"{DEVICE}|{staging}"
    ingest(api, key, result("TRUSTED", staging_id=staging, state="TRUSTED"))
    (held,) = alerts(api, rule="ALR-08")
    assert (
        held["status"] == "RESOLVED"
        and held["resolution"] == "auto: installer TRUSTED"
        and held["resolvedBy"] is None
    )

    # ALR-09 auto-resolves on the next successful verification from that device
    ingest(api, key, result("VERIFICATION_UNAVAILABLE", state="PENDING_CHAIN", release_key=None))
    assert alerts(api, rule="ALR-09")[0]["status"] == "OPEN"
    ingest(api, key, result("NOT_APPROVED", state="HELD"))
    assert alerts(api, rule="ALR-09")[0]["status"] == "RESOLVED"

    # a resolved alert is not reopened: the next occurrence creates a new alert
    api.client.post(f"/api/v1/alerts/{alr01['id']}/resolve", headers=api.headers("SECURITY_ADMINISTRATOR"),
                    json={"resolution": "file deleted"})  # fmt: skip
    ingest(api, key, result("HASH_MISMATCH", file_hash=same_file))
    assert sorted(a["status"] for a in alerts(api, rule="ALR-01")) == ["OPEN", "RESOLVED"]


def test_api_090_ingest_authentication(api: Api) -> None:
    key = enrol_device(api, DEVICE)
    stranger = bytes(Account.create().key)
    resp = device_call(api, stranger, DEVICE, "POST", "/ingest/verification-results", result("TRUSTED"))
    assert (resp.status_code, resp.json()["code"]) == (401, "BLK-INGEST-005")
    resp = device_call(api, key, "LAB-PC-99", "POST", "/ingest/verification-results", result("TRUSTED"))
    assert resp.status_code in (401, 403)
    bad = result("TRUSTED")
    bad["verdict"] = "MAYBE"
    resp = device_call(api, key, DEVICE, "POST", "/ingest/verification-results", bad)
    assert (resp.status_code, resp.json()["code"]) == (422, "BLK-DB-007")
    assert api.sql("SELECT count(*) AS n FROM verification_results")[0]["n"] == 0


def test_api_092_alert_lifecycle_and_required_fields(api: Api) -> None:
    key = enrol_device(api, DEVICE)
    ingest(api, key, result("UNKNOWN_RELEASE"))
    ingest(api, key, result("DOWNGRADE", installedSequence=2))
    ingest(api, key, result("KEY_REVOKED", release_key="0x" + "22" * 32))
    by_rule = {a["rule"]: a for a in alerts(api)}
    a3, a7, a4 = by_rule["ALR-03"], by_rule["ALR-07"], by_rule["ALR-04"]
    url = "/api/v1/alerts/{}/{}"

    # acknowledge: SEC or SYS, only from OPEN
    assert api.client.post(url.format(a3["id"], "acknowledge"),
                           headers=api.headers("FORENSIC_INVESTIGATOR"), json={}).status_code == 403  # fmt: skip
    acked = api.client.post(
        url.format(a3["id"], "acknowledge"), headers=api.headers("SYSTEM_ADMINISTRATOR"), json={}
    )
    assert (
        acked.status_code == 200
        and acked.json()["status"] == "ACKNOWLEDGED"
        and acked.json()["acknowledgedBy"]
    )
    again = api.client.post(
        url.format(a3["id"], "acknowledge"), headers=api.headers("SECURITY_ADMINISTRATOR"), json={}
    )
    assert (again.status_code, again.json()["code"]) == (409, "BLK-DB-006")

    # resolve: SEC only, resolution required, from OPEN or ACKNOWLEDGED
    assert api.client.post(url.format(a3["id"], "resolve"), headers=api.headers("SECURITY_ADMINISTRATOR"),
                           json={}).status_code == 422  # fmt: skip
    assert api.client.post(url.format(a3["id"], "resolve"), headers=api.headers("SYSTEM_ADMINISTRATOR"),
                           json={"resolution": "x"}).status_code == 403  # fmt: skip
    resolved = api.client.post(url.format(a3["id"], "resolve"), headers=api.headers("SECURITY_ADMINISTRATOR"),
                               json={"resolution": "removed from endpoint"})  # fmt: skip
    assert (
        resolved.json()["status"] == "RESOLVED" and resolved.json()["resolution"] == "removed from endpoint"
    )
    again = api.client.post(url.format(a3["id"], "false-positive"), headers=api.headers("SECURITY_ADMINISTRATOR"),
                            json={"reason": "late"})  # fmt: skip
    assert (again.status_code, again.json()["code"]) == (409, "BLK-DB-006")

    # false positive straight from OPEN; reason required
    assert api.client.post(url.format(a7["id"], "false-positive"), headers=api.headers("SECURITY_ADMINISTRATOR"),
                           json={"reason": ""}).status_code == 422  # fmt: skip
    fp = api.client.post(url.format(a7["id"], "false-positive"), headers=api.headers("SECURITY_ADMINISTRATOR"),
                         json={"reason": "test lab rollback"})  # fmt: skip
    assert fp.json()["status"] == "FALSE_POSITIVE" and fp.json()["resolvedBy"]

    # detail carries the related verification result; filters work
    detail = api.client.get(f"/api/v1/alerts/{a4['id']}", headers=api.headers("FORENSIC_INVESTIGATOR")).json()
    assert detail["alert"]["relatedReleaseKey"] == "0x" + "22" * 32
    assert detail["verification"]["verdict"] == "KEY_REVOKED"
    assert [a["rule"] for a in alerts(api, status="OPEN")] == ["ALR-04"]
    assert {a["rule"] for a in alerts(api, severity="HIGH")} == {"ALR-03", "ALR-04", "ALR-07"}
    assert (
        api.client.get("/api/v1/alerts", headers=api.write_headers("SECURITY_ADMINISTRATOR")).status_code
        == 200
    )


def test_api_093_websocket_channels_role_filtering_and_envelope(api: Api) -> None:
    key = enrol_device(api, DEVICE)
    token = api.headers("SECURITY_ADMINISTRATOR")["Authorization"].split()[1]
    inv_token = api.headers("FORENSIC_INVESTIGATOR")["Authorization"].split()[1]
    with api.client.websocket_connect(
        f"/ws?token={inv_token}"
    ) as inv_ws:  # FOR: no `devices` channel (docs/08 section 7)
        inv_ws.send_json({"action": "subscribe", "channels": ["alerts", "verifications", "devices", "chain"]})
        assert inv_ws.receive_json() == {
            "type": "subscribed",
            "channels": ["alerts", "chain", "verifications"],
        }
    with api.client.websocket_connect(f"/ws?token={token}") as ws:
        ws.send_json({"action": "subscribe", "channels": ["alerts", "verifications"]})
        assert ws.receive_json()["channels"] == ["alerts", "verifications"]
        body = result("HASH_MISMATCH")
        ingest(api, key, body)
        received = [ws.receive_json(), ws.receive_json()]
        by_channel = {m["channel"]: m for m in received}
        v, a = by_channel["verifications"], by_channel["alerts"]
        assert v["type"] == "verification.created" and v["data"]["resultId"] == body["resultId"]
        assert v["correlationId"] == body["correlationId"] and v["sentAt"].endswith("Z")
        assert a["type"] == "alert.created" and a["data"]["rule"] == "ALR-01"
        assert set(a) == {"channel", "type", "data", "sentAt", "correlationId"}
        ws.send_json({"action": "ping"})
        assert ws.receive_json() == {"type": "pong"}
    with pytest.raises(Exception):  # noqa: B017 - a bad token closes the socket (4401)
        with api.client.websocket_connect("/ws?token=bogus") as bad:
            bad.receive_json()


def test_summary_counts_alerts_held_installers_and_devices(api: Api) -> None:
    key = enrol_device(api, DEVICE)
    ingest(api, key, result("HASH_MISMATCH"))
    held = str(uuid.uuid4())
    ingest(api, key, result("NOT_APPROVED", staging_id=held, state="HELD"))
    ingest(api, key, result("VERIFICATION_UNAVAILABLE", state="PENDING_CHAIN", release_key=None))
    later = str(uuid.uuid4())
    ingest(api, key, result("NOT_APPROVED", staging_id=later, state="HELD"))
    ingest(api, key, result("TRUSTED", staging_id=later, state="TRUSTED"))  # no longer held
    summary = api.client.get(
        "/api/v1/dashboard/summary", headers=api.headers("SECURITY_ADMINISTRATOR")
    ).json()
    counts = summary["counts"]
    # the TRUSTED result auto-resolved ALR-09 (device verified again) and the ALR-08 of `later`
    assert counts["openCriticalAlerts"] == 1 and counts["openAlertsBySeverity"] == {
        "CRITICAL": 1,
        "WARNING": 1,
    }
    assert counts["heldInstallers"] == 2  # `held` (HELD) + the PENDING_CHAIN item
    assert summary["devices"] == {"online": 0, "warning": 0, "offline": 0, "unknown": 1}
    assert [a["rule"] for a in summary["recentAlerts"]][:1] and len(summary["recentAlerts"]) == 4
