"""M3 device tests: TEST-API-060 (enrolment request signatures, duplicates), TEST-API-061 (approve ->
enrollDevice + dev faucet + fingerprint confirmation), and TEST-INT-011 (install record indexed)."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from blockos_core import canonical, ids
from blockos_core.agent_auth import sign_request
from blockos_core.enums import VerificationCode
from blockos_core.signing import address_of, key_fingerprint
from eth_account import Account
from web3 import Web3

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

pytestmark = [pytest.mark.db, pytest.mark.chain]


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def device_call(api: Api, key: bytes, device_id: str, method: str, path: str, body: Any = None,
                timestamp: str | None = None, signature: str | None = None) -> httpx.Response:  # fmt: skip
    full = "/api/v1" + path
    raw = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
    ts = timestamp or canonical.now()
    sig = signature or sign_request(key, method, full, ts, raw)
    headers = {"X-BlockOS-Device": device_id, "X-BlockOS-Timestamp": ts, "X-BlockOS-Signature": sig,
               "Content-Type": "application/json"}  # fmt: skip
    return api.client.request(method, full, content=raw or None, headers=headers)


def request_body(key: bytes, device_id: str) -> dict[str, Any]:
    return {"deviceId": device_id, "agentAddress": address_of(key), "keyFingerprint": key_fingerprint(key),
            "hostname": "LAB-HOST", "osVersion": "Windows 11", "agentVersion": "1.0.0"}  # fmt: skip


def request_enrolment(api: Api, key: bytes, device_id: str) -> dict[str, Any]:
    resp = device_call(
        api, key, device_id, "POST", "/agent/enrollment-requests", request_body(key, device_id)
    )
    assert resp.status_code in (200, 201), resp.text
    return dict(resp.json())


def approve(api: Api, request_id: str, fingerprint: str) -> dict[str, Any]:
    resp = api.client.post(f"/api/v1/devices/enrollment-requests/{request_id}/approve",
                           headers=api.write_headers("SYSTEM_ADMINISTRATOR"),
                           json={"confirmFingerprint": fingerprint})  # fmt: skip
    assert resp.status_code == 202, resp.text
    return api.wait_action(resp.json()["id"])


def enrol_device(api: Api, device_id: str = "LAB-PC-01") -> bytes:
    key = bytes(Account.create().key)
    created = request_enrolment(api, key, device_id)
    action = approve(api, created["requestId"], key_fingerprint(key))
    assert action["status"] == "CONFIRMED", action
    return key


def test_api_060_enrolment_request_signature_validation_and_duplicates(api: Api) -> None:
    key = bytes(Account.create().key)
    body = request_body(key, "LAB-PC-01")
    other = bytes(Account.create().key)
    # signed by a different key than the agentAddress in the body
    resp = device_call(api, other, "LAB-PC-01", "POST", "/agent/enrollment-requests", body)
    assert (resp.status_code, resp.json()["code"]) == (401, "BLK-INGEST-005")
    # garbage signature
    resp = device_call(
        api, key, "LAB-PC-01", "POST", "/agent/enrollment-requests", body, signature="0x" + "00" * 65
    )
    assert (resp.status_code, resp.json()["code"]) == (401, "BLK-INGEST-005")
    # timestamp outside +-120 s
    stale = canonical.format_timestamp(datetime.now(UTC) - timedelta(seconds=300))
    resp = device_call(api, key, "LAB-PC-01", "POST", "/agent/enrollment-requests", body, timestamp=stale)
    assert (resp.status_code, resp.json()["code"]) == (401, "BLK-INGEST-006")
    # the body is covered by the signature: editing it after signing fails
    ts = canonical.now()
    sig = sign_request(key, "POST", "/api/v1/agent/enrollment-requests", ts,
                       json.dumps(body, separators=(",", ":")).encode())  # fmt: skip
    tampered = {**body, "hostname": "EVIL"}
    resp = device_call(api, key, "LAB-PC-01", "POST", "/agent/enrollment-requests", tampered, ts, sig)
    assert (resp.status_code, resp.json()["code"]) == (401, "BLK-INGEST-005")

    ts = canonical.now()
    raw = json.dumps(body, separators=(",", ":")).encode()
    sig = sign_request(key, "POST", "/api/v1/agent/enrollment-requests", ts, raw)
    first = device_call(api, key, "LAB-PC-01", "POST", "/agent/enrollment-requests", body, ts, sig)
    assert first.status_code == 201 and first.json()["status"] == "PENDING_ENROLMENT"
    replay = device_call(api, key, "LAB-PC-01", "POST", "/agent/enrollment-requests", body, ts, sig)
    assert (replay.status_code, replay.json()["code"]) == (401, "BLK-INGEST-006")
    again = request_enrolment(api, key, "LAB-PC-01")  # same agentAddress -> the existing request (200)
    assert again["requestId"] == first.json()["requestId"]

    # a new key for the still-pending device supersedes the old request
    newer = request_enrolment(api, other, "LAB-PC-01")
    statuses = {
        r["agent_address"]: r["status"]
        for r in api.sql("SELECT agent_address, status FROM enrollment_requests")
    }
    assert statuses == {address_of(key).lower(): "EXPIRED", address_of(other).lower(): "PENDING_ENROLMENT"}
    polled = device_call(api, other, "LAB-PC-01", "GET", f"/agent/enrollment-requests/{address_of(other)}")
    assert polled.json() == {"status": "PENDING_ENROLMENT", "epoch": None, "deviceId": "LAB-PC-01"}
    # polling someone else's request is refused
    nosy = device_call(api, key, "LAB-PC-01", "GET", f"/agent/enrollment-requests/{address_of(other)}")
    assert nosy.status_code == 401

    listed = api.client.get("/api/v1/devices/enrollment-requests?status=PENDING_ENROLMENT",
                            headers=api.headers("SYSTEM_ADMINISTRATOR")).json()  # fmt: skip
    assert [r["requestId"] if "requestId" in r else r["id"] for r in listed["items"]] == [newer["requestId"]]
    assert api.client.get("/api/v1/devices/enrollment-requests",
                          headers=api.headers("SECURITY_ADMINISTRATOR")).status_code == 403  # fmt: skip


def test_api_061_approve_enrolment_enroll_device_faucet_fingerprint(api: Api) -> None:
    key = bytes(Account.create().key)
    agent = address_of(key)
    created = request_enrolment(api, key, "LAB-PC-01")
    url = f"/api/v1/devices/enrollment-requests/{created['requestId']}/approve"
    wrong = api.client.post(url, headers=api.write_headers("SYSTEM_ADMINISTRATOR"),
                            json={"confirmFingerprint": "0000-0000-0000-0000"})  # fmt: skip
    assert (wrong.status_code, wrong.json()["code"]) == (422, "BLK-DB-007")
    denied = api.client.post(url, headers=api.write_headers("SECURITY_ADMINISTRATOR"),
                             json={"confirmFingerprint": key_fingerprint(key)})  # fmt: skip
    assert denied.status_code == 403
    assert Web3.from_wei(api.chain.w3.eth.get_balance(agent), "ether") == 0

    action = approve(api, created["requestId"], key_fingerprint(key).lower())
    assert action["status"] == "CONFIRMED" and action["action"] == "enrollDevice"
    # (1)-(3): receipt, DeviceEnrolled, getDevice; (4) indexer -> the read model reflects the chain
    onchain = api.chain.contracts["AuditAnchor"].functions.getDevice(ids.to_bytes32("LAB-PC-01")).call()
    assert onchain[0] and onchain[2] == agent and onchain[3] == 0 and onchain[4] == 1
    device = api.sql("SELECT * FROM devices WHERE device_id = 'LAB-PC-01'")[0]
    assert (device["lifecycle_status"], device["epoch"], device["agent_address"]) == (
        "ACTIVE",
        1,
        agent.lower(),
    )
    assert device["enrolled_tx_hash"] == action["txHash"]
    assert api.chain.w3.eth.get_balance(agent) >= Web3.to_wei(1, "ether")  # dev faucet (chain 31337 only)
    polled = device_call(api, key, "LAB-PC-01", "GET", f"/agent/enrollment-requests/{agent}").json()
    assert polled == {"status": "APPROVED", "epoch": 1, "deviceId": "LAB-PC-01"}

    again = api.client.post(url, headers=api.write_headers("SYSTEM_ADMINISTRATOR"),
                            json={"confirmFingerprint": key_fingerprint(key)})  # fmt: skip
    assert (again.status_code, again.json()["code"]) == (409, "BLK-DB-006")
    # an ACTIVE device id cannot be requested again with another key
    dup = device_call(api, bytes(Account.create().key), "LAB-PC-01", "POST", "/agent/enrollment-requests",
                      request_body(bytes(Account.create().key), "LAB-PC-01"))  # fmt: skip
    assert dup.status_code == 401  # signer != body address is checked first
    k2 = bytes(Account.create().key)
    dup = device_call(
        api, k2, "LAB-PC-01", "POST", "/agent/enrollment-requests", request_body(k2, "LAB-PC-01")
    )
    assert (dup.status_code, dup.json()["code"]) == (409, "BLK-ANCHOR-010")

    detail = api.client.get("/api/v1/devices/LAB-PC-01", headers=api.headers("FORENSIC_INVESTIGATOR")).json()
    assert (
        detail["device"]["lifecycleStatus"] == "ACTIVE" and detail["chainState"]["matchesReadModel"] is True
    )
    assert detail["epochs"][0]["epoch"] == 1 and detail["epochs"][0]["agent"] == agent.lower()
    listed = api.client.get(
        "/api/v1/devices?lifecycleStatus=ACTIVE", headers=api.headers("SECURITY_ADMINISTRATOR")
    )
    items = listed.json()[
        "items"
    ]  # the backend's virtual CUSTODY-LOG device is listed too (docs/07 section 9)
    assert [d["deviceId"] for d in items if not d["isVirtual"]] == ["LAB-PC-01"]
    assert [d["deviceId"] for d in items if d["isVirtual"]] == ["CUSTODY-LOG"]

    # reject flow for another device
    k3 = bytes(Account.create().key)
    pending = request_enrolment(api, k3, "LAB-PC-02")
    rejected = api.client.post(f"/api/v1/devices/enrollment-requests/{pending['requestId']}/reject",
                               headers=api.headers("SYSTEM_ADMINISTRATOR"), json={"reason": "unknown host"})  # fmt: skip
    assert rejected.status_code == 200 and rejected.json()["status"] == "REJECTED"
    assert (
        api.sql("SELECT lifecycle_status FROM devices WHERE device_id = 'LAB-PC-02'")[0]["lifecycle_status"]
        == "REJECTED"
    )
    polled = device_call(api, k3, "LAB-PC-02", "GET", f"/agent/enrollment-requests/{address_of(k3)}").json()
    assert polled["status"] == "REJECTED"


def test_int_011_install_record_indexed_into_installations(api: Api) -> None:
    key = enrol_device(api)
    nonce = "0x" + "ab" * 32
    rk = ids.release_key("SW-X", 1)  # a claimed release that does not exist: recorded without an FK
    receipt = api.chain.key_tx(key, "AuditAnchor", "recordInstallation", ids.to_bytes32("LAB-PC-01"),
                               bytes.fromhex(rk[2:]), int(VerificationCode.UNKNOWN_RELEASE), bytes.fromhex(nonce[2:]))  # fmt: skip
    api.wait_indexed("SELECT 1 FROM installations WHERE install_nonce = :n", n=nonce)
    items = api.client.get("/api/v1/devices/LAB-PC-01/installations",
                           headers=api.headers("SECURITY_ADMINISTRATOR")).json()["items"]  # fmt: skip
    assert len(items) == 1
    item = items[0]
    assert (item["releaseKey"], item["verificationCode"], item["epoch"]) == (rk, "UNKNOWN_RELEASE", 1)
    assert item["txHash"] == "0x" + bytes(receipt["transactionHash"]).hex()
    assert item["installationId"] == ids.installation_id("LAB-PC-01", rk, nonce)
