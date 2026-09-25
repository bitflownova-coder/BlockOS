"""TEST-API-130 (permission sweep: every operation x every role against docs/10 section 3.1) and TEST-API-004
(PUBLISHER scoping: out-of-scope -> 404 on every scoped endpoint).

The matrix below is transcribed from docs/10 section 3.1, which is the specification; the code must match it. Write
operations are probed with a missing resource or an invalid body, so an allowed role gets 404/409/422 (the request
passed authorisation) and no state changes; a forbidden role must get 403 BLK-AUTH-002 before any of that.
"""

from __future__ import annotations

import re
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from app.alerts import raise_alert
from blockos_core import ids
from blockos_core.hashing import sha256_hex
from blockos_core.signing import address_of

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m2 import publish_release, register_publisher
from .test_api_m3_devices import enrol_device

pytestmark = [pytest.mark.db, pytest.mark.chain]

SYS, SEC, PUB, FOR = "SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "PUBLISHER", "FORENSIC_INVESTIGATOR"
ALL = frozenset({SYS, SEC, PUB, FOR})
PUBLIC, DEVICE = "PUBLIC", "DEVICE"

# docs/10 section 3.1, keyed by the API id encoded in each operationId (apiPub01... -> API-PUB-01)
MATRIX: dict[str, frozenset[str] | str] = {
    "AUTH-01": PUBLIC, "AUTH-02": ALL, "AUTH-03": ALL,
    "USER-01": frozenset({SYS}), "USER-02": frozenset({SYS}), "USER-03": frozenset({SYS}),
    "PUB-01": ALL, "PUB-02": ALL, "PUB-07": ALL,
    "PUB-03": frozenset({SEC}), "PUB-04": frozenset({SEC}), "PUB-05": frozenset({SEC}), "PUB-06": frozenset({SEC}),
    "KEY-01": frozenset({SEC}), "KEY-02": frozenset({SEC}), "KEY-03": ALL,
    "SW-01": ALL, "SW-02": ALL, "SW-03": ALL, "SW-04": ALL,
    "REL-01": ALL, "REL-02": ALL, "REL-03": frozenset({SEC}), "REL-04": frozenset({SEC}),
    "VER-01": ALL, "VER-02": frozenset({SYS, SEC, FOR}), "VER-03": frozenset({SYS, SEC, FOR}),
    "DEV-01": frozenset({SYS, SEC, FOR}), "DEV-02": frozenset({SYS, SEC, FOR}), "DEV-07": frozenset({SYS, SEC, FOR}),
    "DEV-09": frozenset({SYS, SEC, FOR}),
    "DEV-03": frozenset({SYS}), "DEV-04": frozenset({SYS}), "DEV-05": frozenset({SYS}), "DEV-06": frozenset({SYS}),
    "DEV-08": frozenset({SYS}),
    "AGENT-01": DEVICE, "AGENT-02": DEVICE, "AGENT-03": DEVICE, "AGENT-04": DEVICE,
    "INGEST-01": DEVICE, "INGEST-02": DEVICE, "INGEST-03": DEVICE,
    "AUDIT-01": frozenset({SYS, SEC, FOR}), "AUDIT-02": frozenset({SYS, SEC, FOR}),
    "AUDIT-03": frozenset({SYS, SEC, FOR}), "AUDIT-04": frozenset({SYS, SEC, FOR}), "AUDIT-05": frozenset({SEC, FOR}),
    "FOR-01": frozenset({FOR}), "FOR-04": frozenset({FOR}), "FOR-05": frozenset({FOR}), "FOR-07": frozenset({FOR}),
    "FOR-08": frozenset({FOR}), "FOR-09": frozenset({FOR}),
    "FOR-02": frozenset({SEC, FOR}), "FOR-03": frozenset({SEC, FOR}), "FOR-06": frozenset({SEC, FOR}),
    "FOR-10": frozenset({SEC, FOR}),
    "RPT-01": frozenset({SEC, FOR}), "RPT-02": frozenset({SEC, FOR}), "RPT-03": frozenset({SEC, FOR}),
    "ALR-01": frozenset({SYS, SEC, FOR}), "ALR-02": frozenset({SYS, SEC, FOR}), "ALR-03": frozenset({SYS, SEC}),
    "ALR-04": frozenset({SEC}), "ALR-05": frozenset({SEC}),
    "DASH-01": ALL, "DASH-02": ALL,
    "EXP-01": ALL, "EXP-02": ALL, "EXP-03": ALL, "EXP-04": ALL,
    "SYS-01": PUBLIC, "SYS-02": PUBLIC, "SYS-03": ALL,
    "ACT-01": ALL, "ACT-02": frozenset({SYS, SEC}),
}  # fmt: skip


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def api_id(operation_id: str) -> str:
    """apiPub01ListPublishers -> PUB-01; apiAgent04SpoolExport -> AGENT-04."""
    m = re.match(r"^api([A-Z][a-z]+)(\d{2})", operation_id)
    assert m, operation_id
    return f"{m.group(1).upper()}-{m.group(2)}"


def dataset(api: Api) -> dict[str, Any]:
    """PUB-001 (the PUBLISHER user's own) with SW-001 #1; PUB-002 with SW-002 #1 (out of scope); LAB-PC-01 enrolled;
    one verification result, alert and DRAFT investigation."""
    key1, action = register_publisher(api)
    rk1, _ = publish_release(api, key1)
    key2, _ = register_publisher(api, "PUB-002")
    api.chain.key_tx(key2, "SoftwareRegistry", "registerSoftware", ids.to_bytes32("SW-002"), ids.to_bytes32("PUB-002"),
                     "ShadowEditor")  # fmt: skip
    rk2 = api.chain.register_release(key2, "SW-002", 1, "1.0.0", sha256_hex(b"SW-002-1"), ids.ZERO32)
    api.wait_indexed("SELECT 1 FROM releases WHERE release_key = :k", k=rk2)
    api.add_publisher_user("PUB-001")
    enrol_device(api, "LAB-PC-01")
    ver = api.client.post(
        "/api/v1/verify", headers=api.headers(SEC), json={"fileHash": sha256_hex(b"unknown")}
    )
    assert ver.status_code == 200, ver.text
    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        alert, _ = raise_alert(conn, rule="ALR-01", severity="HIGH", title="sweep", description="sweep",
                               dedupe_key="sweep", device_id="LAB-PC-01")  # fmt: skip
    inv = api.client.post("/api/v1/investigations", headers=api.headers(FOR),
                          json={"title": "sweep", "deviceId": "LAB-PC-01", "windowStart": "2026-09-26T00:00:00.000000Z",
                                "windowEnd": "2026-09-26T01:00:00.000000Z"})  # fmt: skip
    assert inv.status_code == 201, inv.text
    return {"pid": "PUB-001", "key": address_of(key1).lower(), "rk": rk1, "action": action["id"],
            "tx": action["txHash"], "pid2": "PUB-002", "key2": address_of(key2).lower(), "rk2": rk2,
            "verification": ver.json()["resultId"], "alert": str(alert["id"]), "investigation": inv.json()["id"]}  # fmt: skip


def probes(d: dict[str, Any]) -> dict[str, tuple[str, str, Any]]:
    """operationId -> (method, path, json body). Reads use real resources; writes a missing one or an invalid body."""
    none = str(uuid.uuid4())
    missing_rk = "0x" + "ab" * 32
    return {
        "apiAuth02Me": ("GET", "/auth/me", None),
        "apiUser01ListUsers": ("GET", "/users", None),
        "apiUser02CreateUser": ("POST", "/users", {}),
        "apiUser03UpdateUser": ("PATCH", f"/users/{none}", {"displayName": "x"}),
        "apiPub01ListPublishers": ("GET", "/publishers", None),
        "apiPub02GetPublisher": ("GET", f"/publishers/{d['pid']}", None),
        "apiPub03RegisterPublisher": ("POST", "/publishers", {}),
        "apiPub04SuspendPublisher": ("POST", "/publishers/PUB-999/suspend", {"note": "sweep"}),
        "apiPub05ReinstatePublisher": ("POST", "/publishers/PUB-999/reinstate", {"note": "sweep"}),
        "apiPub06RevokePublisher": ("POST", "/publishers/PUB-999/revoke", {}),
        "apiPub07PublisherHistory": ("GET", f"/publishers/{d['pid']}/history", None),
        "apiKey01AddKey": ("POST", "/publishers/PUB-999/keys", {}),
        "apiKey02RevokeKey": ("POST", f"/publishers/PUB-999/keys/{d['key']}/revoke", {}),
        "apiKey03GetKey": ("GET", f"/keys/{d['key']}", None),
        "apiSw01ListSoftware": ("GET", "/software", None),
        "apiSw02GetSoftware": ("GET", "/software/SW-001", None),
        "apiSw03ListReleases": ("GET", "/software/SW-001/releases", None),
        "apiSw04Provenance": ("GET", "/software/SW-001/provenance", None),
        "apiRel01ListReleases": ("GET", "/releases", None),
        "apiRel02GetRelease": ("GET", f"/releases/{d['rk']}", None),
        "apiRel03ApproveRelease": ("POST", f"/releases/{missing_rk}/approve", {}),
        "apiRel04RevokeRelease": ("POST", f"/releases/{missing_rk}/revoke", {}),
        "apiVer01Verify": ("POST", "/verify", {}),
        "apiVer02ListVerifications": ("GET", "/verifications", None),
        "apiVer03GetVerification": ("GET", f"/verifications/{d['verification']}", None),
        "apiDev01ListDevices": ("GET", "/devices", None),
        "apiDev02GetDevice": ("GET", "/devices/LAB-PC-01", None),
        "apiDev03ListEnrollmentRequests": ("GET", "/devices/enrollment-requests", None),
        "apiDev04ApproveEnrollment": ("POST", f"/devices/enrollment-requests/{none}/approve", {}),
        "apiDev05RejectEnrollment": ("POST", f"/devices/enrollment-requests/{none}/reject", {}),
        "apiDev06DisableDevice": ("POST", "/devices/NO-SUCH-DEVICE/disable", {}),
        "apiDev07ListSoftware": ("GET", "/devices/LAB-PC-01/software", None),
        "apiDev08ListHeartbeats": ("GET", "/devices/LAB-PC-01/heartbeats", None),
        "apiDev09ListInstallations": ("GET", "/devices/LAB-PC-01/installations", None),
        "apiAudit01ListEvents": ("GET", "/audit/events?deviceId=LAB-PC-01", None),
        "apiAudit02GetEvent": ("GET", "/audit/events/LAB-PC-01/1/1", None),
        "apiAudit03ListBatches": ("GET", "/audit/batches?deviceId=LAB-PC-01", None),
        "apiAudit04GetBatch": ("GET", f"/audit/batches/{missing_rk}", None),
        "apiAudit05MerkleProof": ("GET", f"/audit/batches/{missing_rk}/proof/1", None),
        "apiFor01CreateInvestigation": ("POST", "/investigations", {}),
        "apiFor02ListInvestigations": ("GET", "/investigations", None),
        "apiFor03GetInvestigation": ("GET", f"/investigations/{d['investigation']}", None),
        "apiFor04UpdateInvestigation": ("PATCH", f"/investigations/{none}", {"title": "x"}),
        "apiFor05VerifyInvestigation": ("POST", f"/investigations/{none}/verify", {}),
        "apiFor06GetRun": ("GET", f"/forensic-runs/{none}", None),
        "apiFor07CreateFinding": ("POST", f"/investigations/{none}/findings", {}),
        "apiFor08ConcludeInvestigation": ("POST", f"/investigations/{none}/conclude", {}),
        "apiFor09ExportReport": ("POST", f"/investigations/{none}/export", None),
        "apiFor10VerifyWindow": ("POST", "/forensics/verify", {}),
        "apiRpt01ListReports": ("GET", "/reports", None),
        "apiRpt02GetReport": ("GET", f"/reports/{none}", None),
        "apiRpt03DownloadReport": ("GET", f"/reports/{none}/download?format=html", None),
        "apiAlr01ListAlerts": ("GET", "/alerts", None),
        "apiAlr02GetAlert": ("GET", f"/alerts/{d['alert']}", None),
        "apiAlr03AcknowledgeAlert": ("POST", f"/alerts/{none}/acknowledge", {}),
        "apiAlr04ResolveAlert": ("POST", f"/alerts/{none}/resolve", {}),
        "apiAlr05MarkFalsePositive": ("POST", f"/alerts/{none}/false-positive", {}),
        "apiDash01Summary": ("GET", "/dashboard/summary", None),
        "apiDash02TrustGraph": ("GET", "/trust-graph", None),
        "apiExp01ListBlocks": ("GET", "/explorer/blocks", None),
        "apiExp02GetBlock": ("GET", "/explorer/blocks/1", None),
        "apiExp03GetTransaction": ("GET", f"/explorer/tx/{d['tx']}", None),
        "apiExp04ListEvents": ("GET", "/explorer/events", None),
        "apiSys03ChainStatus": ("GET", "/chain/status", None),
        "apiAct01GetChainAction": ("GET", f"/chain-actions/{d['action']}", None),
        "apiAct02ListChainActions": ("GET", "/chain-actions", None),
        "apiAgent01CreateEnrollmentRequest": ("POST", "/agent/enrollment-requests", {}),
        "apiAgent02GetEnrollmentStatus": ("GET", f"/agent/enrollment-requests/{d['key']}", None),
        "apiAgent03Heartbeat": ("POST", "/agent/heartbeat", {}),
        "apiAgent04SpoolExport": ("POST", "/agent/spool-export", {}),
        "apiIngest01Events": ("POST", "/ingest/events", {}),
        "apiIngest02Batches": ("POST", "/ingest/batches", {}),
        "apiIngest03VerificationResults": ("POST", "/ingest/verification-results", {}),
    }


def call(api: Api, method: str, path: str, body: Any, role: str | None) -> Any:
    headers = {"Idempotency-Key": str(uuid.uuid4())}
    if role is not None:
        headers |= api.headers(role)
    return api.client.request(method, "/api/v1" + path, headers=headers, json=body)


def test_api_130_permission_sweep(api: Api) -> None:
    d = dataset(api)
    table = probes(d)
    operations = {v["operationId"]: (m.upper(), p) for p, ops in api.client.app.openapi()["paths"].items()  # type: ignore[attr-defined]
                  for m, v in ops.items()}  # fmt: skip
    # completeness: every operation of the application is in the matrix, and every matrix row is an operation
    assert {api_id(o) for o in operations} == set(MATRIX), "matrix and application operations differ"
    special = {"apiAuth01Login", "apiAuth03Logout", "apiSys01Health", "apiSys02Ready"}
    assert set(operations) - special == set(table), "an operation has no probe"
    failures: list[str] = []
    for op, (method, path, body) in sorted(table.items()):
        allowed = MATRIX[api_id(op)]
        anon = call(api, method, path, body, None)
        if anon.status_code != 401:
            failures.append(f"{op} anonymous -> {anon.status_code} (expected 401)")
        for role in sorted(ALL):
            resp = call(api, method, path, body, role)
            code = resp.json().get("code") if resp.headers.get("content-type", "").startswith("application/json") \
                and isinstance(resp.json(), dict) else None  # fmt: skip
            if allowed == DEVICE:  # a user token is not a device signature
                ok = resp.status_code == 401 and code == "BLK-INGEST-005"
                expected = "401 BLK-INGEST-005"
            elif isinstance(allowed, frozenset) and role in allowed:
                if op == "apiAct01GetChainAction" and role in (PUB, FOR):  # own requests only; this is SEC's
                    ok, expected = resp.status_code == 404, "404 (not own request)"
                elif method == "GET":
                    ok = resp.status_code == 200 or (resp.status_code == 404 and _missing_by_design(op))
                    expected = "200"
                else:
                    ok = resp.status_code not in (401, 403) and resp.status_code < 500
                    expected = "authorised (not 401/403/5xx)"
            else:
                ok = resp.status_code == 403 and code == "BLK-AUTH-002"
                expected = "403 BLK-AUTH-002"
            if not ok:
                failures.append(f"{op} {role} -> {resp.status_code} {code} (expected {expected})")
    # public health endpoints and login; logout last (it denylists the token)
    for path in ("/health", "/health/ready"):
        assert api.client.get("/api/v1" + path).status_code in (200, 503)
    assert api.client.post("/api/v1/auth/logout").status_code == 401
    for role in sorted(ALL):
        if api.client.post("/api/v1/auth/logout", headers=api.headers(role)).status_code != 204:
            failures.append(f"apiAuth03Logout {role} not allowed")
    assert not failures, "\n".join(failures)


def _missing_by_design(op: str) -> bool:
    """Reads whose probe targets a resource the dataset does not create (no audit data, runs or reports)."""
    return op in {"apiAudit02GetEvent", "apiAudit04GetBatch", "apiAudit05MerkleProof", "apiFor06GetRun",
                  "apiRpt02GetReport", "apiRpt03DownloadReport"}  # fmt: skip


def test_api_004_publisher_scoping(api: Api) -> None:
    d = dataset(api)
    h = api.headers(PUB)

    def get(path: str) -> Any:
        return api.client.get("/api/v1" + path, headers=h)

    # own scope works ...
    for path in (f"/publishers/{d['pid']}", f"/publishers/{d['pid']}/history", f"/keys/{d['key']}", "/software/SW-001",
                 "/software/SW-001/releases", "/software/SW-001/provenance", f"/releases/{d['rk']}"):  # fmt: skip
        assert get(path).status_code == 200, path
    # ... and every out-of-scope detail is 404 (existence is not disclosed)
    for path in (f"/publishers/{d['pid2']}", f"/publishers/{d['pid2']}/history", f"/keys/{d['key2']}",
                 "/software/SW-002", "/software/SW-002/releases", "/software/SW-002/provenance",
                 f"/releases/{d['rk2']}", f"/chain-actions/{d['action']}"):  # fmt: skip
        resp = get(path)
        assert resp.status_code == 404, (path, resp.status_code, resp.text)
    # lists are filtered to the own publisher, whatever the query asks for
    assert {p["publisherId"] for p in get("/publishers").json()["items"]} == {"PUB-001"}
    assert {s["softwareId"] for s in get("/software?publisherId=PUB-002").json()["items"]} <= {"SW-001"}
    assert {r["releaseKey"] for r in get("/releases?publisherId=PUB-002").json()["items"]} <= {d["rk"]}
    nodes = {n["id"] for n in get("/trust-graph?publisherId=PUB-002&includeDevices=true").json()["nodes"]}
    assert "publisher:PUB-002" not in nodes and f"release:{d['rk2']}" not in nodes
    assert not any(n.startswith("device:") for n in nodes)
    # the reduced summary: counts of the own publisher only, no device/alert/audit data
    summary = get("/dashboard/summary").json()
    counts = summary["counts"]
    assert (counts["publishers"], counts["pendingReleases"]) == (1, 1)  # PUB-002's pending #1 is not counted
    assert (
        summary["recentAlerts"] == []
        and summary["recentEvents"] == []
        and counts["openAlertsBySeverity"] == {}
    )
    full = api.client.get("/api/v1/dashboard/summary", headers=api.headers(SEC)).json()
    assert (full["counts"]["publishers"], full["counts"]["pendingReleases"]) == (2, 2) and full[
        "recentAlerts"
    ]
    # the same requests as SEC see both publishers (the 404s above are scoping, not missing data)
    sec = api.headers(SEC)
    assert api.client.get(f"/api/v1/publishers/{d['pid2']}", headers=sec).status_code == 200
    assert api.client.get(f"/api/v1/releases/{d['rk2']}", headers=sec).status_code == 200
