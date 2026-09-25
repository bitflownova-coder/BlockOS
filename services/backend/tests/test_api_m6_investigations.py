"""TEST-API-081 (investigation lifecycle and state rules), TEST-API-082 (findings), TEST-API-120 (report export,
download hash verification, custody seal anchored) and TEST-TAMPER-006 (consistent rewrite localised with a spool
export). docs/07 sections 6.6 and 8-10, docs/08 section 4.9."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from blockos_agent.spool_export import export_spool
from blockos_core import canonical
from blockos_core.hashing import sha256_hex
from blockos_core.merkle import merkle_root

from .agent_flow import Endpoint, endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_tamper_m5 import attack

pytestmark = [pytest.mark.db, pytest.mark.chain]
DEVICE = "LAB-PC-01"
FOR = "FORENSIC_INVESTIGATOR"


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


@pytest.fixture()
def evidence(api: Api, tmp_path: Path) -> Endpoint:
    ep = endpoint(api, tmp_path, DEVICE)
    for start in (0, 5):  # two anchored batches: seq 1-5 and 6-10
        ep.file_events(5, start=start)
        batch = ep.seal_anchor_upload()
        api.wait_indexed(
            "SELECT 1 FROM audit_batches WHERE batch_id = :b AND chain_confirmed", b=batch["batch_id"]
        )
    return ep


def window(hours: int = 1) -> dict[str, str]:
    now = datetime.now(UTC)
    return {"windowStart": canonical.format_timestamp(now - timedelta(hours=hours)),
            "windowEnd": canonical.format_timestamp(now + timedelta(minutes=5))}  # fmt: skip


def call(api: Api, method: str, path: str, body: Any = None, role: str = FOR) -> Any:
    return api.client.request(method, "/api/v1" + path, headers=api.headers(role), json=body)


def create(api: Api, **extra: Any) -> dict[str, Any]:
    resp = call(api, "POST", "/investigations", {"title": "Suspected log tampering", "description": "demo",
                                                 "deviceId": DEVICE, **window(), **extra})  # fmt: skip
    assert resp.status_code == 201, resp.text
    return dict(resp.json())


def wait_run(api: Api, run_id: str) -> dict[str, Any]:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        run = call(api, "GET", f"/forensic-runs/{run_id}?limit=200").json()
        if run["run"]["completedAt"]:
            return dict(run)
        time.sleep(0.2)
    raise AssertionError("run did not complete")


def verify(api: Api, inv_id: str, include_spool: bool = False) -> dict[str, Any]:
    resp = call(api, "POST", f"/investigations/{inv_id}/verify", {"includeSpool": include_spool})
    assert resp.status_code == 202, resp.text
    return wait_run(api, resp.json()["runId"])


def code(resp: Any) -> tuple[int, str]:
    return resp.status_code, resp.json().get("code")


def custody_actions(api: Api, inv_id: str) -> list[str]:
    return [r["payload"]["action"] for r in api.sql(
        "SELECT payload FROM audit_events WHERE device_id = 'CUSTODY-LOG' AND (payload->'details'->>'investigationId'"
        " = :id OR payload->>'targetId' = :id) ORDER BY seq", id=inv_id)]  # fmt: skip


def test_api_081_investigation_lifecycle_and_state_rules(api: Api, evidence: Endpoint) -> None:
    year = datetime.now(UTC).year
    inv = create(api)
    assert (inv["status"], inv["caseNumber"], inv["epoch"]) == ("DRAFT", f"CASE-{year}-0001", None)
    assert create(api, title="second")["caseNumber"] == f"CASE-{year}-0002"
    too_long = {"windowStart": "2026-01-01T00:00:00.000000Z", "windowEnd": "2026-03-01T00:00:00.000000Z"}
    assert code(call(api, "POST", "/investigations", {"title": "x", "deviceId": DEVICE, **too_long})) == (
        422,
        "BLK-DB-007",
    )
    assert (
        call(api, "POST", "/investigations", {"title": "x", "deviceId": "NOPE", **window()}).status_code
        == 404
    )
    assert (
        call(
            api,
            "POST",
            "/investigations",
            {"title": "x", "deviceId": DEVICE, **window()},
            role="SECURITY_ADMINISTRATOR",
        ).status_code
        == 403
    )  # SEC reads, only FOR acts
    listed = call(api, "GET", "/investigations?status=DRAFT", role="SECURITY_ADMINISTRATOR")
    assert listed.status_code == 200 and len(listed.json()["items"]) == 2
    iid = inv["id"]
    # DRAFT: the scope is editable
    patched = call(
        api, "PATCH", f"/investigations/{iid}", {"title": "Suspected log tampering on LAB-PC-01", "epoch": 1}
    )
    assert patched.status_code == 200 and patched.json()["epoch"] == 1
    assert code(call(api, "POST", f"/investigations/{iid}/conclude", {"summary": "s"})) == (
        409,
        "BLK-FORENSIC-007",
    )
    # the first run moves the case to IN_PROGRESS; the scope is then frozen
    run = verify(api, iid)
    assert run["run"]["overallStatus"] == "VERIFIED" and run["run"]["investigationId"] == iid
    detail = call(api, "GET", f"/investigations/{iid}", role="SECURITY_ADMINISTRATOR").json()
    assert detail["investigation"]["status"] == "IN_PROGRESS" and detail["investigation"]["startedAt"]
    assert [r["id"] for r in detail["runs"]] == [run["run"]["id"]]
    assert code(call(api, "PATCH", f"/investigations/{iid}", {"title": "changed"})) == (
        409,
        "BLK-FORENSIC-007",
    )
    concluded = call(api, "POST", f"/investigations/{iid}/conclude", {"summary": "No tampering found."})
    assert concluded.status_code == 200 and concluded.json()["status"] == "CONCLUDED"
    # CONCLUDED is read-only except export
    assert code(call(api, "POST", f"/investigations/{iid}/conclude", {"summary": "again"})) == (
        409,
        "BLK-FORENSIC-007",
    )
    assert code(call(api, "POST", f"/investigations/{iid}/verify", {"includeSpool": False})) == (
        409,
        "BLK-FORENSIC-007",
    )
    assert code(call(api, "POST", f"/investigations/{iid}/findings", {"severity": "INFO", "title": "t", "body": "b"})) == (
        409, "BLK-FORENSIC-007")  # fmt: skip
    assert custody_actions(api, iid) == ["INVESTIGATION_CREATED", "INVESTIGATION_SCOPE_CHANGED", "FORENSIC_RUN",
                                         "INVESTIGATION_CONCLUDED"]  # fmt: skip
    trail = call(api, "GET", f"/investigations/{iid}").json()["custodyTrail"]
    assert [t["action"] for t in trail] == custody_actions(api, iid) and trail[0]["actorRole"] == FOR


def test_api_082_findings_rules_and_immutability(api: Api, evidence: Endpoint) -> None:
    iid = create(api)["id"]
    finding = {
        "severity": "HIGH",
        "title": "Edited row",
        "body": "seq 3 differs",
        "refs": [{"type": "event", "id": f"{DEVICE}/1/3"}],
    }
    assert code(call(api, "POST", f"/investigations/{iid}/findings", finding)) == (
        409,
        "BLK-FORENSIC-007",
    )  # DRAFT
    verify(api, iid)
    created = call(api, "POST", f"/investigations/{iid}/findings", finding)
    assert created.status_code == 201 and created.json()["refs"] == finding["refs"]
    bad = call(
        api, "POST", f"/investigations/{iid}/findings", {**finding, "refs": [{"type": "disk", "id": "x"}]}
    )
    assert bad.status_code == 422
    correction = call(
        api, "POST", f"/investigations/{iid}/findings", {**finding, "title": "Correction", "severity": "INFO"}
    )
    assert correction.status_code == 201  # a correction is a new finding
    with pytest.raises(Exception, match="BLK-DB-005"):  # findings are never updated or deleted (DB guard)
        api.sql("UPDATE findings SET title = 'rewritten' WHERE id = :id", id=created.json()["id"])
    detail = call(api, "GET", f"/investigations/{iid}").json()
    assert [f["title"] for f in detail["findings"]] == ["Edited row", "Correction"]
    assert custody_actions(api, iid).count("FINDING_RECORDED") == 2


def concluded_case(api: Api) -> str:
    iid = create(api)["id"]
    verify(api, iid)
    call(api, "POST", f"/investigations/{iid}/findings", {"severity": "INFO", "title": "Checked", "body": "clean",
                                                          "refs": [{"type": "event", "id": f"{DEVICE}/1/7"}]})  # fmt: skip
    assert (
        call(api, "POST", f"/investigations/{iid}/conclude", {"summary": "Evidence intact."}).status_code
        == 200
    )
    return iid


def test_api_120_report_export_download_and_custody_seal(api: Api, evidence: Endpoint) -> None:
    draft = create(api)["id"]
    assert code(call(api, "POST", f"/investigations/{draft}/export")) == (409, "BLK-FORENSIC-007")
    iid = concluded_case(api)
    resp = call(api, "POST", f"/investigations/{iid}/export")
    assert resp.status_code == 201, resp.text
    rep = resp.json()
    assert rep["version"] == 1 and rep["fileNames"]["html"].endswith("-v1.html")
    row = api.sql("SELECT * FROM reports WHERE id = :id", id=rep["id"])[0]
    html, bundle_bytes = Path(row["html_path"]).read_bytes(), Path(row["json_path"]).read_bytes()
    assert sha256_hex(html) == rep["htmlSha256"] and sha256_hex(bundle_bytes) == rep["jsonSha256"]
    assert (
        rep["jsonSha256"].encode() in html and b"http://" not in html and b"https://" not in html
    )  # self-contained
    # the JSON bundle lets a third party re-check the evidence: every VERIFIED batch's root recomputes from it
    bundle = json.loads(bundle_bytes)
    by_seq = {e["seq"]: e for e in bundle["events"]}
    for a in bundle["anchors"]:
        leaves = [
            sha256_hex(by_seq[s]["canonicalJson"].encode()) for s in range(a["firstSeq"], a["lastSeq"] + 1)
        ]
        assert merkle_root(leaves) == a["onchainRoot"] and a["status"] == "VERIFIED"
        assert (
            a["anchorTxHash"] and a["anchorBlock"]
        )  # the anchoring tx and block (from the indexed BatchAnchored)
    assert bundle["proofs"] and bundle["proofs"][0]["seq"] == 7 and bundle["proofs"][0]["valid"] is True
    # the custody seal: REPORT_EXPORTED is recorded with the hashes and its batch is anchored on chain
    exported = api.sql(
        "SELECT * FROM audit_events WHERE device_id = 'CUSTODY-LOG' AND seq = :s", s=rep["custodySeq"]
    )[0]
    assert exported["payload"]["action"] == "REPORT_EXPORTED"
    assert exported["payload"]["details"]["htmlSha256"] == rep["htmlSha256"]
    api.wait_indexed("SELECT 1 FROM audit_batches b JOIN audit_events e ON e.batch_id = b.batch_id WHERE"
                     " e.device_id = 'CUSTODY-LOG' AND e.seq = :s AND b.chain_confirmed", s=rep["custodySeq"])  # fmt: skip
    assert call(api, "GET", f"/investigations/{iid}").json()["investigation"]["status"] == "EXPORTED"
    # download re-hashes the file
    dl = api.client.get(
        f"/api/v1/reports/{rep['id']}/download?format=html", headers=api.headers("SECURITY_ADMINISTRATOR")
    )
    assert (
        dl.status_code == 200 and dl.headers["X-BlockOS-SHA256"] == rep["htmlSha256"] and dl.content == html
    )
    assert "attachment" in dl.headers["Content-Disposition"]
    # a new export is a new version; earlier versions are kept
    again = call(api, "POST", f"/investigations/{iid}/export").json()
    assert (
        again["version"] == 2
        and len(call(api, "GET", f"/reports?investigationId={iid}").json()["items"]) == 2
    )
    # an altered file is never served (BLK-FORENSIC-011) and raises ALR-17
    Path(row["json_path"]).write_bytes(bundle_bytes.replace(b"Evidence intact.", b"Nothing to see."))
    bad = api.client.get(f"/api/v1/reports/{rep['id']}/download?format=json", headers=api.headers(FOR))
    assert code(bad) == (500, "BLK-FORENSIC-011")
    assert api.sql("SELECT 1 FROM alerts WHERE rule = 'ALR-17' AND error_code = 'BLK-FORENSIC-011'")
    actions = custody_actions(api, iid)
    assert actions.count("REPORT_EXPORTED") == 2 and actions.count("REPORT_DOWNLOADED") == 1


def test_tamper_006_consistent_rewrite_localised_with_spool_export(api: Api, evidence: Endpoint) -> None:
    iid = create(api, epoch=1)["id"]
    assert code(call(api, "POST", f"/investigations/{iid}/verify", {"includeSpool": True})) == (
        409,
        "BLK-FORENSIC-012",
    )
    out = export_spool(
        evidence.spool, evidence.api, 1, 10
    )  # the agent uploads its own copy of anchored events
    assert (out["firstSeq"], out["lastSeq"], out["count"]) == (1, 10, 10)
    assert export_spool(evidence.spool, evidence.api, 1, 10)["exportId"] == out["exportId"]  # idempotent
    attack(
        api, "rewrite", 3, set_path="C:\\Users\\demo\\harmless.txt"
    )  # hashes and chain recomputed consistently
    without = verify(api, iid)
    assert {e["status"] for e in without["events"]["items"] if e["seq"] <= 5} == {
        "CHAIN_INVALID"
    }  # batch-level
    with_spool = verify(api, iid, include_spool=True)
    status = {e["seq"]: e["status"] for e in with_spool["events"]["items"]}
    assert status[3] == "TAMPERED"  # the exact seq, pinpointed by the second evidence copy
    assert with_spool["run"]["evidenceSource"] == "DB+SPOOL"
    assert with_spool["run"]["summary"]["spoolExport"]["exportId"] == out["exportId"]
    runs = [a for a in api.sql("SELECT payload FROM audit_events WHERE device_id = 'CUSTODY-LOG' AND"
                               " payload->>'action' = 'FORENSIC_RUN' ORDER BY seq")]  # fmt: skip
    assert runs[-1]["payload"]["details"]["spoolExportId"] == out["exportId"]
