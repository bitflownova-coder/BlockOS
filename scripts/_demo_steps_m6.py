"""DEMO-7 Part B certification (docs/11 DEMO-7 steps 5-7; M6 gate): the investigation workflow over Part A's
tampered evidence — case, verification localised at the tampered seq, finding, conclusion, report export (both files'
hashes re-verified on download) and the custody trail anchored on CUSTODY-LOG. The same workflow in the UI is
TEST-E2E-010 (Playwright); this step certifies the demo data end to end through the API.
"""

from __future__ import annotations

import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any

from _demo import API, call, login, wait_for
from blockos_core import canonical
from blockos_core.hashing import sha256_hex

Row = tuple[str, str, str]
DEVICE = "LAB-PC-01"
HARMLESS = "demo-042-harmless.txt"
CASE_ACTIONS = ("INVESTIGATION_CREATED", "FORENSIC_RUN", "FINDING_RECORDED", "INVESTIGATION_CONCLUDED",
                "REPORT_EXPORTED")  # fmt: skip


def _ok(cond: bool) -> str:
    return "PASS" if cond else "FAIL"


def _download(token: str, report_id: str, fmt: str) -> tuple[bytes, str]:
    req = urllib.request.Request(f"{API}/reports/{report_id}/download?format={fmt}",  # noqa: S310 - local dev API
                                 headers={"Authorization": f"Bearer {token}"})  # fmt: skip
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        return resp.read(), str(resp.headers.get("X-BlockOS-SHA256"))


def demo7b(_agent: Any = None) -> list[Row]:
    rows: list[Row] = []
    token = login("investigator")
    events = call("GET", f"/audit/events?deviceId={DEVICE}&eventType=FILE_CREATED&limit=200", token)["items"]
    tampered = next((e for e in events if str(e["payload"].get("path", "")).endswith(HARMLESS)), None)
    if tampered is None:
        return [("Part A's tampered event present (run 7A first)", "FAIL", f"no event with path {HARMLESS}")]
    seq, epoch = int(tampered["seq"]), int(tampered["epoch"])
    now = datetime.now(UTC)
    # step 5: SCR-12 new investigation, then Verify evidence
    case = call("POST", "/investigations", token, {
        "title": "Suspected log tampering", "description": "DEMO-7 Part B", "deviceId": DEVICE, "epoch": epoch,
        "windowStart": canonical.format_timestamp(now - timedelta(minutes=30)),
        "windowEnd": canonical.format_timestamp(now + timedelta(minutes=5))})  # fmt: skip
    rows.append(("investigation created (DRAFT)", _ok(case["status"] == "DRAFT"), case["caseNumber"]))
    run_id = call("POST", f"/investigations/{case['id']}/verify", token, {"includeSpool": False})["runId"]
    run = wait_for(lambda: (r := call("GET", f"/forensic-runs/{run_id}?status=TAMPERED", token))["run"]["completedAt"]
                   and r, timeout=60, what="verification run")  # fmt: skip
    first = run["run"]["summary"].get("firstAnomalySeq")
    rows.append(("verify evidence: TAMPERED, localised at the tampered seq",
                 _ok(run["run"]["overallStatus"] == "TAMPERED" and first == seq),
                 f"seq {seq}, first anomaly {first}"))  # fmt: skip
    batch = next((b for b in run["batches"] if b["status"] == "TAMPERED"), None)
    rows.append(("step 6: batch on-chain root ≠ computed root",
                 _ok(batch is not None and batch["onchainRoot"] != batch["computedRoot"] and bool(batch["anchorTxHash"])),
                 f"tx {str(batch and batch['anchorTxHash'])[:12]}…"))  # fmt: skip
    # step 7: finding, conclude, export
    call("POST", f"/investigations/{case['id']}/findings", token, {
        "severity": "HIGH", "title": "Payload of demo-042.txt altered in PostgreSQL",
        "body": "The stored row no longer matches the anchored Merkle root.",
        "refs": [{"type": "event", "id": f"{DEVICE}/{epoch}/{seq}"}]})  # fmt: skip
    concluded = call("POST", f"/investigations/{case['id']}/conclude", token,
                     {"summary": f"Evidence tampering confirmed at seq {seq}; the anchored root proves it."})  # fmt: skip
    rows.append(
        ("finding recorded, case CONCLUDED", _ok(concluded["status"] == "CONCLUDED"), concluded["caseNumber"])
    )
    report = call("POST", f"/investigations/{case['id']}/export", token)
    ok = True
    for fmt, stored in (("html", report["htmlSha256"]), ("json", report["jsonSha256"])):
        data, header = _download(token, report["id"], fmt)
        actual = sha256_hex(data)
        ok = ok and actual == stored == header
    rows.append(("report exported; both files re-hash to the stored SHA-256", _ok(ok),
                 f"{report['fileNames']['html']} {report['htmlSha256'][:14]}…"))  # fmt: skip
    # the custody trail: every case action chained on CUSTODY-LOG and anchored (the export sealed its batch)

    def anchored_trail() -> list[dict[str, Any]] | None:
        trail = call("GET", f"/investigations/{case['id']}", token)["custodyTrail"]
        kinds = {t["action"] for t in trail}
        return trail if set(CASE_ACTIONS) <= kinds and all(t["anchored"] for t in trail
                                                            if t["action"] in CASE_ACTIONS) else None  # fmt: skip

    try:
        trail = wait_for(anchored_trail, timeout=60, what="custody trail anchored")
        exported = next(t for t in trail if t["action"] == "REPORT_EXPORTED")
        rows.append(("custody trail anchored on CUSTODY-LOG (incl. REPORT_EXPORTED)", "PASS",
                     f"{len(trail)} actions; export seq {exported['seq']} block {exported['anchorBlock']}"))  # fmt: skip
    except TimeoutError as exc:
        rows.append(("custody trail anchored on CUSTODY-LOG (incl. REPORT_EXPORTED)", "FAIL", str(exc)))
    return rows
