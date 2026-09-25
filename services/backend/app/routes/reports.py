"""Evidence reports: API-FOR-09 (export) and API-RPT-01...03 (docs/08 section 4.9, docs/07 section 10).

An export renders two files from the case's latest completed verification run:
- CASE-YYYY-NNNN-vN.json: the machine-readable bundle (every event's canonical_json, anchors, results, findings,
  custody trail) that lets a third party re-run `verify_window` independently;
- CASE-YYYY-NNNN-vN.html: self-contained (inline CSS, no external requests), printable to PDF; its footer carries
  the SHA-256 of the JSON bundle. The HTML's own SHA-256 cannot be inside itself: it is stored in
  reports.html_sha256 and recorded in the REPORT_EXPORTED custody action.
The export then seals and anchors the custody batch holding REPORT_EXPORTED (docs/07 section 9). A download
re-hashes the file and refuses to serve it when the hash differs (BLK-FORENSIC-011).
"""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path
from typing import Annotated, Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from blockos_core.hashing import sha256_hex
from blockos_core.merkle import merkle_proof, merkle_root, verify_proof
from fastapi import APIRouter, Depends, Request, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.engine import Connection

from .. import custody
from ..auth import User, require_roles
from ..common import correlation_id, next_cursor, page, ts
from ..db import execute, must, one, rows
from ..schemas import ERROR_RESPONSES, Page
from ..schemas_m6 import ReportOut
from .forensics import run_json
from .investigations import custody_trail, finding_json, investigation_json

log = logging.getLogger("reports")
router = APIRouter(prefix="/api/v1", tags=["reports"])
Investigator = Annotated[User, Depends(require_roles("FORENSIC_INVESTIGATOR"))]
Readers = Annotated[User, Depends(require_roles("FORENSIC_INVESTIGATOR", "SECURITY_ADMINISTRATOR"))]
TEMPLATES = Path(__file__).resolve().parents[1] / "reports" / "templates"
BLOCKOS_VERSION = "1.0.0"
_env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=select_autoescape(["html", "j2"]),
                   trim_blocks=True, lstrip_blocks=True)  # fmt: skip


def file_names(case_number: str, version: int) -> dict[str, str]:
    stem = f"{case_number}-v{version}"
    return {"html": f"{stem}.html", "json": f"{stem}.json"}


def report_json(r: dict[str, Any]) -> dict[str, Any]:
    return {"id": str(r["id"]), "investigationId": str(r["investigation_id"]), "caseNumber": r["case_number"],
            "version": r["version"], "generatedBy": str(r["generated_by"]), "generatedAt": ts(r["generated_at"]),
            "htmlSha256": r["html_sha256"], "jsonSha256": r["json_sha256"], "custodySeq": r["custody_seq"],
            "fileNames": file_names(r["case_number"], int(r["version"]))}  # fmt: skip


def _proofs(conn: Connection, run: dict[str, Any], batch_roots: dict[str, str | None],
            refs: list[dict[str, Any]]) -> list[dict[str, Any]]:  # fmt: skip
    """Merkle proofs for events referenced by findings (docs/07 section 10 item 6), leaves from the evidence bytes
    (ADR-001), checked against the on-chain root the run read at block B."""
    out = []
    for ref in refs:
        try:
            seq = int(str(ref["id"]).rsplit("/", 1)[-1])
        except ValueError:
            continue
        batch = one(conn, "SELECT * FROM audit_batches WHERE device_id = :d AND epoch = :e AND first_seq <= :s AND"
                          " last_seq >= :s", d=run["device_id"], e=run["epoch"], s=seq)  # fmt: skip
        if batch is None:
            continue
        stored = rows(conn, "SELECT seq, canonical_json FROM audit_events WHERE device_id = :d AND epoch = :e AND seq"
                            " BETWEEN :a AND :z ORDER BY seq", d=run["device_id"], e=run["epoch"],
                      a=batch["first_seq"], z=batch["last_seq"])  # fmt: skip
        leaves = [sha256_hex(s["canonical_json"].encode("utf-8")) for s in stored]
        positions = [s["seq"] for s in stored]
        if seq not in positions:
            out.append({"seq": seq, "batchId": batch["batch_id"], "valid": False, "note": "event MISSING"})
            continue
        proof = merkle_proof(leaves, positions.index(seq))
        onchain = batch_roots.get(batch["batch_id"])
        out.append({"seq": seq, "batchId": batch["batch_id"], "leaf": leaves[positions.index(seq)],
                    "proof": [p.to_json() for p in proof], "computedRoot": merkle_root(leaves), "onchainRoot": onchain,
                    "valid": onchain is not None and verify_proof(leaves[positions.index(seq)], proof, onchain)})  # fmt: skip
    return out


def build_bundle(conn: Connection, request: Request, inv: dict[str, Any], version: int) -> dict[str, Any]:
    run = one(conn, "SELECT * FROM forensic_runs WHERE investigation_id = :id AND completed_at IS NOT NULL"
                    " ORDER BY completed_at DESC LIMIT 1", id=str(inv["id"]))  # fmt: skip
    if run is None:
        raise BlockOSError("BLK-FORENSIC-008", "the case has no completed verification run")
    batches = rows(conn, "SELECT r.*, b.first_seq, b.last_seq, b.last_chain_hash AS stored_lch, b.previous_batch_root,"
                         " b.anchored_at FROM forensic_batch_results r LEFT JOIN audit_batches b ON b.batch_id ="
                         " r.batch_id WHERE r.run_id = :id ORDER BY b.first_seq NULLS LAST, r.batch_id", id=str(run["id"]))  # fmt: skip
    results = rows(conn, "SELECT r.*, e.occurred_at, e.event_type, e.canonical_json FROM forensic_event_results r"
                         " LEFT JOIN audit_events e ON e.device_id = :d AND e.epoch = r.epoch AND e.seq = r.seq"
                         " WHERE r.run_id = :id ORDER BY r.epoch, r.seq", id=str(run["id"]), d=inv["device_id"])  # fmt: skip
    findings = rows(conn, "SELECT f.*, u.username, u.display_name FROM findings f JOIN users u ON u.id = f.created_by"
                          " WHERE f.investigation_id = :id ORDER BY f.created_at, f.id", id=str(inv["id"]))  # fmt: skip
    investigator = one(
        conn, "SELECT username, display_name, role FROM users WHERE id = :id", id=str(inv["created_by"])
    )
    refs = [r for f in findings for r in f["refs"] if r.get("type") == "event"]
    roots = {b["batch_id"]: b["onchain_root"] for b in batches}
    deployments = request.app.state.chain.deployments()
    statuses: dict[str, int] = {}
    for r in results:
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
    return {
        "format": "blockos-evidence-report/1", "version": version,
        "case": {**investigation_json(inv), "investigator": dict(investigator or {})},
        "environment": {"chainId": deployments.chain_id,
                        "contracts": {n: c.address for n, c in deployments.contracts.items()},
                        "verificationBlock": run["chain_block_number"], "blockosVersion": BLOCKOS_VERSION,
                        "generatedAt": canonical.now()},
        "run": run_json(run),
        "steps": {"events": len(results), "batches": len(batches), "eventStatuses": statuses,
                  "batchStatuses": {s: sum(1 for b in batches if b["status"] == s) for s in
                                    ("VERIFIED", "TAMPERED", "NOT_ANCHORED")},
                  "seqRange": [run["from_seq"], run["to_seq"]], "summary": run["summary"]},
        "anchors": [{"batchId": b["batch_id"], "firstSeq": b["first_seq"], "lastSeq": b["last_seq"],
                     "onchainRoot": b["onchain_root"], "computedRoot": b["computed_root"],
                     "lastChainHash": b["onchain_last_chain_hash"], "previousBatchRoot": b["previous_batch_root"],
                     "anchorTxHash": b["anchor_tx_hash"], "anchorBlock": b["anchor_block"],
                     "anchoredAt": ts(b["anchored_at"]), "linkageOk": b["linkage_ok"], "status": b["status"]}
                    for b in batches],
        "events": [{"epoch": r["epoch"], "seq": r["seq"], "occurredAt": ts(r["occurred_at"]),
                    "eventType": r["event_type"], "status": r["status"], "reasonCode": r["reason_code"],
                    "expectedHash": r["expected_hash"], "actualHash": r["actual_hash"],
                    "canonicalJson": r["canonical_json"]} for r in results],
        "proofs": _proofs(conn, run, roots, refs),
        "findings": [{**finding_json(f), "author": f["display_name"] or f["username"]} for f in findings],
        "conclusion": inv["conclusion_summary"],
        "custodyTrail": custody_trail(conn, str(inv["id"])),
    }  # fmt: skip


@router.post("/investigations/{investigation_id}/export", status_code=201, operation_id="apiFor09ExportReport",
             response_model=ReportOut, responses=ERROR_RESPONSES)  # fmt: skip
def export_report(investigation_id: uuid.UUID, user: Investigator, request: Request) -> Any:
    reports_dir = request.app.state.settings.data_dir / "reports"
    with request.app.state.db.engine.begin() as conn:
        inv = must(one(conn, "SELECT * FROM investigations WHERE id = :id FOR UPDATE", id=str(investigation_id)),
                   "investigation")  # fmt: skip
        if inv["status"] not in ("CONCLUDED", "EXPORTED"):
            raise BlockOSError("BLK-FORENSIC-007", f"investigation is {inv['status']}",
                               {"status": inv["status"], "allowed": ["CONCLUDED", "EXPORTED"]})  # fmt: skip
        last = one(
            conn,
            "SELECT max(version) AS v FROM reports WHERE investigation_id = :id",
            id=str(investigation_id),
        )
        version = (int(last["v"]) if last and last["v"] else 0) + 1
        try:
            bundle = build_bundle(conn, request, inv, version)
            json_bytes = json.dumps(bundle, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8")
            json_sha = sha256_hex(json_bytes)
            html_bytes = (
                _env.get_template("report.html.j2").render(r=bundle, json_sha256=json_sha).encode("utf-8")
            )
        except BlockOSError:
            raise
        except Exception as exc:
            log.exception("report generation failed", extra={"code": "BLK-FORENSIC-008"})
            raise BlockOSError("BLK-FORENSIC-008", f"report generation failed: {type(exc).__name__}") from exc
        html_sha = sha256_hex(html_bytes)
        names = file_names(inv["case_number"], version)
        reports_dir.mkdir(parents=True, exist_ok=True)
        (reports_dir / names["json"]).write_bytes(json_bytes)
        (reports_dir / names["html"]).write_bytes(html_bytes)
        seq = custody.record(conn, "REPORT_EXPORTED", "report", f"{inv['case_number']}-v{version}",
                             actor=custody.actor_of(user),
                             details={"investigationId": str(inv["id"]), "caseNumber": inv["case_number"],
                                      "version": version, "htmlSha256": html_sha, "jsonSha256": json_sha},
                             correlation_id=correlation_id(request))  # fmt: skip
        report_id = str(uuid.uuid4())
        execute(conn, "INSERT INTO reports (id, investigation_id, version, generated_by, generated_at, html_path,"
                      " json_path, html_sha256, json_sha256, custody_seq) VALUES (:id, :inv, :v, :u, now(), :hp, :jp,"
                      " :hs, :js, :cs)", id=report_id, inv=str(inv["id"]), v=version, u=user.id,
                hp=str(reports_dir / names["html"]), jp=str(reports_dir / names["json"]), hs=html_sha, js=json_sha,
                cs=seq)  # fmt: skip
        execute(conn, "UPDATE investigations SET status = 'EXPORTED', exported_at = now() WHERE id = :id",
                id=str(inv["id"]))  # fmt: skip
        row = must(one(conn, "SELECT r.*, i.case_number FROM reports r JOIN investigations i ON i.id ="
                             " r.investigation_id WHERE r.id = :id", id=report_id))  # fmt: skip
    try:  # docs/07 section 9: the custody batch holding REPORT_EXPORTED is sealed and anchored now
        request.app.state.custody.seal_and_anchor()
    except BlockOSError as exc:  # chain down: the worker anchors it later; the receipt shows it as pending
        log.warning("custody seal deferred", extra={"code": exc.code})
    return report_json(row)


@router.get("/reports", operation_id="apiRpt01ListReports", response_model=Page[ReportOut],
            responses=ERROR_RESPONSES)  # fmt: skip
def list_reports(user: Readers, request: Request, investigationId: str | None = None, limit: int = 50,
                 cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT r.*, i.case_number FROM reports r JOIN investigations i ON i.id = r.investigation_id"
                           " WHERE (CAST(:i AS text) IS NULL OR r.investigation_id = CAST(:i AS uuid))"
                           " ORDER BY r.generated_at DESC LIMIT :l OFFSET :o", i=investigationId, l=lim, o=off)  # fmt: skip
    return {"items": [report_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


def _report(conn: Connection, report_id: uuid.UUID) -> dict[str, Any]:
    return must(one(conn, "SELECT r.*, i.case_number FROM reports r JOIN investigations i ON i.id = r.investigation_id"
                          " WHERE r.id = :id", id=str(report_id)), "report")  # fmt: skip


@router.get("/reports/{report_id}", operation_id="apiRpt02GetReport", response_model=ReportOut,
            responses=ERROR_RESPONSES)  # fmt: skip
def get_report(report_id: uuid.UUID, user: Readers, request: Request) -> Any:
    with request.app.state.db.engine.connect() as conn:
        return report_json(_report(conn, report_id))


@router.get("/reports/{report_id}/download", operation_id="apiRpt03DownloadReport", responses=ERROR_RESPONSES)
def download_report(report_id: uuid.UUID, user: Readers, request: Request, format: str = "html") -> Response:
    if format not in ("html", "json"):
        raise BlockOSError("BLK-DB-007", "format must be html or json")
    with request.app.state.db.engine.connect() as conn:
        rep = _report(conn, report_id)
    path, stored = (Path(rep["html_path"]), rep["html_sha256"]) if format == "html" else (
        Path(rep["json_path"]), rep["json_sha256"])  # fmt: skip
    data = path.read_bytes() if path.exists() else b""
    actual = sha256_hex(data)
    if actual != stored:  # never serve a report whose bytes changed since export
        with request.app.state.db.engine.begin() as conn:
            from ..alerts import raise_alert

            raise_alert(conn, rule="ALR-17", severity="CRITICAL", title=f"Evidence report altered: {path.name}",
                        description=f"Stored SHA-256 {stored} but the file hashes to {actual}.",
                        dedupe_key=f"report|{rep['id']}|{format}", error_code="BLK-FORENSIC-011")  # fmt: skip
        raise BlockOSError("BLK-FORENSIC-011", "the report file does not match its recorded hash",
                           {"expected": stored, "actual": actual})  # fmt: skip
    with request.app.state.db.engine.begin() as conn:
        custody.record(conn, "REPORT_DOWNLOADED", "report", f"{rep['case_number']}-v{rep['version']}",
                       actor=custody.actor_of(user),
                       details={"investigationId": str(rep["investigation_id"]), "format": format},
                       correlation_id=correlation_id(request))  # fmt: skip
    media = "text/html; charset=utf-8" if format == "html" else "application/json"
    return Response(content=data, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{path.name}"', "X-BlockOS-SHA256": actual})  # fmt: skip
