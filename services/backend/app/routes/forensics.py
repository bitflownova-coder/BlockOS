"""API-FOR-10 (ad-hoc forensic run), API-FOR-06 (run results) and API-AGENT-04 (spool export), docs/08 4.6/4.9.

Spool exports (FR-105) are the agent's own {seq, eventHash} copy of anchored ranges, uploaded device-signed. docs/04
defines no table for an upload before a run uses it, so each export is an immutable JSON file under
<BLOCKOS_DATA_DIR>/spool-exports/ with an idempotent id derived from (deviceId, epoch, firstSeq, lastSeq); the run
that uses it records it in forensic_runs.summary.spoolExport and in its FORENSIC_RUN custody record."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.engine import Connection

from ..auth import User, require_roles
from ..common import next_cursor, page, ts
from ..db import must, one, rows
from ..device_auth import SignedRequest, require_active_device, signed_request
from ..forensics_service import create_run, execute_run
from ..schemas import ERROR_RESPONSES
from ..schemas_m5 import ForensicRunDetailOut, ForensicVerifyBody, RunCreatedOut
from ..schemas_m6 import SpoolExport, SpoolExportOut

router = APIRouter(prefix="/api/v1", tags=["forensics"])
Investigators = Annotated[User, Depends(require_roles("FORENSIC_INVESTIGATOR", "SECURITY_ADMINISTRATOR"))]
MAX_WINDOW_DAYS = 31
Signed = Annotated[SignedRequest, Depends(signed_request)]


@router.post("/forensics/verify", status_code=202, operation_id="apiFor10VerifyWindow", response_model=RunCreatedOut,
             responses=ERROR_RESPONSES)  # fmt: skip
def verify_window_endpoint(body: ForensicVerifyBody, user: Investigators, request: Request) -> Any:
    try:
        start = canonical.parse_timestamp(canonical.normalize_timestamp(body.window_start))
        end = canonical.parse_timestamp(canonical.normalize_timestamp(body.window_end))
    except ValueError as exc:
        raise BlockOSError("BLK-DB-007", f"invalid window timestamp: {exc}") from exc
    if end <= start or (end - start).days > MAX_WINDOW_DAYS:
        raise BlockOSError("BLK-DB-007", f"the window must be positive and at most {MAX_WINDOW_DAYS} days")
    with request.app.state.db.engine.connect() as conn:
        must(one(conn, "SELECT 1 FROM devices WHERE device_id = :d", d=body.device_id), "device")
        spool = spool_copy_for(conn, body.device_id, body.epoch, (start, end)) if body.include_spool else None
    db, chain, hub = request.app.state.db, request.app.state.chain, request.app.state.hub
    run_id = create_run(db, device_id=body.device_id, epoch=body.epoch, window_start=start, window_end=end,
                        user_id=user.id, spool=spool)  # fmt: skip
    threading.Thread(target=execute_run, args=(db, chain, hub.publish, run_id), name=f"forensic-{run_id[:8]}",
                     daemon=True).start()  # fmt: skip
    return {"runId": run_id}


def run_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(r["id"]), "investigationId": str(r["investigation_id"]) if r["investigation_id"] else None,
        "deviceId": r["device_id"], "epoch": r["epoch"], "windowStart": ts(r["window_start"]),
        "windowEnd": ts(r["window_end"]), "fromSeq": r["from_seq"], "toSeq": r["to_seq"],
        "evidenceSource": r["evidence_source"], "chainBlockNumber": r["chain_block_number"],
        "startedBy": str(r["started_by"]), "startedAt": ts(r["started_at"]), "completedAt": ts(r["completed_at"]),
        "overallStatus": r["overall_status"], "summary": r["summary"],
    }  # fmt: skip


@router.get("/forensic-runs/{run_id}", operation_id="apiFor06GetRun", response_model=ForensicRunDetailOut,
            responses=ERROR_RESPONSES)  # fmt: skip
def get_run(run_id: uuid.UUID, user: Investigators, request: Request, status: str | None = None, limit: int = 200,
            cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        run = must(one(conn, "SELECT * FROM forensic_runs WHERE id = :id", id=str(run_id)), "forensic run")
        batches = rows(
            conn, "SELECT * FROM forensic_batch_results WHERE run_id = :id ORDER BY batch_id", id=str(run_id)
        )
        events = rows(conn, "SELECT r.*, e.event_type, e.occurred_at FROM forensic_event_results r LEFT JOIN audit_events e"
                            " ON e.device_id = :d AND e.epoch = r.epoch AND e.seq = r.seq WHERE r.run_id = :id AND"
                            " (CAST(:s AS text) IS NULL OR r.status = :s) ORDER BY r.epoch, r.seq LIMIT :l OFFSET :o",
                      id=str(run_id), d=run["device_id"], s=status, l=lim, o=off)  # fmt: skip
    return {
        "run": run_json(run),
        "batches": [{"batchId": b["batch_id"], "status": b["status"], "onchainRoot": b["onchain_root"],
                     "computedRoot": b["computed_root"], "onchainLastChainHash": b["onchain_last_chain_hash"],
                     "computedLastChainHash": b["computed_last_chain_hash"], "linkageOk": b["linkage_ok"],
                     "anchorTxHash": b["anchor_tx_hash"], "anchorBlock": b["anchor_block"]} for b in batches],
        "events": {"items": [{"epoch": e["epoch"], "seq": e["seq"], "status": e["status"],
                              "reasonCode": e["reason_code"], "batchId": e["batch_id"],
                              "expectedHash": e["expected_hash"], "actualHash": e["actual_hash"],
                              "eventType": e["event_type"], "occurredAt": ts(e["occurred_at"])} for e in events],
                   "nextCursor": next_cursor(events, lim, off)},
    }  # fmt: skip


# ---------------------------------------------------------------- spool export (API-AGENT-04, FR-105)
SPOOL_MAX = 10_000
_SPOOL_DIR: list[Path] = []  # set at app start (the data directory comes from Settings)


def set_spool_dir(data_dir: Path) -> None:
    _SPOOL_DIR[:] = [data_dir / "spool-exports"]


def _spool_dir() -> Path:
    if not _SPOOL_DIR:
        raise BlockOSError("BLK-FORENSIC-012", "spool export storage is not configured")
    return _SPOOL_DIR[0]


def spool_copy_for(conn: Connection, device_id: str, epoch: int,
                   window: tuple[datetime, datetime] | None = None) -> dict[str, Any]:  # fmt: skip
    """The latest spool export of (device, epoch) covering the window's stored seq range, or BLK-FORENSIC-012."""
    lo = hi = None
    if window is not None:
        span = one(conn, "SELECT min(seq) AS lo, max(seq) AS hi FROM audit_events WHERE device_id = :d AND epoch = :e"
                         " AND occurred_at BETWEEN :ws AND :we", d=device_id, e=epoch, ws=window[0], we=window[1])  # fmt: skip
        lo, hi = (span["lo"], span["hi"]) if span else (None, None)
    candidates = []
    for f in _spool_dir().glob("*.json"):
        data = json.loads(f.read_text(encoding="utf-8"))
        if data["deviceId"] == device_id and int(data["epoch"]) == epoch:
            candidates.append(data)
    covering = [c for c in candidates if lo is None or (c["firstSeq"] <= lo and c["lastSeq"] >= hi)]
    if not covering:
        raise BlockOSError("BLK-FORENSIC-012", "no spool export covers this range",
                           {"deviceId": device_id, "epoch": epoch, "fromSeq": lo, "toSeq": hi})  # fmt: skip
    return max(covering, key=lambda c: c["receivedAt"])


@router.post("/agent/spool-export", status_code=201, operation_id="apiAgent04SpoolExport",
             response_model=SpoolExportOut, responses=ERROR_RESPONSES, tags=["agent"])  # fmt: skip
def spool_export(body: SpoolExport, signed: Signed, request: Request, response: Response) -> Any:
    items = sorted(body.items, key=lambda i: i.seq)
    if not items or len(items) > SPOOL_MAX:
        raise BlockOSError("BLK-DB-007", f"1..{SPOOL_MAX} items")
    seqs = [i.seq for i in items]
    if seqs != list(range(seqs[0], seqs[0] + len(seqs))):
        raise BlockOSError("BLK-DB-007", "items must be a contiguous seq range")
    first, last = seqs[0], seqs[-1]
    with request.app.state.db.engine.connect() as conn:
        require_active_device(conn, signed)
        covered = one(conn, "SELECT count(*) AS n FROM audit_batches WHERE device_id = :d AND epoch = :e"
                            " AND chain_confirmed AND first_seq <= :z AND last_seq >= :a", d=signed.device_id,
                      e=body.epoch, a=first, z=last)  # fmt: skip
        spans = rows(conn, "SELECT first_seq, last_seq FROM audit_batches WHERE device_id = :d AND epoch = :e"
                           " AND chain_confirmed ORDER BY first_seq", d=signed.device_id, e=body.epoch)  # fmt: skip
    anchored = {s for b in spans for s in range(int(b["first_seq"]), int(b["last_seq"]) + 1)}
    if (
        not covered or not set(seqs) <= anchored
    ):  # the seq range must be covered by anchored batches (docs/08)
        raise BlockOSError("BLK-FORENSIC-012", "the seq range is not covered by anchored batches",
                           {"fromSeq": first, "toSeq": last})  # fmt: skip
    export_id = str(
        uuid.uuid5(uuid.NAMESPACE_URL, f"blockos-spool-export/{signed.device_id}/{body.epoch}/{first}/{last}")
    )
    path = _spool_dir() / f"{export_id}.json"
    if path.exists():  # idempotent on (deviceId, epoch, firstSeq, lastSeq): the existing export is returned
        response.status_code = 200
        return {"exportId": export_id, "firstSeq": first, "lastSeq": last, "count": len(items)}
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"exportId": export_id, "deviceId": signed.device_id, "epoch": body.epoch, "firstSeq": first,
           "lastSeq": last, "receivedAt": canonical.now(), "items": {str(i.seq): i.event_hash.lower() for i in items}}  # fmt: skip
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    tmp.replace(path)  # atomic: a reader never sees a partial export
    return {"exportId": export_id, "firstSeq": first, "lastSeq": last, "count": len(items)}
