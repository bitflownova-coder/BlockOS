"""API-FOR-10 (ad-hoc forensic run) and API-FOR-06 (run results), docs/08 section 4.9.

Investigations (API-FOR-01...09), findings, reports and the spool-export path arrive in M6 (F-M6-01...04)."""

from __future__ import annotations

import threading
import uuid
from typing import Annotated, Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Request

from ..auth import User, require_roles
from ..common import next_cursor, page, ts
from ..db import must, one, rows
from ..forensics_service import create_run, execute_run
from ..schemas import ERROR_RESPONSES
from ..schemas_m5 import ForensicRunDetailOut, ForensicVerifyBody, RunCreatedOut

router = APIRouter(prefix="/api/v1", tags=["forensics"])
Investigators = Annotated[User, Depends(require_roles("FORENSIC_INVESTIGATOR", "SECURITY_ADMINISTRATOR"))]
MAX_WINDOW_DAYS = 31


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
    if body.include_spool:
        raise BlockOSError(
            "BLK-FORENSIC-012", "no spool export covers this range (spool export arrives in M6)"
        )
    with request.app.state.db.engine.connect() as conn:
        must(one(conn, "SELECT 1 FROM devices WHERE device_id = :d", d=body.device_id), "device")
    db, chain, hub = request.app.state.db, request.app.state.chain, request.app.state.hub
    run_id = create_run(db, device_id=body.device_id, epoch=body.epoch, window_start=start, window_end=end,
                        user_id=user.id)  # fmt: skip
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
        events = rows(conn, "SELECT * FROM forensic_event_results WHERE run_id = :id AND (CAST(:s AS text) IS NULL"
                            " OR status = :s) ORDER BY epoch, seq LIMIT :l OFFSET :o", id=str(run_id), s=status,
                      l=lim, o=off)  # fmt: skip
    return {
        "run": run_json(run),
        "batches": [{"batchId": b["batch_id"], "status": b["status"], "onchainRoot": b["onchain_root"],
                     "computedRoot": b["computed_root"], "onchainLastChainHash": b["onchain_last_chain_hash"],
                     "computedLastChainHash": b["computed_last_chain_hash"], "linkageOk": b["linkage_ok"],
                     "anchorTxHash": b["anchor_tx_hash"], "anchorBlock": b["anchor_block"]} for b in batches],
        "events": {"items": [{"epoch": e["epoch"], "seq": e["seq"], "status": e["status"],
                              "reasonCode": e["reason_code"], "batchId": e["batch_id"],
                              "expectedHash": e["expected_hash"], "actualHash": e["actual_hash"]} for e in events],
                   "nextCursor": next_cursor(events, lim, off)},
    }  # fmt: skip
