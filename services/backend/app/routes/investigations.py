"""Investigations: API-FOR-01...05, 07, 08 (docs/08 section 4.9, docs/07 section 8).

State machine: DRAFT -> IN_PROGRESS (first verification run) -> CONCLUDED -> EXPORTED (API-FOR-09, reports module).
- The scope (device, epoch, window) is editable only in DRAFT (BLK-FORENSIC-007 otherwise).
- Findings are immutable (DB guard) and can be added only IN_PROGRESS; a correction is a new finding.
- A CONCLUDED case is read-only except for export.
Every step records its CUSTODY_ACTION on CUSTODY-LOG in the same transaction.
An investigation with `epoch = NULL` (all epochs in the window) is verified against the device's current epoch.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime
from typing import Annotated, Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Request
from sqlalchemy.engine import Connection

from .. import custody
from ..auth import User, require_roles
from ..common import correlation_id, next_cursor, page, ts
from ..db import execute, must, one, rows
from ..forensics_service import create_run, execute_run
from ..schemas import ERROR_RESPONSES, Page
from ..schemas_m5 import RunCreatedOut
from ..schemas_m6 import (
    ConcludeBody,
    FindingCreate,
    FindingOut,
    InvestigationCreate,
    InvestigationDetailOut,
    InvestigationOut,
    InvestigationPatch,
    InvestigationVerifyBody,
)
from .forensics import MAX_WINDOW_DAYS, run_json, spool_copy_for

router = APIRouter(prefix="/api/v1", tags=["investigations"])
Investigator = Annotated[User, Depends(require_roles("FORENSIC_INVESTIGATOR"))]
Readers = Annotated[User, Depends(require_roles("FORENSIC_INVESTIGATOR", "SECURITY_ADMINISTRATOR"))]
STATUSES = ("DRAFT", "IN_PROGRESS", "CONCLUDED", "EXPORTED")


def investigation_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(r["id"]), "caseNumber": r["case_number"], "title": r["title"], "description": r["description"],
        "deviceId": r["device_id"], "epoch": r["epoch"], "windowStart": ts(r["window_start"]),
        "windowEnd": ts(r["window_end"]), "status": r["status"], "createdBy": str(r["created_by"]),
        "createdAt": ts(r["created_at"]), "startedAt": ts(r["started_at"]), "concludedAt": ts(r["concluded_at"]),
        "conclusionSummary": r["conclusion_summary"], "exportedAt": ts(r["exported_at"]),
    }  # fmt: skip


def finding_json(r: dict[str, Any]) -> dict[str, Any]:
    return {"id": str(r["id"]), "investigationId": str(r["investigation_id"]), "createdBy": str(r["created_by"]),
            "createdAt": ts(r["created_at"]), "severity": r["severity"], "title": r["title"], "body": r["body"],
            "refs": r["refs"]}  # fmt: skip


def _window(start: str, end: str) -> tuple[datetime, datetime]:
    try:
        ws = canonical.parse_timestamp(canonical.normalize_timestamp(start))
        we = canonical.parse_timestamp(canonical.normalize_timestamp(end))
    except ValueError as exc:
        raise BlockOSError("BLK-DB-007", f"invalid window timestamp: {exc}") from exc
    if we <= ws or (we - ws).days > MAX_WINDOW_DAYS:
        raise BlockOSError("BLK-DB-007", f"the window must be positive and at most {MAX_WINDOW_DAYS} days")
    return ws, we


def _locked(conn: Connection, investigation_id: uuid.UUID) -> dict[str, Any]:
    return must(one(conn, "SELECT * FROM investigations WHERE id = :id FOR UPDATE", id=str(investigation_id)),
                "investigation")  # fmt: skip


def _require(inv: dict[str, Any], *allowed: str) -> None:
    if inv["status"] not in allowed:
        raise BlockOSError("BLK-FORENSIC-007", f"investigation is {inv['status']}",
                           {"status": inv["status"], "allowed": list(allowed)})  # fmt: skip


def _case_details(inv: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"investigationId": str(inv["id"]), "caseNumber": inv["case_number"], **extra}


@router.post("/investigations", status_code=201, operation_id="apiFor01CreateInvestigation",
             response_model=InvestigationOut, responses=ERROR_RESPONSES)  # fmt: skip
def create_investigation(body: InvestigationCreate, user: Investigator, request: Request) -> Any:
    ws, we = _window(body.window_start, body.window_end)
    with request.app.state.db.engine.begin() as conn:
        must(one(conn, "SELECT 1 AS x FROM devices WHERE device_id = :d", d=body.device_id), "device")
        execute(conn, "SELECT pg_advisory_xact_lock(hashtext('blockos-case-number'))")
        year = canonical.parse_timestamp(canonical.now()).year
        last = one(conn, "SELECT max(split_part(case_number, '-', 3)::int) AS n FROM investigations"
                         " WHERE case_number LIKE :p", p=f"CASE-{year}-%")  # fmt: skip
        number = f"CASE-{year}-{(int(last['n']) if last and last['n'] else 0) + 1:04d}"
        inv_id = str(uuid.uuid4())
        execute(conn, "INSERT INTO investigations (id, case_number, title, description, device_id, epoch, window_start,"
                      " window_end, status, created_by, created_at) VALUES (:id, :n, :t, :d, :dev, :e, :ws, :we,"
                      " 'DRAFT', :u, now())", id=inv_id, n=number, t=body.title, d=body.description,
                dev=body.device_id, e=body.epoch, ws=ws, we=we, u=user.id)  # fmt: skip
        inv = must(one(conn, "SELECT * FROM investigations WHERE id = :id", id=inv_id))
        custody.record(conn, "INVESTIGATION_CREATED", "investigation", inv_id, actor=custody.actor_of(user),
                       details=_case_details(inv, deviceId=body.device_id), correlation_id=correlation_id(request))  # fmt: skip
    return investigation_json(inv)


@router.get("/investigations", operation_id="apiFor02ListInvestigations", response_model=Page[InvestigationOut],
            responses=ERROR_RESPONSES)  # fmt: skip
def list_investigations(user: Readers, request: Request, status: str | None = None, limit: int = 50,
                        cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM investigations WHERE (CAST(:s AS text) IS NULL OR status = :s)"
                           " ORDER BY created_at DESC LIMIT :l OFFSET :o", s=status, l=lim, o=off)  # fmt: skip
    return {"items": [investigation_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


def custody_trail(conn: Connection, inv_id: str) -> list[dict[str, Any]]:
    """The CUSTODY_ACTION entries of a case, with their CUSTODY-LOG seq and anchor (docs/07 section 10 item 9)."""
    trail = rows(conn, "SELECT e.epoch, e.seq, e.occurred_at, e.payload, e.event_hash, e.batch_id, b.anchor_tx_hash,"
                       " b.anchor_block, b.chain_confirmed FROM audit_events e LEFT JOIN audit_batches b ON"
                       " b.batch_id = e.batch_id WHERE e.device_id = :d AND (e.payload->'details'->>'investigationId'"
                       " = :id OR (e.payload->>'targetType' = 'investigation' AND e.payload->>'targetId' = :id))"
                       " ORDER BY e.epoch, e.seq", d=custody.DEVICE, id=inv_id)  # fmt: skip
    return [{"epoch": t["epoch"], "seq": t["seq"], "occurredAt": ts(t["occurred_at"]),
             "action": t["payload"]["action"], "actorUsername": t["payload"]["actorUsername"],
             "actorRole": t["payload"]["actorRole"], "targetType": t["payload"]["targetType"],
             "targetId": t["payload"]["targetId"], "eventHash": t["event_hash"], "batchId": t["batch_id"],
             "anchorTxHash": t["anchor_tx_hash"], "anchorBlock": t["anchor_block"],
             "anchored": bool(t["chain_confirmed"])} for t in trail]  # fmt: skip


@router.get("/investigations/{investigation_id}", operation_id="apiFor03GetInvestigation",
            response_model=InvestigationDetailOut, responses=ERROR_RESPONSES)  # fmt: skip
def get_investigation(investigation_id: uuid.UUID, user: Readers, request: Request) -> Any:
    from .reports import report_json

    with request.app.state.db.engine.connect() as conn:
        inv = must(
            one(conn, "SELECT * FROM investigations WHERE id = :id", id=str(investigation_id)),
            "investigation",
        )
        runs = rows(conn, "SELECT * FROM forensic_runs WHERE investigation_id = :id ORDER BY started_at",
                    id=str(investigation_id))  # fmt: skip
        findings = rows(conn, "SELECT * FROM findings WHERE investigation_id = :id ORDER BY created_at, id",
                        id=str(investigation_id))  # fmt: skip
        reports = rows(conn, "SELECT r.*, i.case_number FROM reports r JOIN investigations i ON i.id ="
                             " r.investigation_id WHERE r.investigation_id = :id ORDER BY version", id=str(investigation_id))  # fmt: skip
        trail = custody_trail(conn, str(investigation_id))
    return {"investigation": investigation_json(inv), "runs": [run_json(r) for r in runs],
            "findings": [finding_json(f) for f in findings], "reports": [report_json(r) for r in reports],
            "custodyTrail": trail}  # fmt: skip


@router.patch("/investigations/{investigation_id}", operation_id="apiFor04UpdateInvestigation",
              response_model=InvestigationOut, responses=ERROR_RESPONSES)  # fmt: skip
def update_investigation(investigation_id: uuid.UUID, body: InvestigationPatch, user: Investigator,
                         request: Request) -> Any:  # fmt: skip
    changed = sorted(body.model_fields_set)
    with request.app.state.db.engine.begin() as conn:
        inv = _locked(conn, investigation_id)
        _require(inv, "DRAFT")  # the scope is editable only in DRAFT
        device = body.device_id or inv["device_id"]
        must(one(conn, "SELECT 1 AS x FROM devices WHERE device_id = :d", d=device), "device")
        ws, we = _window(body.window_start or ts(inv["window_start"]) or "",
                         body.window_end or ts(inv["window_end"]) or "")  # fmt: skip
        execute(conn, "UPDATE investigations SET title = :t, description = :d, device_id = :dev, epoch = :e,"
                      " window_start = :ws, window_end = :we WHERE id = :id",
                t=body.title or inv["title"], d=inv["description"] if body.description is None else body.description,
                dev=device, e=body.epoch if "epoch" in body.model_fields_set else inv["epoch"], ws=ws, we=we,
                id=str(investigation_id))  # fmt: skip
        inv = must(one(conn, "SELECT * FROM investigations WHERE id = :id", id=str(investigation_id)))
        custody.record(conn, "INVESTIGATION_SCOPE_CHANGED", "investigation", str(investigation_id),
                       actor=custody.actor_of(user), details=_case_details(inv, fields=",".join(changed)),
                       correlation_id=correlation_id(request))  # fmt: skip
    return investigation_json(inv)


@router.post("/investigations/{investigation_id}/verify", status_code=202, operation_id="apiFor05VerifyInvestigation",
             response_model=RunCreatedOut, responses=ERROR_RESPONSES)  # fmt: skip
def verify_investigation(investigation_id: uuid.UUID, body: InvestigationVerifyBody, user: Investigator,
                         request: Request) -> Any:  # fmt: skip
    db = request.app.state.db
    with db.engine.begin() as conn:
        inv = _locked(conn, investigation_id)
        _require(inv, "DRAFT", "IN_PROGRESS")  # CONCLUDED/EXPORTED -> 409
        epoch = inv["epoch"] or int(must(one(conn, "SELECT epoch FROM devices WHERE device_id = :d",
                                                 d=inv["device_id"]))["epoch"])  # fmt: skip
        spool = spool_copy_for(conn, inv["device_id"], epoch) if body.include_spool else None
        if inv["status"] == "DRAFT":
            execute(conn, "UPDATE investigations SET status = 'IN_PROGRESS', started_at = now() WHERE id = :id",
                    id=str(investigation_id))  # fmt: skip
    run_id = create_run(db, device_id=inv["device_id"], epoch=epoch, window_start=inv["window_start"],
                        window_end=inv["window_end"], user_id=user.id, investigation_id=str(investigation_id),
                        spool=spool)  # fmt: skip
    threading.Thread(target=execute_run, args=(db, request.app.state.chain, request.app.state.hub.publish, run_id),
                     name=f"forensic-{run_id[:8]}", daemon=True).start()  # fmt: skip
    return {"runId": run_id}


@router.post("/investigations/{investigation_id}/findings", status_code=201,
             operation_id="apiFor07CreateFinding", response_model=FindingOut, responses=ERROR_RESPONSES)  # fmt: skip
def create_finding(
    investigation_id: uuid.UUID, body: FindingCreate, user: Investigator, request: Request
) -> Any:
    with request.app.state.db.engine.begin() as conn:
        inv = _locked(conn, investigation_id)
        _require(inv, "IN_PROGRESS")
        finding_id = str(uuid.uuid4())
        execute(conn, "INSERT INTO findings (id, investigation_id, created_by, created_at, severity, title, body, refs)"
                      " VALUES (:id, :inv, :u, now(), :s, :t, :b, CAST(:r AS jsonb))", id=finding_id,
                inv=str(investigation_id), u=user.id, s=body.severity, t=body.title, b=body.body,
                r=json.dumps([r.model_dump() for r in body.refs]))  # fmt: skip
        finding = must(one(conn, "SELECT * FROM findings WHERE id = :id", id=finding_id))
        custody.record(conn, "FINDING_RECORDED", "finding", finding_id, actor=custody.actor_of(user),
                       details=_case_details(inv, severity=body.severity), correlation_id=correlation_id(request))  # fmt: skip
    return finding_json(finding)


@router.post("/investigations/{investigation_id}/conclude", operation_id="apiFor08ConcludeInvestigation",
             response_model=InvestigationOut, responses=ERROR_RESPONSES)  # fmt: skip
def conclude_investigation(investigation_id: uuid.UUID, body: ConcludeBody, user: Investigator,
                           request: Request) -> Any:  # fmt: skip
    with request.app.state.db.engine.begin() as conn:
        inv = _locked(conn, investigation_id)
        _require(inv, "IN_PROGRESS")
        done = one(conn, "SELECT count(*) AS n FROM forensic_runs WHERE investigation_id = :id AND completed_at IS NOT"
                         " NULL", id=str(investigation_id))  # fmt: skip
        if not done or int(done["n"]) == 0:
            raise BlockOSError("BLK-FORENSIC-007", "at least one completed verification run is required")
        execute(conn, "UPDATE investigations SET status = 'CONCLUDED', concluded_at = now(), conclusion_summary = :s"
                      " WHERE id = :id", s=body.summary, id=str(investigation_id))  # fmt: skip
        inv = must(one(conn, "SELECT * FROM investigations WHERE id = :id", id=str(investigation_id)))
        custody.record(conn, "INVESTIGATION_CONCLUDED", "investigation", str(investigation_id),
                       actor=custody.actor_of(user), details=_case_details(inv), correlation_id=correlation_id(request))  # fmt: skip
    return investigation_json(inv)


__all__ = ["STATUSES", "custody_trail", "investigation_json", "router"]
