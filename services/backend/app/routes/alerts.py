"""API-INGEST-03 (device-signed verification results) and API-ALR-01 ... 05 (docs/08 sections 4.7, 4.10).

Custody records for alert actions (ALERT_ACKNOWLEDGED, ...) are written by the CUSTODY-LOG writer in M6 (F-M6-02).
"""

from __future__ import annotations

import json
import uuid
from typing import Annotated, Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Request

from .. import custody
from ..alerts import alert_json, on_agent_verification
from ..auth import User, require_roles
from ..common import correlation_id, next_cursor, page
from ..db import must, one, rows
from ..device_auth import SignedRequest, require_active_device, signed_request
from ..schemas import ERROR_RESPONSES, Page
from ..schemas_alerts import (
    AcknowledgeBody,
    AlertDetailOut,
    AlertOut,
    FalsePositiveBody,
    IngestAckOut,
    IngestVerification,
    ResolveBody,
)
from .software import insert_verification, verification_json

router = APIRouter(prefix="/api/v1", tags=["alerts"])
Viewers = Annotated[
    User, Depends(require_roles("SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"))
]
Ackers = Annotated[User, Depends(require_roles("SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR"))]
SecAdmin = Annotated[User, Depends(require_roles("SECURITY_ADMINISTRATOR"))]
Signed = Annotated[SignedRequest, Depends(signed_request)]


@router.post(
    "/ingest/verification-results",
    operation_id="apiIngest03VerificationResults",
    response_model=IngestAckOut,
    responses=ERROR_RESPONSES,
    tags=["ingest"],
)
def ingest_verification(body: IngestVerification, signed: Signed, request: Request) -> Any:
    if body.device_id != signed.device_id:
        raise BlockOSError("BLK-INGEST-005", "deviceId in the body differs from the signed device")
    try:
        evaluated = canonical.parse_timestamp(body.evaluated_at)
    except ValueError as exc:
        raise BlockOSError("BLK-INGEST-003", "evaluatedAt is not a canonical timestamp") from exc
    v = body.model_dump(by_alias=True)
    hub = request.app.state.hub
    with request.app.state.db.engine.begin() as conn:
        require_active_device(conn, signed)
        inserted = insert_verification(conn, dict(
            id=body.result_id, src="AGENT", dev=body.device_id, stg=body.staging_id, fn=body.file_name,
            fh=body.file_hash, rk=body.release_key, sw=body.software_id, seq=body.release_sequence,
            inst=body.installed_sequence, v=body.verdict, au=body.dimensions.authenticity,
            ps=body.dimensions.current_trust.publisher_status, ks=body.dimensions.current_trust.key_status,
            rs=body.dimensions.approval.release_status, ig=body.integrity, blk=body.chain_block_number,
            state=body.installer_state, at=evaluated, cid=body.correlation_id,
            checks=json.dumps([c.model_dump() for c in body.checks]),
        ))  # fmt: skip
        changed = on_agent_verification(conn, v) if inserted else []  # alerts only for new rows
        stored = must(
            one(
                conn,
                "SELECT v.*, r.file_hash AS release_file_hash FROM verification_results v LEFT JOIN releases r ON r.release_key = v.release_key WHERE v.id = :id",
                id=body.result_id,
            )
        )
    if inserted:  # after commit (docs/16 section 4.2)
        summary = verification_json(stored)
        hub.publish("verifications", "verification.created", {k: summary[k] for k in (
            "resultId", "deviceId", "stagingId", "fileName", "verdict", "installerState", "releaseKey",
            "evaluatedAt", "correlationId")})  # fmt: skip
        for alert, kind in changed:
            hub.publish("alerts", kind, alert_json(alert))
    return {"resultId": body.result_id, "duplicate": not inserted}


@router.get(
    "/alerts",
    operation_id="apiAlr01ListAlerts",
    response_model=Page[AlertOut],
    responses=ERROR_RESPONSES,
)
def list_alerts(user: Viewers, request: Request, status: str | None = None, severity: str | None = None,
                deviceId: str | None = None, rule: str | None = None, limit: int = 50,
                cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(
            conn,
            "SELECT * FROM alerts WHERE (CAST(:st AS text) IS NULL OR status = :st)"
            " AND (CAST(:sev AS text) IS NULL OR severity = :sev) AND (CAST(:d AS text) IS NULL OR device_id = :d)"
            " AND (CAST(:r AS text) IS NULL OR rule = :r) ORDER BY last_seen_at DESC, id LIMIT :l OFFSET :o",
            st=status,
            sev=severity,
            d=deviceId,
            r=rule,
            l=lim,
            o=off,
        )
    return {"items": [alert_json(a) for a in items], "nextCursor": next_cursor(items, lim, off)}


@router.get(
    "/alerts/{alert_id}",
    operation_id="apiAlr02GetAlert",
    response_model=AlertDetailOut,
    responses=ERROR_RESPONSES,
)
def get_alert(alert_id: uuid.UUID, user: Viewers, request: Request) -> Any:
    with request.app.state.db.engine.connect() as conn:
        alert = must(one(conn, "SELECT * FROM alerts WHERE id = :id", id=str(alert_id)), "alert")
        verification = None
        if alert["related_verification_id"]:
            v = one(
                conn,
                "SELECT v.*, r.file_hash AS release_file_hash FROM verification_results v LEFT JOIN releases r ON r.release_key = v.release_key WHERE v.id = :id",
                id=str(alert["related_verification_id"]),
            )
            verification = verification_json(v) if v else None
    return {"alert": alert_json(alert), "verification": verification}


def _transition(request: Request, alert_id: uuid.UUID, allowed: tuple[str, ...], sql: str, *, user: User,
                custody_action: str, **params: Any) -> Any:  # fmt: skip
    with request.app.state.db.engine.begin() as conn:
        alert = must(one(conn, "SELECT * FROM alerts WHERE id = :id FOR UPDATE", id=str(alert_id)), "alert")
        if alert["status"] not in allowed:
            raise BlockOSError("BLK-DB-006", f"alert is {alert['status']}", {"allowedFrom": list(allowed)})
        updated = must(one(conn, sql + " WHERE id = :id RETURNING *", id=str(alert_id), **params))
        custody.record(conn, custody_action, "alert", str(alert_id), actor=custody.actor_of(user),
                       details={"rule": str(alert["rule"]), "from": str(alert["status"]),
                                "to": str(updated["status"])},
                       correlation_id=correlation_id(request))  # fmt: skip
    body = alert_json(updated)
    request.app.state.hub.publish("alerts", "alert.updated", body)
    return body


@router.post(
    "/alerts/{alert_id}/acknowledge",
    operation_id="apiAlr03AcknowledgeAlert",
    response_model=AlertOut,
    responses=ERROR_RESPONSES,
)
def acknowledge_alert(
    alert_id: uuid.UUID, user: Ackers, request: Request, body: AcknowledgeBody | None = None
) -> Any:
    return _transition(request, alert_id, ("OPEN",), "UPDATE alerts SET status = 'ACKNOWLEDGED',"
                       " acknowledged_by = :u, acknowledged_at = now()", user=user, custody_action="ALERT_ACKNOWLEDGED",
                       u=user.id)  # fmt: skip


@router.post(
    "/alerts/{alert_id}/resolve",
    operation_id="apiAlr04ResolveAlert",
    response_model=AlertOut,
    responses=ERROR_RESPONSES,
)
def resolve_alert(alert_id: uuid.UUID, body: ResolveBody, user: SecAdmin, request: Request) -> Any:
    return _transition(request, alert_id, ("OPEN", "ACKNOWLEDGED"), "UPDATE alerts SET status = 'RESOLVED',"
                       " resolved_by = :u, resolved_at = now(), resolution = :r", user=user, custody_action="ALERT_RESOLVED",
                       u=user.id, r=body.resolution)  # fmt: skip


@router.post(
    "/alerts/{alert_id}/false-positive",
    operation_id="apiAlr05MarkFalsePositive",
    response_model=AlertOut,
    responses=ERROR_RESPONSES,
)
def false_positive(alert_id: uuid.UUID, body: FalsePositiveBody, user: SecAdmin, request: Request) -> Any:
    return _transition(request, alert_id, ("OPEN", "ACKNOWLEDGED"), "UPDATE alerts SET status = 'FALSE_POSITIVE',"
                       " resolved_by = :u, resolved_at = now(), resolution = :r", user=user,
                       custody_action="ALERT_FALSE_POSITIVE", u=user.id, r=body.reason)  # fmt: skip
