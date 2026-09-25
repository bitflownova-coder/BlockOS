"""Devices and enrolment: API-AGENT-01...03 (device-signed) and API-DEV-01...05, 07...09 (docs/08 sections 4.5, 4.6).

Enrolment is APPROVED only after the relayer's enrollDevice action is CONFIRMED (4-part rule, docs/24 section 6);
the device's chain columns (epoch, agent, enrolled_*) are written only by the indexer (docs/04 section 3.4).
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from blockos_core import canonical, ids
from blockos_core.enums import DeviceStatus
from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import Field
from web3 import Web3

from .. import custody
from ..alerts import alert_json
from ..auth import User, require_roles
from ..common import ApiModel, correlation_id, idempotency_key, next_cursor, page, ts
from ..db import execute, must, one, rows
from ..device_auth import SignedRequest, require_active_device, signed_request
from ..health import accept_heartbeat
from ..schemas import ERROR_RESPONSES, ChainActionOut, Page
from ..schemas_devices import (
    DeviceDetailOut,
    DeviceOut,
    DeviceSoftwareOut,
    EnrollmentCreatedOut,
    EnrollmentRequestOut,
    EnrollmentStatusOut,
    HeartbeatRecordOut,
    InstallationOut,
)
from ..schemas_m5 import Heartbeat, HeartbeatOut

router = APIRouter(prefix="/api/v1", tags=["devices"])
SysAdmin = Annotated[User, Depends(require_roles("SYSTEM_ADMINISTRATOR"))]
DeviceReader = Annotated[
    User, Depends(require_roles("SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"))
]
Signed = Annotated[SignedRequest, Depends(signed_request)]
ID = r"^[A-Za-z0-9._-]{1,31}$"
ADDRESS = r"^0x[0-9a-fA-F]{40}$"


class EnrollmentCreate(ApiModel):
    device_id: str = Field(pattern=ID)
    agent_address: str = Field(pattern=ADDRESS)
    key_fingerprint: str = Field(pattern=r"^[0-9A-F]{4}(-[0-9A-F]{4}){3}$")
    hostname: str = Field(min_length=1, max_length=255)
    os_version: str = Field(min_length=1, max_length=255)
    agent_version: str = Field(min_length=1, max_length=32)


class EnrollmentApproveBody(ApiModel):
    confirm_fingerprint: str = Field(min_length=1, max_length=32)


class EnrollmentRejectBody(ApiModel):
    reason: str = Field(min_length=1, max_length=500)


class DeviceDisableBody(ApiModel):
    confirm_device_id: str = Field(min_length=1, max_length=31)
    reason: str = Field(min_length=1, max_length=500)


def request_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(r["id"]), "deviceId": r["device_id"], "agentAddress": Web3.to_checksum_address(r["agent_address"]),
        "keyFingerprint": r["key_fingerprint"], "hostname": r["hostname"], "osVersion": r["os_version"],
        "agentVersion": r["agent_version"], "requestedAt": ts(r["requested_at"]), "status": r["status"],
        "decidedBy": str(r["decided_by"]) if r["decided_by"] else None, "decidedAt": ts(r["decided_at"]),
        "decisionReason": r["decision_reason"],
        "chainActionId": str(r["chain_action_id"]) if r["chain_action_id"] else None,
    }  # fmt: skip


def device_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "deviceId": r["device_id"], "lifecycleStatus": r["lifecycle_status"], "epoch": r["epoch"],
        "agentAddress": Web3.to_checksum_address(r["agent_address"]) if r["agent_address"] else None,
        "keyFingerprint": r["key_fingerprint"], "hostname": r["hostname"], "osVersion": r["os_version"],
        "agentVersion": r["agent_version"], "enrolledAt": ts(r["enrolled_at"]), "enrolledTxHash": r["enrolled_tx_hash"],
        "disabledAt": ts(r["disabled_at"]), "lastHeartbeatAt": ts(r["last_heartbeat_at"]),
        "healthStatus": r["health_status"], "lastIngestedSeq": r["last_ingested_seq"], "isVirtual": r["is_virtual"],
        "lastReportedSeq": r["last_reported_seq"], "lastReportedBatchId": r["last_reported_batch_id"],
        "baselineCapturedAt": ts(r["baseline_captured_at"]),
    }  # fmt: skip


def installation_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "installationId": r["installation_id"], "deviceId": r["device_id"], "epoch": r["epoch"],
        "releaseKey": r["release_key"], "verificationCode": r["verification_code"], "installNonce": r["install_nonce"],
        "recordedAt": ts(r["recorded_at"]), "txHash": r["tx_hash"], "blockNumber": r["block_number"],
    }  # fmt: skip


# ---------------------------------------------------------------- agent gateway (device-signed)
@router.post(
    "/agent/enrollment-requests",
    status_code=201,
    operation_id="apiAgent01CreateEnrollmentRequest",
    response_model=EnrollmentCreatedOut,
    responses=ERROR_RESPONSES,
    tags=["agent"],
)
def create_enrollment_request(
    body: EnrollmentCreate, signed: Signed, request: Request, response: Response
) -> Any:
    if signed.address.lower() != body.agent_address.lower() or signed.device_id != body.device_id:
        raise BlockOSError("BLK-INGEST-005", "signature must recover the agentAddress in the body")
    address = body.agent_address.lower()
    with request.app.state.db.engine.begin() as conn:
        existing = one(conn, "SELECT * FROM enrollment_requests WHERE agent_address = :a", a=address)
        if existing is not None:  # the same agentAddress returns the existing request (docs/08 API-AGENT-01)
            response.status_code = 200
            return {"requestId": str(existing["id"]), "status": existing["status"]}
        device = one(conn, "SELECT * FROM devices WHERE device_id = :d", d=body.device_id)
        if device is not None and device["lifecycle_status"] == "ACTIVE":
            raise BlockOSError("BLK-ANCHOR-010", "a device with this id is already enrolled")
        # a new key for a device still pending (agent reinstalled before approval) supersedes the old request
        execute(conn, "UPDATE enrollment_requests SET status = 'EXPIRED', decided_at = now(),"
                      " decision_reason = 'superseded by a new key' WHERE device_id = :d AND status = 'PENDING_ENROLMENT'",
                d=body.device_id)  # fmt: skip
        request_id = str(uuid.uuid4())
        execute(
            conn,
            "INSERT INTO enrollment_requests (id, device_id, agent_address, key_fingerprint, hostname, os_version,"
            " agent_version, requested_at, status) VALUES (:id, :d, :a, :fp, :h, :os, :v, now(), 'PENDING_ENROLMENT')",
            id=request_id, d=body.device_id, a=address, fp=body.key_fingerprint, h=body.hostname,
            os=body.os_version, v=body.agent_version,
        )  # fmt: skip
        if device is None:
            execute(conn, "INSERT INTO devices (device_id, lifecycle_status, key_fingerprint, hostname, os_version,"
                          " agent_version) VALUES (:d, 'PENDING_ENROLMENT', :fp, :h, :os, :v)",
                    d=body.device_id, fp=body.key_fingerprint, h=body.hostname, os=body.os_version, v=body.agent_version)  # fmt: skip
        elif device["lifecycle_status"] in ("PENDING_ENROLMENT", "REJECTED"):
            execute(conn, "UPDATE devices SET lifecycle_status = 'PENDING_ENROLMENT', key_fingerprint = :fp,"
                          " hostname = :h, os_version = :os, agent_version = :v WHERE device_id = :d",
                    d=body.device_id, fp=body.key_fingerprint, h=body.hostname, os=body.os_version, v=body.agent_version)  # fmt: skip
    request.app.state.hub.publish("devices", "device.enrollment", {"deviceId": body.device_id,
                                                                    "status": "PENDING_ENROLMENT"}, None)  # fmt: skip
    return {"requestId": request_id, "status": "PENDING_ENROLMENT"}


@router.get(
    "/agent/enrollment-requests/{agent_address}",
    operation_id="apiAgent02GetEnrollmentStatus",
    response_model=EnrollmentStatusOut,
    responses=ERROR_RESPONSES,
    tags=["agent"],
)
def get_enrollment_status(agent_address: str, signed: Signed, request: Request) -> Any:
    if signed.address.lower() != agent_address.lower():
        raise BlockOSError("BLK-INGEST-005", "signature must recover the polled agent address")
    with request.app.state.db.engine.connect() as conn:
        req = must(one(conn, "SELECT * FROM enrollment_requests WHERE agent_address = :a", a=agent_address.lower()),
                   "enrolment request")  # fmt: skip
        device = one(conn, "SELECT epoch FROM devices WHERE device_id = :d", d=req["device_id"])
    epoch = int(device["epoch"]) if device and req["status"] == "APPROVED" else None
    return {"status": req["status"], "epoch": epoch, "deviceId": req["device_id"]}


@router.post("/agent/heartbeat", operation_id="apiAgent03Heartbeat", response_model=HeartbeatOut,
             responses=ERROR_RESPONSES, tags=["agent"])  # fmt: skip
def heartbeat(body: Heartbeat, signed: Signed, request: Request) -> Any:
    if body.device_id != signed.device_id:
        raise BlockOSError("BLK-INGEST-005", "deviceId in the body differs from the signed device")
    payload = body.model_dump(by_alias=True)
    try:
        canonical.parse_timestamp(body.sent_at)
    except ValueError as exc:
        raise BlockOSError("BLK-INGEST-003", "sentAt is not an RFC 3339 UTC timestamp") from exc
    with request.app.state.db.engine.begin() as conn:
        device = require_active_device(conn, signed)
        if body.epoch > int(device["epoch"]):
            raise BlockOSError("BLK-INGEST-004", "epoch is not enrolled on chain")
        _, changed = accept_heartbeat(conn, device, payload)
        ingested = one(conn, "SELECT max(seq) AS s FROM audit_events WHERE device_id = :d AND epoch = :e",
                       d=body.device_id, e=body.epoch)  # fmt: skip
    for alert, kind in changed:
        request.app.state.hub.publish("alerts", kind, alert_json(alert), None)
    return {"serverTime": canonical.now(), "lastIngestedSeq": ingested["s"] if ingested else None}


# ---------------------------------------------------------------- devices (users)
@router.get(
    "/devices/enrollment-requests",
    operation_id="apiDev03ListEnrollmentRequests",
    response_model=Page[EnrollmentRequestOut],
    responses=ERROR_RESPONSES,
)
def list_enrollment_requests(user: SysAdmin, request: Request, status: str | None = None, limit: int = 50,
                             cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM enrollment_requests WHERE (CAST(:s AS text) IS NULL OR status = :s)"
                           " ORDER BY requested_at DESC LIMIT :l OFFSET :o", s=status, l=lim, o=off)  # fmt: skip
    return {"items": [request_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


@router.post(
    "/devices/enrollment-requests/{request_id}/approve",
    status_code=202,
    operation_id="apiDev04ApproveEnrollment",
    response_model=ChainActionOut,
    responses=ERROR_RESPONSES,
)
def approve_enrollment(
    request_id: uuid.UUID, body: EnrollmentApproveBody, user: SysAdmin, request: Request
) -> Any:
    with request.app.state.db.engine.connect() as conn:
        req = must(one(conn, "SELECT * FROM enrollment_requests WHERE id = :id", id=str(request_id)),
                   "enrolment request")  # fmt: skip
    if req["status"] != "PENDING_ENROLMENT":
        raise BlockOSError("BLK-DB-006", f"enrolment request is {req['status']}")
    if body.confirm_fingerprint.strip().upper() != req["key_fingerprint"]:
        raise BlockOSError("BLK-DB-007", "the confirmed fingerprint does not match the request")
    params = {"deviceId": req["device_id"], "agent": req["agent_address"], "requestId": str(request_id)}
    action = request.app.state.relayer.enqueue("enrollDevice", params, idempotency_key(request), user.id,
                                               correlation_id(request))  # fmt: skip
    with request.app.state.db.engine.begin() as conn:
        execute(conn, "UPDATE enrollment_requests SET chain_action_id = :c, decided_by = :u WHERE id = :id",
                c=action["id"], u=user.id, id=str(request_id))  # fmt: skip
        custody.record(conn, "ENROLMENT_APPROVED", "device", req["device_id"], actor=custody.actor_of(user),
                       details={"requestId": str(request_id), "fingerprint": req["key_fingerprint"]},
                       chain_action_id=action["id"], correlation_id=correlation_id(request))  # fmt: skip
    return action


@router.post(
    "/devices/enrollment-requests/{request_id}/reject",
    operation_id="apiDev05RejectEnrollment",
    response_model=EnrollmentRequestOut,
    responses=ERROR_RESPONSES,
)
def reject_enrollment(
    request_id: uuid.UUID, body: EnrollmentRejectBody, user: SysAdmin, request: Request
) -> Any:
    with request.app.state.db.engine.begin() as conn:
        req = must(one(conn, "SELECT * FROM enrollment_requests WHERE id = :id FOR UPDATE", id=str(request_id)),
                   "enrolment request")  # fmt: skip
        if req["status"] != "PENDING_ENROLMENT" or req["chain_action_id"] is not None:
            raise BlockOSError("BLK-DB-006", f"enrolment request is {req['status']}")
        execute(conn, "UPDATE enrollment_requests SET status = 'REJECTED', decided_by = :u, decided_at = now(),"
                      " decision_reason = :r WHERE id = :id", u=user.id, r=body.reason, id=str(request_id))  # fmt: skip
        execute(conn, "UPDATE devices SET lifecycle_status = 'REJECTED' WHERE device_id = :d"
                      " AND lifecycle_status = 'PENDING_ENROLMENT'", d=req["device_id"])  # fmt: skip
        req = must(one(conn, "SELECT * FROM enrollment_requests WHERE id = :id", id=str(request_id)))
        custody.record(conn, "ENROLMENT_REJECTED", "device", req["device_id"], actor=custody.actor_of(user),
                       details={"requestId": str(request_id), "reason": body.reason[:200]},
                       correlation_id=correlation_id(request))  # fmt: skip
    request.app.state.hub.publish("devices", "device.enrollment", {"deviceId": req["device_id"],
                                                                    "status": "REJECTED"}, None)  # fmt: skip
    return request_json(req)


@router.get(
    "/devices",
    operation_id="apiDev01ListDevices",
    response_model=Page[DeviceOut],
    responses=ERROR_RESPONSES,
)
def list_devices(user: DeviceReader, request: Request, lifecycleStatus: str | None = None,
                 healthStatus: str | None = None, limit: int = 50, cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    lifecycle, health = lifecycleStatus, healthStatus
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM devices WHERE (CAST(:l AS text) IS NULL OR lifecycle_status = :l)"
                           " AND (CAST(:h AS text) IS NULL OR health_status = :h) ORDER BY device_id"
                           " LIMIT :lim OFFSET :off", l=lifecycle, h=health, lim=lim, off=off)  # fmt: skip
    return {"items": [device_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


@router.get(
    "/devices/{device_id}",
    operation_id="apiDev02GetDevice",
    response_model=DeviceDetailOut,
    responses=ERROR_RESPONSES,
)
def get_device(device_id: str, user: DeviceReader, request: Request) -> Any:
    with request.app.state.db.engine.connect() as conn:
        device = must(one(conn, "SELECT * FROM devices WHERE device_id = :d", d=device_id), "device")
        history = rows(conn, "SELECT event_name, args, block_timestamp FROM chain_events WHERE device_id = :d AND"
                             " event_name IN ('DeviceEnrolled','DeviceUnenrolled') ORDER BY block_number, log_index",
                       d=device_id)  # fmt: skip
    epochs: dict[int, dict[str, Any]] = {}
    for h in history:
        epoch = int(h["args"]["epoch"])
        entry = epochs.setdefault(epoch, {"epoch": epoch, "agent": h["args"]["agent"], "enrolledAt": None,
                                          "unenrolledAt": None})  # fmt: skip
        entry["enrolledAt" if h["event_name"] == "DeviceEnrolled" else "unenrolledAt"] = ts(
            h["block_timestamp"]
        )
    with (
        request.app.state.db.engine.connect() as conn
    ):  # docs/17 FAIL-04: agent restarts = unmonitored intervals
        restarts = rows(conn, "SELECT s.epoch, s.seq, s.occurred_at AS started_at, p.occurred_at AS last_event_at,"
                              " p.event_type AS last_event_type, (s.payload->>'previousShutdownClean')::boolean AS clean"
                              " FROM audit_events s JOIN audit_events p ON p.device_id = s.device_id"
                              " AND p.epoch = s.epoch AND p.seq = s.seq - 1 WHERE s.device_id = :d"
                              " AND s.event_type = 'AGENT_STARTED' ORDER BY s.epoch, s.seq", d=device_id)  # fmt: skip
    unmonitored = [{"epoch": r["epoch"], "from": ts(r["last_event_at"]), "to": ts(r["started_at"]),
                    "afterSeq": r["seq"] - 1, "cleanStop": r["last_event_type"] == "AGENT_STOPPED" and bool(r["clean"])}
                   for r in restarts]  # fmt: skip
    reported, ingested = device["last_reported_seq"], int(device["last_ingested_seq"] or 0)
    gaps = ([{"epoch": device["epoch"], "fromSeq": ingested + 1, "toSeq": int(reported), "kind": "NOT_INGESTED"}]
            if reported is not None and int(reported) > ingested else [])  # fmt: skip
    chain_state: dict[str, Any] | None = None
    last_anchored: int | None = None
    try:  # fresh chain read, compared with the read model (FAIL-08 style)
        reader = request.app.state.chain.reader()
        block = reader.block_number()
        raw = reader.call("AuditAnchor", "getDevice", ids.to_bytes32(device_id), block=block)
        if raw[0]:
            last_anchored = int(raw[8])  # Device.lastSeq
            status = DeviceStatus(raw[3]).name
            chain_state = {"status": status, "epoch": int(raw[4]), "agent": raw[2].lower(), "block": block,
                           "matchesReadModel": int(raw[4]) == device["epoch"]
                           and raw[2].lower() == (device["agent_address"] or "")}  # fmt: skip
        else:
            chain_state = {"status": None, "block": block, "matchesReadModel": device["epoch"] == 0}
    except BlockOSError:
        chain_state = None
    return {
        "device": device_json(device),
        "collectors": device["collectors"],
        "epochs": list(epochs.values()),
        "continuity": {
            "lastIngestedSeq": device["last_ingested_seq"],
            "lastAnchoredSeq": last_anchored,
            "gaps": gaps,
            "unmonitored": unmonitored,
        },
        "chainState": chain_state,
    }


@router.post(
    "/devices/{device_id}/disable",
    status_code=202,
    operation_id="apiDev06DisableDevice",
    response_model=ChainActionOut,
    responses=ERROR_RESPONSES,
)
def disable_device(device_id: str, body: DeviceDisableBody, user: SysAdmin, request: Request) -> Any:
    """unenrollDevice through the relayer (FAIL-12). The chain revokes the agent's AGENT role; the indexer then sets
    lifecycle DISABLED. Re-enrolment needs a new agent key and gives epoch + 1 (docs/06 section 8.1)."""
    if body.confirm_device_id != device_id:
        raise BlockOSError("BLK-DB-007", "confirmDeviceId must repeat the deviceId")
    with request.app.state.db.engine.connect() as conn:
        device = must(one(conn, "SELECT * FROM devices WHERE device_id = :d", d=device_id), "device")
    if device["lifecycle_status"] != "ACTIVE" or device["is_virtual"]:
        raise BlockOSError("BLK-ANCHOR-012", f"device is {device['lifecycle_status']}")
    params = {"deviceId": device_id, "epoch": int(device["epoch"]), "reason": body.reason}
    return request.app.state.relayer.enqueue("unenrollDevice", params, idempotency_key(request), user.id,
                                             correlation_id(request))  # fmt: skip


@router.get(
    "/devices/{device_id}/installations",
    operation_id="apiDev09ListInstallations",
    response_model=Page[InstallationOut],
    responses=ERROR_RESPONSES,
)
def list_installations(device_id: str, user: DeviceReader, request: Request, limit: int = 50,
                       cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM installations WHERE device_id = :d ORDER BY recorded_at DESC, block_number"
                           " DESC LIMIT :l OFFSET :o", d=device_id, l=lim, o=off)  # fmt: skip
    return {"items": [installation_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


def software_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "deviceId": r["device_id"], "softwareKey": r["software_key"], "displayName": r["display_name"],
        "displayVersion": r["display_version"], "publisherName": r["publisher_name"],
        "installLocation": r["install_location"], "firstSeenAt": ts(r["first_seen_at"]),
        "lastSeenAt": ts(r["last_seen_at"]), "removedAt": ts(r["removed_at"]), "isBaseline": r["is_baseline"],
        "managedReleaseKey": r["managed_release_key"], "trustCategory": r["trust_category"],
        "currentVerdict": r["current_verdict"], "verdictCheckedAt": ts(r["verdict_checked_at"]),
    }  # fmt: skip


@router.get(
    "/devices/{device_id}/software",
    operation_id="apiDev07ListSoftware",
    response_model=Page[DeviceSoftwareOut],
    responses=ERROR_RESPONSES,
)
def list_software(device_id: str, user: DeviceReader, request: Request, trustCategory: str | None = None,
                  includeBaseline: bool = False, limit: int = 200, cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM device_software WHERE device_id = :d AND removed_at IS NULL"
                           " AND (CAST(:t AS text) IS NULL OR trust_category = :t) AND (:b OR NOT is_baseline)"
                           " ORDER BY display_name, software_key LIMIT :l OFFSET :o",
                     d=device_id, t=trustCategory, b=includeBaseline, l=lim, o=off)  # fmt: skip
    return {"items": [software_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


@router.get(
    "/devices/{device_id}/heartbeats",
    operation_id="apiDev08ListHeartbeats",
    response_model=Page[HeartbeatRecordOut],
    responses=ERROR_RESPONSES,
)
def list_heartbeats(device_id: str, user: SysAdmin, request: Request, from_: Annotated[str | None, Query(alias="from")] = None,
                    to: str | None = None, limit: int = 200, cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT received_at, payload FROM heartbeats WHERE device_id = :d"
                           " AND (CAST(:f AS timestamptz) IS NULL OR received_at >= CAST(:f AS timestamptz))"
                           " AND (CAST(:t AS timestamptz) IS NULL OR received_at <= CAST(:t AS timestamptz))"
                           " ORDER BY received_at DESC, id DESC LIMIT :l OFFSET :o",
                     d=device_id, f=from_, t=to, l=lim, o=off)  # fmt: skip
    return {"items": [{"receivedAt": ts(r["received_at"]), "sentAt": r["payload"]["sentAt"],
                       "status": r["payload"]["status"], "lastSeq": r["payload"]["lastSeq"],
                       "lastAnchoredSeq": r["payload"]["lastAnchoredSeq"],
                       "chainReachable": r["payload"]["chainReachable"], "collectors": r["payload"]["collectors"],
                       "counters": r["payload"]["counters"]} for r in items],
            "nextCursor": next_cursor(items, lim, off)}  # fmt: skip
