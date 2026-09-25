"""API-SW-01..03, API-REL-01..04, API-VER-01..03 (docs/08 sections 4.3-4.4).

Every verdict and every "dimensions" block is a FRESH chain read through blockos_core; the read models are
used for listing only (docs/02 P2, NFR-011).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from blockos_core import canonical
from blockos_core.chain_reader import ChainSnapshot
from blockos_core.enums import VERIFICATION_UNAVAILABLE
from blockos_core.errors import BlockOSError
from blockos_core.verification import (
    ObservedState,
    VerificationResult,
    evaluate,
    parse_manifest,
    user_message,
)
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field

from ..auth import CurrentUser, User, require_roles, scope_publisher
from ..chain.service import ChainService
from ..common import ApiModel, correlation_id, idempotency_key, next_cursor, page, ts
from ..db import execute, one, rows
from ..schemas import (
    ERROR_RESPONSES,
    ChainActionOut,
    Page,
    ReleaseDetailOut,
    ReleaseOut,
    SoftwareDetailOut,
    SoftwareOut,
    VerificationOut,
    VerificationRecordOut,
)
from ..schemas_m4 import ProvenanceOut
from .devices import installation_json

router = APIRouter(prefix="/api/v1")
SecAdmin = Annotated[User, Depends(require_roles("SECURITY_ADMINISTRATOR"))]
Viewers = Annotated[
    User, Depends(require_roles("SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"))
]


class LazySource:
    """SnapshotSource that obtains the reader inside snapshot(), so a missing deployment fails closed."""

    def __init__(self, chain: ChainService) -> None:
        self.chain = chain

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        try:
            return self.chain.reader().snapshot(release_key_hint, file_hash)
        except BlockOSError:
            self.chain.reset()
            raise


def release_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "releaseKey": r["release_key"],
        "softwareId": r["software_id"],
        "releaseSequence": r["release_sequence"],
        "version": r["version"],
        "fileHash": r["file_hash"],
        "previousReleaseKey": r["previous_release_key"],
        "publisherId": r["publisher_id"],
        "signer": r["signer"],
        "signature": r["signature"],
        "status": r["status"],
        "registeredAt": ts(r["registered_at"]),
        "approvedAt": ts(r["approved_at"]),
        "approvedBy": r["approved_by"],
        "revokedAt": ts(r["revoked_at"]),
        "revokeReason": r["revoke_reason"],
        "revokedBy": r["revoked_by"],
        "registeredTxHash": r["registered_tx_hash"],
        "registeredBlock": r["registered_block"],
    }


def fresh_dimensions(chain: ChainService, release: dict[str, Any]) -> dict[str, Any] | None:
    """Trust dimensions of a registered release, read from the chain now (approval queue, detail views)."""
    result = evaluate(ObservedState(file_hash=release["file_hash"]), LazySource(chain))
    if result.verdict == VERIFICATION_UNAVAILABLE:
        return None
    body = result.to_json()
    return {**body["dimensions"], "verdict": body["verdict"], "chainBlockNumber": body["chainBlockNumber"]}


# ---------------------------------------------------------------- software
@router.get(
    "/software",
    operation_id="apiSw01ListSoftware",
    response_model=Page[SoftwareOut],
    responses=ERROR_RESPONSES,
    tags=["software"],
)
def list_software(user: CurrentUser, request: Request, publisherId: str | None = None, limit: int = 50,
                  cursor: str | None = None) -> dict[str, Any]:  # fmt: skip
    lim, off = page(limit, cursor)
    scope = user.publisher_id if user.role == "PUBLISHER" else publisherId
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, """
            SELECT s.*, (SELECT count(*) FROM releases r WHERE r.software_id = s.software_id) AS release_count,
              (SELECT r.release_key FROM releases r WHERE r.software_id = s.software_id AND r.status = 'APPROVED'
                 ORDER BY r.release_sequence DESC LIMIT 1) AS latest_key,
              (SELECT r.version FROM releases r WHERE r.software_id = s.software_id AND r.status = 'APPROVED'
                 ORDER BY r.release_sequence DESC LIMIT 1) AS latest_version
            FROM software s WHERE (CAST(:p AS text) IS NULL OR s.publisher_id = :p)
            ORDER BY s.software_id LIMIT :l OFFSET :o""", p=scope, l=lim, o=off)  # fmt: skip
    return {
        "items": [
            {"softwareId": s["software_id"], "name": s["name"], "publisherId": s["publisher_id"],
             "registeredAt": ts(s["registered_at"]), "releaseCount": s["release_count"],
             "latestApproved": {"version": s["latest_version"], "releaseKey": s["latest_key"]} if s["latest_key"] else None,
             "installCount": 0}  # installations projection arrives in M3
            for s in items
        ],
        "nextCursor": next_cursor(items, lim, off),
    }  # fmt: skip


def _software(conn: Any, user: User, software_id: str) -> dict[str, Any]:
    row = one(conn, "SELECT * FROM software WHERE software_id = :s", s=software_id)
    if row is None:
        raise BlockOSError("BLK-DB-004", "software not found")
    scope_publisher(user, row["publisher_id"])
    return row


@router.get(
    "/software/{software_id}",
    operation_id="apiSw02GetSoftware",
    response_model=SoftwareDetailOut,
    responses=ERROR_RESPONSES,
    tags=["software"],
)
def get_software(software_id: str, user: CurrentUser, request: Request) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        s = _software(conn, user, software_id)
    return {"softwareId": s["software_id"], "name": s["name"], "publisherId": s["publisher_id"],
            "registeredAt": ts(s["registered_at"]), "lastSequence": s["last_sequence"],
            "lastReleaseKey": s["last_release_key"], "registeredTxHash": s["registered_tx_hash"]}  # fmt: skip


@router.get(
    "/software/{software_id}/releases",
    operation_id="apiSw03ListReleases",
    response_model=Page[ReleaseOut],
    responses=ERROR_RESPONSES,
    tags=["software"],
)
def software_releases(software_id: str, user: CurrentUser, request: Request) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        _software(conn, user, software_id)
        items = rows(
            conn, "SELECT * FROM releases WHERE software_id = :s ORDER BY release_sequence", s=software_id
        )
    return {"items": [release_json(r) for r in items], "nextCursor": None}


# ---------------------------------------------------------------- releases
@router.get(
    "/releases",
    operation_id="apiRel01ListReleases",
    response_model=Page[ReleaseOut],
    responses=ERROR_RESPONSES,
    tags=["releases"],
)
def list_releases(user: CurrentUser, request: Request, response: Response, status: str | None = None,
                  softwareId: str | None = None, withDimensions: bool = False, limit: int = 50,
                  cursor: str | None = None) -> dict[str, Any]:  # fmt: skip
    lim, off = page(limit, cursor)
    scope = user.publisher_id if user.role == "PUBLISHER" else None
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM releases WHERE (CAST(:st AS text) IS NULL OR status = :st)"
                           " AND (CAST(:sw AS text) IS NULL OR software_id = :sw)"
                           " AND (CAST(:p AS text) IS NULL OR publisher_id = :p)"
                           " ORDER BY registered_block, release_key LIMIT :l OFFSET :o",
                     st=status, sw=softwareId, p=scope, l=lim, o=off)  # fmt: skip
    out = []
    unavailable = False
    for r in items:
        item = release_json(r)
        if withDimensions:
            dims = fresh_dimensions(request.app.state.chain, r)
            unavailable = unavailable or dims is None
            item["dimensions"] = dims
        out.append(item)
    if unavailable:
        response.headers["X-BlockOS-Chain"] = "UNAVAILABLE"
    return {"items": out, "nextCursor": next_cursor(items, lim, off)}


def _release(conn: Any, user: User, release_key: str) -> dict[str, Any]:
    row = one(conn, "SELECT * FROM releases WHERE release_key = :k", k=release_key.lower())
    if row is None:
        raise BlockOSError("BLK-DB-004", "release not found")
    scope_publisher(user, row["publisher_id"])
    return row


@router.get(
    "/releases/{release_key}",
    operation_id="apiRel02GetRelease",
    response_model=ReleaseDetailOut,
    responses=ERROR_RESPONSES,
    tags=["releases"],
)
def get_release(release_key: str, user: CurrentUser, request: Request) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        r = _release(conn, user, release_key)
        signers = rows(
            conn, "SELECT * FROM release_signers WHERE release_key = :k ORDER BY idx", k=r["release_key"]
        )
        installs = rows(conn, "SELECT * FROM installations WHERE release_key = :k ORDER BY block_number",
                        k=r["release_key"]) if user.role != "PUBLISHER" else []  # fmt: skip
    dims = fresh_dimensions(request.app.state.chain, r)
    # FAIL-08: the read model is display-only; flag any divergence from the fresh chain read (docs/17).
    matches = (
        None
        if dims is None
        else (
            dims["approval"]["releaseStatus"] == r["status"]
            and (dims["currentTrust"]["signer"] or "").lower() == str(r["signer"]).lower()
        )
    )
    return {
        "release": release_json(r),
        "signerHistory": [{"idx": s["idx"], "signer": s["signer"], "txHash": s["tx_hash"],
                           "blockNumber": s["block_number"], "signedAt": ts(s["signed_at"])} for s in signers],
        "installations": [installation_json(i) for i in installs],
        "dimensions": dims,
        "chainBlock": dims["chainBlockNumber"] if dims else None,
        "readModelMatchesChain": matches,
    }  # fmt: skip


class ApproveBody(ApiModel):
    note: str | None = Field(default=None, max_length=500)


class RevokeBody(ApiModel):
    reason: Literal["VULNERABLE", "COMPROMISED", "OTHER"]
    note: str | None = Field(default=None, max_length=500)


@router.post("/releases/{release_key}/approve", status_code=202, operation_id="apiRel03ApproveRelease", response_model=ChainActionOut, responses=ERROR_RESPONSES,
             tags=["releases"])  # fmt: skip
def approve_release(
    release_key: str, user: SecAdmin, request: Request, body: ApproveBody | None = None
) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        r = _release(conn, user, release_key)
    return dict(request.app.state.relayer.enqueue("approveRelease", {"releaseKey": r["release_key"]},
                                                   idempotency_key(request), user.id, correlation_id(request)))  # fmt: skip


@router.post("/releases/{release_key}/revoke", status_code=202, operation_id="apiRel04RevokeRelease", response_model=ChainActionOut, responses=ERROR_RESPONSES,
             tags=["releases"])  # fmt: skip
def revoke_release(release_key: str, body: RevokeBody, user: SecAdmin, request: Request) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        r = _release(conn, user, release_key)
    params = {"releaseKey": r["release_key"], "reason": body.reason}
    return dict(request.app.state.relayer.enqueue("revokeRelease", params, idempotency_key(request), user.id,
                                                   correlation_id(request)))  # fmt: skip


# ---------------------------------------------------------------- verification
class VerifyRequest(ApiModel):
    file_hash: str = Field(pattern=r"^0x[0-9a-fA-F]{64}$")
    manifest: dict[str, Any] | None = None
    installed_sequence: int = Field(default=0, ge=0, le=4294967295)
    device_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,31}$")


def insert_verification(conn: Any, row: dict[str, Any]) -> bool:
    """Append-only insert keyed by resultId (the producer's idempotency key). Returns True if newly inserted."""
    return bool(execute(
        conn,
        "INSERT INTO verification_results (id, source, device_id, staging_id, file_name, file_hash, release_key,"
        " claimed_software_id, claimed_release_sequence, installed_sequence, verdict, authenticity, publisher_status,"
        " key_status, release_status, integrity, chain_block_number, installer_state, evaluated_at, correlation_id,"
        " checks) VALUES (:id, :src, :dev, :stg, :fn, :fh, :rk, :sw, :seq, :inst, :v, :au, :ps, :ks, :rs, :ig, :blk,"
        " :state, :at, :cid, CAST(:checks AS jsonb)) ON CONFLICT (id) DO NOTHING",
        **row,
    ))  # fmt: skip


def store_result(conn: Any, result: VerificationResult, source: str, device_id: str | None,
                 extra: dict[str, Any] | None = None) -> bool:  # fmt: skip
    extra = extra or {}
    return insert_verification(conn, dict(
        id=result.result_id, src=source, dev=device_id, stg=extra.get("stagingId"), fn=extra.get("fileName"),
        fh=extra.get("fileHash"), rk=result.release_key, sw=result.software_id, seq=result.release_sequence,
        inst=result.installed_sequence, v=result.verdict, au=result.authenticity, ps=result.publisher_status,
        ks=result.key_status, rs=result.release_status, ig=result.integrity, blk=result.chain_block_number,
        state=extra.get("installerState"), at=canonical.parse_timestamp(result.evaluated_at),
        cid=result.correlation_id, checks=json.dumps(result.to_json()["checks"]),
    ))  # fmt: skip


@router.post(
    "/verify",
    operation_id="apiVer01Verify",
    response_model=VerificationOut,
    responses=ERROR_RESPONSES,
    tags=["verification"],
)
def verify(body: VerifyRequest, user: CurrentUser, request: Request) -> Any:
    manifest = None
    invalid = False
    if body.manifest is not None:
        try:
            manifest = parse_manifest(body.manifest)
        except ValueError:
            invalid = True
    observed = ObservedState(
        body.file_hash.lower(), manifest, body.installed_sequence, body.device_id, invalid
    )
    cid = correlation_id(request)
    result = evaluate(observed, LazySource(request.app.state.chain), correlation_id=cid)
    with request.app.state.db.engine.begin() as conn:
        store_result(conn, result, "API", body.device_id, {"fileHash": body.file_hash.lower()})
    payload = result.to_json()
    if result.verdict == VERIFICATION_UNAVAILABLE:
        cause = next(
            (c.detail.split()[0] for c in result.checks if c.step == "0" and c.detail), "BLK-CHAIN-001"
        )
        return JSONResponse(status_code=503, content={
            "code": cause if cause.startswith("BLK-CHAIN") else "BLK-CHAIN-001", "message": result.user_message,
            "correlationId": cid, "details": {"blkCode": result.blk_code}, "verdict": VERIFICATION_UNAVAILABLE,
            "result": payload})  # fmt: skip
    return payload


def verification_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "resultId": str(r["id"]), "source": r["source"], "deviceId": r["device_id"],
        "stagingId": str(r["staging_id"]) if r["staging_id"] else None, "fileName": r["file_name"],
        "fileHash": r["file_hash"], "releaseKey": r["release_key"], "softwareId": r["claimed_software_id"],
        "releaseSequence": r["claimed_release_sequence"], "installedSequence": r["installed_sequence"],
        "verdict": r["verdict"],
        "dimensions": {"authenticity": r["authenticity"],
                       "currentTrust": {"publisherStatus": r["publisher_status"], "keyStatus": r["key_status"]},
                       "approval": {"releaseStatus": r["release_status"]}},
        "integrity": r["integrity"], "chainBlockNumber": r["chain_block_number"],
        "installerState": r["installer_state"], "evaluatedAt": ts(r["evaluated_at"]),
        "correlationId": str(r["correlation_id"]), "checks": r["checks"],
        "userMessage": user_message(r["verdict"], expected=r.get("release_file_hash"), actual=r["file_hash"],
                                    installed=r["installed_sequence"], candidate=r["claimed_release_sequence"]),
    }  # fmt: skip


@router.get(
    "/verifications",
    operation_id="apiVer02ListVerifications",
    response_model=Page[VerificationRecordOut],
    responses=ERROR_RESPONSES,
    tags=["verification"],
)
def list_verifications(_: Viewers, request: Request, deviceId: str | None = None, verdict: str | None = None,
                       from_: Annotated[datetime | None, Field(alias="from")] = None, to: datetime | None = None,
                       limit: int = 50, cursor: str | None = None) -> dict[str, Any]:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT v.*, r.file_hash AS release_file_hash FROM verification_results v LEFT JOIN releases r ON r.release_key = v.release_key WHERE (CAST(:d AS text) IS NULL OR v.device_id = :d)"
                           " AND (CAST(:v AS text) IS NULL OR verdict = :v)"
                           " AND (CAST(:f AS timestamptz) IS NULL OR evaluated_at >= :f)"
                           " AND (CAST(:t AS timestamptz) IS NULL OR evaluated_at <= :t)"
                           " ORDER BY evaluated_at DESC LIMIT :l OFFSET :o",
                     d=deviceId, v=verdict, f=from_, t=to, l=lim, o=off)  # fmt: skip
    return {"items": [verification_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


@router.get(
    "/verifications/{result_id}",
    operation_id="apiVer03GetVerification",
    response_model=VerificationRecordOut,
    responses=ERROR_RESPONSES,
    tags=["verification"],
)
def get_verification(result_id: uuid.UUID, _: Viewers, request: Request) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        r = one(
            conn,
            "SELECT v.*, r.file_hash AS release_file_hash FROM verification_results v LEFT JOIN releases r ON r.release_key = v.release_key WHERE v.id = :id",
            id=str(result_id),
        )
    if r is None:
        raise BlockOSError("BLK-DB-004", "verification result not found")
    return verification_json(r)


# ---------------------------------------------------------------- M4: provenance (API-SW-04, SCR-07)
RELEASE_EVENT_TYPES = {"ReleaseRegistered": "REGISTERED", "ReleaseApproved": "APPROVED",
                       "ReleaseRevoked": "REVOKED", "ReleaseReSigned": "RESIGNED"}  # fmt: skip


@router.get(
    "/software/{software_id}/provenance",
    operation_id="apiSw04Provenance",
    response_model=ProvenanceOut,
    responses=ERROR_RESPONSES,
    tags=["software"],
)
def provenance(software_id: str, user: CurrentUser, request: Request) -> dict[str, Any]:
    """Release history through previousReleaseKey plus its chain events (docs/09 SCR-07). Read models only."""
    with request.app.state.db.engine.connect() as conn:
        sw = one(conn, "SELECT * FROM software WHERE software_id = :s", s=software_id)
        if sw is None:
            raise BlockOSError("BLK-DB-004", "software not found")
        scope_publisher(user, sw["publisher_id"])
        rels = rows(
            conn, "SELECT * FROM releases WHERE software_id = :s ORDER BY release_sequence", s=software_id
        )
        keys = [r["release_key"] for r in rels] or [""]
        events = rows(conn, "SELECT * FROM chain_events WHERE release_key = ANY(:k) AND event_name = ANY(:e)"
                            " ORDER BY block_number, log_index", k=keys, e=list(RELEASE_EVENT_TYPES))  # fmt: skip
        signers = rows(
            conn, "SELECT release_key, signer FROM release_signers WHERE release_key = ANY(:k)", k=keys
        )
        signer_keys = sorted({s["signer"] for s in signers}) or [""]
        key_events = rows(conn, "SELECT * FROM chain_events WHERE event_name = 'KeyRevoked'"
                                " AND args->>'key' = ANY(:a) ORDER BY block_number, log_index", a=signer_keys)  # fmt: skip
    out: list[dict[str, Any]] = []
    for e in events:
        args = e["args"]
        detail = args.get("reason") if e["event_name"] == "ReleaseRevoked" else args.get("newSigner")
        out.append({"releaseKey": e["release_key"], "type": RELEASE_EVENT_TYPES[e["event_name"]], "txHash": e["tx_hash"],
                    "block": e["block_number"], "at": ts(e["block_timestamp"]), "actor": e["actor"],
                    "detail": detail})  # fmt: skip
    for k in key_events:
        for s in signers:
            if s["signer"] == k["args"]["key"]:
                replacement = k["args"].get("replacement")
                out.append({"releaseKey": s["release_key"], "type": "SIGNER_KEY_REVOKED", "txHash": k["tx_hash"],
                            "block": k["block_number"], "at": ts(k["block_timestamp"]), "actor": k["actor"],
                            "detail": f"{k['args']['key']} {k['args'].get('reason')}"
                                      + (f" replaced by {replacement}" if replacement and int(replacement, 16) else "")})  # fmt: skip
    out.sort(key=lambda ev: (ev["block"], ev["type"] != "SIGNER_KEY_REVOKED"))
    return {
        "nodes": [release_json(r) for r in rels],
        "edges": [
            {"from": r["previous_release_key"], "to": r["release_key"]}
            for r in rels
            if r["previous_release_key"]
        ],
        "events": out,
    }
