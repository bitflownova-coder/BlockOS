"""API-SYS-01..03, API-ACT-01/02, API-DASH-01/02 (skeleton, docs/08 sections 4.10-4.11)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from ..auth import CurrentUser, User, require_roles
from ..chain.relayer import Relayer, action_json
from ..db import must, one, rows
from ..schemas import (
    ERROR_RESPONSES,
    ChainActionOut,
    ChainStatusOut,
    HealthOut,
    Page,
    ReadyOut,
    SummaryOut,
    TrustGraphOut,
)

router = APIRouter(prefix="/api/v1")
Admins = Annotated[User, Depends(require_roles("SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR"))]


def indexed_block(request: Request) -> int | None:
    try:
        with request.app.state.db.engine.connect() as conn:
            return Relayer.indexed_block(conn)
    except Exception:
        return None


@router.get(
    "/health",
    tags=["system"],
    operation_id="apiSys01Health",
    response_model=HealthOut,
    responses=ERROR_RESPONSES,
)
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get(
    "/health/ready",
    tags=["system"],
    operation_id="apiSys02Ready",
    response_model=ReadyOut,
    responses=ERROR_RESPONSES,
)
def ready(request: Request) -> JSONResponse:
    db_ok = request.app.state.db.ping()
    status = request.app.state.chain.status(indexed_block(request) if db_ok else None)
    lag = (status["latestBlock"] - status["indexedBlock"]) if status["latestBlock"] is not None and status[
        "indexedBlock"] is not None else None  # fmt: skip
    indexer = request.app.state.indexer
    body = {
        "db": "up" if db_ok else "down",
        "chain": "up" if status["latestBlock"] is not None else "down",
        "indexerLagBlocks": lag,
        "deploymentsMatch": indexer.halted is None or indexer.halted.code != "BLK-CHAIN-009",
    }
    ok = db_ok and status["latestBlock"] is not None and body["deploymentsMatch"]
    return JSONResponse(status_code=200 if ok else 503, content=body)


@router.get(
    "/chain/status",
    tags=["system"],
    operation_id="apiSys03ChainStatus",
    response_model=ChainStatusOut,
    responses=ERROR_RESPONSES,
)
def chain_status(user: CurrentUser, request: Request) -> dict[str, Any]:
    status: dict[str, Any] = request.app.state.chain.status(indexed_block(request))
    halted = request.app.state.indexer.halted
    status["indexerHalted"] = halted.code if halted else None
    return status


@router.get(
    "/chain-actions/{action_id}",
    tags=["chain-actions"],
    operation_id="apiAct01GetChainAction",
    response_model=ChainActionOut,
    responses=ERROR_RESPONSES,
)
def get_action(action_id: uuid.UUID, user: CurrentUser, request: Request) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        row = one(conn, "SELECT * FROM chain_actions WHERE id = :id", id=str(action_id))
        blk = Relayer.indexed_block(conn)
    if row is None:
        raise BlockOSError("BLK-DB-004", "chain action not found")
    if (
        user.role not in ("SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR")
        and str(row["requested_by"]) != user.id
    ):
        raise BlockOSError("BLK-DB-004", "chain action not found")
    return action_json(row, blk)


@router.get(
    "/chain-actions",
    tags=["chain-actions"],
    operation_id="apiAct02ListChainActions",
    response_model=Page[ChainActionOut],
    responses=ERROR_RESPONSES,
)
def list_actions(_: Admins, request: Request, status: str | None = None) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM chain_actions WHERE (CAST(:s AS text) IS NULL OR status = :s)"
                           " ORDER BY created_at DESC LIMIT 200", s=status)  # fmt: skip
        blk = Relayer.indexed_block(conn)
    return {"items": [action_json(r, blk) for r in items], "nextCursor": None}


@router.get(
    "/dashboard/summary",
    tags=["dashboard"],
    operation_id="apiDash01Summary",
    response_model=SummaryOut,
    responses=ERROR_RESPONSES,
)
def summary(user: CurrentUser, request: Request) -> dict[str, Any]:
    """SCR-02 skeleton (M2): chain and release counts. CTI, devices and alerts are filled in M3-M6."""
    chain = request.app.state.chain.status(indexed_block(request))
    scope = user.publisher_id if user.role == "PUBLISHER" else None
    with request.app.state.db.engine.connect() as conn:
        counts = one(conn, """
            SELECT (SELECT count(*) FROM publishers WHERE CAST(:p AS text) IS NULL OR publisher_id = :p) AS publishers,
                   (SELECT count(*) FROM releases WHERE status = 'PENDING' AND (CAST(:p AS text) IS NULL
                        OR publisher_id = :p)) AS pending,
                   (SELECT count(*) FROM releases WHERE status = 'APPROVED' AND (CAST(:p AS text) IS NULL
                        OR publisher_id = :p)) AS approved,
                   (SELECT count(*) FROM releases WHERE status = 'REVOKED' AND (CAST(:p AS text) IS NULL
                        OR publisher_id = :p)) AS revoked""", p=scope)  # fmt: skip
    counts = must(counts)
    return {
        "cti": {"value": None, "band": None, "components": None},
        "counts": {"verifiedSoftware": 0, "unknownSoftware": 0, "revokedSoftware": 0, "heldInstallers": 0,
                   "openCriticalAlerts": 0, "openAlertsBySeverity": {}, "publishers": counts["publishers"],
                   "pendingReleases": counts["pending"], "approvedReleases": counts["approved"],
                   "revokedReleases": counts["revoked"]},
        "auditIntegrity": {"status": None, "verifiedBatches": 0, "tamperedBatches": 0, "pendingAnchor": 0,
                           "lastRunAt": None},
        "chain": {"status": chain["status"], "latestBlock": chain["latestBlock"], "indexedBlock": chain["indexedBlock"],
                  "lagBlocks": (chain["latestBlock"] - chain["indexedBlock"])
                  if chain["latestBlock"] is not None and chain["indexedBlock"] is not None else None},
        "devices": {"online": 0, "warning": 0, "offline": 0, "unknown": 0},
        "recentAlerts": [],
        "recentEvents": [],
    }  # fmt: skip


@router.get(
    "/trust-graph",
    tags=["dashboard"],
    operation_id="apiDash02TrustGraph",
    response_model=TrustGraphOut,
    responses=ERROR_RESPONSES,
)
def trust_graph(user: CurrentUser, request: Request, publisherId: str | None = None,
                softwareId: str | None = None, includeDevices: bool = True) -> dict[str, Any]:  # fmt: skip
    """SCR-06 data: publisher -> keys -> software -> releases (devices join in M3). Read models only."""
    scope = user.publisher_id if user.role == "PUBLISHER" else publisherId
    with request.app.state.db.engine.connect() as conn:
        pubs = rows(
            conn, "SELECT * FROM publishers WHERE CAST(:p AS text) IS NULL OR publisher_id = :p", p=scope
        )
        pids = [p["publisher_id"] for p in pubs] or [""]
        keys = rows(conn, "SELECT * FROM publisher_keys WHERE publisher_id = ANY(:p)", p=pids)
        sws = rows(conn, "SELECT * FROM software WHERE publisher_id = ANY(:p) AND (CAST(:s AS text) IS NULL"
                         " OR software_id = :s)", p=pids, s=softwareId)  # fmt: skip
        sids = [s["software_id"] for s in sws] or [""]
        rels = rows(
            conn, "SELECT * FROM releases WHERE software_id = ANY(:s) ORDER BY release_sequence", s=sids
        )
        rks = [r["release_key"] for r in rels] or [""]
        signers = rows(conn, "SELECT * FROM release_signers WHERE release_key = ANY(:k)", k=rks)
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for p in pubs:
        nodes.append({"id": f"publisher:{p['publisher_id']}", "type": "publisher", "label": p["name"],
                      "status": p["status"], "data": {"publisherId": p["publisher_id"],
                      "txHash": p["registered_tx_hash"], "block": p["registered_block"]}})  # fmt: skip
    for k in keys:
        nodes.append({"id": f"key:{k['key_address']}", "type": "key", "label": k["key_address"], "status": k["status"],
                      "data": {"reason": k["revocation_reason"], "replacement": k["replacement_address"],
                               "txHash": k["added_tx_hash"], "revokedTxHash": k["revoked_tx_hash"]}})  # fmt: skip
        edges.append(
            {
                "source": f"publisher:{k['publisher_id']}",
                "target": f"key:{k['key_address']}",
                "type": "owns-key",
            }
        )
    for s in sws:
        nodes.append({"id": f"software:{s['software_id']}", "type": "software", "label": s["name"], "status": None,
                      "data": {"softwareId": s["software_id"], "txHash": s["registered_tx_hash"]}})  # fmt: skip
        edges.append({"source": f"publisher:{s['publisher_id']}", "target": f"software:{s['software_id']}",
                      "type": "owns-software"})  # fmt: skip
    current = {r["release_key"]: r["signer"] for r in rels}
    for r in rels:
        nodes.append({"id": f"release:{r['release_key']}", "type": "release", "label": f"{r['version']} #{r['release_sequence']}",
                      "status": r["status"], "data": {"releaseKey": r["release_key"], "softwareId": r["software_id"],
                      "fileHash": r["file_hash"], "signer": r["signer"], "txHash": r["registered_tx_hash"],
                      "block": r["registered_block"]}})  # fmt: skip
        edges.append(
            {
                "source": f"software:{r['software_id']}",
                "target": f"release:{r['release_key']}",
                "type": "has-release",
            }
        )
        if r["previous_release_key"]:
            edges.append({"source": f"release:{r['previous_release_key']}", "target": f"release:{r['release_key']}",
                          "type": "previous"})  # fmt: skip
    for sg in signers:
        edges.append({"source": f"key:{sg['signer']}", "target": f"release:{sg['release_key']}", "type": "signed",
                      "current": current.get(sg["release_key"]) == sg["signer"]})  # fmt: skip
    return {"nodes": nodes, "edges": edges}
