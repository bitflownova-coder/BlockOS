"""API-SYS-01..03, API-ACT-01/02, API-DASH-01/02 (skeleton, docs/08 sections 4.10-4.11)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from blockos_core import cti
from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from ..alerts import alert_json
from ..auth import CurrentUser, User, require_roles
from ..chain.relayer import Relayer, action_json
from ..common import ts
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
from .audit import event_json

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
    status["custodyDeviceStatus"] = request.app.state.custody.status()  # docs/07 section 9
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
    # The docstring above is the frozen OpenAPI description (docs/26 section 4). M3 fills the alert,
    # held-installer and device counts within the frozen response shape; CTI and audit integrity follow in M5/M6.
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
        alert_view = (
            scope is None
        )  # publishers get the reduced view: alerts and devices are outside their scope
        by_severity = {r["severity"]: int(r["n"]) for r in rows(conn, "SELECT severity, count(*) AS n FROM alerts"
                       " WHERE status IN ('OPEN','ACKNOWLEDGED') GROUP BY severity")} if alert_view else {}  # fmt: skip
        held = int(must(one(conn, """
            SELECT count(*) AS n FROM (SELECT DISTINCT ON (device_id, staging_id) installer_state FROM verification_results
            WHERE source = 'AGENT' AND staging_id IS NOT NULL ORDER BY device_id, staging_id, evaluated_at DESC,
            received_at DESC) latest WHERE installer_state IN ('HELD','PENDING_CHAIN')"""))["n"]) if alert_view else 0  # fmt: skip
        health = {r["health_status"].lower(): int(r["n"]) for r in rows(conn, "SELECT health_status, count(*) AS n"
                  " FROM devices WHERE lifecycle_status = 'ACTIVE' AND NOT is_virtual GROUP BY health_status")} if alert_view else {}  # fmt: skip
        recent = rows(conn, "SELECT * FROM alerts ORDER BY last_seen_at DESC LIMIT 10") if alert_view else []
        items = [r["trust_category"] for r in rows(conn, "SELECT s.trust_category FROM device_software s JOIN devices d"
                 " ON d.device_id = s.device_id WHERE d.lifecycle_status = 'ACTIVE' AND NOT d.is_virtual"
                 " AND NOT s.is_baseline AND s.removed_at IS NULL")] if alert_view else []  # fmt: skip
        batches = {r["state"]: int(r["n"]) for r in rows(conn, "SELECT state, count(*) AS n FROM audit_batches"
                   " WHERE sealed_at >= now() - interval '7 days' GROUP BY state")} if alert_view else {}  # fmt: skip
        last_run = (one(conn, "SELECT id, completed_at AS t FROM forensic_runs WHERE completed_at IS NOT NULL"
                            " ORDER BY completed_at DESC LIMIT 1") if alert_view else None)  # fmt: skip
        events = (
            rows(conn, "SELECT * FROM audit_events ORDER BY received_at DESC, seq DESC LIMIT 10")
            if alert_view
            else []
        )
    verified, tampered = batches.get("VERIFIED", 0), batches.get("TAMPERED", 0)
    failed, pending = (
        batches.get("FAILED_ANCHOR", 0),
        batches.get("SEALED", 0) + batches.get("PENDING_ANCHOR", 0),
    )
    cti_json: dict[str, Any] = {"value": None, "band": None, "components": None}
    if alert_view:  # docs/09 section 4: blockos_core.cti is the single implementation
        result = cti.compute(items, verified, tampered, failed, by_severity.get("CRITICAL", 0))
        cti_json = {"value": result.value, "band": result.band,
                    "components": {k: float(v) for k, v in result.components.items()}}  # fmt: skip
    integrity = (
        "TAMPERED" if tampered else "FAILED_ANCHOR" if failed else "VERIFIED" if verified else "NOT_VERIFIED"
    )
    return {
        "cti": cti_json,
        "counts": {"verifiedSoftware": items.count("TRUSTED"), "unknownSoftware": items.count("UNKNOWN"),
                   "revokedSoftware": items.count("REVOKED"), "heldInstallers": held,
                   "openCriticalAlerts": by_severity.get("CRITICAL", 0), "openAlertsBySeverity": by_severity,
                   "publishers": counts["publishers"],
                   "pendingReleases": counts["pending"], "approvedReleases": counts["approved"],
                   "revokedReleases": counts["revoked"]},
        "auditIntegrity": {"status": integrity if alert_view else None, "verifiedBatches": verified,
                           "tamperedBatches": tampered, "pendingAnchor": pending,
                           "lastRunAt": ts(last_run["t"]) if last_run else None,
                           "lastRunId": str(last_run["id"]) if last_run else None, "failedAnchorBatches": failed},
        "chain": {"status": chain["status"], "latestBlock": chain["latestBlock"], "indexedBlock": chain["indexedBlock"],
                  "lagBlocks": (chain["latestBlock"] - chain["indexedBlock"])
                  if chain["latestBlock"] is not None and chain["indexedBlock"] is not None else None},
        "devices": {k: health.get(k, 0) for k in ("online", "warning", "offline", "unknown")},
        "recentAlerts": [alert_json(a) for a in recent],
        "recentEvents": [event_json(e) for e in events],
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
    # Frozen OpenAPI description above. Since M3, device nodes come from TRUSTED installations (installed-on edges).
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
        installs = rows(conn, "SELECT DISTINCT ON (device_id, release_key) * FROM installations WHERE release_key = ANY(:k)"
                              " AND verification_code = 'TRUSTED' ORDER BY device_id, release_key, block_number DESC",
                        k=rks) if includeDevices and user.role != "PUBLISHER" else []  # fmt: skip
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
    for device_id in sorted({i["device_id"] for i in installs}):
        nodes.append({"id": f"device:{device_id}", "type": "device", "label": device_id, "status": None,
                      "data": {"deviceId": device_id}})  # fmt: skip
    for i in installs:
        edges.append({"source": f"release:{i['release_key']}", "target": f"device:{i['device_id']}",
                      "type": "installed-on"})  # fmt: skip
        next(n for n in nodes if n["id"] == f"device:{i['device_id']}")["data"].setdefault("installs", []).append(
            {"releaseKey": i["release_key"], "txHash": i["tx_hash"], "block": i["block_number"],
             "recordedAt": ts(i["recorded_at"])})  # fmt: skip
    return {"nodes": nodes, "edges": edges}
