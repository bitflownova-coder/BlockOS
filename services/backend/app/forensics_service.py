"""Forensic runs (docs/07 section 6.6, API-FOR-10): on-chain anchors at one pinned block + stored evidence ->
blockos_core.forensics.verify_window -> forensic_runs / results, audit_batches.state, ALR-17.

Batch boundaries always come from the chain (batchesOf + getBatch at block B); database batch rows are never
trusted, except to report DB-claimed batches the chain does not know (NOT_ANCHORED)."""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import replace
from datetime import datetime
from typing import Any

from blockos_core import canonical, ids
from blockos_core.errors import BlockOSError
from blockos_core.forensics import Anchor, ForensicReport, StoredEvent, unavailable, verify_window
from blockos_core.hashing import sha256_hex, to_hex

from . import custody
from .alerts import alert_json, raise_alert
from .db import Database, execute, one, rows

log = logging.getLogger("forensics")


def _anchor(t: Any) -> Anchor:
    return Anchor(to_hex(bytes(t[1])), int(t[6]), int(t[7]), int(t[5]), to_hex(bytes(t[4])), to_hex(bytes(t[8])),
                  to_hex(bytes(t[9])))  # fmt: skip


def create_run(db: Database, *, device_id: str, epoch: int, window_start: datetime, window_end: datetime,
               user_id: str, investigation_id: str | None = None, spool: dict[str, Any] | None = None) -> str:  # fmt: skip
    """`spool`: an agent spool export ({exportId, firstSeq, lastSeq, items: {seq: eventHash}}) used as the second
    evidence copy (docs/07 section 6.2 step 2d, FR-105); the run's evidence source is then DB+SPOOL."""
    run_id = str(uuid.uuid4())
    with db.engine.begin() as conn:
        execute(conn, "INSERT INTO forensic_runs (id, investigation_id, device_id, epoch, window_start, window_end,"
                      " evidence_source, started_by, started_at) VALUES (:id, :inv, :d, :e, :ws, :we, :src, :u, now())",
                id=run_id, inv=investigation_id, d=device_id, e=epoch, ws=window_start, we=window_end,
                src="DB+SPOOL" if spool else "DB", u=user_id)  # fmt: skip
    if spool:
        _SPOOLS[run_id] = spool
    return run_id


_SPOOLS: dict[str, dict[str, Any]] = {}  # run id -> spool export, handed from the request to the run thread


def execute_run(db: Database, chain: Any, publish: Any, run_id: str) -> str:
    """Run to completion. Returns overall_status. Never raises for chain outages (UNAVAILABLE instead)."""
    spool = _SPOOLS.pop(run_id, None)
    with db.engine.connect() as conn:
        run = rows(conn, "SELECT * FROM forensic_runs WHERE id = :id", id=run_id)[0]
    device, epoch = run["device_id"], int(run["epoch"])
    block: int | None = None
    try:
        reader = chain.reader()
        block = reader.block_number()
        batch_ids = reader.call("AuditAnchor", "batchesOf", ids.to_bytes32(device), epoch, block=block)
        anchors = [_anchor(reader.call("AuditAnchor", "getBatch", bytes(b), block=block)) for b in batch_ids]
        with (
            db.engine.connect() as conn
        ):  # the Batch struct has no tx: take it from the indexed BatchAnchored event
            txs = {r["b"]: r for r in rows(conn, "SELECT args->>'batchId' AS b, tx_hash, block_number FROM chain_events"
                                                 " WHERE event_name = 'BatchAnchored' AND device_id = :d", d=device)}  # fmt: skip
        anchors = [replace(a, anchor_tx_hash=txs[a.batch_id]["tx_hash"], anchor_block=int(txs[a.batch_id]["block_number"]))
                   if a.batch_id in txs else a for a in anchors]  # fmt: skip
    except BlockOSError:
        report = unavailable(device, epoch)  # BLK-FORENSIC-009: no partial verdict is presented as VERIFIED
        _complete(db, run_id, report, None, None, None)
        return report.overall_status
    with db.engine.connect() as conn:
        window = rows(conn, "SELECT min(seq) AS lo, max(seq) AS hi FROM audit_events WHERE device_id = :d AND epoch = :e"
                            " AND occurred_at BETWEEN :ws AND :we", d=device, e=epoch, ws=run["window_start"],
                      we=run["window_end"])[0]  # fmt: skip
        lo, hi = window["lo"], window["hi"]
        claimed = rows(conn, "SELECT batch_id, first_seq, last_seq, sealed_at FROM audit_batches WHERE device_id = :d"
                             " AND epoch = :e ORDER BY first_seq", d=device, e=epoch)  # fmt: skip
    if lo is None:  # no events in the window: verify the batches anchored in it by their seq range instead
        lo, hi = 1, max((a.last_seq for a in anchors), default=0)
    selected = [a for a in anchors if a.last_seq >= lo and a.first_seq <= hi]  # extended to whole batches
    preceding = next((a for a in reversed(anchors) if selected and a.last_seq < selected[0].first_seq), None)
    onchain = {a.batch_id for a in anchors}
    unanchored = [(c["batch_id"], int(c["first_seq"]), int(c["last_seq"])) for c in claimed
                  if c["batch_id"] not in onchain and int(c["last_seq"]) >= lo and int(c["first_seq"]) <= hi]  # fmt: skip
    events: list[StoredEvent] = []
    if selected:
        with db.engine.connect() as conn:
            stored = rows(conn, "SELECT * FROM audit_events WHERE device_id = :d AND epoch = :e AND seq BETWEEN :a AND :z"
                                " ORDER BY seq", d=device, e=epoch, a=selected[0].first_seq, z=selected[-1].last_seq)  # fmt: skip
        for r in stored:
            columns = {"event_type": r["event_type"], "occurred_at": _ts(r["occurred_at"]), "source": r["source"],
                       "severity": r["severity"], "payload": r["payload"], "prev_hash": r["prev_hash"]}  # fmt: skip
            events.append(
                StoredEvent(int(r["seq"]), r["canonical_json"], r["event_hash"], r["chain_hash"], columns)
            )
    spool_copy = {int(k): str(v) for k, v in spool["items"].items()} if spool else None
    report = verify_window(device, epoch, events, selected, preceding=preceding, unanchored=unanchored,
                           spool_copy=spool_copy)  # fmt: skip
    export = None
    if spool:  # docs/07 section 6.6: the export used is recorded in the run summary (and its custody record)
        export = {"exportId": spool["exportId"], "firstSeq": spool["firstSeq"], "lastSeq": spool["lastSeq"],
                  "count": len(spool["items"])}  # fmt: skip
    first = selected[0].first_seq if selected else None
    last = selected[-1].last_seq if selected else None
    _complete(db, run_id, report, block, first, last, publish, spool_export=export)
    return report.overall_status


def _ts(value: datetime) -> str:
    from blockos_core import canonical

    return canonical.format_timestamp(value)


def _complete(db: Database, run_id: str, report: ForensicReport, block: int | None, first: int | None,
              last: int | None, publish: Any = None, spool_export: dict[str, Any] | None = None) -> None:  # fmt: skip
    summary = dict(report.summary)
    if spool_export:
        summary["spoolExport"] = spool_export
    with db.engine.begin() as conn:
        for e in report.events:
            execute(conn, "INSERT INTO forensic_event_results VALUES (:r, :ep, :s, :st, :rc, :b, :xh, :ah)",
                    r=run_id, ep=report.epoch, s=e.seq, st=e.status, rc=e.reason_code, b=e.batch_id,
                    xh=_hash(e.expected_hash), ah=_hash(e.actual_hash))  # fmt: skip
        for b in report.batches:
            execute(conn, "INSERT INTO forensic_batch_results VALUES (:r, :b, :st, :oroot, :croot, :olch, :clch, :lk,"
                          " :tx, :blk)", r=run_id, b=b.batch_id, st=b.status, oroot=b.onchain_root,
                    croot=b.computed_root, olch=b.onchain_last_chain_hash, clch=b.computed_last_chain_hash,
                    lk=b.linkage_ok, tx=b.anchor_tx_hash, blk=b.anchor_block)  # fmt: skip
            if b.status in ("VERIFIED", "TAMPERED"):
                execute(conn, "UPDATE audit_batches SET state = :st, last_verified_at = now(), last_forensic_run_id = :r"
                              " WHERE batch_id = :b", st=b.status, r=run_id, b=b.batch_id)  # fmt: skip
        execute(conn, "UPDATE forensic_runs SET completed_at = now(), overall_status = :o, summary = CAST(:s AS jsonb),"
                      " chain_block_number = :blk, from_seq = :f, to_seq = :t WHERE id = :id",
                o=report.overall_status, s=json.dumps(summary), blk=block, f=first, t=last, id=run_id)  # fmt: skip
        run = one(conn, "SELECT started_by, investigation_id FROM forensic_runs WHERE id = :id", id=run_id)
        details: dict[str, Any] = {"overallStatus": report.overall_status, "deviceId": report.device_id,
                                   "epoch": report.epoch,
                                   "summarySha256": sha256_hex(canonical.dumps(summary))}  # fmt: skip
        if block is not None:
            details["blockNumber"] = block
        if run and run["investigation_id"]:
            details["investigationId"] = str(run["investigation_id"])
        if spool_export:
            details["spoolExportId"] = str(spool_export["exportId"])
        custody.record(conn, "FORENSIC_RUN", "forensic_run", run_id,
                       actor=custody.actor_by_id(conn, str(run["started_by"]) if run else None), details=details)  # fmt: skip
        alert = None
        if report.overall_status == "TAMPERED":  # ALR-17 CRITICAL
            anomalies = summary["anomalyCount"]
            alert, _created = raise_alert(
                conn, rule="ALR-17", severity="CRITICAL",
                title=f"Audit evidence tampering detected: {report.device_id} ({anomalies} events)",
                description=f"Forensic run {run_id}: first anomaly at seq {summary['firstAnomalySeq']}.",
                dedupe_key=f"{report.device_id}|{report.epoch}|{summary['firstAnomalySeq']}",
                device_id=report.device_id, error_code="BLK-FORENSIC-001",
            )  # fmt: skip
    if alert is not None and publish is not None:
        publish("alerts", "alert.created", alert_json(alert), None)
    if publish is not None:
        publish("investigations", "run.completed", {"runId": run_id, "status": report.overall_status}, None)


def _hash(value: str | None) -> str | None:
    return value.lower() if value and len(value) == 66 else None
