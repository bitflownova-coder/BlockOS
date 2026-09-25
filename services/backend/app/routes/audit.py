"""API-INGEST-01/02 (device-signed) and API-AUDIT-01...05 (docs/08 sections 4.7 and 4.8).

Ingest never trusts the agent's claims: each event's canonical form, schema, hash and chain link are re-checked,
query columns are derived from canonical_json, and batch roots are recomputed from the stored events.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any

from blockos_core import canonical, hashchain, ids
from blockos_core.errors import BlockOSError
from blockos_core.events import EventSchemaError, validate_envelope
from blockos_core.hashing import from_hex, sha256, sha256_hex, to_hex
from blockos_core.merkle import merkle_proof, merkle_root
from fastapi import APIRouter, Depends, Request
from pydantic import Field
from sqlalchemy.engine import Connection

from ..alerts import alert_json, auto_resolve, raise_alert
from ..auth import User, require_roles
from ..common import correlation_id as correlation_of
from ..common import next_cursor, page, ts
from ..db import execute, must, one, rows
from ..device_auth import SignedRequest, require_active_device, signed_request
from ..event_rules import on_ingested_events
from ..schemas import ERROR_RESPONSES, Page
from ..schemas_m5 import (
    AuditBatchDetailOut,
    AuditBatchOut,
    AuditEventDetailOut,
    AuditEventOut,
    IngestBatch,
    IngestBatchOut,
    IngestEvents,
    IngestEventsOut,
    ProofOut,
)

router = APIRouter(prefix="/api/v1", tags=["audit"])
Signed = Annotated[SignedRequest, Depends(signed_request)]
Viewers = Annotated[
    User, Depends(require_roles("SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"))
]
ProofViewers = Annotated[User, Depends(require_roles("FORENSIC_INVESTIGATOR", "SECURITY_ADMINISTRATOR"))]
MAX_EVENTS = 200
CONTINUITY_REPEAT = 3  # ALR-22 (b): BLK-INGEST-002 repeated x3


def last_ingested(conn: Connection, device_id: str, epoch: int) -> int:
    row = one(conn, "SELECT COALESCE(max(seq), 0) AS s FROM audit_events WHERE device_id = :d AND epoch = :e",
              d=device_id, e=epoch)  # fmt: skip
    return int(row["s"]) if row else 0


def _chain_hash_of(conn: Connection, device_id: str, epoch: int, seq: int) -> bytes:
    if seq == 0:
        return hashchain.genesis(device_id, epoch)
    row = one(conn, "SELECT chain_hash FROM audit_events WHERE device_id = :d AND epoch = :e AND seq = :s",
              d=device_id, e=epoch, s=seq)  # fmt: skip
    return from_hex(must(row)["chain_hash"], 32)


@router.post("/ingest/events", operation_id="apiIngest01Events", response_model=IngestEventsOut,
             responses=ERROR_RESPONSES, tags=["ingest"])  # fmt: skip
def ingest_events(body: IngestEvents, signed: Signed, request: Request) -> Any:
    if body.device_id != signed.device_id:
        raise BlockOSError("BLK-INGEST-005", "deviceId in the body differs from the signed device")
    if len(body.events) > MAX_EVENTS:
        raise BlockOSError("BLK-INGEST-010", f"at most {MAX_EVENTS} events per request")
    seqs = [e.seq for e in body.events]
    if seqs != list(range(seqs[0], seqs[0] + len(seqs))):
        raise BlockOSError("BLK-INGEST-002", "events must be ascending and contiguous")
    new_envs: list[dict[str, Any]] = []
    try:
        result = _ingest(body, signed, request, new_envs)
    except BlockOSError as exc:
        if exc.code == "BLK-INGEST-002":
            _continuity_violation(request, body.device_id, body.epoch, exc)
        raise
    violations(request).pop((body.device_id, body.epoch), None)
    return result


def violations(request: Request) -> dict[tuple[str, int], int]:
    """Consecutive BLK-INGEST-002 refusals per (device, epoch), for ALR-22 (b). Reset by a successful ingest."""
    state = request.app.state
    if not hasattr(state, "ingest_violations"):
        state.ingest_violations = {}
    return state.ingest_violations  # type: ignore[no-any-return]


def _continuity_violation(request: Request, device_id: str, epoch: int, exc: BlockOSError) -> None:
    counts = violations(request)
    counts[(device_id, epoch)] = counts.get((device_id, epoch), 0) + 1
    if counts[(device_id, epoch)] < CONTINUITY_REPEAT:
        return
    seq = int(exc.details.get("lastIngestedSeq", 0)) + 1
    with (
        request.app.state.db.engine.begin() as conn
    ):  # the refused request rolled back; the alert commits alone
        alert, created = raise_alert(
            conn, rule="ALR-22", severity="HIGH", title=f"Audit sequence gap/conflict from {device_id} at seq {seq}",
            description=f"Ingest continuity was violated {counts[(device_id, epoch)]} times in a row: {exc.message}.",
            dedupe_key=f"{device_id}|{epoch}|{seq}", device_id=device_id, error_code="BLK-INGEST-002",
            correlation_id=correlation_of(request),
        )  # fmt: skip
    request.app.state.hub.publish(
        "alerts", "alert.created" if created else "alert.updated", alert_json(alert)
    )


def _ingest(
    body: IngestEvents, signed: SignedRequest, request: Request, new_envs: list[dict[str, Any]]
) -> Any:
    hub = request.app.state.hub
    cid = correlation_of(request)  # docs/25 section 5.2: the upload's correlationId reaches rows and alerts
    accepted = duplicates = 0
    with request.app.state.db.engine.begin() as conn:
        device = require_active_device(conn, signed)
        if body.epoch > int(device["epoch"]):
            raise BlockOSError("BLK-INGEST-004", "epoch is not enrolled on chain")
        last = last_ingested(conn, body.device_id, body.epoch)
        for e in body.events:
            raw = e.canonical_json.encode("utf-8")
            try:
                env = canonical.loads(raw)
                if canonical.dumps(env) != raw:
                    raise BlockOSError("BLK-INGEST-003", f"seq {e.seq}: canonical round-trip differs")
                validate_envelope(env)
            except (EventSchemaError, ValueError) as exc:
                raise BlockOSError("BLK-INGEST-003", f"seq {e.seq}: {exc}") from exc
            if (env["deviceId"], env["epoch"], env["seq"]) != (body.device_id, body.epoch, e.seq):
                raise BlockOSError(
                    "BLK-INGEST-003", f"seq {e.seq}: envelope identity differs from the request"
                )
            if sha256_hex(raw) != e.event_hash:
                raise BlockOSError(
                    "BLK-INGEST-003", f"seq {e.seq}: eventHash does not match the canonical bytes"
                )
            if e.seq <= last:  # already stored: byte-identical is an idempotent duplicate
                stored = one(conn, "SELECT canonical_json FROM audit_events WHERE device_id = :d AND epoch = :ep"
                                   " AND seq = :s", d=body.device_id, ep=body.epoch, s=e.seq)  # fmt: skip
                if stored is not None and stored["canonical_json"] == e.canonical_json:
                    duplicates += 1
                    continue
                alert, _created = raise_alert(
                    conn, rule="ALR-22", severity="CRITICAL",
                    title=f"Audit sequence gap/conflict from {body.device_id} at seq {e.seq}",
                    description="A different payload was uploaded for an already-ingested sequence number.",
                    dedupe_key=f"{body.device_id}|{body.epoch}|{e.seq}", device_id=body.device_id,
                    error_code="BLK-INGEST-008", correlation_id=cid,
                )  # fmt: skip
                conflict = alert
                break
            if e.seq != last + 1:
                raise BlockOSError("BLK-INGEST-002", f"expected seq {last + 1}", {"lastIngestedSeq": last})
            prev = _chain_hash_of(conn, body.device_id, body.epoch, last)
            if env["prevHash"] != to_hex(prev) or to_hex(sha256(prev + raw)) != e.chain_hash:
                raise BlockOSError("BLK-INGEST-002", f"seq {e.seq}: chain continuity violated",
                                   {"lastIngestedSeq": last})  # fmt: skip
            execute(
                conn,
                "INSERT INTO audit_events (device_id, epoch, seq, event_type, occurred_at, source, severity, payload,"
                " prev_hash, canonical_json, event_hash, chain_hash, correlation_id) VALUES (:d, :ep, :s, :t, :at, :src,"
                " :sev, CAST(:p AS jsonb), :prev, :cj, :eh, :ch, :cid)",
                d=body.device_id, ep=body.epoch, s=e.seq, t=env["eventType"],
                at=canonical.parse_timestamp(env["occurredAt"]), src=env["source"], sev=env["severity"],
                p=json.dumps(env["payload"]), prev=env["prevHash"], cj=e.canonical_json, eh=e.event_hash,
                ch=e.chain_hash, cid=cid,
            )  # fmt: skip
            new_envs.append({**env, "_correlationId": cid})  # for the alert rules only; not stored
            accepted += 1
            last = e.seq
        else:
            conflict = None
        if conflict is None and body.epoch == int(device["epoch"]):
            execute(
                conn,
                "UPDATE devices SET last_ingested_seq = :s WHERE device_id = :d",
                s=last,
                d=body.device_id,
            )
        changed = on_ingested_events(conn, body.device_id, body.epoch, new_envs) if conflict is None else []
        if conflict is None and accepted:  # ALR-22 (b) auto-resolves when ingest catches up
            for row in rows(conn, "UPDATE alerts SET status = 'RESOLVED', resolved_at = now(), resolution = :r"
                                  " WHERE rule = 'ALR-22' AND status IN ('OPEN','ACKNOWLEDGED') AND device_id = :d"
                                  " AND error_code = 'BLK-INGEST-002' AND split_part(dedupe_key, '|', 2) = :e"
                                  " AND split_part(dedupe_key, '|', 3)::bigint <= :s RETURNING *",
                            r=f"auto: ingest caught up to seq {last}", d=body.device_id, e=str(body.epoch), s=last):  # fmt: skip
                changed.append((row, "alert.updated"))
    if conflict is not None:  # committed (the alert), then refused (docs/25 BLK-INGEST-008)
        hub.publish("alerts", "alert.created", alert_json(conflict))
        raise BlockOSError(
            "BLK-INGEST-008", "a different payload exists for this seq", {"lastIngestedSeq": last}
        )
    for alert, kind in changed:  # alert rules run after commit (docs/16 section 4.2)
        hub.publish("alerts", kind, alert_json(alert))
    return {"accepted": accepted, "duplicates": duplicates, "lastIngestedSeq": last}


def batch_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "batchId": r["batch_id"], "deviceId": r["device_id"], "epoch": r["epoch"], "firstSeq": r["first_seq"],
        "lastSeq": r["last_seq"], "eventCount": r["event_count"], "merkleRoot": r["merkle_root"],
        "lastChainHash": r["last_chain_hash"], "previousBatchRoot": r["previous_batch_root"], "state": r["state"],
        "sealedAt": ts(r["sealed_at"]), "anchorTxHash": r["anchor_tx_hash"], "anchorBlock": r["anchor_block"],
        "anchoredAt": ts(r["anchored_at"]), "chainConfirmed": r["chain_confirmed"],
        "lastVerifiedAt": ts(r["last_verified_at"]),
        "lastForensicRunId": str(r["last_forensic_run_id"]) if r["last_forensic_run_id"] else None,
    }  # fmt: skip


@router.post("/ingest/batches", operation_id="apiIngest02Batches", response_model=IngestBatchOut,
             responses=ERROR_RESPONSES, tags=["ingest"])  # fmt: skip
def ingest_batch(body: IngestBatch, signed: Signed, request: Request) -> Any:
    if body.device_id != signed.device_id:
        raise BlockOSError("BLK-INGEST-005", "deviceId in the body differs from the signed device")
    if body.batch_id != ids.batch_id(body.device_id, body.epoch, body.first_seq):
        raise BlockOSError("BLK-INGEST-007", "batchId is not keccak(deviceId, epoch, firstSeq)")
    changed: list[tuple[dict[str, Any], str]] = []
    with request.app.state.db.engine.begin() as conn:
        require_active_device(conn, signed)
        stored = rows(conn, "SELECT seq, event_hash, chain_hash FROM audit_events WHERE device_id = :d AND epoch = :e"
                            " AND seq BETWEEN :a AND :b ORDER BY seq", d=body.device_id, e=body.epoch,
                      a=body.first_seq, b=body.last_seq)  # fmt: skip
        if [s["seq"] for s in stored] != list(range(body.first_seq, body.last_seq + 1)):
            raise BlockOSError("BLK-INGEST-009", "the batch references events that are not ingested yet")
        root = merkle_root([s["event_hash"] for s in stored])
        mismatch = (root, stored[-1]["chain_hash"], len(stored)) != (
            body.merkle_root,
            body.last_chain_hash,
            body.event_count,
        )
        if mismatch:  # the alert must survive the refusal: it commits with this transaction, the 409 follows
            alert, created = raise_alert(conn, rule="ALR-16",
                                         severity="CRITICAL" if body.last_error_code == "BLK-ANCHOR-002" else "HIGH",
                                         title=f"Audit batch anchoring failed: {body.device_id} seq {body.first_seq}–{body.last_seq}",  # noqa: RUF001 - docs/16 title
                                         description="The reported batch does not match the ingested events.",
                                         dedupe_key=body.batch_id, device_id=body.device_id, error_code="BLK-INGEST-007")  # fmt: skip
    if mismatch:
        request.app.state.hub.publish(
            "alerts", "alert.created" if created else "alert.updated", alert_json(alert)
        )
        raise BlockOSError(
            "BLK-INGEST-007", "batch root, count or last chain hash differs from ingested events"
        )
    with request.app.state.db.engine.begin() as conn:
        prev = None if body.previous_batch_root == ids.ZERO32 else body.previous_batch_root
        # serialise with the indexer's BatchAnchored projection (same lock) so neither misses the other's commit
        execute(conn, "SELECT pg_advisory_xact_lock(hashtext(:b))", b=body.batch_id)
        confirmed = one(conn, "SELECT args FROM chain_events WHERE event_name = 'BatchAnchored' AND args->>'batchId' = :b",
                        b=body.batch_id)  # fmt: skip
        chain_ok = confirmed is not None and confirmed["args"].get("merkleRoot") == root
        execute(
            conn,
            "INSERT INTO audit_batches (batch_id, device_id, epoch, first_seq, last_seq, event_count, merkle_root,"
            " last_chain_hash, previous_batch_root, state, sealed_at, anchor_tx_hash, anchor_block, anchored_at,"
            " chain_confirmed) VALUES (:b, :d, :e, :a, :z, :n, :r, :lch, :prev, :st, :sealed, :tx, :blk,"
            " CASE WHEN :st = 'ANCHORED' THEN now() END, :cc) ON CONFLICT (batch_id) DO UPDATE SET"
            " state = CASE WHEN audit_batches.state IN ('VERIFIED','TAMPERED') THEN audit_batches.state"
            " ELSE EXCLUDED.state END, anchor_tx_hash = COALESCE(EXCLUDED.anchor_tx_hash, audit_batches.anchor_tx_hash),"
            " anchor_block = COALESCE(EXCLUDED.anchor_block, audit_batches.anchor_block),"
            " anchored_at = COALESCE(audit_batches.anchored_at, EXCLUDED.anchored_at),"
            " chain_confirmed = audit_batches.chain_confirmed OR EXCLUDED.chain_confirmed",
            b=body.batch_id, d=body.device_id, e=body.epoch, a=body.first_seq, z=body.last_seq, n=body.event_count,
            r=root, lch=body.last_chain_hash, prev=prev, st=body.state, sealed=canonical.parse_timestamp(body.sealed_at),
            tx=body.anchor_tx_hash, blk=body.anchor_block, cc=chain_ok,
        )  # fmt: skip
        execute(conn, "UPDATE audit_events SET batch_id = :b WHERE device_id = :d AND epoch = :e AND seq BETWEEN :a"
                      " AND :z AND batch_id IS NULL", b=body.batch_id, d=body.device_id, e=body.epoch,
                a=body.first_seq, z=body.last_seq)  # fmt: skip
        if body.state == "FAILED_ANCHOR":  # ALR-16 (CRITICAL when two contents claim one seq range)
            alert, created = raise_alert(
                conn, rule="ALR-16", severity="CRITICAL" if body.last_error_code == "BLK-ANCHOR-002" else "HIGH",
                title=f"Audit batch anchoring failed: {body.device_id} seq {body.first_seq}–{body.last_seq}",  # noqa: RUF001 - docs/16 title
                description=f"Anchoring failed ({body.last_error_code or 'BLK-ANCHOR-001'}).", dedupe_key=body.batch_id,
                device_id=body.device_id, error_code=body.last_error_code or "BLK-ANCHOR-001",
            )  # fmt: skip
            changed.append((alert, "alert.created" if created else "alert.updated"))
        elif body.state == "ANCHORED":
            changed += [
                (a, "alert.updated")
                for a in auto_resolve(conn, "ALR-16", "batch anchored", dedupe_key=body.batch_id)
            ]
        stored_batch = must(
            one(conn, "SELECT chain_confirmed FROM audit_batches WHERE batch_id = :b", b=body.batch_id)
        )
    for alert, kind in changed:
        request.app.state.hub.publish("alerts", kind, alert_json(alert))
    return {"batchId": body.batch_id, "chainConfirmed": bool(stored_batch["chain_confirmed"])}


# ---------------------------------------------------------------- audit (users)
def event_json(r: dict[str, Any], detail: bool = False) -> dict[str, Any]:
    out = {
        "deviceId": r["device_id"], "epoch": r["epoch"], "seq": r["seq"], "eventType": r["event_type"],
        "occurredAt": ts(r["occurred_at"]), "source": r["source"], "severity": r["severity"], "payload": r["payload"],
        "prevHash": r["prev_hash"], "eventHash": r["event_hash"], "chainHash": r["chain_hash"], "batchId": r["batch_id"],
        "receivedAt": ts(r["received_at"]),
    }  # fmt: skip
    if detail:
        out["canonicalJson"] = r["canonical_json"]
    return out


@router.get("/audit/events", operation_id="apiAudit01ListEvents", response_model=Page[AuditEventOut],
            responses=ERROR_RESPONSES)  # fmt: skip
def list_events(user: Viewers, request: Request, deviceId: str | None = None, epoch: int | None = None,
                from_: Annotated[datetime | None, Field(alias="from")] = None, to: datetime | None = None,
                eventType: str | None = None, severity: str | None = None, limit: int = 50,
                cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    start = from_
    with request.app.state.db.engine.connect() as conn:
        items = rows(
            conn,
            "SELECT * FROM audit_events WHERE (CAST(:d AS text) IS NULL OR device_id = :d)"
            " AND (CAST(:ep AS integer) IS NULL OR epoch = :ep)"
            " AND (CAST(:f AS timestamptz) IS NULL OR occurred_at >= :f)"
            " AND (CAST(:t AS timestamptz) IS NULL OR occurred_at <= :t)"
            " AND (CAST(:et AS text) IS NULL OR event_type = :et) AND (CAST(:sv AS text) IS NULL OR severity = :sv)"
            " ORDER BY device_id, epoch, seq LIMIT :l OFFSET :o",
            d=deviceId, ep=epoch, f=start, t=to, et=eventType, sv=severity, l=lim, o=off,
        )  # fmt: skip
    return {"items": [event_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


@router.get("/audit/events/{device_id}/{epoch}/{seq}", operation_id="apiAudit02GetEvent",
            response_model=AuditEventDetailOut, responses=ERROR_RESPONSES)  # fmt: skip
def get_event(device_id: str, epoch: int, seq: int, user: Viewers, request: Request) -> Any:
    with request.app.state.db.engine.connect() as conn:
        r = must(one(conn, "SELECT * FROM audit_events WHERE device_id = :d AND epoch = :e AND seq = :s",
                     d=device_id, e=epoch, s=seq), "event")  # fmt: skip
    return event_json(r, detail=True)


@router.get("/audit/batches", operation_id="apiAudit03ListBatches", response_model=Page[AuditBatchOut],
            responses=ERROR_RESPONSES)  # fmt: skip
def list_batches(user: Viewers, request: Request, deviceId: str | None = None, epoch: int | None = None,
                 state: str | None = None, limit: int = 50, cursor: str | None = None) -> Any:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM audit_batches WHERE (CAST(:d AS text) IS NULL OR device_id = :d)"
                           " AND (CAST(:e AS integer) IS NULL OR epoch = :e) AND (CAST(:s AS text) IS NULL OR state = :s)"
                           " ORDER BY device_id, epoch, first_seq LIMIT :l OFFSET :o",
                     d=deviceId, e=epoch, s=state, l=lim, o=off)  # fmt: skip
    return {"items": [batch_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


def _onchain_batch(request: Request, batch_id: str) -> dict[str, Any] | None:
    try:
        t = request.app.state.chain.reader().call("AuditAnchor", "getBatch", from_hex(batch_id, 32))
    except BlockOSError:
        return None
    if not t[0]:
        return {"exists": False}
    return {"exists": True, "epoch": int(t[3]), "merkleRoot": to_hex(bytes(t[4])), "eventCount": int(t[5]),
            "firstSeq": int(t[6]), "lastSeq": int(t[7]), "lastChainHash": to_hex(bytes(t[8])),
            "previousBatchRoot": to_hex(bytes(t[9])), "anchoredAt": int(t[10])}  # fmt: skip


@router.get("/audit/batches/{batch_id}", operation_id="apiAudit04GetBatch", response_model=AuditBatchDetailOut,
            responses=ERROR_RESPONSES)  # fmt: skip
def get_batch(batch_id: str, user: Viewers, request: Request) -> Any:
    with request.app.state.db.engine.connect() as conn:
        r = must(one(conn, "SELECT * FROM audit_batches WHERE batch_id = :b", b=batch_id.lower()), "batch")
    onchain = _onchain_batch(request, r["batch_id"])  # a fresh chain read (docs/08 API-AUDIT-04)
    match = (
        None if onchain is None else bool(onchain.get("exists")) and onchain["merkleRoot"] == r["merkle_root"]
    )
    return {"batch": batch_json(r), "onchain": onchain, "match": match}


@router.get("/audit/batches/{batch_id}/proof/{seq}", operation_id="apiAudit05MerkleProof", response_model=ProofOut,
            responses=ERROR_RESPONSES)  # fmt: skip
def merkle_proof_endpoint(batch_id: str, seq: int, user: ProofViewers, request: Request) -> Any:
    """Membership proof of one event against the ON-CHAIN root (docs/07 section 6.5, FR-101)."""
    with request.app.state.db.engine.connect() as conn:
        b = must(one(conn, "SELECT * FROM audit_batches WHERE batch_id = :b", b=batch_id.lower()), "batch")
        if not b["first_seq"] <= seq <= b["last_seq"]:
            raise BlockOSError("BLK-DB-004", "seq is outside the batch")
        stored = rows(conn, "SELECT seq, canonical_json FROM audit_events WHERE device_id = :d AND epoch = :e AND seq"
                            " BETWEEN :a AND :z ORDER BY seq", d=b["device_id"], e=b["epoch"], a=b["first_seq"],
                      z=b["last_seq"])  # fmt: skip
    hashes = [
        sha256_hex(s["canonical_json"].encode("utf-8")) for s in stored
    ]  # ADR-001: leaves from the bytes
    index = [s["seq"] for s in stored].index(seq) if seq in [s["seq"] for s in stored] else None
    if index is None:
        raise BlockOSError("BLK-DB-004", "event not stored (MISSING)")
    proof = merkle_proof(hashes, index)
    onchain = _onchain_batch(request, b["batch_id"])
    onchain_root = onchain["merkleRoot"] if onchain and onchain.get("exists") else None
    from blockos_core.merkle import verify_proof

    return {
        "leaf": hashes[index], "proof": [p.to_json() for p in proof], "computedRoot": merkle_root(hashes),
        "onchainRoot": onchain_root, "anchorTxHash": b["anchor_tx_hash"], "anchorBlock": b["anchor_block"],
        "valid": onchain_root is not None and verify_proof(hashes[index], proof, onchain_root),
    }  # fmt: skip
