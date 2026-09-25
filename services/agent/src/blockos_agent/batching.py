"""Sealing and anchoring (docs/06 sections 7.1-7.2, docs/17 FAIL-05/06/07).

Seal: 100 events, 300 s, or `seal-now`; one IMMEDIATE transaction (root, batchId, previousBatchRoot = the previous
sealed batch's root). A failure rolls back completely and the retry is deterministic (same batchId, same root).

Anchor: strictly in first_seq order with one outstanding transaction, signed with the device key.
  success                               -> ANCHORED (last_anchored_* updated)
  RPC unreachable                       -> stay PENDING_ANCHOR, retry in 30 s, no attempt counted (BLK-ANCHOR-006)
  BatchExists, same root on chain       -> ANCHORED (idempotent success; tx from the BatchAnchored log)
  BatchExists, different root           -> FAILED_ANCHOR, BLK-ANCHOR-002 (ALR-16 CRITICAL)
  PreviousRootMismatch / SeqDiscont.    -> resync from getDevice(): predecessor anchored after all -> retry;
                                           otherwise FAILED_ANCHOR (continuity broken)
  any other revert                      -> attempts + 1, backoff 10 s / 30 s / 90 s, then FAILED_ANCHOR (BLK-ANCHOR-007)
Later batches wait while an earlier one is PENDING_ANCHOR (not yet due) or FAILED_ANCHOR.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from blockos_core import canonical, ids
from blockos_core.errors import BlockOSError
from blockos_core.merkle import merkle_root

from .chain import AgentChain, anchor_batch, anchored_tx, device_state, get_batch
from .faults import maybe_fail
from .spool import Spool

log = logging.getLogger("blockos.agent.batching")
BATCH_MAX_EVENTS = 100  # frozen (docs/06 section 9)
BATCH_MAX_SECONDS = 300  # frozen
BACKOFF_S = (10, 30, 90)
UNREACHABLE_RETRY_S = 30


def report_batch(spool: Spool, batch_id: str, correlation_id: str | None = None) -> None:
    """Queue a BATCH upload for the batch's current state (API-INGEST-02; idempotent per batchId + state)."""
    with spool._lock:
        row = spool.db.execute("SELECT * FROM batches WHERE batch_id = ?", (batch_id,)).fetchone()
    if row is None:
        return
    b = dict(row)
    spool.enqueue("BATCH", f"{b['batch_id']}:{b['state']}", {
        "batchId": b["batch_id"], "deviceId": spool.get("device_id"), "epoch": b["epoch"], "firstSeq": b["first_seq"],
        "lastSeq": b["last_seq"], "eventCount": b["event_count"], "merkleRoot": b["merkle_root"],
        "lastChainHash": b["last_chain_hash"], "previousBatchRoot": b["previous_batch_root"], "state": b["state"],
        "sealedAt": b["sealed_at"], "anchorTxHash": b["anchor_tx_hash"], "anchorBlock": b["anchor_block"],
        "lastErrorCode": b["last_error_code"],
        **({"_correlationId": correlation_id} if correlation_id else {}),
    })  # fmt: skip


def _later(seconds: float, now: datetime | None = None) -> str:
    return canonical.format_timestamp((now or datetime.now(UTC)) + timedelta(seconds=seconds))


class Sealer:
    def __init__(self, spool: Spool, max_events: int = BATCH_MAX_EVENTS, max_seconds: float = BATCH_MAX_SECONDS,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:  # fmt: skip
        self.spool = spool
        self.max_events = max_events
        self.max_seconds = max_seconds
        self.clock = clock
        self.consecutive_failures = 0

    def due(self) -> bool:
        first = self.spool.get("open_batch_first_seq")
        if not first:
            return False  # an open batch with zero events never seals
        count = int(self.spool.get("last_seq", "0") or 0) - int(first) + 1
        started = canonical.parse_timestamp(self.spool.get("open_batch_started_at") or canonical.now())
        return count >= self.max_events or (self.clock() - started).total_seconds() >= self.max_seconds

    def seal(self) -> dict[str, Any] | None:
        """Seal the open batch now (the `seal-now` path). Returns the batch row, or None if nothing is open."""
        try:
            with self.spool.tx() as conn:
                state = dict(conn.execute("SELECT key, value FROM agent_state").fetchall())
                first = state.get("open_batch_first_seq")
                if not first:
                    return None
                device, epoch = state["device_id"], int(state["epoch"])
                first_seq, last_seq = int(first), int(state["last_seq"])
                last_seq = min(last_seq, first_seq + self.max_events - 1)
                rows = conn.execute("SELECT seq, event_hash, chain_hash FROM events WHERE epoch = ? AND seq BETWEEN"
                                    " ? AND ? ORDER BY seq", (epoch, first_seq, last_seq)).fetchall()  # fmt: skip
                if [r["seq"] for r in rows] != list(range(first_seq, last_seq + 1)):
                    raise BlockOSError("BLK-AGENT-006", "spool events are not contiguous for the open batch")
                root = merkle_root([r["event_hash"] for r in rows])
                maybe_fail("seal_after_merkle")  # FAIL-05 test hook
                prev = conn.execute("SELECT merkle_root FROM batches WHERE epoch = ? ORDER BY first_seq DESC LIMIT 1",
                                    (epoch,)).fetchone()  # fmt: skip
                batch = {
                    "batch_id": ids.batch_id(device, epoch, first_seq), "epoch": epoch, "first_seq": first_seq,
                    "last_seq": last_seq, "event_count": len(rows), "merkle_root": root,
                    "last_chain_hash": rows[-1]["chain_hash"], "previous_batch_root": prev[0] if prev else ids.ZERO32,
                    "sealed_at": canonical.now(),
                }  # fmt: skip
                conn.execute(
                    "INSERT INTO batches(batch_id, epoch, first_seq, last_seq, event_count, merkle_root, last_chain_hash,"
                    " previous_batch_root, state, sealed_at, next_attempt_at) VALUES (:batch_id, :epoch, :first_seq,"
                    " :last_seq, :event_count, :merkle_root, :last_chain_hash, :previous_batch_root, 'SEALED',"
                    " :sealed_at, :sealed_at)",
                    batch,
                )
                conn.execute(
                    "UPDATE batches SET state = 'PENDING_ANCHOR' WHERE batch_id = ?", (batch["batch_id"],)
                )
                conn.execute("UPDATE events SET batch_id = ? WHERE epoch = ? AND seq BETWEEN ? AND ?",
                             (batch["batch_id"], epoch, first_seq, last_seq))  # fmt: skip
                remaining = int(state["last_seq"]) > last_seq
                self.spool.set_many(conn, {
                    "open_batch_first_seq": str(last_seq + 1) if remaining else "",
                    "open_batch_started_at": canonical.now() if remaining else "",
                })  # fmt: skip
            self.consecutive_failures = 0
            log.info(
                "batch sealed",
                extra={"batchId": batch["batch_id"], "firstSeq": first_seq, "lastSeq": last_seq},
            )
            return batch
        except Exception as exc:  # the transaction rolled back: no batch row, events untouched
            self.consecutive_failures += 1
            log.error("seal failed; will retry", extra={"code": "BLK-AGENT-006", "error": str(exc)})
            raise

    def tick(self) -> dict[str, Any] | None:
        if not self.due():
            return None
        try:
            return self.seal()
        except Exception:
            return None


class Anchorer:
    def __init__(self, spool: Spool, chain: AgentChain, device_key: bytes, device_id: str,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:  # fmt: skip
        self.spool = spool
        self.chain = chain
        self.key = device_key
        self.device_id = device_id
        self.clock = clock
        self.correlation_id: str | None = None  # one per anchor attempt (docs/25 section 5.2)

    def _update(self, batch_id: str, **fields: Any) -> None:
        sets = ", ".join(f"{k} = :{k}" for k in fields)
        with self.spool.tx() as conn:
            conn.execute(f"UPDATE batches SET {sets} WHERE batch_id = :bid", {**fields, "bid": batch_id})  # noqa: S608

    def _anchored(self, b: dict[str, Any], tx: str | None, block: int | None) -> None:
        self._update(b["batch_id"], state="ANCHORED", anchor_tx_hash=tx, anchor_block=block, anchored_at=canonical.now(),
                     last_error_code=None, next_attempt_at=None)  # fmt: skip
        self.spool.set(last_anchored_seq=str(b["last_seq"]), last_anchored_root=b["merkle_root"])
        report_batch(self.spool, b["batch_id"], self.correlation_id)
        log.info(
            "batch anchored",
            extra={"batchId": b["batch_id"], "txHash": tx, "correlationId": self.correlation_id},
        )

    def _failed(self, b: dict[str, Any], code: str) -> None:
        self._update(b["batch_id"], state="FAILED_ANCHOR", last_error_code=code, next_attempt_at=None)
        report_batch(self.spool, b["batch_id"], self.correlation_id)
        log.error("batch FAILED_ANCHOR", extra={"batchId": b["batch_id"], "code": code,
                                                "correlationId": self.correlation_id})  # fmt: skip

    def pending(self) -> list[dict[str, Any]]:
        """Batches of the CURRENT epoch only: after re-enrolment the old epoch's key has lost the AGENT role, so its
        unanchored batches can never be anchored and stay PENDING (forensics reports them NOT_ANCHORED)."""
        epoch = int(self.spool.get("epoch", "0") or 0)
        with self.spool._lock:
            return [dict(r) for r in self.spool.db.execute(
                "SELECT * FROM batches WHERE state IN ('PENDING_ANCHOR','FAILED_ANCHOR') AND epoch = ?"
                " ORDER BY first_seq", (epoch,))]  # fmt: skip

    def tick(self) -> list[str]:
        """Anchor due batches strictly in order. Returns the outcomes (for logs and tests)."""
        outcomes: list[str] = []
        now = canonical.format_timestamp(self.clock())
        for b in self.pending():
            if b["state"] == "FAILED_ANCHOR":
                outcomes.append(f"blocked by FAILED_ANCHOR {b['batch_id']}")
                break  # strict order: later batches wait for the operator (--retry-anchor)
            if b["next_attempt_at"] and b["next_attempt_at"] > now:
                break  # the earliest batch is not due yet; later ones must wait
            outcome = self._anchor_one(b)
            outcomes.append(outcome)
            if outcome != "ANCHORED":
                break
        return outcomes

    def _anchor_one(self, b: dict[str, Any]) -> str:
        self.correlation_id = str(uuid.uuid4())
        try:
            tx, block = anchor_batch(self.chain, self.key, self.device_id, b)
            self._anchored(b, tx, block)
            return "ANCHORED"
        except BlockOSError as exc:
            if exc.code in ("BLK-CHAIN-001", "BLK-CHAIN-002"):  # FAIL-03: no attempt counted
                self._update(b["batch_id"], next_attempt_at=_later(UNREACHABLE_RETRY_S, self.clock()),
                             last_error_code="BLK-ANCHOR-006")  # fmt: skip
                return "PENDING (chain unreachable)"
            specific = str(exc.details.get("code") or exc.code)
            if specific == "BLK-ANCHOR-002":
                return self._batch_exists(b)
            if specific in ("BLK-ANCHOR-003", "BLK-ANCHOR-004"):
                return self._resync(b, specific)
            return self._retry_or_fail(b, specific)

    def _batch_exists(self, b: dict[str, Any]) -> str:
        onchain = get_batch(self.chain, b["batch_id"])
        if onchain is not None and onchain.merkle_root == b["merkle_root"]:
            tx, block = anchored_tx(self.chain, b["batch_id"])
            self._anchored(b, tx, block)  # FAIL-07: idempotent success
            return "ANCHORED"
        self._failed(b, "BLK-ANCHOR-002")  # two different contents for one seq range: CRITICAL
        return "FAILED_ANCHOR BLK-ANCHOR-002"

    def _resync(self, b: dict[str, Any], code: str) -> str:
        state = device_state(self.chain, self.device_id)
        if state is not None and state.last_seq >= int(b["first_seq"]) - 1:
            # the chain is ahead: a predecessor was anchored but its receipt was lost -> mark it and retry
            with self.spool.tx() as conn:
                conn.execute("UPDATE batches SET state = 'ANCHORED', anchored_at = ? WHERE epoch = ? AND last_seq <= ?"
                             " AND state != 'ANCHORED'", (canonical.now(), b["epoch"], state.last_seq))  # fmt: skip
            if state.last_seq >= int(b["last_seq"]):
                return self._batch_exists(b)
            return self._retry_or_fail(b, code)
        self._failed(b, code)  # the predecessor is missing on chain: continuity broken (ALR-16)
        return f"FAILED_ANCHOR {code}"

    def _retry_or_fail(self, b: dict[str, Any], code: str) -> str:
        attempts = int(b["attempts"]) + 1
        if attempts >= len(BACKOFF_S) + 1:
            self._update(b["batch_id"], attempts=attempts)
            self._failed(b, "BLK-ANCHOR-007")
            return "FAILED_ANCHOR BLK-ANCHOR-007"
        self._update(b["batch_id"], attempts=attempts, last_error_code=code,
                     next_attempt_at=_later(BACKOFF_S[attempts - 1], self.clock()))  # fmt: skip
        return f"RETRY {attempts} {code}"


def retry_failed(spool: Spool, batch_id: str) -> bool:
    """Operator: `blockos-agent status --retry-anchor <batchId>` (docs/17 FAIL-06)."""
    with spool.tx() as conn:
        cur = conn.execute("UPDATE batches SET state = 'PENDING_ANCHOR', attempts = 0, next_attempt_at = ?,"
                           " last_error_code = NULL WHERE batch_id = ? AND state = 'FAILED_ANCHOR'",
                           (canonical.now(), batch_id))  # fmt: skip
        return cur.rowcount == 1
