"""Forensic verification (docs/07 section 6): the ONLY implementation of evidence verification.

verify_window() is a pure function of the stored evidence, the on-chain anchors (read at one pinned block by the
caller) and an optional spool copy. Batch boundaries come from the anchors, never from database claims.

Steps (docs/07 section 6.2):
  1 MISSING       every seq in an anchored range without a row                         BLK-FORENSIC-004
  2 TAMPERED      canonical round-trip, column copy, SHA-256 or spool copy mismatch     BLK-FORENSIC-002
  3 CHAIN_INVALID hash-chain walk from genesis / the previous anchored lastChainHash     BLK-FORENSIC-003
  4 batch         root and lastChainHash vs the anchor, previousBatchRoot linkage       BLK-FORENSIC-001 / 005
  5 rewrite rule  TAMPERED batch whose events all verify -> CHAIN_INVALID              BLK-FORENSIC-010
  6 overall       VERIFIED / TAMPERED / INCOMPLETE (NOT_ANCHORED, BLK-FORENSIC-006) / UNAVAILABLE
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from . import canonical, hashchain
from .hashing import from_hex, sha256, sha256_hex, to_hex
from .ids import ZERO32
from .merkle import merkle_root

VERIFIED, TAMPERED, CHAIN_INVALID, MISSING = "VERIFIED", "TAMPERED", "CHAIN_INVALID", "MISSING"
NOT_ANCHORED = "NOT_ANCHORED"


@dataclass(frozen=True)
class StoredEvent:
    """One evidence row. `columns` are the query columns derived at ingest (event_type, occurred_at, source,
    severity, payload, prev_hash); they are checked against canonical_json (docs/04 section 3.6)."""

    seq: int
    canonical_json: str
    event_hash: str
    chain_hash: str
    columns: dict[str, Any] | None = None


@dataclass(frozen=True)
class Anchor:
    """An on-chain getBatch record."""

    batch_id: str
    first_seq: int
    last_seq: int
    event_count: int
    merkle_root: str
    last_chain_hash: str
    previous_batch_root: str
    anchor_tx_hash: str | None = None
    anchor_block: int | None = None


@dataclass
class EventResult:
    seq: int
    status: str
    reason_code: str | None = None
    batch_id: str | None = None
    expected_hash: str | None = None
    actual_hash: str | None = None


@dataclass
class BatchResult:
    batch_id: str
    status: str
    onchain_root: str | None
    computed_root: str | None
    onchain_last_chain_hash: str | None
    computed_last_chain_hash: str | None
    linkage_ok: bool
    anchor_tx_hash: str | None = None
    anchor_block: int | None = None
    reason_code: str | None = None


@dataclass
class ForensicReport:
    device_id: str
    epoch: int
    overall_status: str
    events: list[EventResult] = field(default_factory=list)
    batches: list[BatchResult] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for e in self.events:
            counts[e.status] = counts.get(e.status, 0) + 1
        anomalies = [e.seq for e in self.events if e.status != VERIFIED]
        return {
            "events": counts,
            "batches": {
                s: sum(1 for b in self.batches if b.status == s) for s in (VERIFIED, TAMPERED, NOT_ANCHORED)
            },
            "firstAnomalySeq": min(anomalies) if anomalies else None,
            "anomalyCount": len(anomalies),
        }

    def to_json(self) -> dict[str, Any]:
        return {"deviceId": self.device_id, "epoch": self.epoch, "overallStatus": self.overall_status,
                "summary": self.summary, "events": [asdict(e) for e in self.events],
                "batches": [asdict(b) for b in self.batches]}  # fmt: skip


def _envelope_from_columns(device_id: str, epoch: int, seq: int, c: dict[str, Any]) -> dict[str, Any]:
    return {
        "schemaVersion": hashchain.SCHEMA_VERSION, "deviceId": device_id, "epoch": epoch, "seq": seq,
        "eventType": c["event_type"], "occurredAt": c["occurred_at"], "source": c["source"],
        "severity": c["severity"], "payload": c["payload"], "prevHash": c["prev_hash"],
    }  # fmt: skip


def _content_ok(
    device_id: str, epoch: int, e: StoredEvent, spool: dict[int, str] | None
) -> tuple[bool, str | None]:
    """Step 2: returns (ok, expected hash) for the event's own content."""
    raw = e.canonical_json.encode("utf-8")
    try:
        env = canonical.loads(raw)
        if canonical.dumps(env) != raw:  # 2a canonical round-trip
            return False, e.event_hash
        if (env.get("deviceId"), env.get("epoch"), env.get("seq")) != (device_id, epoch, e.seq):
            return False, e.event_hash
    except (ValueError, TypeError):
        return False, e.event_hash
    if e.columns is not None:  # 2b column copy
        try:
            if canonical.dumps(_envelope_from_columns(device_id, epoch, e.seq, e.columns)) != raw:
                return False, e.event_hash
        except (ValueError, TypeError, KeyError):
            return False, e.event_hash
    if sha256_hex(raw) != e.event_hash.lower():  # 2c own hash
        return False, e.event_hash
    if (
        spool is not None and e.seq in spool and spool[e.seq].lower() != e.event_hash.lower()
    ):  # 2d second copy
        return False, spool[e.seq]
    return True, None


def verify_window(
    device_id: str,
    epoch: int,
    events: list[StoredEvent],
    anchors: list[Anchor],
    *,
    preceding: Anchor | None = None,
    spool_copy: dict[int, str] | None = None,
    unanchored: list[tuple[str, int, int]] | None = None,
) -> ForensicReport:
    """Verify every event covered by `anchors` (consecutive on-chain batches of one epoch, ascending).

    `preceding`: the on-chain batch right before anchors[0] (None when anchors[0] starts the epoch).
    `unanchored`: (batchId, firstSeq, lastSeq) claimed by the database but absent on chain -> NOT_ANCHORED.
    """
    anchors = sorted(anchors, key=lambda a: a.first_seq)
    by_seq = {e.seq: e for e in events}
    report = ForensicReport(device_id, epoch, VERIFIED)
    prev_root = preceding.merkle_root if preceding else ZERO32
    if anchors and anchors[0].first_seq == 1:
        h_expected = hashchain.genesis(device_id, epoch)
    else:
        h_expected = (
            from_hex(preceding.last_chain_hash, 32) if preceding else hashchain.genesis(device_id, epoch)
        )
    for anchor in anchors:
        broken = False
        batch_events: list[EventResult] = []
        for seq in range(anchor.first_seq, anchor.last_seq + 1):
            e = by_seq.get(seq)
            if e is None:  # step 1
                batch_events.append(EventResult(seq, MISSING, "BLK-FORENSIC-004", anchor.batch_id))
                broken = True
                continue
            ok, expected = _content_ok(device_id, epoch, e, spool_copy)
            if not ok:  # step 2
                batch_events.append(EventResult(seq, TAMPERED, "BLK-FORENSIC-002", anchor.batch_id, expected,
                                                sha256_hex(e.canonical_json.encode("utf-8"))))  # fmt: skip
                broken = True
                continue
            canon = e.canonical_json.encode("utf-8")
            prev_hash = canonical.loads(canon).get("prevHash")
            link_ok = (
                prev_hash == to_hex(h_expected) and to_hex(sha256(h_expected + canon)) == e.chain_hash.lower()
            )
            if link_ok and not broken:  # step 3
                batch_events.append(EventResult(seq, VERIFIED, None, anchor.batch_id))
                h_expected = from_hex(e.chain_hash, 32)
            else:
                batch_events.append(EventResult(seq, CHAIN_INVALID, "BLK-FORENSIC-003", anchor.batch_id,
                                                to_hex(h_expected) if not broken else None, prev_hash))  # fmt: skip
                broken = True
                try:  # keep walking so later independent breaks are still found
                    h_expected = from_hex(e.chain_hash, 32)
                except ValueError:
                    pass
        # step 4
        stored = [by_seq.get(s) for s in range(anchor.first_seq, anchor.last_seq + 1)]
        complete = all(s is not None for s in stored)
        # ADR-001: leaves are recomputed from the evidence bytes; no hash stored in the database is trusted here
        leaves = [sha256_hex(s.canonical_json.encode("utf-8")) for s in stored if s is not None]
        computed_root = merkle_root(leaves) if complete else None
        last = stored[-1] if stored else None
        computed_last = last.chain_hash.lower() if last is not None else None
        linkage_ok = anchor.previous_batch_root.lower() == prev_root.lower()
        root_ok = (
            computed_root == anchor.merkle_root.lower() and computed_last == anchor.last_chain_hash.lower()
        )
        status = VERIFIED if root_ok and linkage_ok else TAMPERED
        reason = None if status == VERIFIED else ("BLK-FORENSIC-005" if root_ok else "BLK-FORENSIC-001")
        report.batches.append(BatchResult(anchor.batch_id, status, anchor.merkle_root, computed_root,
                                          anchor.last_chain_hash, computed_last, linkage_ok, anchor.anchor_tx_hash,
                                          anchor.anchor_block, reason))  # fmt: skip
        # step 5: consistent rewrite -> batch-level localisation only (unless a spool copy pinpointed events)
        if status == TAMPERED and spool_copy is None and all(r.status == VERIFIED for r in batch_events):
            for r in batch_events:
                r.status, r.reason_code = CHAIN_INVALID, "BLK-FORENSIC-010"
        report.events.extend(batch_events)
        # next batch: the anchored lastChainHash and root are the trusted checkpoint
        h_expected = from_hex(anchor.last_chain_hash, 32)
        prev_root = anchor.merkle_root
    for batch_id, _first, _last in unanchored or []:
        report.batches.append(BatchResult(batch_id, NOT_ANCHORED, None, None, None, None, True,
                                          reason_code="BLK-FORENSIC-006"))  # fmt: skip
    # step 6
    if any(e.status != VERIFIED for e in report.events) or any(b.status == TAMPERED for b in report.batches):
        report.overall_status = TAMPERED
    elif any(b.status == NOT_ANCHORED for b in report.batches):
        report.overall_status = "INCOMPLETE"
    return report


def unavailable(device_id: str, epoch: int) -> ForensicReport:
    """Chain unreachable (BLK-FORENSIC-009): no partial verdict is presented as VERIFIED."""
    return ForensicReport(device_id, epoch, "UNAVAILABLE")
