"""DB-only audit-log verifier (docs/12 E3 baseline): the same verification logic as blockos_core.forensics, but the
references (batch roots, last chain hashes, links) come from PostgreSQL's own audit_batches rows instead of the
on-chain anchors. An attacker who controls the database controls those references too — which is the point of E3."""

from __future__ import annotations

from typing import Any

from blockos_core import ids
from blockos_core.forensics import Anchor, ForensicReport, StoredEvent, verify_window


def verify_db_only(device_id: str, epoch: int, event_rows: list[dict[str, Any]],
                   batch_rows: list[dict[str, Any]]) -> ForensicReport:  # fmt: skip
    anchors = [
        Anchor(b["batch_id"], int(b["first_seq"]), int(b["last_seq"]), int(b["event_count"]), b["merkle_root"],
               b["last_chain_hash"], b["previous_batch_root"] or ids.ZERO32)
        for b in sorted(batch_rows, key=lambda b: int(b["first_seq"]))
    ]  # fmt: skip
    events = [
        StoredEvent(int(r["seq"]), r["canonical_json"], r["event_hash"], r["chain_hash"], columns_of(r))
        for r in event_rows
    ]
    return verify_window(device_id, epoch, events, anchors)


def columns_of(r: dict[str, Any]) -> dict[str, Any] | None:
    """The query columns checked against canonical_json (docs/04 section 3.6), exactly as the product's forensic run
    builds them (app.forensics_service), when the row carries them."""
    if "event_type" not in r:
        return None
    from app.forensics_service import _ts

    return {"event_type": r["event_type"], "occurred_at": _ts(r["occurred_at"]), "source": r["source"],
            "severity": r["severity"], "payload": r["payload"], "prev_hash": r["prev_hash"]}  # fmt: skip
