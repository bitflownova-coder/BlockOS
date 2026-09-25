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
        StoredEvent(int(r["seq"]), r["canonical_json"], r["event_hash"], r["chain_hash"]) for r in event_rows
    ]
    return verify_window(device_id, epoch, events, anchors)
