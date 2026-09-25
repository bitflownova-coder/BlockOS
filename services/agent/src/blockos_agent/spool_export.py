"""Spool export (FR-105, docs/07 section 6.6): `blockos-agent status --export-spool --from-seq a --to-seq b`.

Uploads the agent's own {seq, eventHash} copy of anchored events through API-AGENT-04 (device-signed). An
investigator can then re-run a forensic verification with `includeSpool`, which pinpoints the exact tampered
event even after a consistent database rewrite (docs/07 section 6.2 step 2d).
"""

from __future__ import annotations

from typing import Any

from blockos_core.errors import BlockOSError

from .api import AgentApi
from .spool import Spool

MAX_ITEMS = 10_000  # docs/08 API-AGENT-04


def export_spool(spool: Spool, api: AgentApi, from_seq: int, to_seq: int) -> dict[str, Any]:
    """Upload the current epoch's anchored events in [from_seq, to_seq]. Returns the API-AGENT-04 response."""
    if from_seq < 1 or to_seq < from_seq or to_seq - from_seq + 1 > MAX_ITEMS:
        raise BlockOSError(
            "BLK-FORENSIC-012", f"seq range must be 1 <= from <= to and at most {MAX_ITEMS} events"
        )
    epoch = int(spool.get("epoch", "0") or 0)
    with spool._lock:
        anchored = spool.db.execute(
            "SELECT first_seq, last_seq FROM batches WHERE epoch = ? AND state = 'ANCHORED' ORDER BY first_seq",
            (epoch,),
        ).fetchall()
        events = spool.db.execute(
            "SELECT seq, event_hash FROM events WHERE epoch = ? AND seq BETWEEN ? AND ? ORDER BY seq",
            (epoch, from_seq, to_seq),
        ).fetchall()
    covered = {s for b in anchored for s in range(int(b["first_seq"]), int(b["last_seq"]) + 1)}
    items = [{"seq": int(e["seq"]), "eventHash": e["event_hash"]} for e in events if int(e["seq"]) in covered]
    if not items or [i["seq"] for i in items] != list(range(from_seq, to_seq + 1)):
        raise BlockOSError("BLK-FORENSIC-012", "the range must be fully stored and anchored in this spool",
                           {"epoch": epoch, "fromSeq": from_seq, "toSeq": to_seq})  # fmt: skip
    return dict(api.request("POST", "/agent/spool-export", {"epoch": epoch, "items": items}))
