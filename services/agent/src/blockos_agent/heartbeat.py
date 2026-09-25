"""Heartbeat (docs/06 section 7.4): every 30 s, operational only (never chained), sent even when the chain is down.

status: RUNNING, DEGRADED (any collector disabled or failing, or repeated seal failures), STOPPING.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

from blockos_core import canonical

from .api import AgentApi, BackendError, BackendUnreachable
from .config import AGENT_VERSION
from .spool import Spool

log = logging.getLogger("blockos.agent.heartbeat")
INTERVAL_S = 30.0  # frozen (docs/06 section 9)


def build_payload(spool: Spool, collectors: dict[str, str], counters: dict[str, int], chain_reachable: bool,
                  stopping: bool = False, seal_failures: int = 0) -> dict[str, Any]:  # fmt: skip
    with spool._lock:
        last_batch = spool.db.execute(
            "SELECT batch_id FROM batches ORDER BY epoch DESC, first_seq DESC LIMIT 1"
        ).fetchone()
    degraded = any(v != "ENABLED" for v in collectors.values()) or seal_failures >= 3
    return {
        "deviceId": spool.get("device_id"), "epoch": int(spool.get("epoch", "0") or 0),
        "lastSeq": int(spool.get("last_seq", "0") or 0), "lastBatchId": last_batch[0] if last_batch else None,
        "lastAnchoredSeq": int(spool.get("last_anchored_seq", "0") or 0), "agentVersion": AGENT_VERSION,
        "status": "STOPPING" if stopping else ("DEGRADED" if degraded else "RUNNING"),
        "collectors": collectors, "counters": counters, "chainReachable": chain_reachable,
        "sentAt": canonical.now(),
    }  # fmt: skip


class Heartbeater:
    def __init__(self, spool: Spool, api: AgentApi, payload: Callable[[], dict[str, Any]],
                 interval_s: float = INTERVAL_S, clock: Callable[[], float] = time.monotonic) -> None:  # fmt: skip
        self.spool = spool
        self.api = api
        self.payload = payload
        self.interval_s = interval_s
        self.clock = clock
        self.next_at = 0.0
        self.sent = 0

    def tick(self, force: bool = False) -> bool:
        if not force and self.clock() < self.next_at:
            return False
        self.next_at = self.clock() + self.interval_s
        try:
            self.api.request("POST", "/agent/heartbeat", self.payload())
            self.sent += 1
            return True
        except (BackendUnreachable, BackendError) as exc:  # the agent keeps running (P6)
            log.warning(
                "heartbeat not delivered",
                extra={"code": getattr(exc, "code", "BLK-AGENT-013"), "error": str(exc)},
            )
            return False
