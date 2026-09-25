"""Collector queue + the single AuditWriter thread (docs/06 sections 2 and 6).

Collectors run in their own threads and submit normalised events here. Exactly one writer thread chains them
(seq, prevHash, chain hash) through Spool.append_event, which is one SQLite transaction per event, so ordering
is total and a failed commit never leaves a gap (the seq was never committed).

Backpressure: at 10 000 queued items, FILE_* events are dropped AFTER being counted (overflowDropped, reported in
the heartbeat -> ALR-24); security-log, service and BlockOS events are never dropped: they block until there is room.
"""

from __future__ import annotations

import logging
import queue
import threading
from dataclasses import dataclass
from typing import Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from blockos_core.events import EventSchemaError

from .spool import Spool

log = logging.getLogger("blockos.agent.audit")
QUEUE_MAX = 10_000
DROPPABLE = frozenset({"FILE_CREATED", "FILE_MODIFIED", "FILE_DELETED"})


@dataclass(frozen=True)
class PendingEvent:
    event_type: str
    source: str
    severity: str
    payload: dict[str, Any]
    occurred_at: str


class AuditWriter:
    def __init__(self, spool: Spool, max_queue: int = QUEUE_MAX) -> None:
        self.spool = spool
        self.queue: queue.Queue[PendingEvent | None] = queue.Queue(maxsize=max_queue)
        self.overflow_dropped = 0
        self.write_failures = 0
        self.rejected = 0
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def submit(self, event_type: str, source: str, severity: str, payload: dict[str, Any],
               occurred_at: str | None = None) -> bool:  # fmt: skip
        """Queue an event. Returns False only when a droppable file event was dropped on overflow."""
        item = PendingEvent(event_type, source, severity, payload, occurred_at or canonical.now())
        if event_type in DROPPABLE:
            try:
                self.queue.put_nowait(item)
                return True
            except queue.Full:
                with self._lock:
                    self.overflow_dropped += 1  # counted first, then dropped (BLK-AGENT-010)
                log.warning("file event dropped: queue full", extra={"code": "BLK-AGENT-010"})
                return False
        self.queue.put(item)  # never dropped: block until there is room
        return True

    @property
    def depth(self) -> int:
        return self.queue.qsize()

    def _write(self, item: PendingEvent) -> bool:
        """False only for a spool write failure (the item is re-queued; no seq was committed)."""
        try:
            self.spool.append_event(
                item.event_type, item.source, item.severity, item.payload, item.occurred_at
            )
        except EventSchemaError as exc:  # a collector bug: never chained (BLK-AGENT-005)
            self.rejected += 1
            log.error("event rejected by schema", extra={"code": "BLK-AGENT-005", "eventType": item.event_type,
                                                         "error": str(exc)})  # fmt: skip
        except BlockOSError as exc:
            self.write_failures += 1
            log.error("spool write failed; event re-queued", extra={"code": exc.code})
            self.queue.put(item)
            return False
        return True

    def run(self, stop: threading.Event) -> None:
        backoff = 0.0
        while not (stop.is_set() and self.queue.empty()):
            try:
                item = self.queue.get(timeout=0.2)
            except queue.Empty:
                continue
            if item is None:
                continue
            if self._write(item):
                backoff = 0.0
                continue
            backoff = min(
                max(backoff * 2, 0.5), 5.0
            )  # a failing spool (disk full, locked) is retried, not spun on
            if stop.wait(backoff):
                log.error("stopping with events not chained", extra={"code": "BLK-AGENT-006",
                                                                     "count": self.queue.qsize()})  # fmt: skip
                return

    def start(self, stop: threading.Event) -> None:
        self._thread = threading.Thread(target=self.run, args=(stop,), name="audit-writer", daemon=True)
        self._thread.start()

    def drain(self, timeout: float = 10.0) -> None:
        """Wait until every queued event is chained (used at shutdown and in tests)."""
        import time

        deadline = time.monotonic() + timeout
        while not self.queue.empty() and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.05)
