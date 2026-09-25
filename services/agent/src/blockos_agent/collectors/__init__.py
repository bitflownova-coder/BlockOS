"""Collectors (docs/06 section 4). Each runs in its own thread and submits normalised events to the AuditWriter.

Status values reported in the heartbeat collector matrix (FR-076): ENABLED, DEGRADED (running with reduced coverage,
e.g. an unreadable watch path), DISABLED_NO_PRIVILEGE (the OS denied access: BLK-AGENT-004), FAILED (a runtime
error: BLK-AGENT-005), DISABLED (switched off in agent.toml, e.g. the second agent on a single-host demo).
"""

from __future__ import annotations

import logging
import threading
from typing import Protocol

log = logging.getLogger("blockos.agent.collectors")

ENABLED, DEGRADED, DISABLED_NO_PRIVILEGE, FAILED, DISABLED = (
    "ENABLED", "DEGRADED", "DISABLED_NO_PRIVILEGE", "FAILED", "DISABLED",
)  # fmt: skip


class Collector(Protocol):
    name: str
    status: str

    def start(self, stop: threading.Event) -> None: ...


class ThreadedCollector:
    """Runs `run(stop)` in a daemon thread; an unexpected crash marks the collector FAILED (never kills the agent)."""

    name = "collector"

    def __init__(self) -> None:
        self.status = ENABLED
        self._thread: threading.Thread | None = None

    def run(self, stop: threading.Event) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _guarded(self, stop: threading.Event) -> None:
        try:
            self.run(stop)
        except Exception:
            self.status = FAILED
            log.exception("collector failed", extra={"code": "BLK-AGENT-005", "collector": self.name})

    def start(self, stop: threading.Event) -> None:
        if self.status in (DISABLED, DISABLED_NO_PRIVILEGE):
            return
        self._thread = threading.Thread(
            target=self._guarded, args=(stop,), name=f"collector-{self.name}", daemon=True
        )
        self._thread.start()
