"""Backend chain health monitor (docs/16 ALR-23, docs/17 FAIL-03).

ALR-23 CHAIN_UNAVAILABLE: WARNING when the RPC has been unreachable for > 60 s, HIGH when the indexer halted
(BLK-CHAIN-008/009). Auto-resolves on recovery of reachability only (a halted indexer needs reset_dev).
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from blockos_core.errors import BlockOSError

from ..alerts import alert_json, auto_resolve, raise_alert
from ..db import Database
from .indexer import Indexer
from .service import ChainService

log = logging.getLogger("chain-monitor")
UNREACHABLE_AFTER_S = 60.0
POLL_S = 5.0


class ChainMonitor:
    def __init__(self, db: Database, chain: ChainService, indexer: Indexer,
                 publish: Callable[[str, str, Any, str | None], None]) -> None:  # fmt: skip
        self.db = db
        self.chain = chain
        self.indexer = indexer
        self.publish = publish
        self.unreachable_after_s = UNREACHABLE_AFTER_S
        self.poll_interval = POLL_S
        self.first_failure: float | None = None
        self.clock: Callable[[], float] = time.monotonic

    def _emit(self, changed: list[tuple[dict[str, Any], str]]) -> None:
        for alert, kind in changed:
            self.publish("alerts", kind, alert_json(alert), None)

    def step(self) -> None:
        hour = datetime.now(UTC).strftime("%Y-%m-%dT%H")
        halted = self.indexer.halted
        try:
            block = self.chain.reader().block_number()
            reachable = True
        except BlockOSError:
            reachable, block = False, None
            self.chain.reset()
        changed: list[tuple[dict[str, Any], str]] = []
        with self.db.engine.begin() as conn:
            if halted is not None:
                alert, created = raise_alert(
                    conn, rule="ALR-23", severity="HIGH", title="Blockchain unreachable / indexer halted",
                    description=f"The indexer halted ({halted.code}): {halted.message}. Run scripts/reset_dev.",
                    dedupe_key=f"chain|{hour}", error_code=halted.code,
                )  # fmt: skip
                changed.append((alert, "alert.created" if created else "alert.updated"))
            elif reachable:
                self.first_failure = None
                for row in auto_resolve(
                    conn, "ALR-23", f"chain reachable again at block {block}", dedupe_prefix="chain|"
                ):  # not the relayer-funds alert (FAIL-16)
                    changed.append((row, "alert.updated"))
            else:
                now = self.clock()
                self.first_failure = self.first_failure if self.first_failure is not None else now
                if now - self.first_failure > self.unreachable_after_s:
                    alert, created = raise_alert(
                        conn, rule="ALR-23", severity="WARNING", title="Blockchain unreachable / indexer halted",
                        description="The backend cannot reach the blockchain RPC. Verification fails closed.",
                        dedupe_key=f"chain|{hour}", error_code="BLK-CHAIN-001",
                    )  # fmt: skip
                    changed.append((alert, "alert.created" if created else "alert.updated"))
        self._emit(changed)

    def run_forever(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.step()
            except Exception:
                log.exception("chain monitor step failed", extra={"code": "BLK-CHAIN-011"})
            stop.wait(self.poll_interval)
