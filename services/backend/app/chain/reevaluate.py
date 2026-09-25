"""Re-evaluation of installed releases (docs/05 section 6, FR-044, TEST-INT-020).

Triggers: the indexer stored one of KeyRevoked, PublisherSuspended, PublisherReinstated, PublisherRevoked,
ReleaseRevoked, ReleaseReSigned or ReleaseApproved, or the 60 s timer fired.
Scope: every device_software row with a managed_release_key. Method: evaluate_trust_only() against the chain
(never the read models). On a CHANGE of verdict: update trust_category/current_verdict, write one
verification_results row (source REEVALUATION), and raise ALR-10 when a release leaves TRUSTED; auto-resolve
it ("trust restored at block N") when it returns.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

from blockos_core import canonical
from blockos_core.enums import VERIFICATION_UNAVAILABLE
from blockos_core.errors import VERIFY_CODE_TO_BLK
from blockos_core.verification import VerificationResult, evaluate_trust_only

from ..alerts import alert_json, auto_resolve, raise_alert
from ..db import Database, execute, one, rows
from .service import ChainService

log = logging.getLogger("reevaluation")
TRIGGER_EVENTS = ("KeyRevoked", "PublisherSuspended", "PublisherReinstated", "PublisherRevoked", "ReleaseRevoked",
                  "ReleaseReSigned", "ReleaseApproved")  # fmt: skip
TIMER_S = 60.0
POLL_S = 2.0


def trust_category(verdict: str) -> str:
    if verdict == "TRUSTED":
        return "TRUSTED"
    if verdict in ("KEY_REVOKED", "RELEASE_REVOKED", "PUBLISHER_REVOKED"):
        return "REVOKED"
    if verdict in ("NOT_APPROVED", "PUBLISHER_SUSPENDED"):
        return "HELD"
    return "UNKNOWN"


class Reevaluator:
    def __init__(self, db: Database, chain: ChainService,
                 publish: Callable[[str, str, Any, str | None], None]) -> None:  # fmt: skip
        self.db = db
        self.chain = chain
        self.publish = publish
        self.poll_interval = POLL_S
        self.timer_s = TIMER_S
        self.last_trigger_block = -1
        self.last_run = 0.0
        self.clock: Callable[[], float] = time.monotonic

    def _source(self) -> Any:
        from ..routes.software import LazySource  # the same chain source POST /verify uses

        return LazySource(self.chain)

    def due(self) -> bool:
        with self.db.engine.connect() as conn:
            row = one(conn, "SELECT COALESCE(max(block_number), -1) AS b FROM chain_events"
                            " WHERE event_name = ANY(:e)", e=list(TRIGGER_EVENTS))  # fmt: skip
        block = int(row["b"]) if row else -1
        if block > self.last_trigger_block:
            self.last_trigger_block = block
            return True
        return self.clock() - self.last_run >= self.timer_s

    def run_once(self) -> int:
        """One pass. Returns the number of verdict changes."""
        self.last_run = self.clock()
        with self.db.engine.connect() as conn:
            managed = rows(conn, "SELECT d.*, s.name AS software_name, r.software_id, r.version, r.file_hash"
                                 " FROM device_software d JOIN releases r ON r.release_key = d.managed_release_key"
                                 " JOIN software s ON s.software_id = r.software_id"
                                 " WHERE d.managed_release_key IS NOT NULL AND d.removed_at IS NULL")  # fmt: skip
        results: dict[str, VerificationResult] = {}
        for rk in sorted({m["managed_release_key"] for m in managed}):
            result = evaluate_trust_only(rk, self._source())
            if result.verdict == VERIFICATION_UNAVAILABLE:
                log.warning("re-evaluation skipped: chain unavailable", extra={"code": "BLK-CHAIN-001"})
                return 0  # fail closed: no verdict changes from an unreachable chain
            results[rk] = result
        changes = 0
        changed_alerts: list[tuple[dict[str, Any], str]] = []
        with self.db.engine.begin() as conn:
            for m in managed:
                result = results[m["managed_release_key"]]
                previous, verdict = m["current_verdict"], result.verdict
                if previous == verdict:
                    execute(conn, "UPDATE device_software SET verdict_checked_at = now() WHERE device_id = :d"
                                  " AND software_key = :k", d=m["device_id"], k=m["software_key"])  # fmt: skip
                    continue
                changes += 1
                execute(conn, "UPDATE device_software SET current_verdict = :v, trust_category = :c,"
                              " verdict_checked_at = now() WHERE device_id = :d AND software_key = :k",
                        v=verdict, c=trust_category(verdict), d=m["device_id"], k=m["software_key"])  # fmt: skip
                self._record(conn, m, result)
                if previous == "TRUSTED" and verdict != "TRUSTED":
                    alert, created = raise_alert(
                        conn, rule="ALR-10", severity="HIGH",
                        title=f"Installed {m['software_name']} {m['version']} is no longer trusted ({verdict})",
                        description=result.user_message, dedupe_key=f"{m['device_id']}|{m['managed_release_key']}",
                        device_id=m["device_id"], release_key=m["managed_release_key"], verification_id=result.result_id,
                        error_code=VERIFY_CODE_TO_BLK.get(verdict), correlation_id=result.correlation_id,
                    )  # fmt: skip
                    changed_alerts.append((alert, "alert.created" if created else "alert.updated"))
            changed_alerts += [(a, "alert.updated") for a in self._resolve_restored(conn, results)]
        for alert, kind in changed_alerts:
            self.publish("alerts", kind, alert_json(alert), None)
        return changes

    @staticmethod
    def _record(conn: Any, m: dict[str, Any], result: VerificationResult) -> None:
        """One verification_results row per CHANGE (docs/05 section 6), not per run."""
        execute(
            conn,
            "INSERT INTO verification_results (id, source, device_id, file_hash, release_key, claimed_software_id,"
            " claimed_release_sequence, installed_sequence, verdict, authenticity, publisher_status, key_status,"
            " release_status, integrity, chain_block_number, evaluated_at, correlation_id, checks) VALUES (:id,"
            " 'REEVALUATION', :d, :fh, :rk, :sw, :seq, 0, :v, :au, :ps, :ks, :rs, :ig, :blk, :at, :cid,"
            " CAST(:checks AS jsonb))",
            id=str(uuid.uuid4()), d=m["device_id"], fh=m["file_hash"], rk=m["managed_release_key"],
            sw=result.software_id, seq=result.release_sequence, v=result.verdict, au=result.authenticity,
            ps=result.publisher_status, ks=result.key_status, rs=result.release_status, ig=result.integrity,
            blk=result.chain_block_number, at=canonical.parse_timestamp(result.evaluated_at),
            cid=result.correlation_id, checks=json.dumps(result.to_json()["checks"]),
        )  # fmt: skip

    @staticmethod
    def _resolve_restored(conn: Any, results: dict[str, VerificationResult]) -> list[dict[str, Any]]:
        """Auto-resolve ALR-10 when trust is restored, or when the release is no longer the installed one."""
        resolved: list[dict[str, Any]] = []
        open_alerts = rows(conn, "SELECT id, dedupe_key, device_id, related_release_key FROM alerts"
                                 " WHERE rule = 'ALR-10' AND status IN ('OPEN','ACKNOWLEDGED')")  # fmt: skip
        for a in open_alerts:
            current = one(conn, "SELECT current_verdict FROM device_software WHERE device_id = :d"
                                " AND managed_release_key = :rk AND removed_at IS NULL",
                          d=a["device_id"], rk=a["related_release_key"])  # fmt: skip
            result = results.get(a["related_release_key"] or "")
            if current is None:
                reason = "the release is no longer the installed one"
            elif current["current_verdict"] == "TRUSTED":
                block = result.chain_block_number if result else "?"
                reason = f"trust restored at block {block}"
            else:
                continue
            resolved += auto_resolve(conn, "ALR-10", reason, dedupe_key=a["dedupe_key"])
        return resolved

    def run_forever(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                if self.due():
                    self.run_once()
            except Exception:
                log.exception("re-evaluation pass failed", extra={"code": "BLK-CHAIN-011"})
            stop.wait(self.poll_interval)
