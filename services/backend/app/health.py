"""Device heartbeat ingest (API-AGENT-03) and the health monitor job (docs/08 section 2, docs/16, docs/17 FAIL-02/04).

Heartbeats are operational, never chained, and last-write-wins by `sentAt`: an older heartbeat is ignored.
`health_status` is written only by the monitor (docs/04 section 3.4):
    ONLINE  last heartbeat < 60 s ago
    WARNING last heartbeat < 10 min ago           -> ALR-13 (auto-resolves when the device is ONLINE again)
    OFFLINE otherwise                             -> ALR-14 (never auto-resolved: an offline period is a forensic gap)
For the first 2 minutes after backend start the monitor skips OFFLINE transitions (grace period, FAIL-02), so that
backend downtime is not reported as agents going offline; BLK-AGENT-003 is logged if a device is still silent then.

ALR-22 (a): the heartbeat `lastSeq` exceeds the ingested seq for > 10 min while ONLINE; auto-resolves on catch-up.
ALR-24 from heartbeats: `overflowDropped` increased, a collector changed from ENABLED to another status, or a collector
is FAILED/DEGRADED. The alert auto-resolves once heartbeats have been clean for 10 min (last_seen_at not bumped).
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from blockos_core import canonical
from sqlalchemy.engine import Connection

from .alerts import alert_json, auto_resolve, raise_alert
from .db import Database, execute, one, rows

log = logging.getLogger("health-monitor")
ONLINE_S, WARNING_S = 60, 600  # frozen (docs/06 section 9, docs/17 FAIL-04)
GRACE_S = 120.0
GAP_PERSIST_S = 600
DEGRADED_CLEAN_S = 600
RETENTION_DAYS = 7
POLL_S = 15.0
PERSISTENTLY_DEGRADED = {"FAILED", "DEGRADED"}
Publish = Callable[[str, str, Any, str | None], None]
Changed = list[tuple[dict[str, Any], str]]


def health_of(age_s: float) -> str:
    return "ONLINE" if age_s < ONLINE_S else "WARNING" if age_s < WARNING_S else "OFFLINE"


def degraded_reasons(
    previous: dict[str, Any] | None, body: dict[str, Any], prior_collectors: dict[str, str]
) -> list[str]:
    """Why this heartbeat is not clean (ALR-24). `previous` is the last accepted heartbeat payload of the device."""
    reasons: list[str] = []
    dropped = int(body["counters"].get("overflowDropped", 0))
    before = int(previous["counters"].get("overflowDropped", 0)) if previous else 0
    if dropped > before or (dropped > 0 and previous is None):
        reasons.append("event queue overflow")
    for name, status in sorted(body["collectors"].items()):
        was = prior_collectors.get(name)
        if status in PERSISTENTLY_DEGRADED or (was == "ENABLED" and status != "ENABLED"):
            reasons.append(f"collector {name} {status}")
    return reasons


def accept_heartbeat(conn: Connection, device: dict[str, Any], body: dict[str, Any]) -> tuple[bool, Changed]:
    """Store the heartbeat and update the device's reported columns unless it is older than the last one."""
    device_id = device["device_id"]
    last = one(conn, "SELECT payload FROM heartbeats WHERE device_id = :d ORDER BY received_at DESC, id DESC LIMIT 1",
               d=device_id)  # fmt: skip
    previous = last["payload"] if last else None
    sent_at = canonical.parse_timestamp(body["sentAt"])
    if previous is not None and sent_at < canonical.parse_timestamp(previous["sentAt"]):
        return False, []  # last-write-wins: a delayed older heartbeat never overwrites a newer one
    execute(conn, "INSERT INTO heartbeats (device_id, received_at, payload) VALUES (:d, now(), CAST(:p AS jsonb))",
            d=device_id, p=json.dumps(body))  # fmt: skip
    changed: Changed = []
    for reason in degraded_reasons(previous, body, device["collectors"] or {}):
        alert, created = raise_alert(conn, rule="ALR-24", severity="WARNING",
                                     title=f"Agent degraded: {device_id} ({reason})",
                                     description=f"Heartbeat from {device_id} (agent {body['agentVersion']}, status "
                                                 f"{body['status']}) reports: {reason}.",
                                     dedupe_key=f"{device_id}|{reason}", device_id=device_id,
                                     error_code="BLK-AGENT-005" if "FAILED" in reason else None)  # fmt: skip
        changed.append((alert, "alert.created" if created else "alert.updated"))
    execute(conn, "UPDATE devices SET last_heartbeat_at = now(), agent_version = :v, last_reported_seq = :s,"
                  " last_reported_batch_id = :b, collectors = CAST(:c AS jsonb) WHERE device_id = :d",
            v=body["agentVersion"], s=body["lastSeq"], b=body["lastBatchId"], c=json.dumps(body["collectors"]),
            d=device_id)  # fmt: skip
    return True, changed


class HealthMonitor:
    def __init__(self, db: Database, publish: Publish, clock: Callable[[], float] = time.monotonic) -> None:
        self.db = db
        self.publish = publish
        self.clock = clock
        self.started = clock()
        self.poll_interval = POLL_S

    def in_grace(self) -> bool:
        return self.clock() - self.started < GRACE_S

    def step(self) -> Changed:
        changed: Changed = []
        health_events: list[dict[str, Any]] = []
        with self.db.engine.begin() as conn:
            devices = rows(conn, "SELECT *, EXTRACT(EPOCH FROM now() - last_heartbeat_at) AS age FROM devices"
                                 " WHERE lifecycle_status = 'ACTIVE' AND NOT is_virtual AND last_heartbeat_at IS NOT NULL"
                                 " ORDER BY device_id")  # fmt: skip
            for d in devices:
                new = self._transition(conn, d, changed)
                if new != d["health_status"]:
                    health_events.append({"deviceId": d["device_id"], "healthStatus": new,
                                          "previous": d["health_status"],
                                          "lastHeartbeatAt": canonical.format_timestamp(d["last_heartbeat_at"])})  # fmt: skip
                if new == "ONLINE":
                    self._sequence_gap(conn, d, changed)
                    self._degraded_clean(conn, d, changed)
            execute(conn, "DELETE FROM heartbeats WHERE received_at < now() - make_interval(days => :n)",
                    n=RETENTION_DAYS)  # fmt: skip
        for alert, kind in changed:
            self.publish("alerts", kind, alert_json(alert), None)
        for event in health_events:
            self.publish("devices", "device.health", event, None)
        return changed

    def _transition(self, conn: Connection, d: dict[str, Any], changed: Changed) -> str:
        device_id, current = str(d["device_id"]), str(d["health_status"])
        new = health_of(float(d["age"]))
        if new == "OFFLINE" and self.in_grace():  # skip OFFLINE transitions during the start grace period
            new = "WARNING" if current in ("ONLINE", "UNKNOWN") else current
        if new == current:
            return current
        execute(conn, "UPDATE devices SET health_status = :h WHERE device_id = :d", h=new, d=device_id)
        seen = canonical.format_timestamp(d["last_heartbeat_at"])
        if new == "ONLINE":
            for row in auto_resolve(
                conn, "ALR-13", "auto: heartbeat ONLINE again", dedupe_key=f"{device_id}|late"
            ):
                changed.append((row, "alert.updated"))
        elif new == "WARNING":
            alert, created = raise_alert(conn, rule="ALR-13", severity="WARNING",
                                         title=f"Agent heartbeat late: {device_id}",
                                         description=f"No heartbeat from {device_id} since {seen}.",
                                         dedupe_key=f"{device_id}|late", device_id=device_id)  # fmt: skip
            changed.append((alert, "alert.created" if created else "alert.updated"))
        else:
            log.warning("agent offline", extra={"code": "BLK-AGENT-003", "deviceId": device_id})
            alert, created = raise_alert(conn, rule="ALR-14", severity="HIGH",
                                         title=f"Agent offline: {device_id} (last seen {seen})",
                                         description="No heartbeat for 10 minutes. Events in the offline period were"
                                                     " not captured; review the unmonitored interval.",
                                         dedupe_key=f"{device_id}|offline", device_id=device_id,
                                         error_code="BLK-AGENT-003")  # fmt: skip
            changed.append((alert, "alert.created" if created else "alert.updated"))
        return new

    def _sequence_gap(self, conn: Connection, d: dict[str, Any], changed: Changed) -> None:
        """ALR-22 (a). The start of a gap is the first stored heartbeat reporting a seq beyond the ingested one."""
        device_id, epoch = d["device_id"], d["epoch"]
        ingested = int(d["last_ingested_seq"] or 0)
        reported = d["last_reported_seq"]
        if reported is None or int(reported) <= ingested:
            for row in rows(conn, "UPDATE alerts SET status = 'RESOLVED', resolved_at = now(), resolution = :r"
                                  " WHERE rule = 'ALR-22' AND severity = 'HIGH' AND status IN ('OPEN','ACKNOWLEDGED')"
                                  " AND device_id = :d AND error_code = 'BLK-AGENT-001' RETURNING *",
                            r=f"auto: ingest caught up to seq {ingested}", d=device_id):  # fmt: skip
                changed.append((row, "alert.updated"))
            return
        since = one(conn, "SELECT min(received_at) AS t FROM heartbeats h WHERE device_id = :d"
                          " AND (payload->>'epoch')::int = :e AND received_at > COALESCE((SELECT max(received_at)"
                          " FROM heartbeats WHERE device_id = :d AND (payload->>'epoch')::int = :e"
                          " AND (payload->>'lastSeq')::bigint <= :i), '-infinity')",
                    d=device_id, e=epoch, i=ingested)  # fmt: skip
        started = since["t"] if since else None
        if started is None or datetime.now(UTC) - started < timedelta(seconds=GAP_PERSIST_S):
            return
        seq = ingested + 1
        alert, created = raise_alert(conn, rule="ALR-22", severity="HIGH",
                                     title=f"Audit sequence gap/conflict from {device_id} at seq {seq}",
                                     description=f"The agent reports lastSeq {reported} but only {ingested} events"
                                                 f" have been ingested for epoch {epoch} for more than 10 minutes.",
                                     dedupe_key=f"{device_id}|{epoch}|{seq}", device_id=device_id,
                                     error_code="BLK-AGENT-001")  # fmt: skip
        changed.append((alert, "alert.created" if created else "alert.updated"))

    def _degraded_clean(self, conn: Connection, d: dict[str, Any], changed: Changed) -> None:
        for row in rows(conn, "UPDATE alerts SET status = 'RESOLVED', resolved_at = now(), resolution = :r"
                              " WHERE rule = 'ALR-24' AND status IN ('OPEN','ACKNOWLEDGED') AND device_id = :d"
                              " AND last_seen_at < now() - make_interval(secs => :s) RETURNING *",
                        r="auto: heartbeat clean for 10 minutes", d=d["device_id"], s=DEGRADED_CLEAN_S):  # fmt: skip
            changed.append((row, "alert.updated"))

    def run_forever(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.step()
            except Exception:  # the job never dies; the next tick retries
                log.exception("health monitor step failed", extra={"code": "BLK-DB-008"})
            stop.wait(self.poll_interval)
