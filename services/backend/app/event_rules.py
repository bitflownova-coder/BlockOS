"""Event-driven alert rules and inventory (docs/16 section 4.3, docs/06 section 11).

Run after ingest for NEWLY stored events only, so re-processing never counts twice (docs/16 section 4.2):
  ALR-11 UNVERIFIED_EXECUTION   ALR-12 SOFTWARE_INSTALLED (not baseline, not managed)   ALR-15 SEQUENCE_RESET
  ALR-18 AUDIT_POLICY_CHANGED   ALR-19 SERVICE_INSTALLED   ALR-20 ADMIN_LOGON   ALR-21 USB_INSERTED
  ALR-24 AGENT_STARTED with previousShutdownClean = false (unclean stop)
SOFTWARE_INSTALLED / SOFTWARE_REMOVED maintain device_software. An item is **managed** when its DisplayName equals
a registered software name and a TRUSTED BlockOS installation of that software on the device was recorded within
10 minutes before it was first seen; the synthetic managed row projected from the chain (M4) is then merged into
the registry row, which keeps the managed release and its current verdict.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from blockos_core import canonical
from sqlalchemy.engine import Connection

from .alerts import raise_alert
from .db import execute, one

MANAGED_WINDOW = timedelta(minutes=10)
Changed = list[tuple[dict[str, Any], str]]


def _raise(conn: Connection, changed: Changed, env: dict[str, Any], rule: str, severity: str, title: str,
           dedupe: str, description: str | None = None) -> None:  # fmt: skip
    alert, created = raise_alert(
        conn, rule=rule, severity=severity, title=title, description=description or title, dedupe_key=dedupe,
        device_id=env["deviceId"], related_event={"deviceId": env["deviceId"], "epoch": env["epoch"], "seq": env["seq"]},
        correlation_id=env.get("_correlationId"),
    )  # fmt: skip
    changed.append((alert, "alert.created" if created else "alert.updated"))


def _software_installed(conn: Connection, changed: Changed, env: dict[str, Any]) -> None:
    p, device = env["payload"], env["deviceId"]
    seen = canonical.parse_timestamp(env["occurredAt"])
    managed = None
    if not p["baseline"]:
        # Trust comes from the chain projection (a TRUSTED installation); the 10-minute window is checked against the
        # block time OR the agent's own INSTALL_EXECUTED event for that installation (same clock as this event, so a
        # dev chain whose block time runs ahead of the wall clock cannot break the match).
        managed = one(
            conn,
            "SELECT i.release_key, s.software_id FROM installations i JOIN releases r ON r.release_key = i.release_key"
            " JOIN software s ON s.software_id = r.software_id WHERE i.device_id = :d AND i.verification_code = 'TRUSTED'"
            " AND s.name = :n AND (i.recorded_at BETWEEN :lo AND :hi OR EXISTS (SELECT 1 FROM audit_events e"
            " WHERE e.device_id = :d AND e.event_type = 'INSTALL_EXECUTED' AND e.payload->>'installationId' ="
            " i.installation_id AND e.occurred_at BETWEEN :lo AND :hi)) ORDER BY i.recorded_at DESC LIMIT 1",
            d=device, n=p["displayName"], lo=seen - MANAGED_WINDOW, hi=seen + timedelta(seconds=5),
        )  # fmt: skip
    synthetic = None
    if managed is not None:  # merge the M4 chain-projected row into this registry row
        synthetic = one(conn, "DELETE FROM device_software WHERE device_id = :d AND software_key ="
                              " encode(sha256(convert_to('blockos-managed/' || :sw, 'UTF8')), 'hex') RETURNING *",
                        d=device, sw=managed["software_id"])  # fmt: skip
    category = "BASELINE" if p["baseline"] else ("TRUSTED" if managed else "UNKNOWN")
    if synthetic is not None:
        category = synthetic["trust_category"]
    execute(
        conn,
        "INSERT INTO device_software (device_id, software_key, display_name, display_version, publisher_name,"
        " install_location, first_seen_at, last_seen_at, is_baseline, managed_release_key, trust_category,"
        " current_verdict, verdict_checked_at) VALUES (:d, :k, :n, :v, :pub, :loc, :at, :at, :base, :rk, :cat, :cv, :vc)"
        " ON CONFLICT (device_id, software_key) DO UPDATE SET display_name = EXCLUDED.display_name,"
        " display_version = EXCLUDED.display_version, publisher_name = EXCLUDED.publisher_name,"
        " install_location = EXCLUDED.install_location, last_seen_at = EXCLUDED.last_seen_at, removed_at = NULL,"
        " managed_release_key = COALESCE(EXCLUDED.managed_release_key, device_software.managed_release_key),"
        " trust_category = CASE WHEN EXCLUDED.managed_release_key IS NOT NULL THEN EXCLUDED.trust_category"
        " ELSE device_software.trust_category END",
        d=device, k=p["softwareKey"], n=p["displayName"], v=p["displayVersion"], pub=p["publisher"],
        loc=p["installLocation"], at=seen, base=p["baseline"], rk=managed["release_key"] if managed else None,
        cat=category, cv=(synthetic or {}).get("current_verdict") or ("TRUSTED" if managed else None),
        vc=(synthetic or {}).get("verdict_checked_at"),
    )  # fmt: skip
    if category == "UNKNOWN":
        _raise(conn, changed, env, "ALR-12", "HIGH",
               f"Unknown software installed: {p['displayName']} {p['displayVersion'] or ''}".strip(),
               f"{device}|{p['softwareKey']}")  # fmt: skip


def on_ingested_events(conn: Connection, device_id: str, epoch: int, envs: list[dict[str, Any]]) -> Changed:
    changed: Changed = []
    for env in envs:
        t, p = env["eventType"], env["payload"]
        hour = env["occurredAt"][:13]
        if t == "UNVERIFIED_EXECUTION":
            _raise(conn, changed, env, "ALR-11", "HIGH", f"Unverified installer executed outside BlockOS: {p['path']}",
                   f"{device_id}|{p['sha256'] or p['path']}")  # fmt: skip
        elif t == "SOFTWARE_INSTALLED":
            _software_installed(conn, changed, env)
        elif t == "SOFTWARE_REMOVED":
            execute(conn, "UPDATE device_software SET removed_at = :at, last_seen_at = :at WHERE device_id = :d"
                          " AND software_key = :k", at=canonical.parse_timestamp(env["occurredAt"]), d=device_id,
                    k=p["softwareKey"])  # fmt: skip
        elif t == "SEQUENCE_RESET":
            _raise(conn, changed, env, "ALR-15", "HIGH",
                   f"Agent re-enrolled / sequence reset: {device_id} epoch {p['newEpoch']}", f"{device_id}|{p['newEpoch']}")  # fmt: skip
        elif t == "AUDIT_POLICY_CHANGED":
            _raise(conn, changed, env, "ALR-18", "CRITICAL", f"Windows audit policy changed on {device_id}",
                   f"{device_id}|{p['recordId']}")  # fmt: skip
        elif t == "SERVICE_INSTALLED":
            _raise(conn, changed, env, "ALR-19", "HIGH", f"New service installed: {p['serviceName']}",
                   f"{device_id}|{p['serviceName']}")  # fmt: skip
        elif t == "ADMIN_LOGON":
            _raise(conn, changed, env, "ALR-20", "WARNING", f"Privileged logon: {p['subjectUser']}",
                   f"{device_id}|{p['subjectUser']}|{hour}")  # fmt: skip
        elif t == "USB_INSERTED":
            _raise(conn, changed, env, "ALR-21", "WARNING", f"USB storage inserted: {p['driveLetter']}",
                   f"{device_id}|{p['volumeSerial'] or p['driveLetter']}|{hour}")  # fmt: skip
        elif t == "AGENT_STARTED" and not p["previousShutdownClean"]:
            _raise(conn, changed, env, "ALR-24", "WARNING", f"Agent degraded: {device_id} (unclean stop)",
                   f"{device_id}|unclean stop")  # fmt: skip
    return changed
