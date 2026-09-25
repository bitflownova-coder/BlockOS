"""Alert engine (docs/16 section 4): verdict rules ALR-01 ... ALR-09 and ALR-23 (chain unavailable).

- At most one active (OPEN/ACKNOWLEDGED) alert per (rule, dedupeKey): the partial unique index enforces it and a
  repeat occurrence increments occurrence_count / last_seen_at.
- Rules run only for NEWLY inserted source rows (the caller passes inserted=True), so re-processing an upload
  never counts twice (docs/16 section 4.2).
- ALR-01...09 apply to agent-sourced verification results (they describe an endpoint incident; their dedupe keys
  need a deviceId). Ad-hoc POST /verify results by users do not raise endpoint alerts.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from blockos_core.errors import VERIFY_CODE_TO_BLK
from sqlalchemy.engine import Connection

from . import custody
from .common import ts
from .db import one, rows


@dataclass(frozen=True)
class VerdictRule:
    rule: str
    severity: str
    title: str
    dedupe: str


VERDICT_RULES: dict[str, VerdictRule] = {
    "HASH_MISMATCH": VerdictRule("ALR-01", "CRITICAL", "Tampered installer: {fileName}", "{deviceId}|{fileHash}"),
    "BAD_SIGNATURE": VerdictRule("ALR-02", "CRITICAL", "Forged or altered release signature: {fileName}",
                                 "{deviceId}|{fileHash}"),
    "UNKNOWN_RELEASE": VerdictRule("ALR-03", "HIGH", "Unregistered software/update: {fileName}",
                                   "{deviceId}|{fileHash}"),
    "KEY_REVOKED": VerdictRule("ALR-04", "HIGH", "Installer signed by revoked key: {fileName}",
                               "{deviceId}|{releaseKey}"),
    "PUBLISHER_REVOKED": VerdictRule("ALR-05", "HIGH", "Installer from revoked publisher: {fileName}",
                                     "{deviceId}|{releaseKey}"),
    "RELEASE_REVOKED": VerdictRule("ALR-06", "HIGH", "Revoked release blocked: {software} {version}",
                                   "{deviceId}|{releaseKey}"),
    "DOWNGRADE": VerdictRule("ALR-07", "HIGH", "Downgrade attempt blocked: {software} {installed}→{candidate}",
                             "{deviceId}|{releaseKey}"),
    "NOT_APPROVED": VerdictRule("ALR-08", "WARNING", "Installer held: {fileName} ({verdict})",
                                "{deviceId}|{stagingId}"),
    "PUBLISHER_SUSPENDED": VerdictRule("ALR-08", "WARNING", "Installer held: {fileName} ({verdict})",
                                       "{deviceId}|{stagingId}"),
    "VERIFICATION_UNAVAILABLE": VerdictRule("ALR-09", "WARNING", "Trust ledger unreachable from {deviceId}",
                                            "{deviceId}|{hour}"),
}  # fmt: skip
HELD_RESOLVING_STATES = ("TRUSTED", "QUARANTINED", "INSTALLING", "INSTALLED", "INSTALL_FAILED")

AUTO = "auto: "  # prefix of every system resolution (docs/16 section 4.3)


def alert_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(r["id"]), "rule": r["rule"], "severity": r["severity"], "title": r["title"],
        "description": r["description"], "deviceId": r["device_id"], "relatedEvents": r["related_events"],
        "relatedReleaseKey": r["related_release_key"], "relatedBatchId": r["related_batch_id"],
        "relatedVerificationId": str(r["related_verification_id"]) if r["related_verification_id"] else None,
        "errorCode": r["error_code"], "dedupeKey": r["dedupe_key"], "status": r["status"],
        "occurrenceCount": r["occurrence_count"], "firstSeenAt": ts(r["first_seen_at"]),
        "lastSeenAt": ts(r["last_seen_at"]),
        "acknowledgedBy": str(r["acknowledged_by"]) if r["acknowledged_by"] else None,
        "acknowledgedAt": ts(r["acknowledged_at"]),
        "resolvedBy": str(r["resolved_by"]) if r["resolved_by"] else None, "resolvedAt": ts(r["resolved_at"]),
        "resolution": r["resolution"], "correlationId": str(r["correlation_id"]) if r["correlation_id"] else None,
    }  # fmt: skip


def raise_alert(conn: Connection, *, rule: str, severity: str, title: str, description: str, dedupe_key: str,
                device_id: str | None = None, release_key: str | None = None, verification_id: str | None = None,
                error_code: str | None = None, correlation_id: str | None = None,
                related_event: dict[str, Any] | None = None) -> tuple[dict[str, Any], bool]:  # fmt: skip
    """Create, or count a repeat of, the active alert for (rule, dedupeKey). Returns (alert, created)."""
    row = one(
        conn,
        "INSERT INTO alerts (id, rule, severity, title, description, device_id, related_release_key,"
        " related_verification_id, error_code, dedupe_key, status, first_seen_at, last_seen_at, correlation_id,"
        " related_events) VALUES (:id, :rule, :sev, :title, :desc, :dev, :rk, :vid, :ec, :dk, 'OPEN', now(), now(),"
        " :cid, CAST(:rel AS jsonb)) ON CONFLICT (rule, dedupe_key) WHERE status IN ('OPEN','ACKNOWLEDGED') DO UPDATE SET"
        " occurrence_count = alerts.occurrence_count + 1, last_seen_at = now(),"
        " related_events = CASE WHEN jsonb_array_length(alerts.related_events) < 50"
        " THEN alerts.related_events || EXCLUDED.related_events ELSE alerts.related_events END,"
        " related_verification_id = COALESCE(EXCLUDED.related_verification_id, alerts.related_verification_id)"
        " RETURNING *, (xmax = 0) AS created",
        id=str(uuid.uuid4()), rule=rule, sev=severity, title=title, desc=description, dev=device_id,
        rk=release_key, vid=verification_id, ec=error_code, dk=dedupe_key, cid=correlation_id,
        rel=json.dumps([related_event] if related_event else []),
    )  # fmt: skip
    if row is None:  # pragma: no cover - RETURNING always yields a row
        raise RuntimeError("alert upsert returned nothing")
    created = bool(row.pop("created"))
    return row, created


def auto_resolve(conn: Connection, rule: str, resolution: str, *, dedupe_key: str | None = None,
                 dedupe_prefix: str | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """Resolve active alerts of a rule (system action: resolved_by stays NULL, resolution "auto: <condition>",
    docs/16 section 4.3). The CUSTODY_ACTION with actor `system` is written by the CUSTODY-LOG writer (M6)."""
    resolution = resolution if resolution.startswith(AUTO) else AUTO + resolution
    resolved = rows(
        conn,
        "UPDATE alerts SET status = 'RESOLVED', resolved_at = now(), resolution = :res WHERE rule = :rule"
        " AND status IN ('OPEN','ACKNOWLEDGED') AND (CAST(:dk AS text) IS NULL OR dedupe_key = :dk)"
        " AND (CAST(:dp AS text) IS NULL OR dedupe_key LIKE :dp || '%') RETURNING *",
        res=resolution,
        rule=rule,
        dk=dedupe_key,
        dp=dedupe_prefix,
    )
    for row in resolved:  # the auto-resolution is a custody action of the system (docs/16 section 4.3)
        custody.record(conn, "ALERT_RESOLVED", "alert", str(row["id"]),
                       details={"rule": rule, "to": "RESOLVED", "resolution": resolution[:200]})  # fmt: skip
    return resolved


def on_agent_verification(conn: Connection, v: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    """Apply ALR-01...09 to a newly inserted agent verification result. Returns (alert, ws type) pairs."""
    changed: list[tuple[dict[str, Any], str]] = []
    device = v["deviceId"]
    verdict = v["verdict"]
    if verdict != "VERIFICATION_UNAVAILABLE":  # ALR-09 auto-resolves on the next successful verification
        for row in auto_resolve(conn, "ALR-09", "verification succeeded again", dedupe_prefix=f"{device}|"):
            changed.append((row, "alert.updated"))
    if v.get("stagingId") and v.get("installerState") in HELD_RESOLVING_STATES:  # ALR-08
        for row in auto_resolve(conn, "ALR-08", f"installer {v['installerState']}",
                                dedupe_key=f"{device}|{v['stagingId']}"):  # fmt: skip
            changed.append((row, "alert.updated"))
    spec = VERDICT_RULES.get(verdict)
    if spec is None:
        return changed
    fields = {
        "deviceId": device, "fileName": v.get("fileName") or v.get("fileHash") or "?", "fileHash": v.get("fileHash"),
        "releaseKey": v.get("releaseKey"), "stagingId": v.get("stagingId"), "verdict": verdict,
        "software": v.get("softwareId") or "?", "version": v.get("version") or "?",
        "installed": v.get("installedSequence"), "candidate": v.get("releaseSequence"),
        "hour": datetime.now(UTC).strftime("%Y-%m-%dT%H"),
    }  # fmt: skip
    alert, created = raise_alert(
        conn, rule=spec.rule, severity=spec.severity, title=spec.title.format(**fields),
        description=str(v.get("userMessage") or spec.title.format(**fields)), dedupe_key=spec.dedupe.format(**fields),
        device_id=device, release_key=v.get("releaseKey"), verification_id=v["resultId"],
        error_code=VERIFY_CODE_TO_BLK.get(verdict), correlation_id=v.get("correlationId"),
    )  # fmt: skip
    changed.append((alert, "alert.created" if created else "alert.updated"))
    return changed
