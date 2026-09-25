"""Agent SQLite spool (docs/04 section 6) and the AuditWriter (docs/06 section 6).

Every write that allocates a `seq` runs in ONE `BEGIN IMMEDIATE` transaction, so the running agent and a
separate `blockos install` process serialise on the database lock and can never produce a gap or duplicate.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blockos_core import canonical, hashchain
from blockos_core.errors import BlockOSError
from blockos_core.events import validate_envelope
from blockos_core.hashing import from_hex, to_hex

from .faults import maybe_fail

SCHEMA_VERSION = "1"

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_state (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    epoch           INTEGER NOT NULL,
    seq             INTEGER NOT NULL,
    event_type      TEXT NOT NULL,
    occurred_at     TEXT NOT NULL,
    canonical_json  TEXT NOT NULL,
    event_hash      TEXT NOT NULL,
    chain_hash      TEXT NOT NULL,
    batch_id        TEXT NULL,
    uploaded_at     TEXT NULL,
    PRIMARY KEY (epoch, seq)
);
CREATE TABLE IF NOT EXISTS batches (
    batch_id             TEXT PRIMARY KEY,
    epoch                INTEGER NOT NULL,
    first_seq            INTEGER NOT NULL,
    last_seq             INTEGER NOT NULL,
    event_count          INTEGER NOT NULL,
    merkle_root          TEXT NOT NULL,
    last_chain_hash      TEXT NOT NULL,
    previous_batch_root  TEXT NOT NULL,
    state                TEXT NOT NULL CHECK (state IN ('SEALED','PENDING_ANCHOR','ANCHORED','FAILED_ANCHOR')),
    sealed_at            TEXT NOT NULL,
    anchor_tx_hash       TEXT NULL,
    anchor_block         INTEGER NULL,
    anchored_at          TEXT NULL,
    attempts             INTEGER NOT NULL DEFAULT 0,
    last_error_code      TEXT NULL,
    next_attempt_at      TEXT NULL,
    reported_at          TEXT NULL
);
CREATE TABLE IF NOT EXISTS staged_files (
    staging_id          TEXT PRIMARY KEY,
    original_path       TEXT NOT NULL,
    staged_path         TEXT NOT NULL,
    file_name           TEXT NOT NULL,
    file_size           INTEGER NOT NULL,
    file_hash           TEXT NULL,
    manifest_json       TEXT NULL,
    claimed_release_key TEXT NULL,
    state               TEXT NOT NULL,
    verdict             TEXT NULL,
    result_json         TEXT NULL,
    detected_at         TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    verify_attempts     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS installations (
    install_nonce     TEXT PRIMARY KEY,
    staging_id        TEXT NOT NULL REFERENCES staged_files(staging_id),
    software_id       TEXT NOT NULL,
    release_key       TEXT NOT NULL,
    release_sequence  INTEGER NOT NULL,
    verdict           TEXT NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('INSTALLING','INSTALLED','INSTALL_FAILED','REFUSED')),
    tx_hash           TEXT NULL,
    installation_id   TEXT NULL,
    exit_code         INTEGER NULL,
    started_at        TEXT NOT NULL,
    finished_at       TEXT NULL
);
CREATE TABLE IF NOT EXISTS installed_releases (
    software_id       TEXT PRIMARY KEY,
    release_key       TEXT NOT NULL,
    release_sequence  INTEGER NOT NULL,
    installed_at      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inventory (
    software_key     TEXT PRIMARY KEY,
    display_name     TEXT NOT NULL,
    display_version  TEXT NULL,
    publisher_name   TEXT NULL,
    install_location TEXT NULL,
    first_seen_at    TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL,
    removed_at       TEXT NULL,
    is_baseline      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    kind             TEXT NOT NULL CHECK (kind IN ('EVENTS','BATCH','VERIFICATION','ENROLMENT')),
    idempotency_key  TEXT NOT NULL UNIQUE,
    payload_json     TEXT NOT NULL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    sent_at          TEXT NULL
);
"""


@dataclass(frozen=True)
class StagedFile:
    staging_id: str
    original_path: str
    staged_path: str
    file_name: str
    file_size: int
    file_hash: str | None
    manifest_json: str | None
    claimed_release_key: str | None
    state: str
    verdict: str | None
    result_json: str | None
    detected_at: str
    updated_at: str
    verify_attempts: int

    @property
    def result(self) -> dict[str, Any] | None:
        return json.loads(self.result_json) if self.result_json else None


class Spool:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.executescript(SCHEMA)  # idempotent (IF NOT EXISTS); runs before any transaction is open
        with self.tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO agent_state(key, value) VALUES ('schema_version', ?)",
                (SCHEMA_VERSION,),
            )

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """One IMMEDIATE transaction (takes the write lock up front, across processes)."""
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    # -- agent_state ---------------------------------------------------------------------------------------
    def get(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self.db.execute("SELECT value FROM agent_state WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def set_many(self, conn: sqlite3.Connection, values: dict[str, str]) -> None:
        conn.executemany(
            "INSERT INTO agent_state(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            list(values.items()),
        )

    def set(self, **values: str) -> None:
        with self.tx() as conn:
            self.set_many(conn, values)

    @property
    def enrolled(self) -> bool:
        return self.get("enrolment_status") == "APPROVED" and int(self.get("epoch", "0") or 0) >= 1

    def initialise_epoch(self, device_id: str, epoch: int, agent_address: str) -> None:
        """Approval of this device key: seq restarts at 1 from the epoch's genesis (docs/06 sections 8 and 8.1).

        Epoch 1 starts empty. A later epoch (re-enrolment after unenrollDevice) starts with SEQUENCE_RESET as its
        first event, `previousEpoch` taken from the spool, or epoch - 1 for a reinstalled agent whose spool was lost.
        A spool never moves to an older epoch (BLK-AGENT-002)."""
        with self.tx() as conn:
            existing = conn.execute("SELECT value FROM agent_state WHERE key = 'epoch'").fetchone()
            previous = int(existing["value"]) if existing and existing["value"] else 0
            if previous == epoch:
                return  # idempotent
            if previous > epoch:
                raise BlockOSError("BLK-AGENT-002", "the spool holds a newer epoch than the chain",
                                   {"spoolEpoch": previous, "chainEpoch": epoch})  # fmt: skip
            self.set_many(conn, {
                "device_id": device_id, "epoch": str(epoch), "enrolment_status": "APPROVED",
                "agent_address": agent_address, "last_seq": "0", "last_anchored_seq": "0",
                "last_chain_hash": to_hex(hashchain.genesis(device_id, epoch)),
            })  # fmt: skip
        if epoch > 1:
            self.append_event("SEQUENCE_RESET", "agent", "HIGH", {
                "previousEpoch": previous or epoch - 1, "newEpoch": epoch, "reason": "REENROLLED",
            })  # fmt: skip

    # -- AuditWriter -----------------------------------------------------------------------------------------
    def append_event(
        self,
        event_type: str,
        source: str,
        severity: str,
        payload: dict[str, Any],
        occurred_at: str | None = None,
    ) -> hashchain.ChainedEvent:
        """Allocate seq, chain and store one event in a single transaction (docs/06 section 6)."""
        try:
            with self.tx() as conn:
                state = dict(conn.execute("SELECT key, value FROM agent_state").fetchall())
                if state.get("enrolment_status") != "APPROVED":
                    raise BlockOSError("BLK-AGENT-008", "device not enrolled; events cannot be chained")
                seq = int(state["last_seq"]) + 1
                env = hashchain.envelope(
                    device_id=state["device_id"], epoch=int(state["epoch"]), seq=seq, event_type=event_type,
                    occurred_at=occurred_at or canonical.now(), source=source, severity=severity,
                    payload=payload, prev_hash=from_hex(state["last_chain_hash"], 32),
                )  # fmt: skip
                validate_envelope(env)  # never chain an event that violates its v1 schema (docs/16 section 2)
                chained = hashchain.chain(env)
                conn.execute(
                    "INSERT INTO events(epoch, seq, event_type, occurred_at, canonical_json, event_hash, chain_hash)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (int(state["epoch"]), seq, event_type, env["occurredAt"], chained.canonical_json,
                     chained.event_hash, chained.chain_hash),
                )  # fmt: skip
                maybe_fail("append_after_insert")  # TEST-AGENT-031: a crash here must leave no gap
                values = {"last_seq": str(seq), "last_chain_hash": chained.chain_hash}
                if not state.get("open_batch_first_seq"):
                    values |= {"open_batch_first_seq": str(seq), "open_batch_started_at": env["occurredAt"]}
                self.set_many(conn, values)
                return chained
        except sqlite3.Error as exc:  # the seq was never committed, so there is no gap
            raise BlockOSError("BLK-AGENT-006", "spool write failed", {"error": str(exc)}) from exc

    def events(self, epoch: int) -> list[sqlite3.Row]:
        with self._lock:
            return list(self.db.execute("SELECT * FROM events WHERE epoch = ? ORDER BY seq", (epoch,)))

    # -- staged files ----------------------------------------------------------------------------------------
    def add_staged(self, row: dict[str, Any]) -> None:
        now = canonical.now()
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO staged_files(staging_id, original_path, staged_path, file_name, file_size, state,"
                " detected_at, updated_at) VALUES (:staging_id, :original_path, :staged_path, :file_name, :file_size,"
                " :state, :now, :now)",
                {**row, "now": now},
            )

    def update_staged(self, staging_id: str, **fields: Any) -> None:
        fields["updated_at"] = canonical.now()
        assignments = ", ".join(f"{name} = :{name}" for name in fields)
        with self.tx() as conn:
            conn.execute(f"UPDATE staged_files SET {assignments} WHERE staging_id = :sid",  # noqa: S608
                         {**fields, "sid": staging_id})  # fmt: skip

    def staged(self, staging_id: str) -> StagedFile | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM staged_files WHERE staging_id = ?", (staging_id,)).fetchone()
        return StagedFile(**dict(row)) if row else None

    def staged_by_path(self, path: str) -> StagedFile | None:
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM staged_files WHERE lower(staged_path) = lower(?) ORDER BY detected_at DESC",
                (path,),
            ).fetchone()
        return StagedFile(**dict(row)) if row else None

    def staged_in(self, *states: str) -> list[StagedFile]:
        marks = ",".join("?" for _ in states)
        with self._lock:
            rows = self.db.execute(
                f"SELECT * FROM staged_files WHERE state IN ({marks}) ORDER BY detected_at",  # noqa: S608 - placeholders only
                states,
            ).fetchall()
        return [StagedFile(**dict(r)) for r in rows]

    def all_staged(self) -> list[StagedFile]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM staged_files ORDER BY detected_at").fetchall()
        return [StagedFile(**dict(r)) for r in rows]

    # -- installs ---------------------------------------------------------------------------------------------
    def installed_sequence(self, software_id: str) -> int:
        with self._lock:
            row = self.db.execute(
                "SELECT release_sequence FROM installed_releases WHERE software_id = ?", (software_id,)
            ).fetchone()
        return int(row["release_sequence"]) if row else 0

    def add_installation(self, row: dict[str, Any]) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO installations(install_nonce, staging_id, software_id, release_key, release_sequence,"
                " verdict, state, started_at) VALUES (:install_nonce, :staging_id, :software_id, :release_key,"
                " :release_sequence, :verdict, :state, :started_at)",
                row,
            )

    def update_installation(self, nonce: str, **fields: Any) -> None:
        assignments = ", ".join(f"{name} = :{name}" for name in fields)
        with self.tx() as conn:
            conn.execute(f"UPDATE installations SET {assignments} WHERE install_nonce = :nonce",  # noqa: S608
                         {**fields, "nonce": nonce})  # fmt: skip

    def installations(self) -> list[sqlite3.Row]:
        with self._lock:
            return list(self.db.execute("SELECT * FROM installations ORDER BY started_at"))

    def set_installed(self, software_id: str, release_key: str, sequence: int) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO installed_releases(software_id, release_key, release_sequence, installed_at)"
                " VALUES (?, ?, ?, ?) ON CONFLICT(software_id) DO UPDATE SET release_key = excluded.release_key,"
                " release_sequence = excluded.release_sequence, installed_at = excluded.installed_at",
                (software_id, release_key, sequence, canonical.now()),
            )

    # -- outbox -----------------------------------------------------------------------------------------------
    def enqueue(self, kind: str, key: str, payload: dict[str, Any]) -> None:
        now = canonical.now()
        with self.tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO outbox(kind, idempotency_key, payload_json, next_attempt_at, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (kind, key, json.dumps(payload, sort_keys=True), now, now),
            )

    def due_outbox(self, now: str, limit: int = 20) -> list[sqlite3.Row]:
        with self._lock:
            return list(self.db.execute(
                "SELECT * FROM outbox WHERE sent_at IS NULL AND next_attempt_at <= ? ORDER BY id LIMIT ?", (now, limit)
            ))  # fmt: skip

    def outbox_sent(self, item_id: int) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE outbox SET sent_at = ? WHERE id = ?", (canonical.now(), item_id))

    def outbox_retry(self, item_id: int, attempts: int, next_attempt_at: str) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE outbox SET attempts = ?, next_attempt_at = ? WHERE id = ?",
                         (attempts, next_attempt_at, item_id))  # fmt: skip

    def outbox_depth(self) -> int:
        with self._lock:
            return int(self.db.execute("SELECT count(*) FROM outbox WHERE sent_at IS NULL").fetchone()[0])
