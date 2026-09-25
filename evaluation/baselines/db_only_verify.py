"""DB-only verification baseline (docs/12 E1): the SAME check order as BlockOS, because it is the same function —
blockos_core.verification.evaluate() — fed by a PostgreSQL copy of the registry (schema `db_only_registry` in
`blockos_eval`) instead of the chain. Publishers, keys and releases are copied from the chain once, at the start.

Only the trust source differs, which is exactly what E1 compares: lookup latency, and verdict correctness when the
database is compromised (`compromise()` edits the copy the way an attacker with DB access would).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from blockos_core.chain_reader import (
    ChainReader,
    ChainSnapshot,
    KeyRecord,
    PublisherRecord,
    ReleaseRecord,
)
from blockos_core.enums import KeyStatus, PublisherStatus, ReleaseStatus, RevocationReason
from sqlalchemy import text
from sqlalchemy.engine import Engine

SCHEMA = "db_only_registry"
DDL = f"""
DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;
CREATE SCHEMA {SCHEMA};
CREATE TABLE {SCHEMA}.publishers (publisher_id TEXT PRIMARY KEY, name TEXT NOT NULL, cert_fingerprint TEXT NOT NULL,
    status INT NOT NULL, registered_at BIGINT NOT NULL, status_changed_at BIGINT NOT NULL);
CREATE TABLE {SCHEMA}.keys (key TEXT PRIMARY KEY, publisher_id TEXT NOT NULL, status INT NOT NULL,
    added_at BIGINT NOT NULL, revoked_at BIGINT NOT NULL, reason INT NOT NULL, replacement TEXT NOT NULL);
CREATE TABLE {SCHEMA}.releases (release_key TEXT PRIMARY KEY, software_id TEXT NOT NULL,
    release_sequence INT NOT NULL, version TEXT NOT NULL, file_hash TEXT NOT NULL, previous_release_key TEXT NOT NULL,
    publisher_id TEXT NOT NULL, signer TEXT NOT NULL, signature TEXT NOT NULL, status INT NOT NULL,
    registered_at BIGINT NOT NULL, approved_at BIGINT NOT NULL, revoked_at BIGINT NOT NULL, revoke_reason INT NOT NULL);
CREATE UNIQUE INDEX ON {SCHEMA}.releases (file_hash);
CREATE TABLE {SCHEMA}.signer_history (release_key TEXT NOT NULL, position INT NOT NULL, signer TEXT NOT NULL,
    PRIMARY KEY (release_key, position));
CREATE TABLE {SCHEMA}.meta (chain_id INT NOT NULL, software_registry TEXT NOT NULL, copied_at_block BIGINT NOT NULL);
"""


def copy_from_chain(engine: Engine, reader: ChainReader, release_keys: Iterable[str]) -> int:
    """Create the schema and copy every listed release with its publisher, signing key and signer history."""
    with engine.begin() as conn:
        for statement in DDL.split(";"):
            if statement.strip():
                conn.execute(text(statement))
        block = 0
        for rk in release_keys:
            snap = reader.snapshot(rk, "0x" + "00" * 32)
            assert snap.release is not None and snap.publisher is not None and snap.signer_key is not None, rk
            block = max(block, snap.block_number)
            r, p, k = snap.release, snap.publisher, snap.signer_key
            conn.execute(text(f"INSERT INTO {SCHEMA}.publishers VALUES (:a, :b, :c, :d, :e, :f)"  # noqa: S608
                              " ON CONFLICT DO NOTHING"),
                         {"a": p.publisher_id, "b": p.name, "c": p.cert_fingerprint, "d": int(p.status),
                          "e": p.registered_at, "f": p.status_changed_at})  # fmt: skip
            conn.execute(text(f"INSERT INTO {SCHEMA}.keys VALUES (:a, :b, :c, :d, :e, :f, :g)"  # noqa: S608
                              " ON CONFLICT DO NOTHING"),
                         {"a": k.key, "b": k.publisher_id, "c": int(k.status), "d": k.added_at, "e": k.revoked_at,
                          "f": int(k.reason), "g": k.replacement})  # fmt: skip
            conn.execute(text(f"INSERT INTO {SCHEMA}.releases VALUES (:a, :b, :c, :d, :e, :f, :g, :h, :i, :j, :k, :l,"  # noqa: S608
                              " :m, :n)"),
                         {"a": r.release_key, "b": r.software_id, "c": r.release_sequence, "d": r.version,
                          "e": r.file_hash, "f": r.previous_release_key, "g": r.publisher_id, "h": r.signer,
                          "i": r.signature, "j": int(r.status), "k": r.registered_at, "l": r.approved_at,
                          "m": r.revoked_at, "n": int(r.revoke_reason)})  # fmt: skip
            for i, signer in enumerate(snap.signer_history):
                conn.execute(text(f"INSERT INTO {SCHEMA}.signer_history VALUES (:r, :i, :s)"),  # noqa: S608
                             {"r": rk, "i": i, "s": signer})  # fmt: skip
        conn.execute(text(f"INSERT INTO {SCHEMA}.meta VALUES (:c, :s, :b)"),  # noqa: S608
                     {"c": reader.chain_id, "s": reader.software_registry, "b": block})  # fmt: skip
    return block


@dataclass
class DbOnlySource:
    """A blockos_core SnapshotSource answered from PostgreSQL only (the baseline's "trust state")."""

    engine: Engine

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        with self.engine.connect() as conn:
            meta = conn.execute(text(f"SELECT * FROM {SCHEMA}.meta")).mappings().one()  # noqa: S608
            where = "r.release_key = :k" if release_key_hint else "r.file_hash = :h"
            row = conn.execute(text(
                f"SELECT r.*, p.name, p.cert_fingerprint, p.status AS p_status, p.registered_at AS p_registered_at,"  # noqa: S608
                f" p.status_changed_at, k.key AS k_key, k.publisher_id AS k_publisher, k.status AS k_status,"
                f" k.added_at, k.revoked_at AS k_revoked_at, k.reason, k.replacement FROM {SCHEMA}.releases r"
                f" LEFT JOIN {SCHEMA}.publishers p ON p.publisher_id = r.publisher_id"
                f" LEFT JOIN {SCHEMA}.keys k ON k.key = r.signer WHERE {where}"),
                {"k": release_key_hint, "h": file_hash}).mappings().one_or_none()  # fmt: skip
            history = [str(s) for (s,) in conn.execute(text(
                f"SELECT signer FROM {SCHEMA}.signer_history WHERE release_key = :k ORDER BY position"),  # noqa: S608
                {"k": row["release_key"] if row else release_key_hint})] if (row or release_key_hint) else []  # fmt: skip
        resolved = row["release_key"] if row else release_key_hint
        release = publisher = key = None
        if row is not None:
            release = _release(row)
            if row["name"] is not None:
                publisher = PublisherRecord(row["publisher_id"], row["name"], row["cert_fingerprint"],
                                            PublisherStatus(row["p_status"]), int(row["p_registered_at"]),
                                            int(row["status_changed_at"]))  # fmt: skip
            if row["k_key"] is not None:
                key = KeyRecord(row["k_key"], row["k_publisher"], KeyStatus(row["k_status"]), int(row["added_at"]),
                                int(row["k_revoked_at"]), RevocationReason(row["reason"]), row["replacement"])  # fmt: skip
        return ChainSnapshot(int(meta["copied_at_block"]), int(meta["chain_id"]), str(meta["software_registry"]),
                             resolved, release, publisher, key, history)  # fmt: skip


def _release(row: Any) -> ReleaseRecord:
    return ReleaseRecord(row["release_key"], row["software_id"], int(row["release_sequence"]), row["version"],
                         row["file_hash"], row["previous_release_key"], row["publisher_id"], row["signer"],
                         row["signature"], ReleaseStatus(row["status"]), int(row["registered_at"]),
                         int(row["approved_at"]), int(row["revoked_at"]), RevocationReason(row["revoke_reason"]))  # fmt: skip


def compromise(engine: Engine, *, pending_release: str, revoked_key: str, tampered: tuple[str, str]) -> None:
    """docs/12 E1 "DB compromised": a pending release set to APPROVED, a revoked key set to ACTIVE, and a tampered
    file's hash written in as the reference hash of a release."""
    release_key, tampered_hash = tampered
    with engine.begin() as conn:
        conn.execute(text(f"UPDATE {SCHEMA}.releases SET status = :s WHERE release_key = :k"),  # noqa: S608
                     {"s": int(ReleaseStatus.APPROVED), "k": pending_release})  # fmt: skip
        conn.execute(text(f"UPDATE {SCHEMA}.keys SET status = :s WHERE key = :k"),  # noqa: S608
                     {"s": int(KeyStatus.ACTIVE), "k": revoked_key})  # fmt: skip
        conn.execute(text(f"UPDATE {SCHEMA}.releases SET file_hash = :h WHERE release_key = :k"),  # noqa: S608
                     {"h": tampered_hash, "k": release_key})  # fmt: skip
