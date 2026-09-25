"""Chain of custody: the virtual device CUSTODY-LOG (docs/07 section 9, docs/16 CUSTODY_ACTION).

Human actions that affect trust or evidence are appended to a hash chain of the device CUSTODY-LOG, with the same
envelope, canonicalisation, chain, Merkle and anchoring as endpoint devices (all from blockos_core). `record()` runs
inside the caller's transaction, so an action and its custody record commit (or roll back) together.

The backend holds a dedicated custody key (keys\\backend\\custody.json, never the relayer key). At start the
backend creates it if missing and, when CUSTODY-LOG is not enrolled with that key, asks the relayer to
`enrollDevice` it (the relayer is SECURITY_ADMIN). Batches seal at 100 events, 5 minutes, or on demand (report
export), and are anchored with the custody key. Limitation: a compromised backend could append false custody
records going forward; it cannot rewrite anchored ones.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from blockos_core import canonical, hashchain, ids
from blockos_core.errors import BlockOSError
from blockos_core.events import validate_payload
from blockos_core.hashing import from_hex, to_hex
from blockos_core.merkle import merkle_root
from blockos_core.signing import address_of, create_keystore, load_keystore
from eth_account import Account
from sqlalchemy.engine import Connection
from web3 import Web3
from web3.exceptions import BadFunctionCallOutput

from .db import Database, execute, one, rows

log = logging.getLogger("custody")
DEVICE = "CUSTODY-LOG"
SYSTEM = {"id": None, "username": "system", "role": "SYSTEM"}
BATCH_MAX = 100  # frozen, as for endpoint devices (docs/06 section 9)
BATCH_AGE_S = 300
POLL_S = 5.0
LOCK = "blockos-custody-log"


def actor_of(user: Any) -> dict[str, Any]:
    """The custody actor for an authenticated user (app.auth.User) or the system."""
    if user is None:
        return SYSTEM
    return {"id": str(user.id), "username": str(user.username), "role": str(user.role)}


def actor_by_id(conn: Connection, user_id: str | None) -> dict[str, Any]:
    """The custody actor for a user id (e.g. a chain action's requester); None is the system."""
    if not user_id:
        return SYSTEM
    row = one(conn, "SELECT id, username, role FROM users WHERE id = :id", id=str(user_id))
    return {"id": str(row["id"]), "username": row["username"], "role": row["role"]} if row else SYSTEM


TARGETS = {  # chain action -> (custody targetType, params key of its id)
    "registerPublisher": ("publisher", "publisherId"), "suspendPublisher": ("publisher", "publisherId"),
    "reinstatePublisher": ("publisher", "publisherId"), "revokePublisher": ("publisher", "publisherId"),
    "addKey": ("key", "key"), "revokeKey": ("key", "key"), "approveRelease": ("release", "releaseKey"),
    "revokeRelease": ("release", "releaseKey"), "enrollDevice": ("device", "deviceId"),
    "unenrollDevice": ("device", "deviceId"),
}  # fmt: skip


def record_chain_action(
    conn: Connection, custody_action: str, row: dict[str, Any], actor: dict[str, Any]
) -> int:
    """CHAIN_ACTION_REQUESTED / _CONFIRMED / _FAILED for one relayer action row."""
    target_type, key = TARGETS[str(row["action"])]
    params = row["params"] or {}
    details: dict[str, Any] = {"action": str(row["action"]), "status": str(row["status"])}
    if row.get("error_code"):
        details["errorCode"] = str(row["error_code"])
    if row.get("block_number") is not None:
        details["blockNumber"] = int(row["block_number"])
    return record(conn, custody_action, target_type, str(params.get(key, "")), actor=actor, details=details,
                  chain_action_id=str(row["id"]), tx_hash=row.get("tx_hash"),
                  correlation_id=str(row["correlation_id"]) if row.get("correlation_id") else None)  # fmt: skip


def _epoch(conn: Connection) -> int:
    row = one(conn, "SELECT epoch FROM devices WHERE device_id = :d", d=DEVICE)
    return int(row["epoch"]) if row and int(row["epoch"]) > 0 else 1  # a fresh chain enrols epoch 1


def record(conn: Connection, action: str, target_type: str, target_id: str, *, actor: dict[str, Any] | None = None,
           details: dict[str, Any] | None = None, chain_action_id: str | None = None, tx_hash: str | None = None,
           correlation_id: str | None = None) -> int:  # fmt: skip
    """Chain one CUSTODY_ACTION in the caller's transaction. Returns its CUSTODY-LOG seq."""
    who = actor or SYSTEM
    payload = {
        "actorUserId": who["id"], "actorUsername": who["username"], "actorRole": who["role"], "action": action,
        "targetType": target_type, "targetId": str(target_id), "details": details or {},
        "chainActionId": chain_action_id, "txHash": tx_hash, "correlationId": correlation_id or str(uuid.uuid4()),
    }  # fmt: skip
    validate_payload("CUSTODY_ACTION", payload)
    execute(
        conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=LOCK
    )  # one writer: seq and links never fork
    epoch = _epoch(conn)
    last = one(conn, "SELECT seq, chain_hash FROM audit_events WHERE device_id = :d AND epoch = :e"
                     " ORDER BY seq DESC LIMIT 1", d=DEVICE, e=epoch)  # fmt: skip
    seq = int(last["seq"]) + 1 if last else 1
    prev = from_hex(last["chain_hash"], 32) if last else hashchain.genesis(DEVICE, epoch)
    env = hashchain.envelope(device_id=DEVICE, epoch=epoch, seq=seq, event_type="CUSTODY_ACTION",
                             occurred_at=canonical.now(), source="custody", severity="INFO", payload=payload,
                             prev_hash=prev)  # fmt: skip
    ev = hashchain.chain(env)
    execute(conn, "INSERT INTO audit_events (device_id, epoch, seq, event_type, occurred_at, source, severity, payload,"
                  " prev_hash, canonical_json, event_hash, chain_hash) VALUES (:d, :e, :s, 'CUSTODY_ACTION', :at,"
                  " 'custody', 'INFO', CAST(:p AS jsonb), :prev, :cj, :eh, :ch)",
            d=DEVICE, e=epoch, s=seq, at=canonical.parse_timestamp(env["occurredAt"]), p=json.dumps(payload),
            prev=to_hex(prev), cj=ev.canonical_json, eh=ev.event_hash, ch=ev.chain_hash)  # fmt: skip
    execute(conn, "UPDATE devices SET last_ingested_seq = :s WHERE device_id = :d AND epoch = :e", s=seq, d=DEVICE,
            e=epoch)  # fmt: skip
    return seq


def record_now(db: Database, action: str, target_type: str, target_id: str, **kw: Any) -> int | None:
    """Record in its own transaction (for actions with no transaction of their own, e.g. a failed login)."""
    try:
        with db.engine.begin() as conn:
            return record(conn, action, target_type, target_id, **kw)
    except Exception:  # custody must never break the action it records
        log.exception("custody record failed", extra={"code": "BLK-ANCHOR-009", "action": action})
        return None


class Custody:
    """Custody key, CUSTODY-LOG enrolment, sealer and anchorer (worker `custody`)."""

    def __init__(self, db: Database, chain: Any, relayer: Any, data_dir: Path, keystore_pass: str) -> None:
        self.db = db
        self.chain = chain
        self.relayer = relayer
        self.keystore = data_dir / "keys" / "backend" / "custody.json"
        self.keystore_pass = keystore_pass
        self._key: bytes | None = None
        self._lock = threading.Lock()
        self.poll_interval = POLL_S
        self.batch_age = timedelta(seconds=BATCH_AGE_S)
        self.clock: Callable[[], datetime] = lambda: datetime.now(UTC)

    def key(self) -> bytes:
        with self._lock:
            if self._key is None:
                if not self.keystore.exists():  # the dedicated custody key, separate from the relayer key
                    self.keystore.parent.mkdir(parents=True, exist_ok=True)
                    fresh = bytes(Account.create().key)
                    self.keystore.write_text(
                        json.dumps(create_keystore(fresh, self.keystore_pass)), encoding="utf-8"
                    )
                self._key = load_keystore(self.keystore, self.keystore_pass)
            return self._key

    @property
    def address(self) -> str:
        return address_of(self.key())

    def chain_device(self) -> tuple[bool, str | None, int]:
        raw = self.chain.reader().call("AuditAnchor", "getDevice", ids.to_bytes32(DEVICE))
        return bool(raw[0]) and int(raw[3]) == 0, (str(raw[2]).lower() if raw[0] else None), int(raw[4])

    def status(self) -> str | None:
        """API-SYS-03 custodyDeviceStatus: ACTIVE, PENDING_ENROLMENT, NOT_ENROLLED or None (chain unreachable)."""
        try:
            active, agent, _ = self.chain_device()
        except (BlockOSError, BadFunctionCallOutput):  # unreachable, or no contract code (FAIL-15 restart)
            return None
        if active and agent == self.address.lower():
            return "ACTIVE"
        with self.db.engine.connect() as conn:
            pending = one(conn, "SELECT 1 AS x FROM chain_actions WHERE action = 'enrollDevice' AND status IN"
                                " ('QUEUED','SUBMITTED') AND params->>'deviceId' = :d", d=DEVICE)  # fmt: skip
        return "PENDING_ENROLMENT" if pending else "NOT_ENROLLED"

    def ensure_enrolled(self) -> str:
        with self.db.engine.begin() as conn:
            execute(conn, "INSERT INTO devices (device_id, lifecycle_status, is_virtual) VALUES (:d,"
                          " 'PENDING_ENROLMENT', TRUE) ON CONFLICT (device_id) DO UPDATE SET is_virtual = TRUE", d=DEVICE)  # fmt: skip
        status = self.status()
        if status == "NOT_ENROLLED":
            action = self.relayer.enqueue("enrollDevice", {"deviceId": DEVICE, "agent": self.address.lower(),
                                                           "requestId": None},
                                          f"custody-enrol-{self.address.lower()}", None, str(uuid.uuid4()))  # fmt: skip
            log.info("custody device enrolment requested", extra={"chainActionId": action["id"]})
            return "PENDING_ENROLMENT"
        return status or "UNKNOWN"

    # -- sealing ---------------------------------------------------------------------------------------------
    def seal(self, force: bool = False) -> list[str]:
        """Seal unbatched custody events: 100 per batch, or older than 5 minutes, or `force`. Returns batch ids."""
        sealed: list[str] = []
        with self.db.engine.begin() as conn:
            execute(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=LOCK)
            epoch = _epoch(conn)
            open_events = rows(conn, "SELECT seq, event_hash, chain_hash, received_at FROM audit_events"
                                     " WHERE device_id = :d AND epoch = :e AND batch_id IS NULL ORDER BY seq",
                               d=DEVICE, e=epoch)  # fmt: skip
            while open_events:
                chunk = open_events[:BATCH_MAX]
                oldest = chunk[0]["received_at"]
                if not (force or len(chunk) >= BATCH_MAX or self.clock() - oldest >= self.batch_age):
                    break
                prev = one(conn, "SELECT merkle_root FROM audit_batches WHERE device_id = :d AND epoch = :e"
                                 " ORDER BY first_seq DESC LIMIT 1", d=DEVICE, e=epoch)  # fmt: skip
                first, last = int(chunk[0]["seq"]), int(chunk[-1]["seq"])
                batch_id = ids.batch_id(DEVICE, epoch, first)
                execute(conn, "INSERT INTO audit_batches (batch_id, device_id, epoch, first_seq, last_seq, event_count,"
                              " merkle_root, last_chain_hash, previous_batch_root, state, sealed_at, chain_confirmed)"
                              " VALUES (:b, :d, :e, :a, :z, :n, :r, :lch, :prev, 'PENDING_ANCHOR', now(), FALSE)",
                        b=batch_id, d=DEVICE, e=epoch, a=first, z=last, n=len(chunk),
                        r=merkle_root([c["event_hash"] for c in chunk]), lch=chunk[-1]["chain_hash"],
                        prev=prev["merkle_root"] if prev else None)  # fmt: skip
                execute(conn, "UPDATE audit_events SET batch_id = :b WHERE device_id = :d AND epoch = :e AND seq"
                              " BETWEEN :a AND :z", b=batch_id, d=DEVICE, e=epoch, a=first, z=last)  # fmt: skip
                sealed.append(batch_id)
                open_events = open_events[BATCH_MAX:]
        return sealed

    # -- anchoring -------------------------------------------------------------------------------------------
    def anchor_pending(self) -> list[str]:
        """Anchor PENDING_ANCHOR custody batches in order with the custody key. Returns the anchored batch ids."""
        with self.db.engine.connect() as conn:
            pending = rows(conn, "SELECT * FROM audit_batches WHERE device_id = :d AND state = 'PENDING_ANCHOR'"
                                 " ORDER BY epoch, first_seq", d=DEVICE)  # fmt: skip
        done: list[str] = []
        for b in pending:
            try:
                tx, block = self._anchor(b)
            except BlockOSError as exc:
                log.warning("custody anchor deferred", extra={"batchId": b["batch_id"], "code": exc.code})
                break  # strict order: later batches wait
            with self.db.engine.begin() as conn:
                execute(conn, "UPDATE audit_batches SET state = 'ANCHORED', anchor_tx_hash = :tx, anchor_block = :blk,"
                              " anchored_at = now() WHERE batch_id = :b AND state = 'PENDING_ANCHOR'",
                        tx=tx, blk=block, b=b["batch_id"])  # fmt: skip
            done.append(b["batch_id"])
        return done

    def _anchor(self, b: dict[str, Any]) -> tuple[str, int]:
        reader = self.chain.reader()
        onchain = reader.call("AuditAnchor", "getBatch", from_hex(b["batch_id"], 32))
        if onchain[0]:  # BatchExists: the same root is an idempotent success (FAIL-07 rule)
            if to_hex(bytes(onchain[4])) != b["merkle_root"]:
                raise BlockOSError(
                    "BLK-ANCHOR-002", "a different custody batch exists on chain for this batchId"
                )
            return b["anchor_tx_hash"] or "0x" + "00" * 32, int(b["anchor_block"] or 0)
        key = self.key()
        sender = Web3.to_checksum_address(address_of(key))
        prev = b["previous_batch_root"] or ids.ZERO32
        fn = reader.contracts["AuditAnchor"].functions.anchorAuditBatch(
            from_hex(b["batch_id"], 32), ids.to_bytes32(DEVICE), from_hex(b["merkle_root"], 32), int(b["event_count"]),
            int(b["first_seq"]), int(b["last_seq"]), from_hex(b["last_chain_hash"], 32), from_hex(prev, 32),
        )  # fmt: skip
        try:
            fn.call(
                {"from": sender}
            )  # simulate: a revert is reported with its decoded error, nothing is sent
            tx = fn.build_transaction({"from": sender, "chainId": reader.deployments.chain_id,
                                       "nonce": reader.w3.eth.get_transaction_count(sender, "pending")})  # fmt: skip
            signed = Account.sign_transaction(tx, key)
            tx_hash = reader.w3.eth.send_raw_transaction(signed.raw_transaction)
            receipt = reader.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
        except BlockOSError:
            raise
        except Exception as exc:
            raise BlockOSError("BLK-ANCHOR-001", f"custody anchor failed: {str(exc)[:200]}") from exc
        if receipt["status"] != 1:
            raise BlockOSError("BLK-ANCHOR-001", "custody anchor reverted")
        return "0x" + bytes(tx_hash).hex(), int(receipt["blockNumber"])

    def seal_and_anchor(self, timeout: float = 60.0) -> list[str]:
        """Explicit seal before a report export (docs/07 section 9): the export's custody record is anchored."""
        self.seal(force=True)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.anchor_pending()
            with self.db.engine.connect() as conn:
                left = one(conn, "SELECT count(*) AS n FROM audit_batches WHERE device_id = :d AND state ="
                                 " 'PENDING_ANCHOR'", d=DEVICE)  # fmt: skip
            if not left or int(left["n"]) == 0:
                with self.db.engine.connect() as conn:
                    return [r["batch_id"] for r in rows(conn, "SELECT batch_id FROM audit_batches WHERE device_id = :d"
                                                              " AND state = 'ANCHORED' ORDER BY first_seq", d=DEVICE)]  # fmt: skip
            time.sleep(0.5)
        raise BlockOSError("BLK-ANCHOR-006", "custody batch not anchored in time (chain unreachable?)")

    def step(self) -> None:
        if self.status() != "ACTIVE":
            self.ensure_enrolled()
            return
        self.seal()
        self.anchor_pending()

    def run_forever(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.step()
            except BlockOSError as exc:
                log.warning("custody step deferred", extra={"code": exc.code})
            except Exception:
                log.exception("custody step failed", extra={"code": "BLK-ANCHOR-009"})
            stop.wait(self.poll_interval)
