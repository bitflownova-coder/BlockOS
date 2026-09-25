"""Indexer (docs/08 section 6): contract events -> chain_events + read models, idempotent on (txHash, logIndex).

Projections run only when the chain_events row is newly inserted, so re-processing a range never applies an
event twice; a reindex from deployBlock reproduces the read models exactly (TEST-INT-021). Read models are for
display only: verdicts always read the chain (docs/02 P2).
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from blockos_core import ids
from blockos_core.enums import RevocationReason, VerificationCode
from blockos_core.errors import BlockOSError
from blockos_core.hashing import keccak_text, to_hex
from sqlalchemy.engine import Connection
from web3 import Web3

from ..alerts import raise_alert
from ..db import Database, execute, must, one
from .service import ChainService

log = logging.getLogger("indexer")
RANGE = 500
ZERO_ADDR = "0x" + "00" * 20
ID_ARGS = {"publisherId": "publisher_id", "softwareId": "software_id", "deviceId": "device_id"}


def _jsonable(name: str, value: Any) -> Any:
    if isinstance(value, bytes):
        if name in ID_ARGS:
            try:
                return ids.from_bytes32(value)
            except ValueError:
                return to_hex(value)
        return to_hex(value)
    if isinstance(value, str) and value.startswith("0x") and len(value) == 42:
        return value.lower()
    if name == "reason":
        return RevocationReason(int(value)).name
    return value


class Indexer:
    def __init__(
        self, db: Database, chain: ChainService, on_indexed: Callable[[int], None] | None = None
    ) -> None:
        self.db = db
        self.chain = chain
        self.on_indexed = on_indexed or (lambda _block: None)
        self.halted: BlockOSError | None = None
        self.poll_interval = 2.0  # docs/08 section 1
        self._topics: dict[str, tuple[str, str]] | None = None
        self._ts: dict[int, datetime] = {}

    # ------------------------------------------------------------------ helpers
    def topics(self) -> dict[str, tuple[str, str]]:
        if self._topics is None:
            topics: dict[str, tuple[str, str]] = {}
            for name, contract in self.chain.reader().contracts.items():
                abi: list[dict[str, Any]] = [dict(entry) for entry in contract.abi]
                for item in abi:
                    if item.get("type") == "event":
                        sig = f"{item['name']}({','.join(i['type'] for i in item['inputs'])})"
                        topics[to_hex(keccak_text(sig))] = (name, item["name"])
            self._topics = topics
        return self._topics

    def block_time(self, number: int) -> datetime:
        if number not in self._ts:
            block = self.chain.reader().w3.eth.get_block(number)
            self._ts[number] = datetime.fromtimestamp(int(block["timestamp"]), tz=UTC)
        return self._ts[number]

    def _state(self, conn: Connection) -> dict[str, Any] | None:
        return one(conn, "SELECT * FROM indexer_state WHERE id = 1")

    # ------------------------------------------------------------------ main step
    def step(self) -> int:
        """Index one range. Returns the number of new events. Raises BlockOSError when it must halt."""
        if self.halted is not None:
            raise self.halted
        reader = self.chain.reader()
        deployments = reader.deployments
        digest = self.chain.deployments_sha256()
        w3 = reader.w3
        latest = reader.block_number()
        with self.db.engine.begin() as conn:
            state = self._state(conn)
            if state is None:
                start = min(c.deploy_block for c in deployments.contracts.values()) - 1
                start_hash = to_hex(bytes(w3.eth.get_block(max(start, 0))["hash"]))
                execute(conn, "INSERT INTO indexer_state VALUES (1, :c, :d, :b, :h, now())",
                        c=deployments.chain_id, d=digest, b=start, h=start_hash)  # fmt: skip
                state = self._state(conn)
            state = must(state)
        if state["deployments_sha256"] != digest:
            self.halted = BlockOSError(
                "BLK-CHAIN-009", "deployments changed (new trust root); run scripts/reset_dev"
            )
            raise self.halted
        first = int(state["last_indexed_block"]) + 1
        if latest < first - 1:  # the chain is shorter than what was indexed: it restarted (FAIL-15)
            self.halted = BlockOSError("BLK-CHAIN-008", "chain height below the indexed block (chain restarted?)",
                                       {"block": first - 1, "latest": latest})  # fmt: skip
            raise self.halted
        if first > latest:
            return 0
        parent = to_hex(bytes(w3.eth.get_block(first)["parentHash"]))
        if parent != state["last_indexed_block_hash"]:
            self.halted = BlockOSError("BLK-CHAIN-008", "indexer parent-hash mismatch (chain restarted?)",
                                       {"block": first})  # fmt: skip
            raise self.halted
        last = min(latest, first + RANGE - 1)
        addresses = [Web3.to_checksum_address(c.address) for c in deployments.contracts.values()]
        logs = w3.eth.get_logs({"fromBlock": first, "toBlock": last, "address": addresses})
        new = 0
        with self.db.engine.begin() as conn:
            for entry in sorted(logs, key=lambda e: (int(e["blockNumber"]), int(e["logIndex"]))):
                new += self._apply(conn, entry)
            last_hash = to_hex(bytes(w3.eth.get_block(last)["hash"]))
            execute(conn, "UPDATE indexer_state SET last_indexed_block = :b, last_indexed_block_hash = :h,"
                          " updated_at = now() WHERE id = 1", b=last, h=last_hash)  # fmt: skip
        self.on_indexed(last)
        return new

    def _apply(self, conn: Connection, entry: Any) -> int:
        topic0 = to_hex(bytes(entry["topics"][0]))
        known = self.topics().get(topic0)
        if known is None:
            return 0
        contract_name, event_name = known
        contract = self.chain.reader().contracts[contract_name]
        decoded = getattr(contract.events, event_name)().process_log(entry)
        args = {k: _jsonable(k, v) for k, v in dict(decoded["args"]).items()}
        block = int(entry["blockNumber"])
        tx = to_hex(bytes(entry["transactionHash"]))
        ts = self.block_time(block)
        inserted = execute(
            conn,
            "INSERT INTO chain_events (tx_hash, log_index, block_number, block_hash, block_timestamp, contract,"
            " event_name, args, publisher_id, software_id, release_key, device_id, actor) VALUES (:tx, :li, :bn, :bh,"
            " :ts, :c, :e, CAST(:a AS jsonb), :pid, :sid, :rk, :did, :actor) ON CONFLICT DO NOTHING",
            tx=tx, li=int(entry["logIndex"]), bn=block, bh=to_hex(bytes(entry["blockHash"])), ts=ts,
            c=contract_name, e=event_name, a=json.dumps(args), pid=args.get("publisherId"),
            sid=args.get("softwareId"), rk=args.get("releaseKey"), did=args.get("deviceId"),
            actor=args.get("actor"),
        )  # fmt: skip
        if inserted:
            self._project(conn, event_name, args, block, tx, ts)
        return inserted

    # ------------------------------------------------------------------ projections (docs/04 section 3.3)
    def _project(
        self, conn: Connection, event: str, a: dict[str, Any], block: int, tx: str, ts: datetime
    ) -> None:
        if event == "PublisherRegistered":
            fp = a["certFingerprint"] if a["certFingerprint"] != ids.ZERO32 else None
            execute(conn, "INSERT INTO publishers VALUES (:p, :n, :fp, 'ACTIVE', :ts, :ts, :tx, :b, :b)"
                          " ON CONFLICT DO NOTHING", p=a["publisherId"], n=a["name"], fp=fp, ts=ts, tx=tx, b=block)  # fmt: skip
        elif event in ("PublisherSuspended", "PublisherReinstated", "PublisherRevoked"):
            status = {
                "PublisherSuspended": "SUSPENDED",
                "PublisherReinstated": "ACTIVE",
                "PublisherRevoked": "REVOKED",
            }
            execute(conn, "UPDATE publishers SET status = :s, status_changed_at = :ts, last_event_block = :b"
                          " WHERE publisher_id = :p", s=status[event], ts=ts, b=block, p=a["publisherId"])  # fmt: skip
        elif event == "KeyAdded":
            execute(conn, "INSERT INTO publisher_keys (key_address, publisher_id, status, added_at, added_tx_hash)"
                          " VALUES (:k, :p, 'ACTIVE', :ts, :tx) ON CONFLICT DO NOTHING",
                    k=a["key"], p=a["publisherId"], ts=ts, tx=tx)  # fmt: skip
        elif event == "KeyRevoked":
            revoked_at = datetime.fromtimestamp(int(a["revokedAt"]), tz=UTC)
            replacement = a["replacement"] if a["replacement"] != ZERO_ADDR else None
            execute(conn, "UPDATE publisher_keys SET status = 'REVOKED', revoked_at = :ra, revocation_reason = :r,"
                          " replacement_address = :rep, revoked_tx_hash = :tx WHERE key_address = :k",
                    ra=revoked_at, r=a["reason"], rep=replacement, tx=tx, k=a["key"])  # fmt: skip
        elif event == "SoftwareRegistered":
            execute(conn, "INSERT INTO software (software_id, publisher_id, name, registered_at, registered_tx_hash)"
                          " VALUES (:s, :p, :n, :ts, :tx) ON CONFLICT DO NOTHING",
                    s=a["softwareId"], p=a["publisherId"], n=a["name"], ts=ts, tx=tx)  # fmt: skip
        elif event == "ReleaseRegistered":
            rel = self.chain.reader().call("SoftwareRegistry", "getRelease", bytes.fromhex(a["releaseKey"][2:]),
                                           block=block)  # fmt: skip
            prev = a["previousReleaseKey"] if a["previousReleaseKey"] != ids.ZERO32 else None
            execute(
                conn,
                "INSERT INTO releases (release_key, software_id, release_sequence, version, file_hash,"
                " previous_release_key, publisher_id, signer, signature, status, registered_at, registered_tx_hash,"
                " registered_block, last_event_block) VALUES (:k, :s, :q, :v, :f, :prev, :p, :sg, :sig, 'PENDING',"
                " :ts, :tx, :b, :b) ON CONFLICT DO NOTHING",
                k=a["releaseKey"], s=a["softwareId"], q=int(a["releaseSequence"]), v=a["version"], f=a["fileHash"],
                prev=prev, p=ids.from_bytes32(rel[7]), sg=a["signer"], sig=to_hex(bytes(rel[9])), ts=ts, tx=tx,
                b=block,
            )  # fmt: skip
            execute(conn, "INSERT INTO release_signers VALUES (:k, 0, :sg, :tx, :b, :ts) ON CONFLICT DO NOTHING",
                    k=a["releaseKey"], sg=a["signer"], tx=tx, b=block, ts=ts)  # fmt: skip
            execute(conn, "UPDATE software SET last_sequence = :q, last_release_key = :k WHERE software_id = :s",
                    q=int(a["releaseSequence"]), k=a["releaseKey"], s=a["softwareId"])  # fmt: skip
        elif event == "ReleaseReSigned":
            rel = self.chain.reader().call("SoftwareRegistry", "getRelease", bytes.fromhex(a["releaseKey"][2:]),
                                           block=block)  # fmt: skip
            execute(conn, "UPDATE releases SET signer = :sg, signature = :sig, status = 'PENDING', approved_at = NULL,"
                          " approved_by = NULL, last_event_block = :b WHERE release_key = :k",
                    sg=a["newSigner"], sig=to_hex(bytes(rel[9])), b=block, k=a["releaseKey"])  # fmt: skip
            # separate parameters: one :k used as both a value and a comparison is ambiguous for PostgreSQL
            execute(conn, "INSERT INTO release_signers SELECT :k, count(*), :sg, :tx, :b, :ts FROM release_signers"
                          " WHERE release_key = :k_where", k=a["releaseKey"], k_where=a["releaseKey"],
                    sg=a["newSigner"], tx=tx, b=block, ts=ts)  # fmt: skip
        elif event == "ReleaseApproved":
            execute(conn, "UPDATE releases SET status = 'APPROVED', approved_at = :ts, approved_by = :actor,"
                          " last_event_block = :b WHERE release_key = :k", ts=ts, actor=a["actor"], b=block,
                    k=a["releaseKey"])  # fmt: skip
        elif event == "ReleaseRevoked":
            execute(conn, "UPDATE releases SET status = 'REVOKED', revoked_at = :ts, revoke_reason = :r,"
                          " revoked_by = :actor, last_event_block = :b WHERE release_key = :k",
                    ts=ts, r=a["reason"], actor=a["actor"], b=block, k=a["releaseKey"])  # fmt: skip
        elif event == "DeviceEnrolled":
            prior = one(conn, "SELECT epoch FROM devices WHERE device_id = :d", d=a["deviceId"])
            execute(conn, "INSERT INTO devices (device_id, lifecycle_status, epoch, agent_address, enrolled_at,"
                          " enrolled_tx_hash) VALUES (:d, 'ACTIVE', :e, :a, :ts, :tx) ON CONFLICT (device_id) DO UPDATE"
                          " SET lifecycle_status = 'ACTIVE', epoch = :e, agent_address = :a, enrolled_at = :ts,"
                          " enrolled_tx_hash = :tx, disabled_at = NULL, disabled_tx_hash = NULL",
                    d=a["deviceId"], e=int(a["epoch"]), a=a["agent"], ts=ts, tx=tx)  # fmt: skip
            if prior is not None and 0 < int(prior["epoch"]) < int(a["epoch"]):
                self._new_epoch(conn, a["deviceId"], int(a["epoch"]))
        elif event == "DeviceUnenrolled":
            execute(conn, "UPDATE devices SET lifecycle_status = 'DISABLED', disabled_at = :ts, disabled_tx_hash = :tx"
                          " WHERE device_id = :d AND epoch = :e", d=a["deviceId"], e=int(a["epoch"]), ts=ts, tx=tx)  # fmt: skip
        elif event == "InstallationRecorded":
            code = VerificationCode(int(a["code"])).name
            execute(conn, "INSERT INTO installations VALUES (:i, :d, :e, :rk, :c, :n, :ts, :tx, :b) ON CONFLICT DO NOTHING",
                    i=a["installationId"], d=a["deviceId"], e=int(a["epoch"]), rk=a["releaseKey"],
                    c=code, n=a["installNonce"], ts=ts, tx=tx, b=block)  # fmt: skip
            if code == "TRUSTED":
                self._managed_software(conn, a["deviceId"], a["releaseKey"], ts)
        elif event == "BatchAnchored":
            # chain_confirmed only when the anchored root equals the reported one (docs/08 API-INGEST-02);
            # the advisory lock serialises with a concurrent batch report (API-INGEST-02 takes the same lock)
            execute(conn, "SELECT pg_advisory_xact_lock(hashtext(:b))", b=a["batchId"])
            execute(conn, "UPDATE audit_batches SET chain_confirmed = TRUE, anchor_tx_hash = :tx, anchor_block = :b,"
                          " anchored_at = COALESCE(anchored_at, :ts), state = CASE WHEN state IN ('SEALED',"
                          "'PENDING_ANCHOR','FAILED_ANCHOR') THEN 'ANCHORED' ELSE state END"
                          " WHERE batch_id = :bid AND merkle_root = :root",
                    tx=tx, b=block, ts=ts, bid=a["batchId"], root=a["merkleRoot"])  # fmt: skip

    def _new_epoch(self, conn: Connection, device_id: str, epoch: int) -> None:
        """Re-enrolment (docs/06 section 8.1): sequences restart at 1, so the per-epoch read-model columns reset,
        and ALR-15 is raised (it dedupes with the agent's SEQUENCE_RESET event on `{deviceId}|{epoch}`)."""
        execute(conn, "UPDATE devices SET last_ingested_seq = NULL, last_reported_seq = NULL,"
                      " last_reported_batch_id = NULL, health_status = 'UNKNOWN', collectors = '{}'::jsonb"
                      " WHERE device_id = :d", d=device_id)  # fmt: skip
        raise_alert(conn, rule="ALR-15", severity="HIGH",
                    title=f"Agent re-enrolled / sequence reset: {device_id} epoch {epoch}",
                    description=f"{device_id} was enrolled again on chain as epoch {epoch}; its audit sequence restarts"
                                " at 1. Review why the previous epoch ended.",
                    dedupe_key=f"{device_id}|{epoch}", device_id=device_id)  # fmt: skip

    @staticmethod
    def _managed_software(conn: Connection, device_id: str, release_key: str, ts: datetime) -> None:
        """Minimal device_software for a BlockOS-installed item (docs/05 section 6). The key is derived from the
        softwareId until the M5 registry collector links managed items to their Uninstall entries."""
        execute(
            conn,
            "INSERT INTO device_software (device_id, software_key, display_name, display_version, publisher_name,"
            " first_seen_at, last_seen_at, is_baseline, managed_release_key, trust_category, current_verdict,"
            " verdict_checked_at) SELECT :d, encode(sha256(convert_to('blockos-managed/' || r.software_id, 'UTF8')),"
            " 'hex'), s.name, r.version, p.name, :ts, :ts, FALSE, r.release_key, 'TRUSTED', 'TRUSTED', :ts"
            " FROM releases r JOIN software s ON s.software_id = r.software_id"
            " JOIN publishers p ON p.publisher_id = s.publisher_id WHERE r.release_key = :rk"
            " ON CONFLICT (device_id, software_key) DO UPDATE SET display_version = EXCLUDED.display_version,"
            " managed_release_key = EXCLUDED.managed_release_key, last_seen_at = EXCLUDED.last_seen_at,"
            " removed_at = NULL, trust_category = 'TRUSTED', current_verdict = 'TRUSTED',"
            " verdict_checked_at = EXCLUDED.verdict_checked_at"
            " WHERE (SELECT release_sequence FROM releases WHERE release_key = device_software.managed_release_key)"
            " <= (SELECT release_sequence FROM releases WHERE release_key = EXCLUDED.managed_release_key)",
            d=device_id, rk=release_key, ts=ts,
        )  # fmt: skip

    def run_forever(self, stop: threading.Event) -> None:
        interval = self.poll_interval
        while not stop.is_set():
            try:
                while self.step() or self._behind():
                    if stop.is_set():
                        return
            except BlockOSError as exc:
                if self.halted is not None:
                    log.error("indexer halted", extra={"code": exc.code})
                    stop.wait(10.0)
                    continue
                self.chain.reset()  # chain unreachable (FAIL-03): retry later
            except Exception:
                log.exception("indexer step failed", extra={"code": "BLK-CHAIN-011"})
            stop.wait(interval)

    def _behind(self) -> bool:
        with self.db.engine.connect() as conn:
            state = self._state(conn)
        try:
            return state is not None and int(state["last_indexed_block"]) < self.chain.reader().block_number()
        except BlockOSError:
            return False
