"""Relayer (docs/08 section 5): serial SECURITY_ADMIN_ROLE transactions with a 4-part completion rule.

CONFIRMED only when (1) receipt status is 1, (2) the expected event is decoded from the receipt logs,
(3) a fresh getter read at the receipt block shows the expected state, and (4) the indexer has processed
that block (docs/24 section 6). Pre-check simulation failures are reported synchronously and nothing is sent.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from blockos_core import canonical, ids
from blockos_core.errors import BlockOSError, decode_revert, revert_data
from blockos_core.hashing import from_hex
from blockos_core.signing import address_of
from eth_account import Account
from eth_typing import HexStr
from requests import exceptions as req_exc
from sqlalchemy.engine import Connection
from web3 import Web3
from web3.exceptions import ContractLogicError, TimeExhausted
from web3.logs import DISCARD

from .. import custody
from ..db import Database, execute, must, one, rows
from .service import ChainService

log = logging.getLogger("relayer")
RECEIPT_TIMEOUT_S = 60


@dataclass(frozen=True)
class ActionSpec:
    contract: str
    function: str
    event: str
    args: Callable[[dict[str, Any]], list[Any]]
    verify: Callable[[ChainService, dict[str, Any], int], bool]


def _b32(value: str) -> bytes:
    return from_hex(value, 32)


def _publisher_exists(svc: ChainService, p: dict[str, Any], block: int) -> bool:
    return bool(
        svc.reader().call("PublisherRegistry", "getPublisher", ids.to_bytes32(p["publisherId"]), block=block)[
            0
        ]
    )


def _release_status(expected: int) -> Callable[[ChainService, dict[str, Any], int], bool]:
    def check(svc: ChainService, p: dict[str, Any], block: int) -> bool:
        rel = svc.reader().call("SoftwareRegistry", "getRelease", _b32(p["releaseKey"]), block=block)
        return bool(rel[0]) and int(rel[10]) == expected

    return check


def _device_enrolled(svc: ChainService, p: dict[str, Any], block: int) -> bool:
    dev = svc.reader().call("AuditAnchor", "getDevice", ids.to_bytes32(p["deviceId"]), block=block)
    return bool(dev[0]) and str(dev[2]).lower() == p["agent"].lower() and int(dev[3]) == 0  # ACTIVE


def _device_unenrolled(svc: ChainService, p: dict[str, Any], block: int) -> bool:
    dev = svc.reader().call("AuditAnchor", "getDevice", ids.to_bytes32(p["deviceId"]), block=block)
    return bool(dev[0]) and int(dev[3]) == 1 and int(dev[4]) == int(p["epoch"])  # UNENROLLED, same epoch


def _publisher_status(expected: int) -> Callable[[ChainService, dict[str, Any], int], bool]:
    def check(svc: ChainService, p: dict[str, Any], block: int) -> bool:
        pub = svc.reader().call(
            "PublisherRegistry", "getPublisher", ids.to_bytes32(p["publisherId"]), block=block
        )
        return bool(pub[0]) and int(pub[4]) == expected  # Publisher(exists, id, name, fp, status, ...)

    return check


def _key_status(expected: int) -> Callable[[ChainService, dict[str, Any], int], bool]:
    def check(svc: ChainService, p: dict[str, Any], block: int) -> bool:
        key = svc.reader().call(
            "PublisherRegistry", "getKey", Web3.to_checksum_address(p["key"]), block=block
        )
        return bool(key[0]) and int(key[3]) == expected  # SigningKey(exists, key, publisherId, status, ...)

    return check


REASONS = {"COMPROMISED": 1, "LOST": 2, "ROTATED": 3, "VULNERABLE": 5, "OTHER": 6}
ZERO_ADDRESS = "0x" + "00" * 20
DEV_CHAIN_ID = 31337
FAUCET_WEI = 10**18  # 1 ETH (docs/08 section 5, dev faucet)

ACTIONS: dict[str, ActionSpec] = {
    "registerPublisher": ActionSpec(
        "PublisherRegistry", "registerPublisher", "PublisherRegistered",
        lambda p: [ids.to_bytes32(p["publisherId"]), p["name"], _b32(p["certFingerprint"]),
                   Web3.to_checksum_address(p["initialKey"])],
        _publisher_exists,
    ),
    "approveRelease": ActionSpec(
        "SoftwareRegistry", "approveRelease", "ReleaseApproved", lambda p: [_b32(p["releaseKey"])], _release_status(1)
    ),
    "revokeRelease": ActionSpec(
        "SoftwareRegistry", "revokeRelease", "ReleaseRevoked",
        lambda p: [_b32(p["releaseKey"]), REASONS[p["reason"]]], _release_status(2),
    ),
    "suspendPublisher": ActionSpec(
        "PublisherRegistry", "suspendPublisher", "PublisherSuspended",
        lambda p: [ids.to_bytes32(p["publisherId"])], _publisher_status(1),
    ),
    "reinstatePublisher": ActionSpec(
        "PublisherRegistry", "reinstatePublisher", "PublisherReinstated",
        lambda p: [ids.to_bytes32(p["publisherId"])], _publisher_status(0),
    ),
    "revokePublisher": ActionSpec(
        "PublisherRegistry", "revokePublisher", "PublisherRevoked",
        lambda p: [ids.to_bytes32(p["publisherId"])], _publisher_status(2),
    ),
    "addKey": ActionSpec(
        "PublisherRegistry", "addKey", "KeyAdded",
        lambda p: [ids.to_bytes32(p["publisherId"]), Web3.to_checksum_address(p["key"])], _key_status(0),
    ),
    "revokeKey": ActionSpec(
        "PublisherRegistry", "revokeKey", "KeyRevoked",
        lambda p: [Web3.to_checksum_address(p["key"]), REASONS[p["reason"]],
                   Web3.to_checksum_address(p.get("replacement") or ZERO_ADDRESS)], _key_status(1),
    ),
    "enrollDevice": ActionSpec(
        "AuditAnchor", "enrollDevice", "DeviceEnrolled",
        lambda p: [ids.to_bytes32(p["deviceId"]), Web3.to_checksum_address(p["agent"])], _device_enrolled,
    ),
    "unenrollDevice": ActionSpec(
        "AuditAnchor", "unenrollDevice", "DeviceUnenrolled", lambda p: [ids.to_bytes32(p["deviceId"])],
        _device_unenrolled,
    ),
}  # fmt: skip


def action_json(row: dict[str, Any], indexed_block: int | None) -> dict[str, Any]:
    block = row.get("block_number")
    return {
        "id": str(row["id"]),
        "action": row["action"],
        "params": row["params"],
        "status": row["status"],
        "txHash": row.get("tx_hash"),
        "blockNumber": block,
        "indexedBlock": indexed_block
        if block is not None and indexed_block is not None and indexed_block >= block
        else None,
        "errorCode": row.get("error_code"),
        "errorDetail": row.get("error_detail"),
        "createdAt": canonical.format_timestamp(row["created_at"]),
        "updatedAt": canonical.format_timestamp(row["updated_at"]),
        "correlationId": str(row["correlation_id"]),
    }


class Relayer:
    def __init__(
        self, db: Database, chain: ChainService, publish: Callable[[str, str, Any, str | None], None]
    ) -> None:
        self.db = db
        self.chain = chain
        self.publish = publish
        self._send_lock = threading.Lock()
        self.poll_interval = 0.5
        self.on_confirmed: dict[str, Callable[[dict[str, Any]], None]] = {"enrollDevice": self._enrolled}

    # ------------------------------------------------------------------ enqueue (API side)
    def enqueue(self, action: str, params: dict[str, Any], idempotency_key: str, user_id: str | None,
                correlation_id: str) -> dict[str, Any]:  # fmt: skip
        """Idempotent on Idempotency-Key. Simulates first: a revert fails synchronously and nothing is queued."""
        spec = ACTIONS[action]
        with self.db.engine.begin() as conn:
            existing = one(conn, "SELECT * FROM chain_actions WHERE idempotency_key = :k", k=idempotency_key)
            if existing is not None:
                return action_json(existing, self.indexed_block(conn))
        try:
            error = self._simulate(spec, params)
        except BlockOSError as exc:
            if exc.code not in ("BLK-CHAIN-001", "BLK-CHAIN-002"):
                raise
            # FAIL-03: chain unreachable -> accept as QUEUED; _submit re-simulates before any send (FIFO on recovery)
            self.chain.reset()
            error = None
        status = "FAILED" if error else "QUEUED"
        action_id = str(uuid.uuid4())
        with self.db.engine.begin() as conn:
            execute(
                conn,
                "INSERT INTO chain_actions (id, idempotency_key, requested_by, action, params, status, error_code,"
                " error_detail, created_at, updated_at, correlation_id) VALUES (:id, :k, :u, :a, CAST(:p AS jsonb), :s,"
                " :ec, CAST(:ed AS jsonb), now(), now(), :c)",
                id=action_id, k=idempotency_key, u=user_id, a=action, p=json.dumps(params), s=status,
                ec=error["code"] if error else None, ed=json.dumps(error) if error else None, c=correlation_id,
            )  # fmt: skip
            row = one(conn, "SELECT * FROM chain_actions WHERE id = :id", id=action_id)
            row = must(row)
            actor = custody.actor_by_id(
                conn, user_id
            )  # docs/07 section 9: every relayer action is in custody
            custody.record_chain_action(conn, "CHAIN_ACTION_REQUESTED", row, actor)
            if error:
                custody.record_chain_action(conn, "CHAIN_ACTION_FAILED", row, custody.SYSTEM)
            body = action_json(row, self.indexed_block(conn))
        self.publish("chain-actions", "action.updated", body, user_id)
        if error:
            raise BlockOSError(str(error["code"]), f"transaction would revert: {error.get('error')}",
                               {**error, "chainAction": body})  # fmt: skip
        return body

    def _simulate(self, spec: ActionSpec, params: dict[str, Any]) -> dict[str, Any] | None:
        reader = self.chain.reader()
        sender = Web3.to_checksum_address(address_of(self.chain.relayer_key()))
        fn = getattr(reader.contracts[spec.contract].functions, spec.function)(*spec.args(params))
        try:
            reader._rpc(lambda: fn.call({"from": sender}))
            return None
        except ContractLogicError as exc:
            data = revert_data(exc)
            return (
                decode_revert(data, reader.deployments.abi_dir)
                if data
                else {"error": None, "code": "BLK-CHAIN-005"}
            )

    # ------------------------------------------------------------------ worker
    @staticmethod
    def indexed_block(conn: Connection) -> int | None:
        row = one(conn, "SELECT last_indexed_block FROM indexer_state WHERE id = 1")
        return int(row["last_indexed_block"]) if row else None

    def _update(self, action_id: str, **fields: Any) -> dict[str, Any]:
        sets = ", ".join(f"{k} = :{k}" if k != "error_detail" else "error_detail = CAST(:error_detail AS jsonb)"
                         for k in fields)  # fmt: skip
        if "error_detail" in fields:
            fields["error_detail"] = json.dumps(fields["error_detail"])
        with self.db.engine.begin() as conn:
            execute(
                conn,
                f"UPDATE chain_actions SET {sets}, updated_at = now() WHERE id = :id",  # noqa: S608 (column names from code)
                id=action_id,
                **fields,
            )
            row = one(conn, "SELECT * FROM chain_actions WHERE id = :id", id=action_id)
            row = must(row)
            if fields.get("status") in ("CONFIRMED", "FAILED"):
                custody.record_chain_action(conn, f"CHAIN_ACTION_{fields['status']}", row, custody.SYSTEM)
            body = action_json(row, self.indexed_block(conn))
        self.publish(
            "chain-actions", "action.updated", body, str(row["requested_by"]) if row["requested_by"] else None
        )
        return body

    def step(self) -> bool:
        """Process at most one queued action and confirm submitted ones. Returns True if work was done."""
        worked = self._confirm_submitted()
        with self.db.engine.begin() as conn:
            row = one(conn, "SELECT * FROM chain_actions WHERE status = 'QUEUED' ORDER BY created_at LIMIT 1"
                            " FOR UPDATE SKIP LOCKED")  # fmt: skip
        if row is None:
            return worked
        self._submit(row)
        return True

    def _submit(self, row: dict[str, Any]) -> None:
        action_id, params = str(row["id"]), dict(row["params"])
        spec = ACTIONS[row["action"]]
        try:
            error = self._simulate(spec, params)
        except BlockOSError:
            return  # chain unreachable: stay QUEUED (FAIL-03)
        if error:
            self._update(action_id, status="FAILED", error_code=error["code"], error_detail=error)
            return
        reader = self.chain.reader()
        key = self.chain.relayer_key()
        sender = Web3.to_checksum_address(address_of(key))
        fn = getattr(reader.contracts[spec.contract].functions, spec.function)(*spec.args(params))
        with self._send_lock:
            try:
                tx = fn.build_transaction({"from": sender, "chainId": reader.deployments.chain_id,
                                           "nonce": reader.w3.eth.get_transaction_count(sender, "pending")})  # fmt: skip
                signed = Account.sign_transaction(tx, key)
                tx_hash = "0x" + bytes(reader.w3.eth.send_raw_transaction(signed.raw_transaction)).hex()
            except (req_exc.ConnectionError, req_exc.Timeout, ConnectionError):
                return  # stays QUEUED
            except ValueError as exc:
                code = "BLK-CHAIN-007" if "insufficient funds" in str(exc).lower() else "BLK-CHAIN-010"
                self._update(
                    action_id, status="FAILED", error_code=code, error_detail={"error": str(exc)[:300]}
                )
                return
        self._update(action_id, status="SUBMITTED", tx_hash=tx_hash)
        try:
            receipt = reader.w3.eth.wait_for_transaction_receipt(HexStr(tx_hash), timeout=RECEIPT_TIMEOUT_S)
        except TimeExhausted:
            self._update(
                action_id, status="FAILED", error_code="BLK-CHAIN-006", error_detail={"txHash": tx_hash}
            )
            return
        if receipt["status"] != 1:
            self._update(
                action_id, status="FAILED", error_code="BLK-CHAIN-005", error_detail={"txHash": tx_hash}
            )
            return
        contract = reader.contracts[spec.contract]
        events = getattr(contract.events, spec.event)().process_receipt(receipt, errors=DISCARD)
        block = int(receipt["blockNumber"])
        if not events or not spec.verify(self.chain, params, block):
            self._update(action_id, status="FAILED", error_code="BLK-CHAIN-005",
                         error_detail={"txHash": tx_hash, "reason": "expected event or state not observed"})  # fmt: skip
            return
        self._update(action_id, block_number=block)  # (1)-(3) satisfied; (4) awaits the indexer

    def _confirm_submitted(self) -> bool:
        with self.db.engine.begin() as conn:
            pending = rows(conn, "SELECT * FROM chain_actions WHERE status = 'SUBMITTED'"
                                 " AND block_number IS NOT NULL")  # fmt: skip
            indexed = self.indexed_block(conn)
        done = False
        for p in pending:
            if indexed is not None and indexed >= int(p["block_number"]):
                hook = self.on_confirmed.get(str(p["action"]))
                if hook is not None:  # side effects first: CONFIRMED is only visible once they are done
                    hook({"id": str(p["id"]), "action": p["action"], "params": p["params"]})
                self._update(str(p["id"]), status="CONFIRMED")
                done = True
        return done

    def _enrolled(self, action: dict[str, Any]) -> None:
        """enrollDevice CONFIRMED: approve the request, then (chain 31337 only) fund the agent key."""
        params = action["params"]
        with self.db.engine.begin() as conn:
            execute(conn, "UPDATE enrollment_requests SET status = 'APPROVED', decided_at = now()"
                          " WHERE id = :id AND status = 'PENDING_ENROLMENT'", id=params["requestId"])  # fmt: skip
            # a re-enrolled device (new epoch) now runs the approved request's key and host metadata
            execute(conn, "UPDATE devices d SET key_fingerprint = r.key_fingerprint, hostname = r.hostname,"
                          " os_version = r.os_version, agent_version = r.agent_version FROM enrollment_requests r"
                          " WHERE r.id = :id AND d.device_id = r.device_id", id=params["requestId"])  # fmt: skip
        self.publish(
            "devices", "device.enrollment", {"deviceId": params["deviceId"], "status": "APPROVED"}, None
        )
        reader = self.chain.reader()
        if reader.deployments.chain_id != DEV_CHAIN_ID:
            log.info("dev faucet skipped (not chain 31337)", extra={"deviceId": params["deviceId"]})
            return
        agent = Web3.to_checksum_address(params["agent"])
        if int(reader.w3.eth.get_balance(agent)) < FAUCET_WEI:
            reader.w3.provider.make_request("hardhat_setBalance", [agent, hex(FAUCET_WEI)])  # type: ignore[arg-type]

    def run_forever(self, stop: threading.Event) -> None:
        interval = self.poll_interval
        while not stop.is_set():
            try:
                if not self.step():
                    stop.wait(interval)
            except Exception:  # keep the worker alive; errors are logged with context
                log.exception("relayer step failed", extra={"code": "BLK-CHAIN-005"})
                stop.wait(2.0)
            time.sleep(0)
