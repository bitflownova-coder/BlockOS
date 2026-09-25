"""The agent's own chain access (docs/02 P4): reads through blockos_core.chain_reader, writes signed with the
device key. The backend never sends transactions on a device's behalf."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from blockos_core import ids
from blockos_core.chain_reader import ChainReader, load_deployments
from blockos_core.enums import DeviceStatus
from blockos_core.errors import BlockOSError, decode_revert, revert_data
from blockos_core.hashing import from_hex, to_hex
from blockos_core.signing import address_of
from eth_account import Account
from requests import exceptions as req_exc
from web3 import Web3
from web3.exceptions import ContractLogicError
from web3.logs import DISCARD

from .config import AgentConfig

RECEIPT_TIMEOUT_S = 60
_TRANSPORT = (req_exc.ConnectionError, req_exc.Timeout, ConnectionError, OSError)


@dataclass(frozen=True)
class DeviceRecord:
    agent: str
    epoch: int
    active: bool


@dataclass(frozen=True)
class InstallRecord:
    tx_hash: str
    block_number: int
    installation_id: str


class AgentChain:
    def __init__(self, cfg: AgentConfig) -> None:
        self.reader = ChainReader(cfg.rpc_url, load_deployments(cfg.deployments))
        self.w3 = self.reader.w3

    def device(self, device_id: str) -> DeviceRecord | None:
        t = self.reader.call("AuditAnchor", "getDevice", ids.to_bytes32(device_id))
        if not t[0]:  # Device(exists, deviceId, agent, status, epoch, ...)
            return None
        return DeviceRecord(
            Web3.to_checksum_address(t[2]), int(t[4]), DeviceStatus(t[3]) == DeviceStatus.ACTIVE
        )

    def _send(self, key: bytes, function: str, *args: Any) -> Any:
        """Simulate first (custom errors decoded, nothing sent on revert), then sign and wait for the receipt."""
        sender = Web3.to_checksum_address(address_of(key))
        call = getattr(self.reader.contracts["AuditAnchor"].functions, function)(*args)
        try:
            call.call({"from": sender})
            tx = call.build_transaction({
                "from": sender, "nonce": self.w3.eth.get_transaction_count(sender, "pending"),
                "chainId": self.reader.chain_id,
            })  # fmt: skip
            signed = Account.sign_transaction(tx, key)
            tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=RECEIPT_TIMEOUT_S)
        except ContractLogicError as exc:
            data = revert_data(exc)
            decoded = (
                decode_revert(data, self.reader.deployments.abi_dir) if data else {"code": "BLK-CHAIN-005"}
            )
            # docs/25: BLK-CHAIN-005 is the generic revert; details carry the decoded error and its specific code
            raise BlockOSError(
                "BLK-CHAIN-005", f"{function} would revert: {decoded.get('error')}", decoded
            ) from exc
        except _TRANSPORT as exc:
            raise BlockOSError(
                "BLK-CHAIN-001", "blockchain RPC unavailable", {"rpc": self.reader.rpc_url}
            ) from exc
        if receipt["status"] != 1:
            raise BlockOSError("BLK-CHAIN-005", f"{function} reverted", {"txHash": to_hex(bytes(tx_hash))})
        return receipt

    def record_installation(
        self, key: bytes, device_id: str, release_key: str, code: int, nonce: str
    ) -> InstallRecord:
        receipt = self._send(key, "recordInstallation", ids.to_bytes32(device_id), from_hex(release_key, 32),
                             code, from_hex(nonce, 32))  # fmt: skip
        events = (
            self.reader.contracts["AuditAnchor"]
            .events.InstallationRecorded()
            .process_receipt(receipt, errors=DISCARD)
        )
        if not events:  # completion needs the expected event (docs/24 section 6)
            raise BlockOSError("BLK-CHAIN-005", "InstallationRecorded event missing from the receipt")
        installation_id = to_hex(bytes(events[0]["args"]["installationId"]))
        return InstallRecord(
            to_hex(bytes(receipt["transactionHash"])), int(receipt["blockNumber"]), installation_id
        )


@dataclass(frozen=True)
class BatchRecord:
    batch_id: str
    epoch: int
    merkle_root: str
    event_count: int
    first_seq: int
    last_seq: int
    last_chain_hash: str
    previous_batch_root: str


@dataclass(frozen=True)
class DeviceChainState:
    epoch: int
    active: bool
    last_root: str
    last_seq: int


def _batch(t: Any) -> BatchRecord | None:
    if not t[0]:
        return None
    return BatchRecord(to_hex(bytes(t[1])), int(t[3]), to_hex(bytes(t[4])), int(t[5]), int(t[6]), int(t[7]),
                       to_hex(bytes(t[8])), to_hex(bytes(t[9])))  # fmt: skip


def anchor_batch(chain: AgentChain, key: bytes, device_id: str, b: dict[str, Any]) -> tuple[str, int]:
    """anchorAuditBatch with the device key (docs/06 section 7.2). Returns (txHash, block)."""
    receipt = chain._send(
        key, "anchorAuditBatch", from_hex(b["batch_id"], 32), ids.to_bytes32(device_id), from_hex(b["merkle_root"], 32),
        int(b["event_count"]), int(b["first_seq"]), int(b["last_seq"]), from_hex(b["last_chain_hash"], 32),
        from_hex(b["previous_batch_root"], 32),
    )  # fmt: skip
    return to_hex(bytes(receipt["transactionHash"])), int(receipt["blockNumber"])


def get_batch(chain: AgentChain, batch_id: str) -> BatchRecord | None:
    return _batch(chain.reader.call("AuditAnchor", "getBatch", from_hex(batch_id, 32)))


def device_state(chain: AgentChain, device_id: str) -> DeviceChainState | None:
    t = chain.reader.call("AuditAnchor", "getDevice", ids.to_bytes32(device_id))
    if not t[0]:
        return None
    return DeviceChainState(int(t[4]), int(t[3]) == 0, to_hex(bytes(t[7])), int(t[8]))


def anchored_tx(chain: AgentChain, batch_id: str) -> tuple[str | None, int | None]:
    """The BatchAnchored log of a batch (FAIL-07: the receipt was lost but the batch is on chain)."""
    contract = chain.reader.contracts["AuditAnchor"]
    start = chain.reader.deployments.contracts["AuditAnchor"].deploy_block
    try:
        logs = contract.events.BatchAnchored().get_logs(from_block=start,
                                                        argument_filters={"batchId": from_hex(batch_id, 32)})  # fmt: skip
    except (ValueError, OSError):
        return None, None
    if not logs:
        return None, None
    return to_hex(bytes(logs[0]["transactionHash"])), int(logs[0]["blockNumber"])
