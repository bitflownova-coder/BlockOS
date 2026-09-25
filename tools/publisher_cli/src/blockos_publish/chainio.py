"""The publisher CLI's own transaction sender (docs/14 section 2): reads via blockos_core.chain_reader,
writes are signed locally with the publisher's key and never pass through the backend (docs/02 P4)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blockos_core.chain_reader import ChainReader, load_deployments
from blockos_core.errors import BlockOSError, decode_revert, revert_data
from blockos_core.signing import address_of
from eth_account import Account
from requests import exceptions as req_exc
from web3 import Web3
from web3.exceptions import ContractLogicError

RECEIPT_TIMEOUT_S = 60


def default_rpc() -> str:
    return os.environ.get("BLOCKOS_RPC_URL", "http://127.0.0.1:8545")


def default_deployments() -> Path:
    return Path(os.environ.get("BLOCKOS_DEPLOYMENTS", "deployments/localhost.json"))


@dataclass
class TxResult:
    tx_hash: str
    block_number: int
    status: int
    logs: list[Any]


class ChainIO:
    def __init__(self, rpc_url: str, deployments_path: Path) -> None:
        self.deployments = load_deployments(deployments_path)
        self.reader = ChainReader(rpc_url, self.deployments)
        self.abi_dir = self.deployments.abi_dir
        self.w3 = self.reader.w3

    def check(self) -> None:
        try:
            self.reader.check()
        except BlockOSError as exc:
            if exc.code in ("BLK-CHAIN-001", "BLK-CHAIN-002"):
                raise BlockOSError("BLK-CLI-008", "chain unreachable", {"cause": exc.code}) from exc
            raise

    def contract(self, name: str) -> Any:
        return self.reader.contracts[name]

    def send(self, key: bytes, contract: str, function: str, *args: Any) -> TxResult:
        """Simulate (decode custom errors before sending), then sign and send; wait for the receipt."""
        sender = Web3.to_checksum_address(address_of(key))
        call = getattr(self.contract(contract).functions, function)(*args)
        try:
            call.call({"from": sender})
            tx = call.build_transaction(
                {
                    "from": sender,
                    "nonce": self.w3.eth.get_transaction_count(sender, "pending"),
                    "chainId": self.deployments.chain_id,
                }
            )
        except ContractLogicError as exc:  # ContractCustomError is a subclass
            data = revert_data(exc)
            decoded = (
                decode_revert(data, self.abi_dir)
                if data
                else {"error": None, "code": "BLK-CHAIN-005", "args": {}}
            )
            raise BlockOSError(
                "BLK-CLI-005", f"transaction would revert: {decoded['error'] or exc}", decoded
            ) from exc
        except (req_exc.ConnectionError, req_exc.Timeout, ConnectionError) as exc:
            raise BlockOSError("BLK-CLI-008", "chain unreachable") from exc
        signed = Account.sign_transaction(tx, key)
        try:
            tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=RECEIPT_TIMEOUT_S)
        except (req_exc.ConnectionError, req_exc.Timeout, ConnectionError) as exc:
            raise BlockOSError("BLK-CLI-008", "chain unreachable while sending") from exc
        if receipt["status"] != 1:
            raise BlockOSError("BLK-CLI-005", "transaction reverted", {"txHash": "0x" + bytes(tx_hash).hex()})
        return TxResult("0x" + bytes(tx_hash).hex(), int(receipt["blockNumber"]), 1, list(receipt["logs"]))
