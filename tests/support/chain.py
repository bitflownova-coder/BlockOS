"""Shared chain test harness (TEST-INT-*, TEST-CLI-*, TEST-API-*): live Hardhat node, fresh contract instances.

Contracts are deployed from Hardhat accounts #10 (admin) and #11 (security admin) so the dev/demo deployment
(accounts #0/#1, deterministic addresses) is never touched. Transactions from generated keys are signed
locally; Hardhat's unlocked accounts are used only for admin actions and funding.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.chain_reader import ChainReader, load_deployments
from blockos_core.errors import decode_revert, revert_data
from blockos_core.hashing import to_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from eth_account import Account
from web3 import Web3
from web3.exceptions import ContractLogicError

REPO = Path(__file__).resolve().parents[2]
ARTIFACTS = REPO / "contracts" / "artifacts" / "contracts"
ABI_DIR = REPO / "packages" / "abi"
RPC = "http://127.0.0.1:8545"


def node_up(rpc: str = RPC) -> bool:
    try:
        return Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 2})).eth.chain_id == 31337
    except Exception:
        return False


@dataclass
class Chain:
    w3: Web3
    admin: str
    sec: str
    contracts: dict[str, Any]
    deployments_path: Path
    reader: ChainReader

    def fund(self, address: str, ether: int = 10) -> None:
        tx = self.w3.eth.send_transaction(
            {"from": self.admin, "to": address, "value": Web3.to_wei(ether, "ether")}
        )
        self.w3.eth.wait_for_transaction_receipt(tx)

    def admin_tx(self, contract: str, fn: str, *args: Any) -> Any:
        tx = getattr(self.contracts[contract].functions, fn)(*args).transact({"from": self.sec})
        return self.w3.eth.wait_for_transaction_receipt(tx)

    def key_tx(self, key: bytes, contract: str, fn: str, *args: Any) -> Any:
        sender = address_of(key)
        call = getattr(self.contracts[contract].functions, fn)(*args)
        try:
            call.call({"from": sender})
        except ContractLogicError as exc:
            decoded = decode_revert(revert_data(exc) or "0x00000000", ABI_DIR)
            raise RevertedError(str(decoded["error"]), str(decoded["code"])) from exc
        tx = call.build_transaction(
            {"from": sender, "nonce": self.w3.eth.get_transaction_count(sender), "chainId": 31337}
        )
        signed = Account.sign_transaction(tx, key)
        return self.w3.eth.wait_for_transaction_receipt(
            self.w3.eth.send_raw_transaction(signed.raw_transaction)
        )

    def new_key(self) -> bytes:
        key = bytes(Account.create().key)
        self.fund(address_of(key))
        return key

    def register_release(
        self, key: bytes, software: str, seq: int, version: str, file_hash: str, prev: str
    ) -> str:
        sw = ids.to_bytes32_hex(software)
        fields = ReleaseFields(sw, seq, version, file_hash, prev)
        sig = sign_digest(key, release_digest(31337, self.reader.software_registry, fields))
        self.key_tx(key, "SoftwareRegistry", "registerRelease", ids.to_bytes32(software), seq, version,
                    bytes.fromhex(file_hash[2:]), bytes.fromhex(prev[2:]), bytes.fromhex(sig[2:]))  # fmt: skip
        return ids.release_key(sw, seq)


class RevertedError(Exception):
    def __init__(self, name: str, code: str) -> None:
        super().__init__(f"{name} ({code})")
        self.name = name
        self.code = code


def _artifact(name: str) -> dict[str, Any]:
    return json.loads((ARTIFACTS / f"{name}.sol" / f"{name}.json").read_text(encoding="utf-8"))


def deploy_fresh(tmp_dir: Path, extra_security_admin: str | None = None, rpc: str = RPC) -> Chain:
    w3 = Web3(Web3.HTTPProvider(rpc))
    admin, sec = w3.eth.accounts[10], w3.eth.accounts[11]
    # The dev node lives across many test runs: top up the harness accounts (never #0/#1, the dev/demo roots).
    for account in (admin, sec):
        w3.provider.make_request("hardhat_setBalance", [account, hex(10**24)])  # type: ignore[arg-type]
    contracts: dict[str, Any] = {}
    refs: dict[str, Any] = {}
    for name, args in (
        ("PublisherRegistry", [admin, sec]),
        ("SoftwareRegistry", [admin, sec, "PR"]),
        ("AuditAnchor", [admin, sec]),
    ):
        art = _artifact(name)
        real_args = [contracts["PublisherRegistry"].address if a == "PR" else a for a in args]
        tx = (
            w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
            .constructor(*real_args)
            .transact({"from": admin})
        )
        receipt = w3.eth.wait_for_transaction_receipt(tx)
        contracts[name] = w3.eth.contract(address=receipt.contractAddress, abi=art["abi"])
        refs[name] = {"address": receipt.contractAddress, "deployBlock": receipt.blockNumber}
    if extra_security_admin:  # e.g. a relayer key the backend can sign with
        role = Web3.keccak(text="SECURITY_ADMIN_ROLE")
        for contract in contracts.values():
            w3.eth.wait_for_transaction_receipt(
                contract.functions.grantRole(role, extra_security_admin).transact({"from": admin})
            )
        w3.eth.wait_for_transaction_receipt(
            w3.eth.send_transaction(
                {"from": admin, "to": extra_security_admin, "value": Web3.to_wei(100, "ether")}
            )
        )
    path = tmp_dir / "deployments.json"
    path.write_text(
        json.dumps({"chainId": 31337, "abiVersion": "1.0.0", "contracts": refs}), encoding="utf-8"
    )
    reader = ChainReader(rpc, load_deployments(path), abi_dir=ABI_DIR)
    return Chain(w3, admin, sec, contracts, path, reader)


def fresh_chain_or_skip(tmp_path: Path) -> Chain:
    if not node_up():
        pytest.skip("Hardhat node not running on 127.0.0.1:8545 (run scripts/bootstrap_dev)")
    return deploy_fresh(tmp_path)


def hex32(value: bytes) -> str:
    return to_hex(value)
