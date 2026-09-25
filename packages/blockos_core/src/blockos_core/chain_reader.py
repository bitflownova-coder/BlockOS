"""Read-only chain access pinned to one block (docs/05 section 1.3, docs/03 section 9).

Every trust verdict reads the contracts through this module; PostgreSQL is never consulted (docs/02 P2).
Errors surface as BlockOSError with BLK-CHAIN-001 (unreachable), -002 (timeout), -003 (chain id),
-004 (missing code / bad deployments file).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from requests import exceptions as req_exc
from web3 import Web3
from web3.providers.rpc import HTTPProvider

from .enums import KeyStatus, PublisherStatus, ReleaseStatus, RevocationReason
from .errors import BlockOSError
from .hashing import from_hex, to_hex
from .ids import ZERO32

CALL_TIMEOUT_S = 3.0
SNAPSHOT_BUDGET_S = 5.0
RETRY_DELAY_S = 0.25
CONTRACT_NAMES = ("PublisherRegistry", "SoftwareRegistry", "AuditAnchor")
T = TypeVar("T")
# The frozen ABI snapshot lives beside this package: packages/abi (docs/26 section 4).
ABI_DIR = Path(__file__).resolve().parents[3] / "abi"


@dataclass(frozen=True)
class ContractRef:
    address: str
    deploy_block: int


@dataclass(frozen=True)
class Deployments:
    chain_id: int
    abi_version: str
    contracts: dict[str, ContractRef]
    path: Path

    @property
    def abi_dir(self) -> Path:
        return ABI_DIR


def load_deployments(path: Path) -> Deployments:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        contracts = {
            name: ContractRef(
                str(data["contracts"][name]["address"]), int(data["contracts"][name]["deployBlock"])
            )
            for name in CONTRACT_NAMES
        }
        return Deployments(int(data["chainId"]), str(data["abiVersion"]), contracts, path)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise BlockOSError("BLK-CHAIN-004", f"invalid deployments file {path}", {"error": str(exc)}) from exc


def load_abi(abi_dir: Path, name: str) -> list[dict[str, Any]]:
    data = json.loads((abi_dir / f"{name}.json").read_text(encoding="utf-8"))
    return list(data["abi"])


@dataclass(frozen=True)
class PublisherRecord:
    publisher_id: str
    name: str
    cert_fingerprint: str
    status: PublisherStatus
    registered_at: int
    status_changed_at: int


@dataclass(frozen=True)
class KeyRecord:
    key: str
    publisher_id: str
    status: KeyStatus
    added_at: int
    revoked_at: int
    reason: RevocationReason
    replacement: str


@dataclass(frozen=True)
class ReleaseRecord:
    release_key: str
    software_id: str
    release_sequence: int
    version: str
    file_hash: str
    previous_release_key: str
    publisher_id: str
    signer: str
    signature: str
    status: ReleaseStatus
    registered_at: int
    approved_at: int
    revoked_at: int
    revoke_reason: RevocationReason


@dataclass(frozen=True)
class ChainSnapshot:
    """Trust state read at one block (docs/05 section 1.3)."""

    block_number: int
    chain_id: int
    software_registry: str
    resolved_release_key: str | None
    release: ReleaseRecord | None
    publisher: PublisherRecord | None
    signer_key: KeyRecord | None
    signer_history: list[str] = field(default_factory=list)


def _h(value: bytes) -> str:
    return to_hex(bytes(value))


def publisher_from_tuple(t: Any) -> PublisherRecord | None:
    if not t[0]:
        return None
    return PublisherRecord(_h(t[1]), str(t[2]), _h(t[3]), PublisherStatus(t[4]), int(t[5]), int(t[6]))


def key_from_tuple(t: Any) -> KeyRecord | None:
    if not t[0]:
        return None
    return KeyRecord(
        Web3.to_checksum_address(t[1]), _h(t[2]), KeyStatus(t[3]), int(t[4]), int(t[5]), RevocationReason(t[6]),
        Web3.to_checksum_address(t[7]),
    )  # fmt: skip


def release_from_tuple(t: Any) -> ReleaseRecord | None:
    if not t[0]:
        return None
    return ReleaseRecord(
        release_key=_h(t[1]),
        software_id=_h(t[2]),
        release_sequence=int(t[3]),
        version=str(t[4]),
        file_hash=_h(t[5]),
        previous_release_key=_h(t[6]),
        publisher_id=_h(t[7]),
        signer=Web3.to_checksum_address(t[8]),
        signature=_h(t[9]),
        status=ReleaseStatus(t[10]),
        registered_at=int(t[11]),
        approved_at=int(t[12]),
        revoked_at=int(t[13]),
        revoke_reason=RevocationReason(t[14]),
    )


class ChainReader:
    """Pinned-block reader for the three BlockOS contracts."""

    def __init__(self, rpc_url: str, deployments: Deployments, abi_dir: Path | None = None) -> None:
        self.rpc_url = rpc_url
        self.deployments = deployments
        self.w3 = Web3(HTTPProvider(rpc_url, request_kwargs={"timeout": CALL_TIMEOUT_S}))
        directory = abi_dir or deployments.abi_dir
        self.contracts = {
            name: self.w3.eth.contract(
                address=Web3.to_checksum_address(deployments.contracts[name].address),
                abi=load_abi(directory, name),
            )
            for name in CONTRACT_NAMES
        }

    @property
    def chain_id(self) -> int:
        return self.deployments.chain_id

    @property
    def software_registry(self) -> str:
        return str(self.contracts["SoftwareRegistry"].address)

    def _rpc(self, fn: Callable[[], T], deadline: float | None = None) -> T:
        """One call with a single retry; maps transport failures to BLK-CHAIN-001/002."""
        for attempt in range(2):
            if deadline is not None and time.monotonic() > deadline:
                raise BlockOSError("BLK-CHAIN-002", "chain snapshot exceeded its 5 s budget")
            try:
                return fn()
            except req_exc.Timeout as exc:
                if attempt == 1:
                    raise BlockOSError("BLK-CHAIN-002", "RPC timeout", {"rpc": self.rpc_url}) from exc
            except (req_exc.ConnectionError, ConnectionError, OSError) as exc:
                if attempt == 1:
                    raise BlockOSError(
                        "BLK-CHAIN-001", "blockchain RPC unavailable", {"rpc": self.rpc_url}
                    ) from exc
            time.sleep(RETRY_DELAY_S)
        raise AssertionError("unreachable")

    def check(self) -> None:
        """Refuse to operate on the wrong chain or a missing deployment (docs/03 section 9)."""
        chain_id = self._rpc(lambda: int(self.w3.eth.chain_id))
        if chain_id != self.deployments.chain_id:
            raise BlockOSError(
                "BLK-CHAIN-003",
                "chain id mismatch",
                {"expected": self.deployments.chain_id, "actual": chain_id},
            )
        for name, contract in self.contracts.items():
            address = contract.address

            def get_code(addr: Any = address) -> bytes:
                return bytes(self.w3.eth.get_code(addr))

            code = self._rpc(get_code)
            if len(code) == 0:
                raise BlockOSError(
                    "BLK-CHAIN-004", f"no contract code for {name}", {"address": contract.address}
                )

    def block_number(self) -> int:
        return self._rpc(lambda: int(self.w3.eth.block_number))

    def call(self, contract: str, function: str, *args: Any, block: int | str = "latest") -> Any:
        fn = getattr(self.contracts[contract].functions, function)
        return self._rpc(lambda: fn(*args).call(block_identifier=block))

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        """Resolve the release (hint or releaseByFileHash) and read its trust state at one block."""
        deadline = time.monotonic() + SNAPSHOT_BUDGET_S
        block = self._rpc(lambda: int(self.w3.eth.block_number), deadline)
        sr = self.contracts["SoftwareRegistry"].functions
        pr = self.contracts["PublisherRegistry"].functions

        def at(call: Any) -> Any:
            return self._rpc(lambda: call.call(block_identifier=block), deadline)

        key = release_key_hint
        if key is None:
            by_hash = _h(at(sr.releaseByFileHash(from_hex(file_hash, 32))))
            key = None if by_hash == ZERO32 else by_hash
        release = release_from_tuple(at(sr.getRelease(from_hex(key, 32)))) if key else None
        publisher = signer_key = None
        history: list[str] = []
        if release is not None:
            publisher = publisher_from_tuple(at(pr.getPublisher(from_hex(release.publisher_id, 32))))
            signer_key = key_from_tuple(at(pr.getKey(release.signer)))
            history = [
                Web3.to_checksum_address(a) for a in at(sr.signerHistory(from_hex(release.release_key, 32)))
            ]
        return ChainSnapshot(
            block, self.chain_id, self.software_registry, key, release, publisher, signer_key, history
        )
