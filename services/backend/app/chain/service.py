"""ChainService: lazily-loaded ChainReader, relayer key and chain status (docs/08 sections 4.11, 5)."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from blockos_core.chain_reader import ChainReader, Deployments, load_deployments
from blockos_core.errors import BlockOSError
from blockos_core.hashing import sha256_hex
from blockos_core.signing import address_of, load_keystore
from web3 import Web3

from ..config import Settings

LAG_BLOCKS = 5  # LAGGING when the indexer is more than 5 blocks behind (docs/09 section 1)


class ChainService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._lock = threading.Lock()
        self._reader: ChainReader | None = None
        self._relayer_key: bytes | None = None

    @property
    def relayer_keystore(self) -> Path:
        return self.settings.data_dir / "keys" / "backend" / "relayer.json"

    def deployments(self) -> Deployments:
        if not self.settings.deployments_path.exists():
            raise BlockOSError("BLK-CHAIN-004", "deployments file missing; run scripts/bootstrap_dev")
        return load_deployments(self.settings.deployments_path)

    def deployments_sha256(self) -> str:
        return sha256_hex(self.settings.deployments_path.read_bytes())

    def reader(self) -> ChainReader:
        with self._lock:
            if self._reader is None:
                self._reader = ChainReader(self.settings.rpc_url, self.deployments())
            return self._reader

    def reset(self) -> None:
        with self._lock:
            self._reader = None

    def relayer_key(self) -> bytes:
        with self._lock:
            if self._relayer_key is None:
                if not self.relayer_keystore.exists():
                    raise BlockOSError("BLK-CHAIN-004", "relayer keystore missing; run scripts/bootstrap_dev")
                self._relayer_key = load_keystore(self.relayer_keystore, self.settings.keystore_pass)
            return self._relayer_key

    def relayer_address(self) -> str | None:
        try:
            return address_of(self.relayer_key())
        except (BlockOSError, ValueError):
            return None

    def status(self, indexed_block: int | None) -> dict[str, Any]:
        """API-SYS-03 payload. Never raises: an unreachable chain is reported as OFFLINE."""
        out: dict[str, Any] = {
            "chainId": None, "latestBlock": None, "indexedBlock": indexed_block, "status": "OFFLINE",
            "contracts": {}, "relayerAddress": self.relayer_address(), "relayerBalanceWei": None,
            "custodyDeviceStatus": None,
        }  # fmt: skip
        try:
            reader = self.reader()
            out["chainId"] = reader.deployments.chain_id
            out["contracts"] = {n: c.address for n, c in reader.deployments.contracts.items()}
            latest = reader.block_number()
            out["latestBlock"] = latest
            lag = latest - indexed_block if indexed_block is not None else latest
            out["status"] = "LAGGING" if lag > LAG_BLOCKS else "ONLINE"
            if out["relayerAddress"]:
                out["relayerBalanceWei"] = str(
                    reader.w3.eth.get_balance(Web3.to_checksum_address(out["relayerAddress"]))
                )
        except BlockOSError:
            pass
        return out
