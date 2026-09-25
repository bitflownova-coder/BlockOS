"""In-memory chain for agent/gatekeeper unit tests: real signatures and manifests, mutable trust state.

It implements the snapshot source protocol used by blockos_core.verification.evaluate(), so the gatekeeper runs
the real verdict logic; only the RPC transport is replaced. Integration tests use the live Hardhat node instead.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from blockos_core import ids
from blockos_core.chain_reader import ChainSnapshot, KeyRecord, PublisherRecord, ReleaseRecord
from blockos_core.enums import KeyStatus, PublisherStatus, ReleaseStatus, RevocationReason
from blockos_core.errors import BlockOSError
from blockos_core.hashing import keccak_text, sha256_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from blockos_core.verification import ReleaseManifest

CHAIN_ID = 31337
REGISTRY = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"
KEY_A = keccak_text("BlockOS LOCAL-TEST-ONLY vector key A")
PUB = "PUB-001"
SW = "SW-001"


@dataclass
class FakeChain:
    releases: dict[str, ReleaseRecord] = field(default_factory=dict)
    publisher_status: PublisherStatus = PublisherStatus.ACTIVE
    key_status: KeyStatus = KeyStatus.ACTIVE
    block: int = 100
    down: bool = False
    snapshots: int = 0

    def add_release(self, seq: int, content: bytes, status: ReleaseStatus = ReleaseStatus.PENDING,
                    key: bytes = KEY_A) -> tuple[str, str]:  # fmt: skip
        """Register SW-001 #seq for `content`; returns (releaseKey, fileHash)."""
        sw = ids.to_bytes32_hex(SW)
        prev = ids.release_key(sw, seq - 1) if seq > 1 else ids.ZERO32
        file_hash = sha256_hex(content)
        fields = ReleaseFields(sw, seq, f"1.{seq - 1}.0", file_hash, prev)
        sig = sign_digest(key, release_digest(CHAIN_ID, REGISTRY, fields))
        rk = ids.release_key(sw, seq)
        self.releases[rk] = ReleaseRecord(rk, sw, seq, f"1.{seq - 1}.0", file_hash, prev, ids.to_bytes32_hex(PUB),
                                          address_of(key), sig, status, 1, 0, 0, RevocationReason.NONE)  # fmt: skip
        self.block += 1
        return rk, file_hash

    def set_status(self, release_key: str, status: ReleaseStatus) -> None:
        self.releases[release_key] = replace(self.releases[release_key], status=status)
        self.block += 1

    def manifest(
        self, release_key: str, file_name: str, key: bytes = KEY_A, **overrides: object
    ) -> ReleaseManifest:
        rel = self.releases[release_key]
        fields = ReleaseFields(rel.software_id, rel.release_sequence, rel.version, rel.file_hash,
                               rel.previous_release_key)  # fmt: skip
        m = ReleaseManifest(PUB, SW, rel.release_sequence, rel.version, file_name, rel.file_hash,
                            rel.previous_release_key, release_key, CHAIN_ID, REGISTRY, address_of(key),
                            sign_digest(key, release_digest(CHAIN_ID, REGISTRY, fields)))  # fmt: skip
        return replace(m, **overrides)  # type: ignore[arg-type]

    # -- SnapshotSource ----------------------------------------------------------------------------------
    def block_number(self) -> int:
        if self.down:
            raise BlockOSError("BLK-CHAIN-001", "blockchain RPC unavailable")
        return self.block

    def snapshot(self, release_key_hint: str | None, file_hash: str) -> ChainSnapshot:
        if self.down:
            raise BlockOSError("BLK-CHAIN-001", "blockchain RPC unavailable")
        self.snapshots += 1
        key = release_key_hint
        if key is None:
            key = next((k for k, r in self.releases.items() if r.file_hash == file_hash.lower()), None)
        rel = self.releases.get(key) if key else None
        if rel is None:
            return ChainSnapshot(self.block, CHAIN_ID, REGISTRY, key, None, None, None, [])
        pub = PublisherRecord(
            ids.to_bytes32_hex(PUB), "NovaSoft Demo Ltd", ids.ZERO32, self.publisher_status, 1, 1
        )
        signer = KeyRecord(rel.signer, ids.to_bytes32_hex(PUB), self.key_status, 1, 0, RevocationReason.NONE,
                           "0x" + "00" * 20)  # fmt: skip
        return ChainSnapshot(self.block, CHAIN_ID, REGISTRY, key, rel, pub, signer, [rel.signer])
