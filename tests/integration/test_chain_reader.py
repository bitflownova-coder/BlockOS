"""TEST-INT-012: ChainReader snapshots are pinned to one block; startup checks map to BLK codes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.chain_reader import ChainReader, load_deployments
from blockos_core.enums import PublisherStatus, ReleaseStatus
from blockos_core.errors import BlockOSError
from blockos_core.hashing import sha256_hex
from blockos_core.signing import address_of

from tests.support.chain import ABI_DIR, Chain


def _publish(chain: Chain) -> tuple[bytes, str, str]:
    key = chain.new_key()
    chain.admin_tx("PublisherRegistry", "registerPublisher", ids.to_bytes32("PUB-INT"), "Int Pub", b"\x00" * 32,
                   address_of(key))  # fmt: skip
    chain.key_tx(
        key,
        "SoftwareRegistry",
        "registerSoftware",
        ids.to_bytes32("SW-INT"),
        ids.to_bytes32("PUB-INT"),
        "Int",
    )
    file_hash = sha256_hex(b"int-release-1")
    rk = chain.register_release(key, "SW-INT", 1, "1.0.0", file_hash, ids.ZERO32)
    return key, rk, file_hash


def test_int_012_snapshot_is_pinned_to_one_block(chain: Chain) -> None:
    key, rk, file_hash = _publish(chain)
    reader = chain.reader
    reader.check()

    # Mine a state change (approve) after the snapshot has pinned its block number.
    original = reader._rpc
    state = {"calls": 0}

    def racing_rpc(fn: Any, deadline: float | None = None) -> Any:
        result = original(fn, deadline)
        state["calls"] += 1
        if state["calls"] == 1:  # right after eth_blockNumber
            chain.admin_tx("SoftwareRegistry", "approveRelease", bytes.fromhex(rk[2:]))
        return result

    reader._rpc = racing_rpc  # type: ignore[method-assign]
    snap = reader.snapshot(None, file_hash)
    reader._rpc = original  # type: ignore[method-assign]

    assert snap.resolved_release_key == rk
    assert snap.release is not None and snap.release.status == ReleaseStatus.PENDING  # pre-approval state
    assert snap.publisher is not None and snap.publisher.status == PublisherStatus.ACTIVE
    assert snap.signer_history == [address_of(key)]
    later = reader.snapshot(rk, file_hash)
    assert later.release is not None and later.release.status == ReleaseStatus.APPROVED
    assert later.block_number > snap.block_number
    # unknown hash resolves to nothing
    assert reader.snapshot(None, sha256_hex(b"nope")).release is None


def test_int_012_startup_checks_and_unavailability(chain: Chain, tmp_path: Path) -> None:
    data = json.loads(chain.deployments_path.read_text(encoding="utf-8"))
    wrong_chain = tmp_path / "wrong-chain.json"
    wrong_chain.write_text(json.dumps({**data, "chainId": 1}), encoding="utf-8")
    with pytest.raises(BlockOSError) as err:
        ChainReader("http://127.0.0.1:8545", load_deployments(wrong_chain), abi_dir=ABI_DIR).check()
    assert err.value.code == "BLK-CHAIN-003"

    no_code = tmp_path / "no-code.json"
    data["contracts"]["AuditAnchor"]["address"] = "0x" + "12" * 20
    no_code.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(BlockOSError) as err:
        ChainReader("http://127.0.0.1:8545", load_deployments(no_code), abi_dir=ABI_DIR).check()
    assert err.value.code == "BLK-CHAIN-004"

    down = ChainReader("http://127.0.0.1:9", load_deployments(chain.deployments_path), abi_dir=ABI_DIR)
    with pytest.raises(BlockOSError) as err:
        down.snapshot(None, sha256_hex(b"x"))
    assert err.value.code == "BLK-CHAIN-001"

    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    with pytest.raises(BlockOSError) as err:
        load_deployments(bad)
    assert err.value.code == "BLK-CHAIN-004"
