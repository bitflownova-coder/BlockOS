"""Re-enrolment on the agent (docs/06 section 8.1, FAIL-12): a new epoch starts at seq 1 from its own genesis with
SEQUENCE_RESET first; the old epoch's unanchored batches are never retried with the new key; no move to an older
epoch. The live path (new key approved on chain, anchored epoch 2) is TEST-API-063."""

from __future__ import annotations

import json
from typing import Any

import pytest
from blockos_agent.batching import Anchorer, Sealer
from blockos_agent.spool import Spool
from blockos_core import hashchain
from blockos_core.errors import BlockOSError
from blockos_core.hashing import to_hex

from .conftest import DEVICE

NEW_ADDRESS = "0x" + "22" * 20


def file_event(spool: Spool, i: int) -> None:
    spool.append_event(
        "FILE_DELETED", "watchdog", "WARNING", {"path": f"C:\\w\\{i}.txt", "isDirectory": False}
    )


def test_new_epoch_on_a_kept_spool(spool: Spool) -> None:
    for i in range(3):
        file_event(spool, i)
    assert Sealer(spool).seal() is not None  # epoch-1 batch, never anchored (the device was disabled)
    anchorer = Anchorer(spool, chain=None, device_key=b"\x01" * 32, device_id=DEVICE)  # type: ignore[arg-type]
    assert [b["epoch"] for b in anchorer.pending()] == [1]

    spool.initialise_epoch(DEVICE, 2, NEW_ADDRESS)
    assert (spool.get("epoch"), spool.get("agent_address"), spool.get("last_anchored_seq")) == (
        "2",
        NEW_ADDRESS,
        "0",
    )
    first: Any = spool.events(2)[0]
    env = json.loads(first["canonical_json"])
    assert (first["seq"], env["eventType"], env["severity"]) == (1, "SEQUENCE_RESET", "HIGH")
    assert env["payload"] == {"previousEpoch": 1, "newEpoch": 2, "reason": "REENROLLED"}
    assert env["prevHash"] == to_hex(hashchain.genesis(DEVICE, 2))
    assert anchorer.pending() == []  # the old epoch's batch is not retried under the new key
    assert [e["seq"] for e in spool.events(1)] == [1, 2, 3]  # the old epoch's evidence stays in the spool

    spool.initialise_epoch(DEVICE, 2, NEW_ADDRESS)  # idempotent
    assert len(spool.events(2)) == 1
    with pytest.raises(BlockOSError) as err:
        spool.initialise_epoch(DEVICE, 1, NEW_ADDRESS)
    assert err.value.code == "BLK-AGENT-002"


def test_reinstalled_agent_starts_new_epoch_with_reset(tmp_path: Any) -> None:
    fresh = Spool(tmp_path / "reinstalled.db")
    try:
        fresh.initialise_epoch(
            DEVICE, 3, NEW_ADDRESS
        )  # the spool was lost: previousEpoch is taken as epoch - 1
        env = json.loads(fresh.events(3)[0]["canonical_json"])
        assert env["payload"] == {"previousEpoch": 2, "newEpoch": 3, "reason": "REENROLLED"}
    finally:
        fresh.close()
