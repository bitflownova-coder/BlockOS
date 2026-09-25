"""TEST-AGENT-033 (seal triggers: 100 events, 300 s, seal-now; deterministic batchId and root; TEST-FAIL-005 fault)
and TEST-AGENT-034 (anchor retry and backoff, strict order, resync, BatchExists handling, FAILED_ANCHOR;
TEST-FAIL-007 duplicate batch) against a fresh deployment on the live Hardhat node."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from blockos_agent.batching import Anchorer, Sealer, retry_failed
from blockos_agent.chain import AgentChain, get_batch
from blockos_agent.config import AgentConfig
from blockos_agent.faults import InjectedFault
from blockos_agent.spool import Spool
from blockos_core import ids
from blockos_core.merkle import merkle_root
from blockos_core.signing import address_of
from eth_account import Account

from tests.support.chain import Chain, fresh_chain_or_skip

DEVICE = "LAB-TEST-01"


def _events(spool: Spool, n: int, start: int = 0) -> None:
    for i in range(start, start + n):
        spool.append_event("FILE_CREATED", "watchdog", "INFO",
                           {"path": f"C:\\W\\f{i}.txt", "isDirectory": False, "sizeBytes": i, "sha256": None})  # fmt: skip


def _batches(spool: Spool) -> list[dict[str, Any]]:
    return [dict(r) for r in spool.db.execute("SELECT * FROM batches ORDER BY first_seq")]


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture()
def live(cfg: AgentConfig, tmp_path: Path) -> tuple[Chain, Spool, bytes, AgentChain]:
    (tmp_path / "chain").mkdir()
    chain = fresh_chain_or_skip(tmp_path / "chain")
    key = bytes(Account.create().key)
    chain.fund(address_of(key))
    chain.admin_tx("AuditAnchor", "enrollDevice", ids.to_bytes32(DEVICE), address_of(key))
    cfg.rpc_url, cfg.deployments = "http://127.0.0.1:8545", chain.deployments_path
    spool = Spool(cfg.spool_path)
    spool.initialise_epoch(DEVICE, 1, address_of(key))
    return chain, spool, key, AgentChain(cfg)


def test_agent_033_seal_triggers_and_determinism(live: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _chain, spool, _key, _agent = live
    clock = Clock()
    sealer = Sealer(spool, clock=clock)
    assert sealer.tick() is None  # nothing open: a zero-event batch never seals
    _events(spool, 99)
    assert not sealer.due()
    _events(spool, 1, start=99)
    assert sealer.due()  # 100 events
    # FAIL-05: a fault after the Merkle root rolls the whole seal back ...
    monkeypatch.setenv("BLOCKOS_TEST_FAULT", "seal_after_merkle")
    with pytest.raises(InjectedFault):
        sealer.seal()
    assert _batches(spool) == [] and spool.get("open_batch_first_seq") == "1"
    monkeypatch.delenv("BLOCKOS_TEST_FAULT")
    b1 = sealer.tick()  # ... and the retry produces the same deterministic batch
    assert b1 is not None and (b1["first_seq"], b1["last_seq"], b1["event_count"]) == (1, 100, 100)
    hashes = [r["event_hash"] for r in spool.events(1)]
    assert b1["merkle_root"] == merkle_root(hashes) and b1["batch_id"] == ids.batch_id(DEVICE, 1, 1)
    assert b1["previous_batch_root"] == ids.ZERO32 and _batches(spool)[0]["state"] == "PENDING_ANCHOR"
    assert {r["batch_id"] for r in spool.events(1)} == {b1["batch_id"]} and len(_batches(spool)) == 1
    # 300 s trigger
    _events(spool, 3, start=100)
    assert not sealer.due()
    clock.now = datetime.now(UTC) + timedelta(seconds=301)
    b2 = sealer.tick()
    assert b2 is not None and (b2["first_seq"], b2["last_seq"]) == (101, 103)
    assert b2["previous_batch_root"] == b1["merkle_root"]  # linked to the previous sealed batch
    # seal-now (operator) seals whatever is open, however small
    _events(spool, 1, start=103)
    b3 = sealer.seal()
    assert b3 is not None and b3["event_count"] == 1 and sealer.seal() is None


def test_agent_034_anchor_in_order_and_duplicates(live: Any) -> None:
    _chain, spool, key, agent = live
    sealer = Sealer(spool)
    _events(spool, 5)
    b1 = sealer.seal()
    _events(spool, 5, start=5)
    b2 = sealer.seal()
    assert b1 and b2
    anchorer = Anchorer(spool, agent, key, DEVICE)
    assert anchorer.tick() == ["ANCHORED", "ANCHORED"]  # strictly in order
    onchain = get_batch(agent, b2["batch_id"])
    assert (
        onchain is not None
        and onchain.merkle_root == b2["merkle_root"]
        and onchain.previous_batch_root == b1["merkle_root"]
    )
    assert spool.get("last_anchored_seq") == "10" and spool.get("last_anchored_root") == b2["merkle_root"]
    # FAIL-07: the receipt of b2 was "lost" -> re-sent -> BatchExists with the same root -> ANCHORED (tx from the log)
    spool.db.execute("UPDATE batches SET state = 'PENDING_ANCHOR', anchor_tx_hash = NULL WHERE batch_id = ?",
                     (b2["batch_id"],))  # fmt: skip
    assert anchorer.tick() == ["ANCHORED"]
    row = next(b for b in _batches(spool) if b["batch_id"] == b2["batch_id"])
    assert row["state"] == "ANCHORED" and row["anchor_tx_hash"] is not None
    # a different root for the same batchId -> FAILED_ANCHOR BLK-ANCHOR-002 (the CRITICAL path)
    spool.db.execute("UPDATE batches SET state = 'PENDING_ANCHOR', merkle_root = ? WHERE batch_id = ?",
                     ("0x" + "66" * 32, b2["batch_id"]))  # fmt: skip
    assert anchorer.tick() == ["FAILED_ANCHOR BLK-ANCHOR-002"]


def test_agent_034_unreachable_retry_resync_and_failed_anchor(live: Any, cfg: AgentConfig) -> None:
    chain, spool, key, agent = live
    sealer = Sealer(spool)
    _events(spool, 3)
    b1 = sealer.seal()
    _events(spool, 3, start=3)
    b2 = sealer.seal()
    assert b1 and b2
    # RPC unreachable: stays PENDING_ANCHOR, no attempt counted, retried in 30 s
    dead = AgentConfig(**{**cfg.__dict__, "rpc_url": "http://127.0.0.1:1"})
    assert Anchorer(spool, AgentChain(dead), key, DEVICE).tick() == ["PENDING (chain unreachable)"]
    row = _batches(spool)[0]
    assert (row["state"], row["attempts"], row["last_error_code"]) == ("PENDING_ANCHOR", 0, "BLK-ANCHOR-006")
    clock = Clock()
    clock.now = datetime.now(UTC) + timedelta(seconds=31)
    # continuity broken: the spool wrongly believes b1 anchored; b2 reverts SequenceDiscontinuity and the resync
    # finds the predecessor missing on chain -> FAILED_ANCHOR (never "fixed" by guessing)
    spool.db.execute("UPDATE batches SET state = 'ANCHORED' WHERE batch_id = ?", (b1["batch_id"],))
    anchorer = Anchorer(spool, agent, key, DEVICE, clock=clock)
    assert anchorer.tick() == ["FAILED_ANCHOR BLK-ANCHOR-004"]
    assert anchorer.tick() == [
        f"blocked by FAILED_ANCHOR {b2['batch_id']}"
    ]  # strict order: nothing later is sent
    # other reverts: backoff 10 / 30 / 90 s, then FAILED_ANCHOR. Unenrolling also revokes the AGENT role, so the
    # role check reverts first (AccessControlUnauthorizedAccount -> BLK-AUTH-006) rather than DeviceNotActive
    spool.db.execute("UPDATE batches SET state = 'PENDING_ANCHOR', attempts = 0, next_attempt_at = NULL")
    chain.admin_tx("AuditAnchor", "unenrollDevice", ids.to_bytes32(DEVICE))
    outcomes = []
    for _ in range(4):
        outcomes += anchorer.tick()
        clock.now += timedelta(seconds=91)
    assert outcomes == ["RETRY 1 BLK-AUTH-006", "RETRY 2 BLK-AUTH-006", "RETRY 3 BLK-AUTH-006",
                        "FAILED_ANCHOR BLK-ANCHOR-007"]  # fmt: skip
    assert _batches(spool)[0]["attempts"] == 4 and get_batch(agent, b1["batch_id"]) is None
    assert retry_failed(spool, b1["batch_id"]) and _batches(spool)[0]["state"] == "PENDING_ANCHOR"
    assert not retry_failed(spool, b1["batch_id"])  # only a FAILED_ANCHOR batch can be retried
