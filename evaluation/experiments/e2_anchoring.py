"""E2 — anchoring strategy: per event vs Merkle batch (docs/12 section 3, TEST-PERF-003).

1,000 events anchored as N = 1 (per event: 1,000 x anchorAuditBatch with eventCount = 1), 10, 100 and 1,000, each
repetition on a fresh chain. The agent's own Sealer (Merkle root and hash chain via blockos_core) and anchor_batch
(anchorAuditBatch signed with the device key) are what is measured.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from blockos_core import ids
from blockos_core.hashing import from_hex
from blockos_core.merkle import merkle_root
from blockos_core.signing import address_of

from evaluation.harness import Node, Run, rmtree, timed_ns
from tests.support.chain import Chain, deploy_fresh

NAME = "E2"
EVENTS = 1000
BATCH_SIZES = (1, 10, 100, 1000)
REPETITIONS = 10
DEVICE = "EVAL-E2"


def enrolled_device(chain: Chain, device_id: str) -> bytes:
    key = chain.new_key()
    chain.admin_tx("AuditAnchor", "enrollDevice", ids.to_bytes32(device_id), address_of(key))
    return key


def agent_spool(work: Path, chain: Chain, node_url: str, device_id: str, key: bytes, events: int) -> Any:
    """A real agent spool holding `events` chained FILE_CREATED events (the agent's AuditWriter path)."""
    from blockos_agent.spool import Spool

    spool = Spool(work / "agent.db")
    spool.initialise_epoch(device_id, 1, address_of(key))
    for i in range(events - int(spool.get("last_seq", "0") or 0)):
        spool.append_event("FILE_CREATED", "watchdog", "INFO", {
            "path": f"C:\\Users\\eval\\Documents\\BlockOS-Watched\\e2-{i:05d}.txt", "isDirectory": False,
            "sizeBytes": 100 + i, "sha256": None})  # fmt: skip
    return spool


def one_repetition(run: Run, node: Node, work: Path, n: int, events: int, rep: int) -> dict[str, Any]:
    from blockos_agent.batching import Sealer
    from blockos_agent.chain import AgentChain, anchor_batch
    from blockos_agent.config import AgentConfig

    node.restart()  # docs/12: each repetition on a fresh chain
    rep_dir = work / f"n{n}-r{rep}"
    rep_dir.mkdir(parents=True)
    chain = deploy_fresh(rep_dir, rpc=node.url)
    key = enrolled_device(chain, DEVICE)
    spool = agent_spool(rep_dir, chain, node.url, DEVICE, key, events)
    cfg = AgentConfig(DEVICE, rep_dir, [], node.url, "http://127.0.0.1:1", chain.deployments_path, "x")
    agent_chain = AgentChain(cfg)
    sealer = Sealer(spool, max_events=n)
    tx_count = gas = 0
    confirm_ns: list[int] = []
    merkle_cpu_ns = 0
    anchored_events = 0
    started = time.perf_counter_ns()
    try:
        while True:
            batch = sealer.seal()
            if batch is None:
                break
            hashes = [r[0] for r in spool.db.execute(
                "SELECT event_hash FROM events WHERE epoch = 1 AND seq BETWEEN ? AND ? ORDER BY seq",
                (batch["first_seq"], batch["last_seq"]))]  # fmt: skip
            # the Merkle work the sealer did, timed on its own: a single-threaded CPU-bound call, so its wall time is
            # its CPU time (the Windows process CPU clock ticks every 15.6 ms, too coarse; see DEVIATIONS.md)
            root, ns_merkle = timed_ns(lambda h=hashes: merkle_root(h))
            assert root == batch["merkle_root"]
            merkle_cpu_ns += ns_merkle
            (tx_hash, _block), ns = timed_ns(lambda b=batch: anchor_batch(agent_chain, key, DEVICE, b))
            receipt = chain.w3.eth.get_transaction_receipt(from_hex(tx_hash, 32))
            assert receipt["status"] == 1
            tx_count += 1
            gas += int(receipt["gasUsed"])
            confirm_ns.append(ns)
            anchored_events += int(batch["event_count"])
    finally:
        spool.close()
    wall_ns = time.perf_counter_ns() - started
    assert anchored_events == events, (anchored_events, events)
    return {"batch_size": n, "repetition": rep, "events": events, "tx_count": tx_count, "total_gas": gas,
            "gas_per_event": gas / events, "wall_time_ns": wall_ns,
            "mean_confirm_ns": sum(confirm_ns) / len(confirm_ns), "merkle_cpu_ns": merkle_cpu_ns}  # fmt: skip


def main(run: Run) -> None:
    events = run.size(EVENTS, 20)
    sizes = tuple(n for n in BATCH_SIZES if n <= events) if run.smoke else BATCH_SIZES
    reps = run.size(REPETITIONS, 1)
    work = run.root / "_work" / NAME
    node = Node(run.root / "_work" / "nodes").start()
    rows: list[dict[str, Any]] = []
    try:
        for n in sizes:
            for rep in range(reps):
                rows.append(one_repetition(run, node, work, n, events, rep))
    finally:
        node.stop()
        rmtree(work)
    run.write_csv(NAME, "anchoring", rows)
    run.deviation(
        NAME,
        "merkle_cpu_ns is the perf_counter time of the single-threaded, CPU-bound merkle_root() call "
        "(no I/O), used as its CPU time because the Windows process CPU clock has a 15.6 ms resolution.",
    )
