"""E5 — storage growth (docs/12 section 3, TEST-PERF-008).

Per 10,000 events, for per-event anchoring (N = 1) and N = 100, on the isolated stack:
- chain bytes = raw signed transaction bytes (eth_getRawTransactionByHash) + receipt log bytes + new storage slots x 32,
  where new slots are the SSTOREs a zero -> non-zero write costs (gas cost >= 20,000) in debug_traceTransaction;
- PostgreSQL growth: pg_total_relation_size of audit_events and audit_batches before and after ingesting them;
- spool growth: the size of the agent's agent.db (+ its WAL) before and after chaining them.
Also: on-chain bytes of one release registration for a 1 KB and a 50 MB artefact (the artefact never goes on chain).
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

from blockos_core import ids
from blockos_core.hashing import from_hex, sha256_file, to_hex
from blockos_core.signing import address_of
from sqlalchemy import text

from evaluation.harness import Run, engine, rmtree
from evaluation.stack import EvalStack

NAME = "E5"
EVENTS = 10_000
CONDITIONS = (1, 100)
NEW_SLOT_GAS = 20_000  # EIP-2200/2929: SSTORE from zero to non-zero costs 20,000 (+2,100 when cold)
TRACE_OPTS = {"disableStack": True, "disableMemory": True, "disableStorage": True}


def raw_transaction(w3: Any, tx_hash: str) -> bytes:
    """The signed transaction's raw bytes. Hardhat does not implement eth_getRawTransactionByHash, so the mined
    transaction is re-encoded (EIP-2718) and accepted only if keccak(raw) equals its hash, i.e. byte-identical."""
    from blockos_core.hashing import keccak
    from eth_account.typed_transactions import TypedTransaction

    tx = w3.eth.get_transaction(from_hex(tx_hash, 32))
    kind = int(tx["type"])
    fields = {"type": kind, "chainId": int(tx["chainId"]), "nonce": tx["nonce"], "gas": tx["gas"], "to": tx.get("to"),
              "value": tx["value"], "data": bytes(tx["input"]), "accessList": tx.get("accessList", []),
              "v": int(tx.get("yParity", tx["v"])), "r": int.from_bytes(bytes(tx["r"]), "big"),
              "s": int.from_bytes(bytes(tx["s"]), "big")}  # fmt: skip
    if kind == 2:
        fields |= {"maxFeePerGas": tx["maxFeePerGas"], "maxPriorityFeePerGas": tx["maxPriorityFeePerGas"]}
    else:
        fields |= {"gasPrice": tx["gasPrice"]}
    raw = bytes(TypedTransaction.from_dict(fields).encode())
    if keccak(raw) != bytes(tx["hash"]):
        raise RuntimeError(f"re-encoded transaction {tx_hash} does not hash to itself")
    return raw


def tx_bytes(w3: Any, tx_hash: str) -> dict[str, int]:
    raw = raw_transaction(w3, tx_hash)
    receipt = w3.eth.get_transaction_receipt(from_hex(tx_hash, 32))
    log_data = sum(len(bytes(log["data"])) for log in receipt["logs"])
    log_topics = sum(32 * len(log["topics"]) for log in receipt["logs"])
    trace = w3.provider.make_request("debug_traceTransaction", [tx_hash, TRACE_OPTS])["result"]
    slots = sum(
        1 for op in trace["structLogs"] if op["op"] == "SSTORE" and int(op["gasCost"]) >= NEW_SLOT_GAS
    )
    return {"raw_tx_bytes": len(raw), "log_data_bytes": log_data, "log_topic_bytes": log_topics,
            "new_slots": slots, "slot_bytes": 32 * slots, "gas": int(receipt["gasUsed"])}  # fmt: skip


def _spool_bytes(spool_path: Path) -> int:
    return sum(
        p.stat().st_size for p in (spool_path, spool_path.with_name(spool_path.name + "-wal")) if p.exists()
    )


def _pg_sizes(eng: Any) -> dict[str, int]:
    with eng.connect() as conn:
        return {t: int(conn.execute(text(f"SELECT pg_total_relation_size('{t}')")).scalar())
                for t in ("audit_events", "audit_batches")}  # fmt: skip


def one_condition(
    run: Run, work: Path, n: int, events: int, with_releases: bool
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    from blockos_agent.api import AgentApi
    from blockos_agent.batching import Sealer
    from blockos_agent.chain import AgentChain, anchor_batch
    from blockos_agent.identity import load_identity
    from blockos_agent.runner import Uploader
    from blockos_agent.spool import Spool

    device = f"EVAL-E5-N{n}"
    stack = EvalStack(work / f"n{n}").start()
    tx_rows: list[dict[str, Any]] = []
    try:
        cfg = stack.agent_config(device)
        stack.enrol(cfg)
        identity = load_identity(cfg)
        # the enrolment faucet gives a device 1 ETH, enough for a real device but not for 10,000 per-event anchors
        stack.chain.w3.provider.make_request("hardhat_setBalance", [identity.address, hex(10**24)])  # type: ignore[union-attr]
        eng = engine()
        pg_before = _pg_sizes(eng)
        spool = Spool(cfg.spool_path)
        try:
            spool.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # measure the database, not a pre-sized WAL
            spool_before = _spool_bytes(cfg.spool_path)
            start_seq = int(spool.get("last_seq", "0") or 0)
            for i in range(events):
                spool.append_event("FILE_CREATED", "watchdog", "INFO", {
                    "path": f"C:\\Users\\eval\\Documents\\BlockOS-Watched\\e5-{i:05d}.txt", "isDirectory": False,
                    "sizeBytes": 100 + i, "sha256": None})  # fmt: skip
            spool.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            spool_after = _spool_bytes(cfg.spool_path)
            sealer, agent_chain = Sealer(spool, max_events=n), AgentChain(cfg)
            anchored = 0
            while (batch := sealer.seal()) is not None:
                tx, _block = anchor_batch(agent_chain, identity.key, device, batch)
                spool.db.execute("UPDATE batches SET state = 'ANCHORED', anchor_tx_hash = ? WHERE batch_id = ?",
                                 (tx, batch["batch_id"]))  # fmt: skip
                spool.db.commit()
                from blockos_agent.batching import report_batch

                report_batch(spool, batch["batch_id"])
                if int(batch["first_seq"]) > start_seq:  # only the measured events' batches
                    tx_rows.append({"batch_size": n, "tx_hash": tx, "events": int(batch["event_count"]),
                                    **tx_bytes(stack.chain.w3, tx)})  # type: ignore[union-attr]  # fmt: skip
                anchored += 1
            uploader = Uploader(spool, AgentApi(stack.api_url, device, identity.key), 300)
            while uploader.flush_events() > 0:
                pass
            for _ in range(anchored + 50):
                if uploader.flush() == 0 and spool.outbox_depth() == 0:
                    break
        finally:
            spool.close()
        with eng.connect() as conn:
            ingested = int(
                conn.execute(
                    text("SELECT count(*) FROM audit_events WHERE device_id = :d"), {"d": device}
                ).scalar()
            )
        pg_after = _pg_sizes(eng)
        eng.dispose()
        measured = [r for r in tx_rows]
        chain_bytes = sum(
            r["raw_tx_bytes"] + r["log_data_bytes"] + r["log_topic_bytes"] + r["slot_bytes"] for r in measured
        )
        summary = {"batch_size": n, "events": events, "transactions": len(measured),
                   "chain_raw_tx_bytes": sum(r["raw_tx_bytes"] for r in measured),
                   "chain_log_bytes": sum(r["log_data_bytes"] + r["log_topic_bytes"] for r in measured),
                   "chain_slot_bytes": sum(r["slot_bytes"] for r in measured), "chain_total_bytes": chain_bytes,
                   "pg_audit_events_bytes": pg_after["audit_events"] - pg_before["audit_events"],
                   "pg_audit_batches_bytes": pg_after["audit_batches"] - pg_before["audit_batches"],
                   "pg_events_ingested": ingested, "spool_bytes": spool_after - spool_before}  # fmt: skip
        if with_releases:
            run.write_csv(NAME, "release_registration", releases(stack, work / f"n{n}", run))
    finally:
        stack.stop()
    return summary, tx_rows


def releases(stack: EvalStack, work: Path, run: Run) -> list[dict[str, Any]]:
    """One release registration per artefact size: only its 32-byte hash reaches the chain."""
    chain = stack.chain
    assert chain is not None
    rng = random.Random(run.seed)
    key = chain.new_key()
    chain.admin_tx("PublisherRegistry", "registerPublisher", ids.to_bytes32("PUB-E5"), "E5", b"\x00" * 32,
                   address_of(key))  # fmt: skip
    chain.key_tx(
        key, "SoftwareRegistry", "registerSoftware", ids.to_bytes32("SW-E5"), ids.to_bytes32("PUB-E5"), "E5"
    )
    rows, prev = [], ids.ZERO32
    for seq, (label, size) in enumerate((("1KB", 1024), ("50MB", run.size(50 * 1024**2, 1024**2))), start=1):
        path = work / f"release-{label}.bin"
        with path.open("wb") as fh:
            for _ in range(size // 1024):
                fh.write(rng.randbytes(1024))
        rk = chain.register_release(key, "SW-E5", seq, f"1.{seq}.0", sha256_file(path), prev)
        tx = chain.w3.eth.get_logs({"address": chain.reader.software_registry, "fromBlock": "latest"})[0][
            "transactionHash"
        ]
        rows.append(
            {
                "artefact": label,
                "artefact_bytes": size,
                "release_key": rk,
                **tx_bytes(chain.w3, to_hex(bytes(tx))),
            }
        )
        prev = rk
    return rows


def main(run: Run) -> None:
    events = run.size(EVENTS, 30)
    work = run.root / "_work" / NAME
    summaries, txs = [], []
    try:
        for n in CONDITIONS:
            summary, tx_rows = one_condition(
                run, work, min(n, events), events, with_releases=n == CONDITIONS[-1]
            )
            summaries.append(summary)
            txs += tx_rows
    finally:
        rmtree(work)
    run.write_csv(NAME, "storage", summaries)
    run.deviation(
        NAME,
        "raw transaction bytes: Hardhat does not implement eth_getRawTransactionByHash, so each mined "
        "transaction is re-encoded (EIP-2718) and used only if keccak(raw) equals its hash (byte-identical).",
    )
    run.write_csv(NAME, "transactions", txs)
