"""E3 — tamper detection and localisation (docs/12 section 3); the TEST-TAMPER-007 randomised campaign harness.

Evidence: a real agent on the isolated stack chains 300 events, seals 3 batches of 100, anchors them with its device
key and uploads them to the real backend (blockos_eval). Each case then runs on a fresh copy of that database (a
template-database clone): one attack from scripts/demo_tamper at a uniformly random position (seeded RNG), then

- DB-only        : evaluation/baselines/db_only_log_verify (references from PostgreSQL's own audit_batches);
- BlockOS        : blockos_core.forensics.verify_window with the on-chain anchors (as app.forensics_service);
- BlockOS + spool: the same with the agent's spool copy (API-AGENT-04's content) as the second evidence copy.
"""

from __future__ import annotations

import random
import sys
import time
from dataclasses import dataclass
from typing import Any

from blockos_core import ids
from blockos_core.forensics import VERIFIED, verify_window
from sqlalchemy import text

from evaluation.baselines.db_only_log_verify import columns_of, verify_db_only
from evaluation.harness import REPO_ROOT, Run, engine, rmtree
from evaluation.stack import EvalStack

sys.path.insert(0, str(REPO_ROOT / "scripts"))
from demo_tamper import tamper  # the same DBA attacks as DEMO-7 / TEST-TAMPER-*

NAME = "E3"
DEVICE = "EVAL-E3"
BATCH, BATCHES = 100, 3
ATTACKS = ("modify", "delete", "insert", "reorder", "rewrite")
MODIFY_VARIANTS = ("payload column", "canonical_json (stale hash)", "hash recomputed")
CASES = 100
CASE_DB = (
    "blockos_e3case_eval"  # the _eval suffix: blockos_allow_tamper() exists only in _dev/_demo/_eval DBs
)


@dataclass
class Evidence:
    epoch: int
    spool_copy: dict[int, str]
    reader: Any


def build_evidence(stack: EvalStack) -> Evidence:
    from blockos_agent.api import AgentApi
    from blockos_agent.batching import Anchorer, Sealer
    from blockos_agent.chain import AgentChain
    from blockos_agent.identity import load_identity
    from blockos_agent.runner import Uploader
    from blockos_agent.spool import Spool

    cfg = stack.agent_config(DEVICE)
    stack.enrol(cfg)
    identity = load_identity(cfg)
    spool = Spool(cfg.spool_path)
    try:
        while int(spool.get("last_seq", "0") or 0) < BATCH * BATCHES:
            i = int(spool.get("last_seq", "0") or 0)
            spool.append_event("FILE_CREATED", "watchdog", "INFO", {
                "path": f"C:\\Users\\eval\\Documents\\BlockOS-Watched\\e3-{i:04d}.txt", "isDirectory": False,
                "sizeBytes": 100 + i, "sha256": None})  # fmt: skip
        sealer = Sealer(spool, max_events=BATCH)
        anchorer = Anchorer(spool, AgentChain(cfg), identity.key, DEVICE)
        for _ in range(BATCHES):
            sealer.seal()
        outcomes = anchorer.tick()
        if outcomes != ["ANCHORED"] * BATCHES:
            raise RuntimeError(f"anchoring failed: {outcomes}")
        uploader = Uploader(spool, AgentApi(stack.api_url, DEVICE, identity.key), 300)
        while uploader.flush_events() > 0:  # every event first: a batch report needs its events ingested
            pass
        for _ in range(50):
            if uploader.flush() == 0:
                break
        epoch = int(spool.get("epoch"))
        spool_copy = {int(r[0]): str(r[1]) for r in spool.db.execute(
            "SELECT seq, event_hash FROM events WHERE epoch = ? ORDER BY seq", (epoch,))}  # fmt: skip
    finally:
        spool.close()
    eng = engine()
    deadline = time.monotonic() + 60
    with eng.connect() as conn:
        while conn.execute(text("SELECT count(*) FROM audit_batches WHERE device_id = :d AND chain_confirmed"),
                           {"d": DEVICE}).scalar() != BATCHES:  # fmt: skip
            if time.monotonic() > deadline:
                raise RuntimeError("the evidence batches were not ingested and confirmed")
            time.sleep(0.5)
            conn.rollback()
    eng.dispose()
    from blockos_core.chain_reader import ChainReader, load_deployments

    assert stack.chain is not None
    reader = ChainReader(stack.node.url, load_deployments(stack.chain.deployments_path))
    return Evidence(epoch, spool_copy, reader)


def anchors_from_chain(reader: Any, epoch: int) -> list[Any]:
    from app.forensics_service import _anchor

    batch_ids = reader.call("AuditAnchor", "batchesOf", ids.to_bytes32(DEVICE), epoch)
    return [_anchor(reader.call("AuditAnchor", "getBatch", bytes(b))) for b in batch_ids]


def classify(report: Any, attacked: int | None) -> tuple[bool, str]:
    detected = report.overall_status != VERIFIED
    first = report.summary["firstAnomalySeq"]
    if not detected or attacked is None or first is None:
        return detected, "none"
    if first == attacked:
        return detected, "exact"
    if (first - 1) // BATCH == (attacked - 1) // BATCH:
        return detected, "batch"
    return detected, "none"


def _wait_template_free(conn: Any, timeout: float = 30.0) -> None:
    """CREATE DATABASE ... TEMPLATE needs zero other sessions on blockos_eval. Wait for them to close (never kill
    them: another session may belong to someone else); fail with a clear message if they do not."""
    deadline = time.monotonic() + timeout
    while True:
        others = conn.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = 'blockos_eval'"
                                   " AND pid <> pg_backend_pid()")).scalar()  # fmt: skip
        if not others:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"blockos_eval still has {others} open session(s); close them and re-run E3")
        time.sleep(0.5)


def run_case(maint: Any, ev: Evidence, attack: str, seq: int | None, variant: str) -> dict[str, Any]:
    from blockos_core.forensics import StoredEvent

    with maint.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {CASE_DB}"))
        _wait_template_free(conn)
        conn.execute(text(f"CREATE DATABASE {CASE_DB} TEMPLATE blockos_eval"))
    eng = engine(CASE_DB)
    summary = "control (no attack)"
    try:
        if attack != "control":
            assert seq is not None
            with eng.begin() as conn:
                conn.execute(
                    text("SELECT set_config('blockos.allow_tamper', 'on', true)")
                )  # a DBA bypasses the guard
                summary = tamper(conn, DEVICE, ev.epoch, attack, seq,
                                 columns_only=variant == MODIFY_VARIANTS[0], rehash=variant == MODIFY_VARIANTS[2])  # fmt: skip
        with eng.connect() as conn:
            rows = [dict(r._mapping) for r in conn.execute(text(
                "SELECT * FROM audit_events WHERE device_id = :d AND epoch = :e AND seq BETWEEN 1 AND :z ORDER BY seq"),
                {"d": DEVICE, "e": ev.epoch, "z": BATCH * BATCHES})]  # fmt: skip
            batches = [dict(r._mapping) for r in conn.execute(text(
                "SELECT * FROM audit_batches WHERE device_id = :d AND epoch = :e ORDER BY first_seq"),
                {"d": DEVICE, "e": ev.epoch})]  # fmt: skip
    finally:
        eng.dispose()
    with maint.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {CASE_DB}"))
    events = [StoredEvent(int(r["seq"]), r["canonical_json"], r["event_hash"], r["chain_hash"], columns_of(r))
              for r in rows]  # fmt: skip
    results: dict[str, Any] = {}
    started = time.perf_counter_ns()
    results["db_only"] = verify_db_only(DEVICE, ev.epoch, rows, batches)
    times = {"db_only": time.perf_counter_ns() - started}
    started = time.perf_counter_ns()
    anchors = anchors_from_chain(ev.reader, ev.epoch)
    results["blockos"] = verify_window(DEVICE, ev.epoch, events, anchors)
    times["blockos"] = time.perf_counter_ns() - started
    started = time.perf_counter_ns()
    anchors = anchors_from_chain(ev.reader, ev.epoch)
    results["blockos_spool"] = verify_window(DEVICE, ev.epoch, events, anchors, spool_copy=ev.spool_copy)
    times["blockos_spool"] = time.perf_counter_ns() - started
    row: dict[str, Any] = {"attack": attack, "variant": variant, "position": seq, "applied": summary}
    for system, report in results.items():
        detected, where = classify(report, seq if attack != "control" else None)
        row |= {f"{system}_detected": detected, f"{system}_localisation": where,
                f"{system}_first_anomaly": report.summary["firstAnomalySeq"], f"{system}_status": report.overall_status,
                f"{system}_verify_ns": times[system]}  # fmt: skip
    return row


def plan(rng: random.Random, per_type: int) -> list[tuple[str, int | None, str]]:
    cases: list[tuple[str, int | None, str]] = []
    total = BATCH * BATCHES
    for attack in ATTACKS:
        for _ in range(per_type):
            seq = rng.randint(1, total - 1 if attack == "reorder" else total)
            variant = rng.choice(MODIFY_VARIANTS) if attack == "modify" else ""
            cases.append((attack, seq, variant))
    cases += [("control", None, "")] * per_type
    return cases


def main(run: Run) -> None:
    rng = random.Random(run.seed)
    per_type = run.size(CASES, 2)
    work = run.root / "_work" / NAME
    stack = EvalStack(work).start()
    try:
        ev = build_evidence(stack)
        stack.stop_backend()  # the template database must have no open connections
        maint = engine("postgres").execution_options(isolation_level="AUTOCOMMIT")
        rows = [run_case(maint, ev, attack, seq, variant) for attack, seq, variant in plan(rng, per_type)]
        maint.dispose()
    finally:
        stack.stop()
        rmtree(work)
    run.write_csv(NAME, "cases", rows)
