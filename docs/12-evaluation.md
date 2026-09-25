# 12 — Evaluation Plan

This document specifies the experiments that answer RQ1–RQ4 ([01 §6](01-overview.md)).

The framing rule is: **the evaluation measures what integrity guarantees are bought, and at what overhead**. It does not ask whether blockchain is faster than PostgreSQL. A database-only design is expected to be faster, and saying so is part of the result.

Related: [19 §3.10](19-test-strategy.md) (TEST-PERF) · [15 §3](15-product-requirements.md) (NFR TARGETS)

---

## 1. RQ → experiment map

| RQ | Evidence |
|---|---|
| RQ1 (provenance without on-chain binaries) | E1 correctness matrix (provenance fields reconstructed from chain only); TEST-E2E-004; DEMO-1/2/5; E5 (on-chain bytes per release) |
| RQ2 (detect tampered, unregistered, downgraded and revoked-trust software) | E1 verdict-accuracy matrix, including the **DB-compromise condition**; DEMO-3 to 6; ATTACK tests |
| RQ3 (detect and localise audit tampering, including a fully compromised DB) | E3 |
| RQ4 (guarantees vs overhead) | E1 (latency), E2 (anchoring cost), E4 (agent overhead), E5 (storage), E6 (throughput) |

## 2. Common methodology

| Item | Rule |
|---|---|
| Environment record | `scripts/eval_env.py` writes `evaluation/results/<run>/env.json`: CPU model, cores, RAM, Windows build, power plan (High performance), Python, Node, PostgreSQL, Hardhat and Solidity versions, git commit, and the `deployments` hash |
| Isolation | A dedicated database `blockos_eval`; a fresh Hardhat node per experiment; the dashboard closed; no other heavy processes; laptop on AC power |
| Warm-up | **50 runs**, discarded |
| Repetitions | **1,000 measured runs** per condition unless stated otherwise |
| Timing | `time.perf_counter_ns()` inside Python; for end-to-end timings, the timestamps of both ends |
| Statistics | mean, standard deviation, p50, p95 (and p99 when reported), min, max. The 95 % CI of the mean comes from a bootstrap with 10,000 resamples |
| Raw data | CSV per condition under `evaluation/results/<run>/<experiment>/*.csv`. Nothing is edited by hand |
| Analysis | `evaluation/analysis/*.py` (pandas + matplotlib) generates every chart and table from the raw CSVs. The charts are the ones used in the report |
| Reproducibility | `scripts/run_eval.ps1 E1|E2|…|all` runs each experiment end to end with a fixed RNG seed (`20261005`) |
| Integrity | The methodology is frozen here. It must not be changed to improve results ([24 §3](24-claude-execution-protocol.md)). Deviations are recorded in `evaluation/results/<run>/DEVIATIONS.md` |

## 3. Experiments

### E1 — Verification latency and verdict accuracy
- **RQ:** RQ4, plus RQ1 and RQ2 through the accuracy matrix.
- **Hypotheses:**
  - H1a: chain-backed verification adds measurable latency over DB-only lookup, but stays within the NFR-001 target (≤ 2 s for a gatekeeper verdict).
  - H1b: under the DB-compromise condition, DB-only returns wrong verdicts while BlockOS stays correct.
- **Conditions:**

  | Condition | Implementation |
  |---|---|
  | **Baseline (DB-only)** | `evaluation/baselines/db_only_verify.py` applies the *same check order* against a `db_only_registry` schema in `blockos_eval`, holding publishers, keys and releases copied from the chain at the start |
  | **Treatment A (BlockOS off-chain)** | `blockos_core.verification.evaluate()` with `ChainReader` against Hardhat, i.e. the multi-call snapshot at a pinned block |
  | **Treatment B (on-chain view)** | a single `eth_call` to `SoftwareRegistry.verifySoftware` (for reference) |

- **Independent variables:** condition; artefact size (1 KB, 1 MB, 50 MB), which affects hashing, so **hash time is reported separately from lookup time**; fixture verdict type (all 10 codes).
- **Dependent variables:** lookup latency; total verdict latency, including hashing; verdict correctness.
- **Accuracy matrix:** each of the 10 fixture scenarios ([05 §8](05-verification-flows.md)) is evaluated by every condition under two database states:
  1. **consistent**;
  2. **DB compromised**, where `db_only_registry` rows are edited: a pending release set to APPROVED, a revoked key set to ACTIVE, and a tampered hash written in as the reference.
- **Runs:** latency uses 1,000 runs per condition × size, after 50 warm-up runs. The accuracy matrix runs each (scenario, DB state, condition) once, because it is deterministic.
- **Outputs:**
  - a latency table (mean, SD, p50, p95);
  - a box plot per condition;
  - a stacked bar for hash vs lookup;
  - an accuracy heat-map (scenario × condition × DB state, correct or incorrect).
- **Expected interpretation:** DB-only is faster, and wrong under compromise. BlockOS costs *x* ms more and stays correct. The overhead is stated per verdict.
- **Also records:** a gatekeeper end-to-end verdict latency (TEST-PERF-001) for NFR-001.

### E2 — Anchoring strategy: per-event vs Merkle batch
- **RQ:** RQ4 (and it supports RQ3 feasibility).
- **Hypothesis:** H2: Merkle batching reduces the number of transactions and the gas per event by about a factor of N, at the cost of a detection window of up to one batch interval.
- **Conditions:** anchor 1,000 events as:
  - (a) per event: 1,000 × `anchorAuditBatch` with `eventCount = 1`;
  - (b) batches with N = 10 (100 tx);
  - (c) N = 100 (10 tx);
  - (d) N = 1,000 (1 tx).
- **Dependent variables:** transaction count; total gas; gas per event; total wall time; mean confirmation latency per tx; agent CPU time spent on Merkle computation.
- **Runs:** 10 repetitions per condition. Each repetition is 1,000 events on a fresh chain.
- **Outputs:** a table, plus a log-scale bar chart of gas per event and a line chart of transaction count against N.
- **Expected interpretation:**
  - Gas per batch is roughly constant, because the root is fixed-size.
  - Per-event cost falls about as 1/N.
  - The trade-off is the protection window: events stay unanchored for at most 5 min or 100 events.

### E3 — Tamper detection and localisation
- **RQ:** RQ3.
- **Hypotheses:**
  - H3a: BlockOS detects 100 % of post-anchor modify, delete, insert and reorder attacks.
  - H3b: DB-only hash chaining misses the consistent reference-rewrite attack, and BlockOS detects it at batch level.
  - H3c: with the spool copy, BlockOS localises consistent rewrites to the exact event.
- **Systems:**

  | System | Description |
  |---|---|
  | **DB-only** | Hash chain and hashes stored only in PostgreSQL; verification recomputes against DB-stored references |
  | **BlockOS** | Anchored verification (`verify_window`) |
  | **BlockOS + spool** | `verify_window` with the spool copy |

- **Attack types:** at least **100 randomised cases each** for:
  - modify (the payload column, `canonical_json`, or with the hash recomputed);
  - delete;
  - insert;
  - reorder;
  - **reference rewrite** (full consistent recomputation of hashes and chain in the DB, including `audit_batches`).

  Plus **100 untampered control cases**, used to measure false positives.
- **Case generation:**
  - The TEST-TAMPER-007 harness uses the seeded RNG. Each case picks a device batch set (3 batches × 100 events) and an attack position uniformly at random.
  - Each attack is applied on a fresh copy of the database (a template-database clone).
- **Dependent variables:**
  - detection (yes/no);
  - localisation, in three classes:
    - `exact` (first anomalous seq == attacked seq);
    - `batch` (the correct batch only);
    - `none`;
  - false positives on the controls;
  - verification time.
- **Outputs:**
  - a detection-rate table and grouped bar chart (attack × system);
  - a localisation-class stacked bar;
  - a confusion matrix including the controls.
- **Expected interpretation:** DB-only detects naive edits but not the reference rewrite. BlockOS detects every case, and the spool copy lifts localisation from batch level to event level.

### E4 — Agent overhead
- **RQ:** RQ4; NFR-002 and NFR-003.
- **Conditions:**
  - **idle**: agent running, no user activity, 10 min;
  - **load**: `evaluation/load/agent_load.py` generates 10 file events per second, 1 process start every 5 s in Downloads, and 1 installer verification per minute, for 10 min.
- **Measurement:** `psutil.Process(agent_pid)` is sampled at 1 Hz:
  - CPU % is normalised by the logical CPU count (reported both raw and normalised);
  - memory is RSS in MB.

  The collectors enabled are recorded.
- **Runs:** 3 runs per condition.
- **Outputs:** time-series charts, and a summary table (mean, p95) compared with the NFR targets.
- **Interpretation:** each NFR is reported as **met or not met with the measured value**. An unmet target is reported honestly, with an analysis of the cause.

### E5 — Storage growth
- **RQ:** RQ1 (no binaries on chain) and RQ4.
- **Measurement (Hardhat keeps its state in memory, so chain growth is computed rather than read from disk):**
  - **Chain bytes per 10,000 events** = Σ raw signed transaction bytes (`eth_getRawTransactionByHash`) + Σ receipt log data bytes + (new storage slots written × 32 B). The new storage slots are derived from the gas accounting: `SSTORE` zero-to-non-zero count from `debug_traceTransaction` with the struct logger.
  - The same measurement is taken per release registration, to show on-chain cost per release against the artefact size.
  - **PostgreSQL growth**: `pg_total_relation_size` for `audit_events` and `audit_batches` before and after inserting 10,000 events.
  - **Spool growth**: the size of `agent.db` per 10,000 events.
- **Conditions:** per-event anchoring vs N = 100 batches, both for 10,000 events.
- **Outputs:** a table and a bar chart of bytes per 10k events by storage location.
- **Interpretation:** per event, the chain stores 32-byte-scale commitments. Bulk data stays off chain. Release registration costs a fixed few hundred bytes whether the installer is 1 KB or 50 MB.

### E6 — Ingest throughput
- **RQ:** RQ4; NFR-006.
- **Method:** `evaluation/load/ingest_replay.py` replays pre-generated, correctly signed event streams to `POST /api/v1/ingest/events` in chunks of 200, from 1 and from 4 simulated devices at once. Each stream runs for 60 s.
- **Dependent variables:** sustained events/s; p95 request latency; error count (it must be 0).
- **Runs:** 3 per concurrency level.
- **Outputs:** a bar chart of events/s, and a table.
- **Interpretation:** this checks capacity for a lab-scale deployment. It is not a production claim.

## 4. Threats to validity (to be discussed in the report)

1. **A local single-node chain.** There is no network latency or consensus delay. Real networks add latency, so E1 and E2 timings are lower bounds.
2. **Simulated publishers and demo artefacts.** Real installers are bigger, and E1 separates hashing time from lookup time to address this.
3. **Synthetic attacks.** They are generated by a harness, not by real adversaries. Coverage is argued from the attack taxonomy (ATTACK-05 … 08, 10).
4. **Windows background noise.** It affects E4, and multiple runs and the recorded environment mitigate it.
5. **The DB-only baseline** is a fair reimplementation of the same logic. Its code is published in the repository for inspection.
6. **The CTI** is not evaluated as a measure of security. It is reported descriptively only.
