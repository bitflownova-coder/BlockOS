# evaluation

Experiments E1–E6 (docs/12). Run them with `scripts\run_eval.ps1 E1|E2|…|all` (seed 20261005); results land in
`results/<run>/` and nothing in a results folder is edited by hand.

| Path | Contents |
|---|---|
| `harness.py` | run folders and CSV output, isolated Hardhat nodes on free ports, the `blockos_eval` database |
| `stack.py` | an isolated product stack for E3–E6: fresh node + deployment, the real backend on a free port, real agents enrolled through the real enrolment flow |
| `baselines/db_only_verify.py` | E1 DB-only baseline: `blockos_core.verification.evaluate()` fed by a PostgreSQL copy of the registry (same check order, different trust source) |
| `baselines/db_only_log_verify.py` | E3 DB-only baseline: `verify_window` with references taken from PostgreSQL's own `audit_batches` |
| `experiments/e1_verification.py` … `e6_ingest.py` | one driver per experiment (E3 is the TEST-TAMPER-007 campaign harness) |
| `load/agent_load.py`, `load/ingest_replay.py` | E4 and E6 load generators |
| `analysis/analyse.py` | charts, `summary.md` and `nfr.json`, generated from the raw CSVs only |
| `results/<run>/` | `env.json`, `<experiment>/*.csv`, `charts/`, `summary.md`, `nfr.json`, `DEVIATIONS.md` |

Nothing in this folder computes a verdict, hash, hash chain or Merkle root itself: those come from `blockos_core`
(docs/24). The development environment (8545, 8000, `blockos_dev`) is never used by an experiment.
Smoke versions of every experiment run in pytest (`tests/evaluation`, TEST-PERF-001…003/006…008, TEST-TAMPER-007).
