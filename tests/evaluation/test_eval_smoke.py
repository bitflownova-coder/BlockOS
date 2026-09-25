"""TEST-PERF-001/002/003/006/007/008 and TEST-TAMPER-007: the evaluation harness (docs/12) at reduced size.

Each test runs one experiment exactly as scripts/run_eval.py does, with `smoke` sizes in a temporary folder, and
asserts the experiment's own invariants. The measured results come only from `run_eval.ps1 all` (T-M7-05); a smoke
run is never a result.
"""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path
from typing import Any

import pytest

from evaluation.harness import Run

pytestmark = [pytest.mark.db, pytest.mark.chain]


def rows(run: Run, experiment: str, name: str) -> list[dict[str, Any]]:
    with (run.root / experiment / f"{name}.csv").open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


@pytest.fixture()
def run(tmp_path: Path) -> Run:
    return Run.create("smoke", smoke=True, base=tmp_path)


def test_perf_001_002_e1_latency_accuracy_and_gatekeeper(run: Run) -> None:
    from evaluation.experiments import e1_verification

    e1_verification.main(run)
    acc = rows(run, "E1", "accuracy")
    assert {r["expected"] for r in acc} == {"TRUSTED", "UNKNOWN_RELEASE", "HASH_MISMATCH", "BAD_SIGNATURE",
                                            "KEY_REVOKED", "PUBLISHER_SUSPENDED", "PUBLISHER_REVOKED", "NOT_APPROVED",
                                            "RELEASE_REVOKED", "DOWNGRADE"}  # fmt: skip
    # H1b: BlockOS is correct in both database states; the DB-only baseline only while the database is consistent
    assert all(r["correct"] == "True" for r in acc if r["condition"] == "treatment_a")
    assert all(r["correct"] in ("True", "n/a") for r in acc if r["db_state"] == "consistent")
    wrong = {r["scenario"] for r in acc if r["condition"] == "baseline" and r["correct"] == "False"}
    assert {
        "1 release pending",
        "6 signing key revoked",
    } <= wrong  # the attacked rows fool the DB-only baseline
    for label in ("1KB", "1MB"):
        lat = rows(run, "E1", f"latency_{label}")
        assert {r["condition"] for r in lat} == {"baseline", "treatment_a", "treatment_b"}
        assert all(int(r["total_ns"]) == int(r["hash_ns"]) + int(r["lookup_ns"]) for r in lat)
        assert rows(run, "E1", f"gatekeeper_{label}")  # TEST-PERF-001: stable staged file -> stored verdict


def test_perf_003_e2_anchoring_cost_falls_with_batch_size(run: Run) -> None:
    from evaluation.experiments import e2_anchoring

    e2_anchoring.main(run)
    by_n = {int(r["batch_size"]): r for r in rows(run, "E2", "anchoring")}
    events = int(next(iter(by_n.values()))["events"])
    for n, r in by_n.items():
        assert int(r["tx_count"]) == math.ceil(events / n)
    gas = [float(by_n[n]["gas_per_event"]) for n in sorted(by_n)]
    assert (
        gas == sorted(gas, reverse=True) and gas[0] > 5 * gas[-1]
    )  # H2: per-event cost falls roughly as 1/N


def test_tamper_007_campaign_detects_and_localises(run: Run) -> None:
    """TEST-TAMPER-007 (E3 harness): H3a every attack detected by BlockOS; H3b the DB-only baseline misses the
    consistent rewrite; H3c the spool copy localises to the exact event; no false positive on the controls."""
    from evaluation.experiments import e3_tamper

    e3_tamper.main(run)
    cases = rows(run, "E3", "cases")
    attacks = [c for c in cases if c["attack"] != "control"]
    assert {c["attack"] for c in attacks} == set(e3_tamper.ATTACKS)
    assert all(c["blockos_detected"] == "True" and c["blockos_spool_detected"] == "True" for c in attacks)
    assert all(c["db_only_detected"] == "False" for c in attacks if c["attack"] == "rewrite")
    assert all(c["blockos_spool_localisation"] == "exact" for c in attacks)
    assert all(c[f"{s}_detected"] == "False" for c in cases if c["attack"] == "control"
               for s in ("db_only", "blockos", "blockos_spool"))  # fmt: skip


def test_perf_007_e4_samples_the_real_agent_process(run: Run) -> None:
    from evaluation.experiments import e4_agent

    e4_agent.main(run)
    samples = rows(run, "E4", "samples")
    assert {r["condition"] for r in samples} == {"idle", "load"}
    # the real interpreter is measured, not the venv launcher (a few MB): a Python agent is tens of MB
    assert min(float(r["rss_mb"]) for r in samples) > 30
    load = rows(run, "E4", "load_counts")[0]
    assert int(load["file_events"]) > 0 and int(load["errors"]) == 0
    assert json.loads((run.root / "E4" / "collectors.json").read_text(encoding="utf-8"))["collectors"]


def test_perf_008_e5_chain_stores_commitments_only(run: Run) -> None:
    from evaluation.experiments import e5_storage

    e5_storage.main(run)
    by_n = {int(r["batch_size"]): r for r in rows(run, "E5", "storage")}
    per_event, batched = by_n[1], by_n[max(by_n)]
    assert int(per_event["chain_total_bytes"]) > 10 * int(batched["chain_total_bytes"])
    assert int(per_event["pg_events_ingested"]) == int(per_event["events"])
    releases = rows(run, "E5", "release_registration")
    assert len({r["raw_tx_bytes"] for r in releases}) == 1  # the artefact size never reaches the chain


def test_perf_006_e6_ingest_replay_without_errors(run: Run) -> None:
    from evaluation.experiments import e6_ingest

    e6_ingest.main(run)
    runs = rows(run, "E6", "runs")
    assert {int(r["devices"]) for r in runs} == {1, 4}
    assert all(int(r["errors"]) == 0 and int(r["accepted"]) > 0 for r in runs)


def test_eval_analysis_regenerates_charts_from_csvs(run: Run) -> None:
    from evaluation.analysis.analyse import analyse
    from evaluation.experiments import e2_anchoring

    e2_anchoring.main(run)
    analyse(run.root)
    assert (run.root / "charts" / "e2_gas_per_event.png").stat().st_size > 1000
    assert "E2 — anchoring strategy" in (run.root / "summary.md").read_text(encoding="utf-8")
