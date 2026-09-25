"""E6 — ingest throughput (docs/12 section 3, TEST-PERF-006; NFR-006 >= 200 events/s sustained).

evaluation/load/ingest_replay.py replays pre-generated, correctly chained and device-signed event streams to
POST /api/v1/ingest/events in chunks of 200, from 1 and from 4 simulated devices at once, for 60 s per run, 3 runs
per concurrency level, against the real backend on the isolated stack.
"""

from __future__ import annotations

import math
from typing import Any

from evaluation.harness import Run, rmtree
from evaluation.load.ingest_replay import Replayer, stream
from evaluation.stack import EvalStack

NAME = "E6"
DURATION_S = 60
RUNS = 3
LEVELS = (1, 4)
CALIBRATION_S = 5


def main(run: Run) -> None:
    duration = run.size(DURATION_S, 3)
    runs = run.size(RUNS, 1)
    work = run.root / "_work" / NAME
    stack = EvalStack(work).start()
    request_rows: list[dict[str, Any]] = []
    run_rows: list[dict[str, Any]] = []
    try:
        replayers: list[Replayer] = []
        for i in range(max(LEVELS)):
            cfg = stack.agent_config(f"EVAL-E6-{i + 1}")
            stack.enrol(cfg)
            replayers.append(Replayer.for_agent(stack.api_url, cfg))
        # calibration (discarded, like a warm-up): size the pre-generated streams so no sender runs dry
        replayers[0].extend(stream(replayers[0], 20_000))
        calibration = replayers[0].replay(CALIBRATION_S)
        rate = max(1.0, calibration.accepted / CALIBRATION_S)
        for level in LEVELS:
            for run_no in range(1, runs + 1):
                active = replayers[:level]
                for r in active:  # pre-generated before the timed window (generation is not measured)
                    r.extend(stream(r, math.ceil(rate * duration * 1.5) + 2_000))
                results = Replayer.replay_all(active, duration)
                accepted = sum(res.accepted for res in results)
                wall = max(res.wall_s for res in results)
                latencies = sorted(ns for res in results for ns in res.latencies_ns)
                run_rows.append({"devices": level, "run": run_no, "duration_s": duration, "accepted": accepted,
                                 "events_per_s": accepted / wall, "requests": len(latencies),
                                 "p95_request_ms": latencies[max(0, math.ceil(0.95 * len(latencies)) - 1)] / 1e6
                                 if latencies else None,
                                 "errors": sum(res.errors for res in results),
                                 "ran_dry": any(res.ran_dry for res in results)})  # fmt: skip
                for res in results:
                    request_rows += [{"devices": level, "run": run_no, "device": res.device_id, "request": i,
                                      "latency_ns": ns} for i, ns in enumerate(res.latencies_ns)]  # fmt: skip
    finally:
        stack.stop()
        rmtree(work)
    run.write_csv(NAME, "runs", run_rows)
    run.write_csv(NAME, "requests", request_rows)
    if any(r["ran_dry"] for r in run_rows):
        run.deviation(
            NAME, "a sender exhausted its pre-generated stream before the end of its window (see runs.csv)."
        )
