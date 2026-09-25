"""run_eval (docs/12 section 2): run experiments end to end with the fixed seed and write evaluation/results/<run>/.

    python scripts/run_eval.py E1 E3          (or: all)
    python scripts/run_eval.py all --run 2026-09-26-final
    python scripts/run_eval.py E2 --smoke     (reduced sizes; exercises the code paths, never a result)

Each experiment is isolated (a fresh Hardhat node on a free port, the dedicated blockos_eval database); the
development environment is not used. env.json is written first; the analysis runs last.
"""

from __future__ import annotations

import argparse
import importlib
import sys
import tempfile
import time
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

EXPERIMENTS = {
    "E1": "evaluation.experiments.e1_verification",
    "E2": "evaluation.experiments.e2_anchoring",
    "E3": "evaluation.experiments.e3_tamper",
    "E4": "evaluation.experiments.e4_agent",
    "E5": "evaluation.experiments.e5_storage",
    "E6": "evaluation.experiments.e6_ingest",
}


def main(argv: list[str] | None = None) -> int:
    from _common import Report
    from eval_env import write_env

    from evaluation.harness import Run, rmtree

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("experiments", nargs="+", help="E1 ... E6 or all")
    parser.add_argument("--run", help="results folder name (default: a UTC timestamp)")
    parser.add_argument("--smoke", action="store_true", help="reduced sizes; written to a temporary folder")
    args = parser.parse_args(argv)
    names = (
        list(EXPERIMENTS)
        if [e.upper() for e in args.experiments] == ["ALL"]
        else [e.upper() for e in args.experiments]
    )
    unknown = [n for n in names if n not in EXPERIMENTS]
    if unknown:
        parser.error(f"unknown experiment(s): {', '.join(unknown)}")
    base = Path(tempfile.mkdtemp(prefix="blockos-eval-smoke-")) if args.smoke else None
    run = Run.create(args.run, smoke=args.smoke, base=base)
    env = write_env(run.root / "env.json")
    if "high performance" not in str(env["powerPlan"]).lower():  # docs/12 section 2 asks for High performance
        run.deviation(
            "environment",
            f"power plan was '{env['powerPlan']}', not 'High performance' (recorded in env.json).",
        )
    if env["onAcPower"] is False:
        run.deviation("environment", "the laptop was on battery power, not AC.")
    report = Report(f"run_eval {' '.join(names)}{' (smoke)' if args.smoke else ''} -> {run.root}")
    for name in names:
        started = time.monotonic()
        try:
            importlib.import_module(EXPERIMENTS[name]).main(run)
            report.add(name, "PASS", f"{time.monotonic() - started:.0f} s")
        except Exception as exc:  # one failed experiment does not hide the others' results
            traceback.print_exc()
            report.add(name, "FAIL", f"{type(exc).__name__}: {str(exc)[:200]}")
    if not args.smoke:
        from evaluation.analysis.analyse import analyse

        try:
            analyse(run.root)
            report.add("analysis (charts, tables, NFR)", "PASS", str(run.root / "summary.md"))
        except Exception as exc:
            traceback.print_exc()
            report.add("analysis (charts, tables, NFR)", "FAIL", str(exc)[:200])
    rmtree(run.root / "_work")
    report.print()
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
