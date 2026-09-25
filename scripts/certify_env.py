"""certify_env (docs/19 section 3.11): the two environment certifications.

    python scripts/certify_env.py reset       TEST-DEMO-008: reset_demo twice; both runs must reach the same
                                              post-seed state; each duration is recorded (NFR-005 TARGET < 2 min)
    python scripts/certify_env.py bootstrap   TEST-DEMO-009: a clean clone of HEAD -> bootstrap_dev -> check_env PASS

Options: --out <folder> writes demo_008.csv (the durations) for evaluation/analysis (NFR-005).

TEST-DEMO-009 isolation: the clone's .env points BLOCKOS_DATA_DIR at a temporary folder, so its keys and logs never
touch C:\\ProgramData\\BlockOS. The ports and database names are the frozen environment contract (docs/14), so the
clone shares the running Hardhat node and PostgreSQL: its migrations are idempotent, and its own contract deployment
lands on the dev node (the next reset_demo starts a fresh chain). Python and Node dependencies are downloaded into
the clone, as on a new machine.
"""

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from _common import REPO_ROOT, Report, load_env

PY = REPO_ROOT / ".venv" / "Scripts" / "python.exe"


# ------------------------------------------------------------------ TEST-DEMO-008
def fingerprint() -> dict[str, Any]:
    """The post-seed state that must be identical after every reset: chain-derived read models (via the API) and
    table row counts. Timestamps, tx/block hashes and generated ids legitimately differ and are left out."""
    from _common import import_psycopg, psycopg_dsn
    from _demo import call, forget_tokens, login

    forget_tokens()
    token = login("secadmin")
    pubs = sorted((p["publisherId"], p["name"], p["status"], p["keyCount"], p["softwareCount"])
                  for p in call("GET", "/publishers", token)["items"])  # fmt: skip
    sw = sorted((s["softwareId"], s["name"], s["publisherId"], s["releaseCount"])
                for s in call("GET", "/software", token)["items"])  # fmt: skip
    rel = sorted((r["releaseKey"], r["softwareId"], r["releaseSequence"], r["version"], r["fileHash"], r["status"],
                  r["signer"]) for r in call("GET", "/releases?limit=200", token)["items"])  # fmt: skip
    devices = sorted(
        (d["deviceId"], d["lifecycleStatus"], d["epoch"]) for d in call("GET", "/devices", token)["items"]
    )
    psycopg = import_psycopg()
    tables = ("publishers", "publisher_keys", "software", "releases", "release_signers", "devices", "users",
              "enrollment_requests", "installations")  # fmt: skip
    with psycopg.connect(psycopg_dsn(load_env()["BLOCKOS_DB_URL"]), connect_timeout=5) as conn:
        counts = {t: int(conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]) for t in tables}  # noqa: S608
    deployments = json.loads((REPO_ROOT / "deployments" / "localhost.json").read_text(encoding="utf-8"))
    deployments.pop("deployedAt", None)
    return {"deployments": deployments, "publishers": pubs, "software": sw, "releases": rel, "devices": devices,
            "tableCounts": counts}  # fmt: skip


def reset(rep: Report, out: Path | None) -> None:
    runs: list[dict[str, Any]] = []
    for i in (1, 2):
        started = time.monotonic()
        proc = subprocess.run([str(PY), str(REPO_ROOT / "scripts" / "reset_demo.py")], cwd=REPO_ROOT,
                              capture_output=True, text=True, timeout=900, check=False)  # fmt: skip
        seconds = time.monotonic() - started
        rep.add(f"reset_demo run {i}", "PASS" if proc.returncode == 0 else "FAIL",
                f"{seconds:.1f} s" if proc.returncode == 0 else proc.stdout[-300:])  # fmt: skip
        if proc.returncode != 0:
            return
        runs.append({"run": i, "seconds": seconds, "state": fingerprint()})
    same = runs[0]["state"] == runs[1]["state"]
    differ = [k for k in runs[0]["state"] if runs[0]["state"][k] != runs[1]["state"][k]]
    rep.add("post-seed state identical after both resets", "PASS" if same else "FAIL",
            "chain read models, deployments and table counts" if same else f"differs: {', '.join(differ)}")  # fmt: skip
    worst = max(r["seconds"] for r in runs)
    rep.add("reset_demo duration measured (NFR-005 TARGET < 120 s)", "PASS",
            f"{worst:.1f} s -> TARGET {'met' if worst < 120 else 'NOT met'}")  # fmt: skip
    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
        lines = ["run,seconds"] + [f"{r['run']},{r['seconds']:.1f}" for r in runs]
        (out / "demo_008.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ------------------------------------------------------------------ TEST-DEMO-009
def _clone_env(clone: Path, data_dir: Path) -> None:
    """The clone's .env: .env.example with the generated secrets bootstrap_dev would create, the operator's
    PostgreSQL credentials (the documented prerequisite) and an isolated data directory."""
    text = (clone / ".env.example").read_text(encoding="utf-8")
    ours = load_env()
    lines = []
    for line in text.splitlines():
        key = line.split("=", 1)[0].strip()
        if key == "BLOCKOS_JWT_SECRET":
            line = f"BLOCKOS_JWT_SECRET={secrets.token_urlsafe(48)}"
        elif key == "BLOCKOS_KEYSTORE_PASS":
            line = f"BLOCKOS_KEYSTORE_PASS={secrets.token_urlsafe(24)}"
        elif key == "BLOCKOS_DB_URL":
            line = f"BLOCKOS_DB_URL={ours['BLOCKOS_DB_URL']}"
        elif key == "BLOCKOS_DATA_DIR":
            line = f"BLOCKOS_DATA_DIR={data_dir}"
        lines.append(line)
    (clone / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")


def bootstrap(rep: Report) -> None:
    work = Path(tempfile.mkdtemp(prefix="blockos-clean-clone-"))
    clone, data_dir = work / "repo", work / "data"
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True,
                              check=True).stdout.strip()  # fmt: skip
        proc = subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", str(REPO_ROOT), str(clone)],
                              capture_output=True, text=True, check=False)  # fmt: skip
        rep.add("clean clone of HEAD", "PASS" if proc.returncode == 0 else "FAIL", head[:12])
        if proc.returncode != 0:
            return
        _clone_env(clone, data_dir)
        base_python = getattr(sys, "_base_executable", sys.executable)  # a new machine has no .venv yet
        started = time.monotonic()
        proc = subprocess.run([base_python, str(clone / "scripts" / "bootstrap_dev.py")], cwd=clone,
                              capture_output=True, text=True, timeout=3600, check=False)  # fmt: skip
        rep.add("bootstrap_dev (one command)", "PASS" if proc.returncode == 0 else "FAIL",
                f"{time.monotonic() - started:.0f} s" if proc.returncode == 0 else (proc.stdout + proc.stderr)[-400:])  # fmt: skip
        if proc.returncode != 0:
            return
        clone_py = clone / ".venv" / "Scripts" / "python.exe"
        proc = subprocess.run([str(clone_py), str(clone / "scripts" / "check_env.py")], cwd=clone,
                              capture_output=True, text=True, timeout=600, check=False)  # fmt: skip
        rep.add("check_env in the clone", "PASS" if proc.returncode == 0 else "FAIL",
                proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else proc.stderr[-300:])  # fmt: skip
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("which", choices=("reset", "bootstrap", "all"))
    parser.add_argument("--out", type=Path, help="folder for demo_008.csv (evaluation/results/<run>/perf)")
    args = parser.parse_args()
    rep = Report(f"certify_env {args.which}")
    if args.which in ("reset", "all"):
        reset(rep, args.out)
    if args.which in ("bootstrap", "all"):
        bootstrap(rep)
    rep.print()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
