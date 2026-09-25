"""verify_all (T-M0-09, docs/14 section 10): run the full verification command set.

Prints a summary table (check, result, duration). Exit code is non-zero if ANY check fails.
Skipped checks are listed with their reasons (docs/19 section 1).
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from _common import REPO_ROOT, VENV_PY, Report, load_env, run

PY = str(VENV_PY)
DASH = REPO_ROOT / "dashboard"
CONTRACTS = REPO_ROOT / "contracts"


def step(
    rep: Report,
    name: str,
    cmd: list[str],
    cwd: Path = REPO_ROOT,
    timeout: float = 1800,
    env: dict[str, str] | None = None,
) -> bool:
    started = time.monotonic()
    try:
        proc = run(cmd, cwd=cwd, timeout=timeout, env=env)
    except Exception as exc:
        rep.add(name, "FAIL", f"{exc}"[:140])
        return False
    elapsed = f"{time.monotonic() - started:5.1f}s"
    if proc.returncode == 0:
        rep.add(name, "PASS", elapsed)
        return True
    tail = " | ".join(line for line in (proc.stdout + proc.stderr).strip().splitlines()[-3:])
    rep.add(name, "FAIL", f"{elapsed} {tail[:200]}")
    return False


def _elevated() -> bool:
    import ctypes

    windll = getattr(ctypes, "windll", None)
    return bool(windll and windll.shell32.IsUserAnAdmin())


def _chain_up(rpc: str) -> bool:
    import json
    import urllib.request

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode()
    req = urllib.request.Request(rpc, data=body, headers={"Content-Type": "application/json"})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310 - local dev RPC from .env
            return resp.status == 200
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="BlockOS full verification")
    parser.add_argument("--include-windows-admin", action="store_true", help="also run @windows/@admin tiers")
    parser.add_argument("--demos", default="", help="certify_demo selection for milestone gates")
    parser.add_argument("--skip-e2e", action="store_true", help="skip Playwright (reported as SKIPPED)")
    args = parser.parse_args()
    rep = Report("verify_all")
    env = load_env()

    # Python
    step(rep, "ruff check", [PY, "-m", "ruff", "check", "."])
    step(rep, "ruff format --check", [PY, "-m", "ruff", "format", "--check", "."])
    step(rep, "mypy blockos_core --strict", [PY, "-m", "mypy", "--strict", "packages/blockos_core/src"])
    step(
        rep,
        "mypy services/tools",
        [PY, "-m", "mypy", "services/backend/app", "services/agent/src", "tools/publisher_cli/src"],
    )
    markers = [] if args.include_windows_admin else ["-m", "not admin"]
    if not args.include_windows_admin:
        rep.add(
            "pytest admin tier", "SKIPPED", "run with --include-windows-admin on the elevated dev machine"
        )
    elif not _elevated():  # admin-tier tests skip themselves; a skip is never reported as a pass
        rep.add(
            "pytest admin tier",
            "BLOCKED",
            "session not elevated: admin-tier tests skipped (docs/19 section 1)",
        )
    step(rep, "pytest", [PY, "-m", "pytest", "-q", *markers])

    # Contracts
    step(rep, "hardhat compile", ["npx", "hardhat", "compile"], cwd=CONTRACTS)
    step(rep, "hardhat test", ["npx", "hardhat", "test"], cwd=CONTRACTS)
    step(rep, "hardhat coverage >= 90%", ["npm", "run", "coverage"], cwd=CONTRACTS)
    step(rep, "solhint (0 warnings)", ["npm", "run", "lint"], cwd=CONTRACTS)
    step(rep, "crypto/merkle vectors", ["npm", "run", "vectors:check"], cwd=CONTRACTS)
    step(rep, "crypto vectors (python)", [PY, "scripts/vectors/gen_crypto.py", "--check"])
    step(rep, "hash-chain vectors", [PY, "scripts/vectors/gen_hashchain.py", "--check"])
    step(rep, "demo artefacts lock", [PY, "scripts/build_demo_artefacts.py", "--check"])

    # Frontend
    step(rep, "dashboard lint", ["npm", "run", "lint"], cwd=DASH)
    step(rep, "dashboard format", ["npm", "run", "format:check"], cwd=DASH)
    step(rep, "dashboard typecheck", ["npm", "run", "typecheck"], cwd=DASH)
    step(rep, "dashboard unit tests", ["npm", "test"], cwd=DASH)

    # Database (before E2E: the dev backend runs against the dev database)
    db_url = env.get("BLOCKOS_DB_URL", "")
    if not db_url or "CHANGE_ME" in db_url:
        rep.add("alembic upgrade head", "FAIL", "BLOCKOS_DB_URL not configured (BLK-DB-001)")
    else:
        step(
            rep,
            "alembic upgrade head",
            [PY, "-m", "alembic", "-c", "services/backend/alembic.ini", "upgrade", "head"],
            env={"BLOCKOS_DB_URL": db_url},
        )

    # End-to-end
    if args.skip_e2e:
        rep.add("playwright e2e", "SKIPPED", "--skip-e2e")
    elif not _chain_up(env.get("BLOCKOS_RPC_URL", "http://127.0.0.1:8545")):
        # E2E drives the real stack (no mocks for chain state); a missing chain is a FAIL, not a skip.
        rep.add("playwright e2e", "FAIL", "dev chain not running - run scripts/bootstrap_dev first")
    else:
        step(rep, "playwright e2e", ["npx", "playwright", "test"], cwd=DASH)

    # Consistency
    step(rep, "check_interfaces", [PY, "scripts/check_interfaces.py"])
    step(rep, "check_secrets", [PY, "scripts/check_secrets.py"])

    # Demo certification (milestone gates only)
    if args.demos:
        step(rep, f"certify_demo {args.demos}", [PY, "scripts/certify_demo.py", "--demos", args.demos])
    else:
        rep.add("certify_demo", "SKIPPED", "only at milestone gates (--demos)")

    rep.print()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
