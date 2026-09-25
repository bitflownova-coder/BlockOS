"""seed_demo (T-M2-16, docs/11 section 2.4): build the Demo Master Dataset up to a stage, through real transactions.

Stage 0/1: users, funded fixture keys (device enrolment arrives in M3)
Stage 2:   + PUB-001 registered with KEY-A (DEMO-1 path)
Stage 3:   + SW-001, release #1 signed, registered and APPROVED (DEMO-2 Part A path; the install is M3)
Stages 4-7 are BLOCKED until M3/M4 deliver their parts.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from _backend import start as start_backend
from _common import Report, load_env
from _demo import call, login
from _demo_steps import demo1_register_publisher, demo2a_release_and_verify, ensure_users, fund_fixture_keys


def seed(stage: int, rep: Report) -> None:
    env = load_env()
    data_dir = Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))
    rep.add("backend", "PASS", start_backend(data_dir))
    for row in ensure_users(env["BLOCKOS_DB_URL"]) + fund_fixture_keys(
        env.get("BLOCKOS_RPC_URL", "http://127.0.0.1:8545")
    ):
        rep.add(*row)
    if stage >= 2:
        token = login("secadmin")
        exists = any(p["publisherId"] == "PUB-001" for p in call("GET", "/publishers", token)["items"])
        rows = [("PUB-001", "PASS", "already registered")] if exists else demo1_register_publisher()
        for row in rows:
            rep.add(f"stage 2: {row[0]}", row[1], row[2])
        for row in ensure_users(env["BLOCKOS_DB_URL"]):
            rep.add(f"stage 2: publisher user · {row[0]}", row[1], row[2])
    if stage >= 3:
        token = login("secadmin")
        exists = any(s["softwareId"] == "SW-001" for s in call("GET", "/software", token)["items"])
        rows = [("SW-001", "PASS", "already registered")] if exists else demo2a_release_and_verify()
        for row in rows:
            rep.add(f"stage 3: {row[0]}", row[1], row[2])
        rep.add("stage 3: install #1 on LAB-PC-01", "SKIPPED", "gatekeeper arrives in M3")
    if stage >= 4:
        rep.add(f"stages 4..{stage}", "BLOCKED", "not implemented until M3/M4")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stage", type=int, default=1, choices=range(0, 8))
    args = parser.parse_args()
    rep = Report(f"seed_demo --stage {args.stage}")
    seed(args.stage, rep)
    rep.print()
    return (
        1 if any(r[1] == "FAIL" for r in rep.rows) else (2 if any(r[1] == "BLOCKED" for r in rep.rows) else 0)
    )


if __name__ == "__main__":
    sys.exit(main())
