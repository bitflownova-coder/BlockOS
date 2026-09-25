"""seed_demo (docs/11 section 2.4): build the Demo Master Dataset up to a stage, through real transactions.

Stage 0/1: users, funded fixture keys, LAB-PC-01 and LAB-PC-02 enrolled (real agent `enroll` + SYS approval,
           epoch 1), NovaEditor uninstalled. Baseline inventory capture arrives with the registry collector (M5).
Stage 2:   + PUB-001 registered with KEY-A (DEMO-1 path)
Stage 3:   + SW-001, release #1 APPROVED and installed on LAB-PC-01 (gatekeeper + `blockos install` code path)
Stage 4:   = 3
Stage 5:   + ShadowWare's fake 1.2.0 manifest prepared in demo/drop/
Stage 6:   + #2 (1.1.0) registered, APPROVED and installed on LAB-PC-01 and LAB-PC-02
Stage 7:   + the DEMO-6 end state (KEY-B added, KEY-A revoked, #2 re-signed and re-approved, #3 revoked)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from _backend import start as start_backend
from _common import Report, load_env
from _demo import call, login


def baseline(device: str) -> tuple[str, str]:
    """Run the agent's own RegistryInventoryCollector once on the device spool (read-only registry access). The
    first snapshot marks every entry baseline=true; the running agent uploads the events."""
    from _agents import config
    from blockos_agent.collectors.registry import RegistryInventoryCollector
    from blockos_agent.spool import Spool

    spool = Spool(config(device).spool_path)
    try:
        if spool.get("baseline_captured_at"):
            return "PASS", f"already captured {spool.get('baseline_captured_at')}"
        installed, _removed = RegistryInventoryCollector(spool, spool.append_event).poll_once()
        captured = spool.get("baseline_captured_at")
        return ("PASS" if captured else "FAIL"), f"{installed} Uninstall entries, captured {captured}"
    finally:
        spool.close()


def seed(stage: int, rep: Report) -> None:
    from _agents import DEVICES, enrol, uninstall_novaeditor
    from _demo_steps import (
        demo1_register_publisher,
        demo2a_release_and_verify,
        ensure_users,
        fund_fixture_keys,
    )
    from _demo_steps_m3 import install_in_process, prepare_fake_manifest

    env = load_env()
    data_dir = Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))
    rep.add("backend", "PASS", start_backend(data_dir))
    for row in ensure_users(env["BLOCKOS_DB_URL"]) + fund_fixture_keys(
        env.get("BLOCKOS_RPC_URL", "http://127.0.0.1:8545")
    ):
        rep.add(*row)
    rep.add("stage 0: NovaEditor uninstalled", "PASS", uninstall_novaeditor())
    token = login("sysadmin")
    active = {d["deviceId"] for d in call("GET", "/devices?lifecycleStatus=ACTIVE", token)["items"]}
    for device in DEVICES:
        rows = [(f"{device} enrolled", "PASS", "already ACTIVE")] if device in active else enrol(device)
        for row in rows:
            rep.add(f"stage 0: {row[0]}", row[1], row[2])
    for device in DEVICES:  # docs/06 section 11: the registry snapshot at enrolment is the baseline
        rep.add(f"stage 0: {device} baseline inventory", *baseline(device))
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
        installed = call("GET", "/devices/LAB-PC-01/installations", token)["items"]
        rows = ([("install #1 on LAB-PC-01", "PASS", "already installed")]
                if any(i["verificationCode"] == "TRUSTED" for i in installed) else install_in_process("genuine-1.0.0"))  # fmt: skip
        for row in rows:
            rep.add(f"stage 3: {row[0]}", row[1], row[2])
    if stage >= 5:
        for row in prepare_fake_manifest():
            rep.add(f"stage 5: {row[0]}", row[1], row[2])
    if stage >= 6:
        from _demo_steps_m4 import seed_stage6

        for row in seed_stage6():
            rep.add(f"stage 6: {row[0]}", row[1], row[2])
    if stage >= 7:
        from _demo_steps_m4 import seed_stage7

        for row in seed_stage7():
            rep.add(f"stage 7: {row[0]}", row[1], row[2])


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
