"""certify_demo (T-M0-10 stub, docs/19 section 3.12): unattended demo certification.

Until a demo is implemented it is reported as BLOCKED (not implemented), never PASS.
Exit code: 0 only when every selected demo PASSes; 2 when any is BLOCKED; 1 on FAIL.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable

from _common import Report

DEMOS = {
    "1": "DEMO-1 publisher registration (M2)",
    "2A": "DEMO-2 Part A release + /verify (M2)",
    "2B": "DEMO-2 Part B gatekeeper + install (M3)",
    "3": "DEMO-3 tampered installer (M3)",
    "4": "DEMO-4 fake update (M3)",
    "5": "DEMO-5 update + downgrade (M3)",
    "6": "DEMO-6 revocation (M4)",
    "7A": "DEMO-7 Part A audit tamper (M5)",
    "7B": "DEMO-7 Part B investigation + report (M6)",
}
IMPLEMENTED = ("1", "2A", "2B", "3", "4", "5", "6", "7A", "7B")
AGENT_DEMOS = ("2B", "3", "4", "5", "6", "7A", "7B")
START_STAGE = {
    "1": 1,
    "2A": 2,
    "2B": 2,
    "3": 3,
    "4": 4,
    "5": 5,
    "6": 6,
    "7A": 3,
    "7B": 3,
}  # DEMO-7: any stage >= 3
Step = tuple[
    str, Callable[..., list[tuple[str, str, str]]], bool
]  # (demo key, step, needs the running agent)


def plan(selection: list[str]) -> list[Step]:
    """Demo steps in story order. DEMO-2 Part B runs between Part A's registration and its approval."""
    from _demo_steps import demo1_register_publisher, demo2a_approve, demo2a_register
    from _demo_steps_m3 import demo2b_held, demo2b_install, demo3, demo4, demo5
    from _demo_steps_m4 import demo6
    from _demo_steps_m5 import demo7a
    from _demo_steps_m6 import demo7b

    steps: list[Step] = []
    if "1" in selection:
        steps.append(("1", demo1_register_publisher, False))
    if "2A" in selection or "2B" in selection:
        steps.append(("2A", demo2a_register, False))
        if "2B" in selection:
            steps.append(("2B", demo2b_held, True))
        steps.append(("2A", demo2a_approve, False))
        if "2B" in selection:
            steps.append(("2B", demo2b_install, True))
    steps += [
        (key, fn, True)
        for key, fn in (("3", demo3), ("4", demo4), ("5", demo5), ("6", demo6), ("7A", demo7a))
        if key in selection
        or (key == "7A" and "7B" in selection)  # Part B continues Part A's tampered evidence
    ]
    if "7B" in selection:
        steps.append(("7B", demo7b, True))
    return steps


def expand(selection: str) -> list[str]:
    if selection in ("", "all", "--all"):
        return list(DEMOS)
    chosen: list[str] = []
    for token in selection.split(","):
        token = token.strip().upper()
        if "-" in token:
            lo, hi = token.split("-")
            for key in DEMOS:
                if int(lo) <= int(key.rstrip("AB")) <= int(hi):
                    chosen.append(key)
        elif token in ("2", "7"):
            chosen += [f"{token}A", f"{token}B"]
        elif token in DEMOS:
            chosen.append(token)
        else:
            raise SystemExit(f"unknown demo: {token}")
    return list(dict.fromkeys(chosen))


def main() -> int:
    parser = argparse.ArgumentParser(description="Certify demos")
    parser.add_argument("--demos", default="all")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--dry", action="store_true", help="list the selection only")
    parser.add_argument("--no-reset", action="store_true", help="skip reset_demo (development only)")
    args = parser.parse_args()
    rep = Report("certify_demo")
    selection = expand("all" if args.all else args.demos)
    if args.dry:
        for key in selection:
            rep.add(DEMOS[key], "PASS" if key in IMPLEMENTED else "BLOCKED", "dry run")
        rep.print()
        return 0
    runnable = [key for key in selection if key in IMPLEMENTED]
    if not args.no_reset and runnable:
        import reset_demo

        code = reset_demo.main()
        rep.add("reset_demo (fresh state)", "PASS" if code == 0 else "FAIL", f"exit {code}")
        if code != 0:
            rep.print()
            return 1
    if runnable and START_STAGE[runnable[0]] > 1 and not args.no_reset:
        from seed_demo import seed

        seed(START_STAGE[runnable[0]], rep)  # the demos before the first selected one are not being certified
    for key in selection:
        if key not in IMPLEMENTED:
            rep.add(DEMOS[key], "BLOCKED", "not implemented yet")
    agent = None
    try:
        for key, step, needs_agent in plan(runnable):
            if needs_agent and agent is None:
                from _agents import AgentProcess

                agent = AgentProcess("LAB-PC-01")
            try:
                rows = step(agent) if needs_agent else step()
            except Exception as exc:  # a crashed demo is a FAIL, never a skip
                rows = [("demo raised", "FAIL", f"{type(exc).__name__}: {exc}"[:160])]
            for check, result, detail in rows:
                rep.add(f"{DEMOS[key].split(' ')[0]} {check}", result, detail)
    finally:
        if agent is not None:
            agent.stop()
    rep.print()
    if any(r[1] == "FAIL" for r in rep.rows):
        return 1
    return 2 if any(r[1] == "BLOCKED" for r in rep.rows) else 0


if __name__ == "__main__":
    sys.exit(main())
