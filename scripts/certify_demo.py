"""certify_demo (T-M0-10 stub, docs/19 section 3.12): unattended demo certification.

Until a demo is implemented it is reported as BLOCKED (not implemented), never PASS.
Exit code: 0 only when every selected demo PASSes; 2 when any is BLOCKED; 1 on FAIL.
"""

from __future__ import annotations

import argparse
import sys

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
IMPLEMENTED: dict[str, object] = {}  # filled in as milestones deliver demos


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
    args = parser.parse_args()
    rep = Report("certify_demo")
    for key in expand("all" if args.all else args.demos):
        if key not in IMPLEMENTED:
            rep.add(DEMOS[key], "BLOCKED", "not implemented yet")
    rep.print()
    if any(r[1] == "FAIL" for r in rep.rows):
        return 1
    return 2 if any(r[1] == "BLOCKED" for r in rep.rows) else 0


if __name__ == "__main__":
    sys.exit(main())
