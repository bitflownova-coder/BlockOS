"""check_interfaces (T-M0-09 stub, completed in T-M1-11 / M2 / M5; docs/26 section 4).

Checks performed now:
  * forbidden-import scan: crypto / canonicalisation primitives used outside blockos_core (docs/14 section 4).
Checks reported as SKIPPED until their milestone:
  * ABI snapshot vs docs/03 (M1), OpenAPI drift (M2), event-schema drift (M5).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from _common import REPO_ROOT, Report

FORBIDDEN = [
    (re.compile(r"\bhashlib\.sha256\b|from hashlib import sha256"), "hashlib.sha256"),
    (re.compile(r"\beth_account\.messages\b|from eth_account\.messages import"), "eth_account.messages"),
]
SCANNED_ROOTS = ("services", "tools", "scripts", "evaluation", "tests")
ALLOWED_PARTS = ("/tests/", "scripts/vectors/", "scripts/check_interfaces.py")


def forbidden_imports(root: Path) -> list[str]:
    findings: list[str] = []
    for top in SCANNED_ROOTS:
        for path in (root / top).rglob("*.py"):
            rel = path.relative_to(root).as_posix()
            if any(part in f"/{rel}" for part in ALLOWED_PARTS) or ".venv" in rel:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for pattern, name in FORBIDDEN:
                for lineno, line in enumerate(text.splitlines(), 1):
                    if pattern.search(line):
                        findings.append(f"{rel}:{lineno} uses {name} outside blockos_core")
    return findings


def main() -> int:
    rep = Report("check_interfaces")
    findings = forbidden_imports(REPO_ROOT)
    rep.add("forbidden imports", "FAIL" if findings else "PASS", "; ".join(findings[:5]))
    abi_dir = REPO_ROOT / "packages" / "abi"
    has_abi = any(abi_dir.glob("*.json"))
    rep.add(
        "ABI snapshot vs docs/03",
        "SKIPPED",
        "no ABI yet; implemented in T-M1-11" if not has_abi else "T-M1-11",
    )
    rep.add("OpenAPI drift", "SKIPPED", "implemented in T-M2-13")
    rep.add("event-schema drift", "SKIPPED", "implemented in M5 (F-M5-02)")
    rep.print()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
