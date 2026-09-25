"""demo_generate_events (docs/11 DEMO-7 step 1): deterministic file activity for the watchdog collector.

    python scripts/demo_generate_events.py --device LAB-PC-01 --count 100 [--dir DIR] [--interval-ms 600]

Performs `count` file operations in the watched folder (default %USERPROFILE%\\Documents\\BlockOS-Watched), one every
`interval-ms` (600 ms > the 500 ms debounce, so each operation is its own event): mostly creations of
`demo-NNN.txt`, with a modification every 5th step and a deletion every 7th. `demo-042.txt` is always created and
never modified or deleted, so DEMO-7's tamper step has a stable target. The same arguments always produce the same
sequence of operations; the agent (running for `--device`) turns them into chained audit events.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

TARGET = "demo-042.txt"


def plan(count: int) -> list[tuple[str, str]]:
    """(operation, file name) in order. Pure, so tests and certification can predict the events."""
    ops: list[tuple[str, str]] = []
    created: list[str] = []
    n = 0
    while len(ops) < count:
        step = len(ops) + 1
        if step % 7 == 0 and len([c for c in created if c != TARGET]) > 1:
            victim = next(c for c in created if c != TARGET)
            created.remove(victim)
            ops.append(("delete", victim))
        elif step % 5 == 0 and created and created[-1] != TARGET:
            ops.append(("modify", created[-1]))
        else:
            name = f"demo-{n:03d}.txt"
            n += 1
            created.append(name)
            ops.append(("create", name))
    if ("create", TARGET) not in ops:  # short runs still produce the DEMO-7 target
        ops[-1] = ("create", TARGET)
    return ops


def apply(folder: Path, op: str, name: str, step: int) -> None:
    path = folder / name
    if op == "create":
        path.write_text(f"{name}: BlockOS demo evidence, step {step}\n", encoding="utf-8")
    elif op == "modify":
        with path.open("a", encoding="utf-8") as fh:
            fh.write(f"modified at step {step}\n")
    else:
        path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--device", required=True, help="the device whose agent watches the folder (for the log)")
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--dir", type=Path, default=None)
    ap.add_argument("--interval-ms", type=int, default=600)
    args = ap.parse_args(argv)
    folder = args.dir or Path(os.environ["USERPROFILE"]) / "Documents" / "BlockOS-Watched"
    folder.mkdir(parents=True, exist_ok=True)
    ops = plan(args.count)
    for step, (op, name) in enumerate(ops, start=1):
        apply(folder, op, name, step)
        if step < len(ops):
            time.sleep(args.interval_ms / 1000)
    counts = {k: sum(1 for o, _ in ops if o == k) for k in ("create", "modify", "delete")}
    print(f"{args.device}: {len(ops)} operations in {folder} ({counts['create']} created, {counts['modify']} modified,"
          f" {counts['delete']} deleted); tamper target {TARGET}")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
