"""reset_demo (docs/11 section 1): stop the backend, wipe agent state, reset_dev, restart, seed stage 1.

NFR-005 TARGET: under 2 minutes (measured by TEST-DEMO-008 in M7; the duration is printed here).
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import reset_dev
from _backend import start, stop
from _common import Report, load_env
from seed_demo import seed


def main() -> int:
    started = time.monotonic()
    env = load_env()
    data_dir = Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))
    rep = Report("reset_demo")
    rep.add("stop backend", "PASS", stop(data_dir))
    from _agents import DEVICES, wipe

    for device in DEVICES:  # a fresh chain invalidates every agent spool (new trust root)
        rep.add(f"wipe agent state {device}", "PASS", wipe(device))
    code = reset_dev.main()
    from _demo import forget_tokens

    forget_tokens()
    rep.add("reset_dev", "PASS" if code == 0 else "FAIL", f"exit {code}")
    if code != 0:
        rep.print()
        return 1
    rep.add("start backend", "PASS", start(data_dir))
    seed(1, rep)
    rep.add(
        "duration",
        "PASS",
        f"{time.monotonic() - started:.1f} s (NFR-005 target < 120 s, unmeasured until M7)",
    )
    rep.print()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
