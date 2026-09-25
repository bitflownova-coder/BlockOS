"""seed_demo (T-M0-10 stub; implemented in T-M2-16, docs/11 section 2.4): build the Demo Master Dataset."""

from __future__ import annotations

import argparse
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed the Demo Master Dataset")
    parser.add_argument("--stage", type=int, default=1, choices=range(0, 8))
    args = parser.parse_args()
    print(f"seed_demo --stage {args.stage}: BLOCKED (not implemented until M2, T-M2-16)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
