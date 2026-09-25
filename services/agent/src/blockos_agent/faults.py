"""Test-only fault injection (docs/17 FAIL-05: BLOCKOS_TEST_FAULT=seal_after_merkle). Never set in the demo."""

from __future__ import annotations

import os


class InjectedFault(RuntimeError):
    """Raised at a named point when BLOCKOS_TEST_FAULT lists it."""


def maybe_fail(point: str) -> None:
    if point in {p.strip() for p in os.environ.get("BLOCKOS_TEST_FAULT", "").split(",") if p.strip()}:
        raise InjectedFault(f"injected fault at {point}")
