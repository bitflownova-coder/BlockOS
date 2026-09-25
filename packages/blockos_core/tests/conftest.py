from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

VECTORS = Path(__file__).parent / "vectors"


def load_vector(name: str) -> Any:
    # Always UTF-8: the Windows default code page mis-decodes non-ASCII vectors (dev-log M1 note 4).
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def canonical_vectors() -> Any:
    return load_vector("canonical.v1.json")


@pytest.fixture(scope="session")
def crypto_vectors() -> Any:
    return load_vector("crypto.v1.json")


@pytest.fixture(scope="session")
def merkle_vectors() -> Any:
    return load_vector("merkle.v1.json")
