from __future__ import annotations

from pathlib import Path

import pytest

from tests.support.chain import Chain, fresh_chain_or_skip


@pytest.fixture()
def chain(tmp_path: Path) -> Chain:
    return fresh_chain_or_skip(tmp_path)
