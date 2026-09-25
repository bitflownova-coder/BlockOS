from __future__ import annotations

from pathlib import Path

import pytest
from app.config import Settings


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_url="postgresql+psycopg://blockos:test@127.0.0.1:5432/blockos_test",
        rpc_url="http://127.0.0.1:8545",
        api_url="http://127.0.0.1:8000",
        jwt_secret="test-secret-test-secret-test-secret",
        deployments_path=tmp_path / "localhost.json",
        data_dir=tmp_path,
        keystore_pass="test",
    )
