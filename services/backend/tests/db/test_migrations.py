"""TEST-DB-001 (initial form, M0): Alembic upgrade -> downgrade base -> upgrade round trip on blockos_test."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest
from app.pgdriver import prepare_libpq
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[4]
load_dotenv(REPO_ROOT / ".env", override=False)
BASE_URL = os.environ.get("BLOCKOS_DB_URL", "")

pytestmark = pytest.mark.db


def _test_url() -> str:
    parts = urlsplit(BASE_URL)
    return urlunsplit((parts.scheme, parts.netloc, "/blockos_test", parts.query, parts.fragment))


def _alembic(*args: str) -> None:
    subprocess.run(  # noqa: S603 - fixed developer command
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            "services/backend/alembic.ini",
            "-x",
            f"url={_test_url()}",
            *args,
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )


def _domains() -> set[str]:
    prepare_libpq()
    import psycopg

    dsn = _test_url().replace("postgresql+psycopg://", "postgresql://", 1)
    with psycopg.connect(dsn) as conn:
        rows = conn.execute("SELECT typname FROM pg_type WHERE typtype = 'd'").fetchall()
    return {r[0] for r in rows}


@pytest.mark.skipif(not BASE_URL or "CHANGE_ME" in BASE_URL, reason="BLOCKOS_DB_URL not configured")
def test_migration_round_trip() -> None:
    _alembic("upgrade", "head")
    assert {"hash32", "eth_address", "ascii_id"} <= _domains()
    _alembic("downgrade", "base")
    assert not ({"hash32", "eth_address", "ascii_id"} & _domains())
    _alembic("upgrade", "head")
    assert {"hash32", "eth_address", "ascii_id"} <= _domains()
