"""TEST-DB-002 (immutability triggers, dev-only tamper function) and TEST-DB-003 (domains and constraints)."""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import pytest
from app.pgdriver import prepare_libpq
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[4]
load_dotenv(REPO_ROOT / ".env", override=False)
BASE_URL = os.environ.get("BLOCKOS_DB_URL", "")
pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(not BASE_URL or "CHANGE_ME" in BASE_URL, reason="BLOCKOS_DB_URL not configured"),
]
H = "0x" + "ab" * 32


def _dsn(db: str) -> str:
    p = urlsplit(BASE_URL)
    return urlunsplit((p.scheme, p.netloc, f"/{db}", p.query, p.fragment)).replace("+psycopg", "")


@pytest.fixture(scope="module")
def conn() -> Iterator[Any]:
    prepare_libpq()
    import psycopg

    url = urlunsplit((*urlsplit(BASE_URL)[:2], "/blockos_test", "", ""))
    subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            "services/backend/alembic.ini",
            "-x",
            f"url={url}",
            "upgrade",
            "head",
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
    )
    with psycopg.connect(_dsn("blockos_test"), autocommit=True) as c:
        c.execute("TRUNCATE chain_events, verification_results, releases, publishers CASCADE")
        yield c


def _chain_event(conn: Any, tx: str = H) -> None:
    conn.execute(
        "INSERT INTO chain_events (tx_hash, log_index, block_number, block_hash, block_timestamp, contract, event_name,"
        " args) VALUES (%s, 0, 1, %s, now(), 'PublisherRegistry', 'PublisherRegistered', '{}')",
        (tx, H),
    )


def test_db_002_immutable_tables_reject_update_and_delete(conn: Any) -> None:
    import psycopg

    _chain_event(conn)
    for sql in ("UPDATE chain_events SET block_number = 2", "DELETE FROM chain_events"):
        with pytest.raises(psycopg.errors.RaiseException, match="BLK-DB-005"):
            conn.execute(sql)
    conn.execute(
        "INSERT INTO verification_results (id, source, verdict, authenticity, integrity, evaluated_at, correlation_id,"
        " checks) VALUES (%s, 'API', 'TRUSTED', 'VALID', 'MATCH', now(), %s, '[]')",
        (uuid.uuid4(), uuid.uuid4()),
    )
    with pytest.raises(psycopg.errors.RaiseException, match="BLK-DB-005"):
        conn.execute("UPDATE verification_results SET verdict = 'HASH_MISMATCH'")


def test_db_002_allow_tamper_exists_only_in_dev_demo_eval(conn: Any) -> None:
    import psycopg

    exists = conn.execute("SELECT count(*) FROM pg_proc WHERE proname = 'blockos_allow_tamper'").fetchone()[0]
    assert exists == 0  # blockos_test must never have it
    with psycopg.connect(_dsn("blockos_dev"), autocommit=True) as dev:
        assert (
            dev.execute("SELECT count(*) FROM pg_proc WHERE proname = 'blockos_allow_tamper'").fetchone()[0]
            == 1
        )


def test_db_003_domains_and_check_constraints(conn: Any) -> None:
    import psycopg

    bad = [
        ("INSERT INTO publishers VALUES ('PUB 1','n',NULL,'ACTIVE',now(),now(),%s,1,1)", (H,)),  # ascii_id
        ("INSERT INTO publishers VALUES ('PUB-9','n',NULL,'BOGUS',now(),now(),%s,1,1)", (H,)),  # status CHECK
        ("INSERT INTO publishers VALUES ('PUB-9','n',NULL,'ACTIVE',now(),now(),'0xABC',1,1)", ()),  # hash32
    ]
    for sql, params in bad:
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute(sql, params)
    conn.execute("INSERT INTO publishers VALUES ('PUB-9','n',NULL,'ACTIVE',now(),now(),%s,1,1)", (H,))
    with pytest.raises(psycopg.errors.CheckViolation):  # PUBLISHER role requires publisher_id and vice versa
        conn.execute(
            "INSERT INTO users (id, username, display_name, password_hash, role) VALUES (%s,'p','P','x','PUBLISHER')",
            (uuid.uuid4(),),
        )
    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute(
            "INSERT INTO users (id, username, display_name, password_hash, role, publisher_id)"
            " VALUES (%s,'s','S','x','SECURITY_ADMINISTRATOR','PUB-9')",
            (uuid.uuid4(),),
        )
    conn.execute(
        "INSERT INTO users (id, username, display_name, password_hash, role) VALUES (%s,'Alice','A','x','SYSTEM_ADMINISTRATOR')",
        (uuid.uuid4(),),
    )
    with pytest.raises(psycopg.errors.UniqueViolation):  # citext: case-insensitive usernames
        conn.execute(
            "INSERT INTO users (id, username, display_name, password_hash, role) VALUES (%s,'alice','A','x','SYSTEM_ADMINISTRATOR')",
            (uuid.uuid4(),),
        )
    conn.execute("DELETE FROM users")
