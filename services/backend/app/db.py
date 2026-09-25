"""Database access (SQLAlchemy 2.x Core over psycopg 3). Explicit SQL; docs/04 is the schema source of truth."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from blockos_core.errors import BlockOSError
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError

from .pgdriver import prepare_libpq

DB_CONNECT_TIMEOUT_S = 3  # docs/17 FAIL-01: a down database must answer 503 BLK-DB-001 promptly, never hang


def make_engine(db_url: str) -> Engine:
    prepare_libpq()  # Smart App Control: use the signed libpq (dev-log M0 note 1)
    # without connect_timeout, psycopg on Windows can wait indefinitely on a refused connection
    return create_engine(db_url, pool_pre_ping=True, pool_size=5, max_overflow=10, future=True,
                         connect_args={"connect_timeout": DB_CONNECT_TIMEOUT_S})  # fmt: skip


class Database:
    def __init__(self, db_url: str) -> None:
        self.engine = make_engine(db_url)

    def connect(self) -> Iterator[Connection]:
        try:
            with self.engine.begin() as conn:
                yield conn
        except IntegrityError as exc:
            raise BlockOSError("BLK-DB-002", "constraint violation", {"error": str(exc.orig)[:300]}) from exc
        except OperationalError as exc:
            raise BlockOSError("BLK-DB-001", "database unavailable") from exc
        except DBAPIError as exc:
            if "BLK-DB-005" in str(exc):
                raise BlockOSError("BLK-DB-005", "immutable record modification blocked") from exc
            raise

    def ping(self) -> bool:
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except Exception:
            return False


def rows(conn: Connection, sql: str, **params: Any) -> list[dict[str, Any]]:
    return [dict(r._mapping) for r in conn.execute(text(sql), params)]


def one(conn: Connection, sql: str, **params: Any) -> dict[str, Any] | None:
    row = conn.execute(text(sql), params).first()
    return dict(row._mapping) if row is not None else None


def execute(conn: Connection, sql: str, **params: Any) -> int:
    return int(conn.execute(text(sql), params).rowcount or 0)


def must(row: dict[str, Any] | None, what: str = "resource") -> dict[str, Any]:
    """Return the row or raise BLK-DB-004 (used instead of assert in request paths)."""
    if row is None:
        raise BlockOSError("BLK-DB-004", f"{what} not found")
    return row
