"""Alembic environment. The URL comes from BLOCKOS_DB_URL (docs/14 section 1.5)."""

from __future__ import annotations

import os
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from app.pgdriver import prepare_libpq
from dotenv import load_dotenv

prepare_libpq()  # before SQLAlchemy loads psycopg (Smart App Control, see app/pgdriver.py)

from sqlalchemy import create_engine, pool  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(REPO_ROOT / ".env", override=False)

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Explicit -x url=... is used by scripts that migrate several databases (blockos_dev/test/eval).
DB_URL = context.get_x_argument(as_dictionary=True).get("url") or os.environ.get("BLOCKOS_DB_URL")
if not DB_URL:
    raise RuntimeError("BLOCKOS_DB_URL is not set (BLK-DB-003)")

target_metadata = None  # migrations are written explicitly (docs/04 is the source of truth)


def run_migrations_offline() -> None:
    context.configure(url=DB_URL, target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(DB_URL, poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
