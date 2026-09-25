"""Base extensions and domains (docs/04 section 1).

Revision ID: 0001
Revises:
Create Date: 2026-09-25
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS citext")
    op.execute(r"CREATE DOMAIN hash32 AS TEXT CHECK (VALUE ~ '^0x[0-9a-f]{64}$')")
    op.execute(r"CREATE DOMAIN eth_address AS TEXT CHECK (VALUE ~ '^0x[0-9a-f]{40}$')")
    op.execute(r"CREATE DOMAIN ascii_id AS TEXT CHECK (VALUE ~ '^[A-Za-z0-9._-]{1,31}$')")


def downgrade() -> None:
    op.execute("DROP DOMAIN IF EXISTS ascii_id")
    op.execute("DROP DOMAIN IF EXISTS eth_address")
    op.execute("DROP DOMAIN IF EXISTS hash32")
    op.execute("DROP EXTENSION IF EXISTS citext")
