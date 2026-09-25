"""M4 table (T-M4-03): device_software, the inventory the re-evaluation job keeps current (docs/05 section 6).

DDL copied verbatim from docs/04 section 3.4. In M4 it holds BlockOS-managed items only (projected from TRUSTED
InstallationRecorded events); registry inventory and baseline items are added by the M5 collector (F-M5-04).

Revision ID: 0004
Revises: 0003
Create Date: 2026-09-25
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DDL = r"""
CREATE TABLE device_software (                  -- inventory (from SOFTWARE_INSTALLED/REMOVED + installations)
    device_id            ascii_id NOT NULL REFERENCES devices(device_id),
    software_key         TEXT NOT NULL,          -- sha256 of registry key path (hex, no 0x)
    display_name         TEXT NOT NULL,
    display_version      TEXT NULL,
    publisher_name       TEXT NULL,
    install_location     TEXT NULL,
    first_seen_at        TIMESTAMPTZ NOT NULL,
    last_seen_at         TIMESTAMPTZ NOT NULL,
    removed_at           TIMESTAMPTZ NULL,
    is_baseline          BOOLEAN NOT NULL,
    managed_release_key  hash32 NULL,            -- set when linked to a BlockOS installation
    trust_category       TEXT NOT NULL CHECK (trust_category IN
                           ('TRUSTED','UNKNOWN','REVOKED','HELD','BASELINE')),
    current_verdict      TEXT NULL,              -- VerificationCode of last re-evaluation
    verdict_checked_at   TIMESTAMPTZ NULL,
    PRIMARY KEY (device_id, software_key)
);
"""


def upgrade() -> None:
    op.execute(DDL)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS device_software CASCADE;")
