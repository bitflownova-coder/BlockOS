"""M3 tables (T-M3-04): devices, enrolment requests, installations read model, alerts.

DDL is copied verbatim from docs/04 sections 3.3 (installations), 3.4 (devices, enrollment_requests) and 3.7
(alerts). `heartbeats` and `device_software` (docs/04 section 3.4) arrive with their writers in M5 (F-M5-04/07).

Revision ID: 0003
Revises: 0002
Create Date: 2026-09-25
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DDL = r"""
CREATE TABLE installations (                   -- RM from InstallationRecorded
    installation_id    hash32 PRIMARY KEY,
    device_id          ascii_id NOT NULL,
    epoch              INTEGER NOT NULL,
    release_key        hash32 NOT NULL,         -- may reference an unknown (claimed) release: no FK
    verification_code  TEXT NOT NULL,
    install_nonce      hash32 NOT NULL,
    recorded_at        TIMESTAMPTZ NOT NULL,
    tx_hash            hash32 NOT NULL,
    block_number       BIGINT NOT NULL,
    UNIQUE (device_id, release_key, install_nonce)
);
CREATE INDEX installations_device_idx ON installations (device_id, recorded_at DESC);

CREATE TABLE devices (
    device_id              ascii_id PRIMARY KEY,
    lifecycle_status       TEXT NOT NULL CHECK (lifecycle_status IN ('PENDING_ENROLMENT','ACTIVE','DISABLED','REJECTED')),
    epoch                  INTEGER NOT NULL DEFAULT 0,      -- 0 until first enrolDevice confirmed
    agent_address          eth_address NULL,
    key_fingerprint        TEXT NULL,
    hostname               TEXT NULL,
    os_version             TEXT NULL,
    agent_version          TEXT NULL,
    enrolled_at            TIMESTAMPTZ NULL,
    enrolled_tx_hash       hash32 NULL,
    disabled_at            TIMESTAMPTZ NULL,
    disabled_tx_hash       hash32 NULL,
    last_heartbeat_at      TIMESTAMPTZ NULL,
    health_status          TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (health_status IN ('ONLINE','WARNING','OFFLINE','UNKNOWN')),
    last_reported_seq      BIGINT NULL,
    last_reported_batch_id hash32 NULL,
    last_ingested_seq      BIGINT NULL,
    collectors             JSONB NOT NULL DEFAULT '{}'::jsonb,  -- {"security_log":"ENABLED",...}
    baseline_captured_at   TIMESTAMPTZ NULL,
    is_virtual             BOOLEAN NOT NULL DEFAULT FALSE        -- TRUE for CUSTODY-LOG
);

CREATE TABLE enrollment_requests (
    id               UUID PRIMARY KEY,
    device_id        ascii_id NOT NULL,
    agent_address    eth_address NOT NULL,
    key_fingerprint  TEXT NOT NULL,              -- first 16 hex of sha256(uncompressed pubkey), grouped
    hostname         TEXT NOT NULL,
    os_version       TEXT NOT NULL,
    agent_version    TEXT NOT NULL,
    requested_at     TIMESTAMPTZ NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('PENDING_ENROLMENT','APPROVED','REJECTED','EXPIRED')),
    decided_by       UUID NULL REFERENCES users(id),
    decided_at       TIMESTAMPTZ NULL,
    decision_reason  TEXT NULL,
    chain_action_id  UUID NULL,                  -- relayer action (enrollDevice)
    UNIQUE (agent_address)
);
CREATE UNIQUE INDEX enrollment_one_pending ON enrollment_requests (device_id) WHERE status = 'PENDING_ENROLMENT';

CREATE TABLE alerts (
    id                    UUID PRIMARY KEY,
    rule                  TEXT NOT NULL,          -- ALR-NN
    severity              TEXT NOT NULL CHECK (severity IN ('INFO','WARNING','HIGH','CRITICAL')),
    title                 TEXT NOT NULL,
    description           TEXT NOT NULL,
    device_id             ascii_id NULL,
    related_events        JSONB NOT NULL DEFAULT '[]'::jsonb,   -- [{"deviceId","epoch","seq"}]
    related_release_key   hash32 NULL,
    related_batch_id      hash32 NULL,
    related_verification_id UUID NULL,
    error_code            TEXT NULL,              -- BLK-*
    dedupe_key            TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('OPEN','ACKNOWLEDGED','RESOLVED','FALSE_POSITIVE')),
    occurrence_count      INTEGER NOT NULL DEFAULT 1,
    first_seen_at         TIMESTAMPTZ NOT NULL,
    last_seen_at          TIMESTAMPTZ NOT NULL,
    acknowledged_by       UUID NULL REFERENCES users(id),
    acknowledged_at       TIMESTAMPTZ NULL,
    resolved_by           UUID NULL REFERENCES users(id),
    resolved_at           TIMESTAMPTZ NULL,
    resolution            TEXT NULL,
    correlation_id        UUID NULL
);
CREATE UNIQUE INDEX alerts_active_dedupe ON alerts (rule, dedupe_key)
    WHERE status IN ('OPEN','ACKNOWLEDGED');
CREATE INDEX alerts_status_idx ON alerts (status, severity, last_seen_at DESC);
"""


def upgrade() -> None:
    op.execute(DDL)


def downgrade() -> None:
    op.execute("""
DROP TABLE IF EXISTS alerts CASCADE;
DROP TABLE IF EXISTS enrollment_requests CASCADE;
DROP TABLE IF EXISTS devices CASCADE;
DROP TABLE IF EXISTS installations CASCADE;
""")
