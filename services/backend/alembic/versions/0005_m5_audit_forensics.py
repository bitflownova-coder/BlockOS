"""M5 tables (T-M5-06): audit evidence, heartbeats, investigations and forensic runs.

DDL copied verbatim from docs/04 sections 3.4 (heartbeats), 3.6 (audit_events, audit_batches) and 3.8
(investigations, forensic_runs, forensic_event_results, forensic_batch_results). `findings` and `reports` arrive
with the investigation workflow in M6. Immutability (docs/04 section 4):
- audit_events: IMM except batch_id (set once, NULL -> value) and correlation_id; deletes blocked;
- forensic_runs: IMM after completion (completed_at, overall_status and summary are written once);
- forensic_event_results / forensic_batch_results: IMM.
The guards honour blockos_allow_tamper() (dev/demo/eval databases only) so DEMO-7 can play the malicious DBA.

Revision ID: 0005
Revises: 0004
Create Date: 2026-09-25
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DDL = r"""
CREATE TABLE heartbeats (                        -- APP, retention 7 days
    id            BIGSERIAL PRIMARY KEY,
    device_id     ascii_id NOT NULL REFERENCES devices(device_id),
    received_at   TIMESTAMPTZ NOT NULL,
    payload       JSONB NOT NULL
);
CREATE INDEX heartbeats_device_idx ON heartbeats (device_id, received_at DESC);

CREATE TABLE audit_events (                     -- IMM evidence copy
    device_id        ascii_id NOT NULL,
    epoch            INTEGER NOT NULL,
    seq              BIGINT NOT NULL CHECK (seq > 0),
    event_type       TEXT NOT NULL,
    occurred_at      TIMESTAMPTZ NOT NULL,
    source           TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('INFO','WARNING','HIGH','CRITICAL')),
    payload          JSONB NOT NULL,
    prev_hash        hash32 NOT NULL,
    canonical_json   TEXT NOT NULL,     -- exact canonical bytes (UTF-8) hashed by the agent
    event_hash       hash32 NOT NULL,   -- SHA-256(canonical_json)
    chain_hash       hash32 NOT NULL,   -- h_i
    batch_id         hash32 NULL,       -- set when the batch report arrives
    received_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    correlation_id   UUID NULL,
    PRIMARY KEY (device_id, epoch, seq)
);
CREATE INDEX audit_events_time_idx  ON audit_events (device_id, occurred_at);
CREATE INDEX audit_events_type_idx  ON audit_events (event_type, occurred_at);
CREATE INDEX audit_events_batch_idx ON audit_events (batch_id);

CREATE TABLE audit_batches (                    -- agent report + indexer confirmation
    batch_id              hash32 PRIMARY KEY,
    device_id             ascii_id NOT NULL,
    epoch                 INTEGER NOT NULL,
    first_seq             BIGINT NOT NULL,
    last_seq              BIGINT NOT NULL,
    event_count           INTEGER NOT NULL,
    merkle_root           hash32 NOT NULL,
    last_chain_hash       hash32 NOT NULL,
    previous_batch_root   hash32 NULL,         -- NULL represents bytes32(0) (first batch of epoch)
    state                 TEXT NOT NULL CHECK (state IN
                            ('SEALED','PENDING_ANCHOR','ANCHORED','FAILED_ANCHOR','VERIFIED','TAMPERED')),
    sealed_at             TIMESTAMPTZ NOT NULL,
    anchor_tx_hash        hash32 NULL,
    anchor_block          BIGINT NULL,
    anchored_at           TIMESTAMPTZ NULL,
    chain_confirmed       BOOLEAN NOT NULL DEFAULT FALSE,   -- set by the indexer on BatchAnchored
    last_verified_at      TIMESTAMPTZ NULL,
    last_forensic_run_id  UUID NULL,
    UNIQUE (device_id, epoch, first_seq)
);

CREATE TABLE investigations (
    id                   UUID PRIMARY KEY,
    case_number          TEXT NOT NULL UNIQUE,      -- CASE-YYYY-NNNN
    title                TEXT NOT NULL,
    description          TEXT NOT NULL DEFAULT '',
    device_id            ascii_id NOT NULL REFERENCES devices(device_id),
    epoch                INTEGER NULL,               -- NULL = all epochs in window
    window_start         TIMESTAMPTZ NOT NULL,
    window_end           TIMESTAMPTZ NOT NULL CHECK (window_end > window_start),
    status               TEXT NOT NULL CHECK (status IN ('DRAFT','IN_PROGRESS','CONCLUDED','EXPORTED')),
    created_by           UUID NOT NULL REFERENCES users(id),
    created_at           TIMESTAMPTZ NOT NULL,
    started_at           TIMESTAMPTZ NULL,
    concluded_at         TIMESTAMPTZ NULL,
    conclusion_summary   TEXT NULL,
    exported_at          TIMESTAMPTZ NULL
);

CREATE TABLE forensic_runs (                    -- IMM after completion
    id                   UUID PRIMARY KEY,
    investigation_id     UUID NULL REFERENCES investigations(id),
    device_id            ascii_id NOT NULL,
    epoch                INTEGER NOT NULL,
    window_start         TIMESTAMPTZ NOT NULL,
    window_end           TIMESTAMPTZ NOT NULL,
    from_seq             BIGINT NULL,
    to_seq               BIGINT NULL,
    evidence_source      TEXT NOT NULL CHECK (evidence_source IN ('DB','DB+SPOOL')),
    chain_block_number   BIGINT NULL,
    started_by           UUID NOT NULL REFERENCES users(id),
    started_at           TIMESTAMPTZ NOT NULL,
    completed_at         TIMESTAMPTZ NULL,
    overall_status       TEXT NULL CHECK (overall_status IN ('VERIFIED','TAMPERED','INCOMPLETE','UNAVAILABLE')),
    summary              JSONB NULL           -- counts per status, first break seq, etc.
);

CREATE TABLE forensic_event_results (           -- IMM
    run_id         UUID NOT NULL REFERENCES forensic_runs(id),
    epoch          INTEGER NOT NULL,
    seq            BIGINT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('VERIFIED','TAMPERED','CHAIN_INVALID','MISSING')),
    reason_code    TEXT NULL,                  -- BLK-FORENSIC-*
    batch_id       hash32 NULL,
    expected_hash  hash32 NULL,
    actual_hash    hash32 NULL,
    PRIMARY KEY (run_id, epoch, seq)
);

CREATE TABLE forensic_batch_results (           -- IMM
    run_id                     UUID NOT NULL REFERENCES forensic_runs(id),
    batch_id                   hash32 NOT NULL,
    status                     TEXT NOT NULL CHECK (status IN ('VERIFIED','TAMPERED','NOT_ANCHORED')),
    onchain_root               hash32 NULL,
    computed_root              hash32 NULL,
    onchain_last_chain_hash    hash32 NULL,
    computed_last_chain_hash   hash32 NULL,
    linkage_ok                 BOOLEAN NOT NULL,
    anchor_tx_hash             hash32 NULL,
    anchor_block               BIGINT NULL,
    PRIMARY KEY (run_id, batch_id)
);
"""

GUARDS = r"""
CREATE OR REPLACE FUNCTION blockos_audit_events_guard() RETURNS trigger AS $$
BEGIN
    IF current_setting('blockos.allow_tamper', true) = 'on' THEN
        RETURN COALESCE(NEW, OLD);
    END IF;
    IF TG_OP = 'UPDATE'
       AND (OLD.batch_id IS NULL OR NEW.batch_id IS NOT DISTINCT FROM OLD.batch_id)
       AND (NEW.device_id, NEW.epoch, NEW.seq, NEW.event_type, NEW.occurred_at, NEW.source, NEW.severity,
            NEW.payload, NEW.prev_hash, NEW.canonical_json, NEW.event_hash, NEW.chain_hash, NEW.received_at)
           IS NOT DISTINCT FROM
           (OLD.device_id, OLD.epoch, OLD.seq, OLD.event_type, OLD.occurred_at, OLD.source, OLD.severity,
            OLD.payload, OLD.prev_hash, OLD.canonical_json, OLD.event_hash, OLD.chain_hash, OLD.received_at) THEN
        RETURN NEW;  -- only batch_id (set once) and correlation_id may change
    END IF;
    RAISE EXCEPTION 'BLK-DB-005: audit_events rows are immutable' USING ERRCODE = 'P0001';
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION blockos_forensic_run_guard() RETURNS trigger AS $$
BEGIN
    IF current_setting('blockos.allow_tamper', true) = 'on' THEN
        RETURN COALESCE(NEW, OLD);
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.completed_at IS NULL THEN
        RETURN NEW;  -- a running run is completed exactly once
    END IF;
    RAISE EXCEPTION 'BLK-DB-005: completed forensic runs are immutable' USING ERRCODE = 'P0001';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_events_immutable BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION blockos_audit_events_guard();
CREATE TRIGGER forensic_runs_immutable BEFORE UPDATE OR DELETE ON forensic_runs
    FOR EACH ROW EXECUTE FUNCTION blockos_forensic_run_guard();
CREATE TRIGGER forensic_event_results_immutable BEFORE UPDATE OR DELETE ON forensic_event_results
    FOR EACH ROW EXECUTE FUNCTION blockos_immutable_guard();
CREATE TRIGGER forensic_batch_results_immutable BEFORE UPDATE OR DELETE ON forensic_batch_results
    FOR EACH ROW EXECUTE FUNCTION blockos_immutable_guard();
"""


def upgrade() -> None:
    op.execute(DDL)
    op.execute(GUARDS)


def downgrade() -> None:
    op.execute("""
DROP TABLE IF EXISTS forensic_batch_results CASCADE;
DROP TABLE IF EXISTS forensic_event_results CASCADE;
DROP TABLE IF EXISTS forensic_runs CASCADE;
DROP TABLE IF EXISTS investigations CASCADE;
DROP TABLE IF EXISTS audit_batches CASCADE;
DROP TABLE IF EXISTS audit_events CASCADE;
DROP TABLE IF EXISTS heartbeats CASCADE;
DROP FUNCTION IF EXISTS blockos_forensic_run_guard();
DROP FUNCTION IF EXISTS blockos_audit_events_guard();
""")
