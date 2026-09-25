"""M2 tables (T-M2-08): trust read models, chain indexing, users, relayer actions, verification results.

DDL is copied verbatim from docs/04 sections 3.1-3.5 and 3.9 (the source of truth). Also installs the
immutability triggers (docs/04 section 4) and the blockos_allow_tamper() guard (docs/04 section 8 rule 6).

Revision ID: 0002
Revises: 0001
Create Date: 2026-09-25
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DDL = r"""
CREATE TABLE publishers (
    publisher_id        ascii_id PRIMARY KEY,
    name                TEXT NOT NULL,
    cert_fingerprint    hash32 NULL,
    status              TEXT NOT NULL CHECK (status IN ('ACTIVE','SUSPENDED','REVOKED')),
    registered_at       TIMESTAMPTZ NOT NULL,
    status_changed_at   TIMESTAMPTZ NOT NULL,
    registered_tx_hash  hash32 NOT NULL,
    registered_block    BIGINT NOT NULL,
    last_event_block    BIGINT NOT NULL
);

CREATE TABLE publisher_keys (
    key_address          eth_address PRIMARY KEY,
    publisher_id         ascii_id NOT NULL REFERENCES publishers(publisher_id),
    status               TEXT NOT NULL CHECK (status IN ('ACTIVE','REVOKED')),
    added_at             TIMESTAMPTZ NOT NULL,
    revoked_at           TIMESTAMPTZ NULL,
    revocation_reason    TEXT NOT NULL DEFAULT 'NONE' CHECK (revocation_reason IN
                           ('NONE','COMPROMISED','LOST','ROTATED','PUBLISHER_REVOKED','VULNERABLE','OTHER')),
    replacement_address  eth_address NULL,
    added_tx_hash        hash32 NOT NULL,
    revoked_tx_hash      hash32 NULL
);

CREATE INDEX publisher_keys_pub_idx ON publisher_keys (publisher_id);

CREATE TABLE software (
    software_id         ascii_id PRIMARY KEY,
    publisher_id        ascii_id NOT NULL REFERENCES publishers(publisher_id),
    name                TEXT NOT NULL,
    registered_at       TIMESTAMPTZ NOT NULL,
    last_sequence       INTEGER NOT NULL DEFAULT 0,
    last_release_key    hash32 NULL,
    registered_tx_hash  hash32 NOT NULL
);

CREATE TABLE releases (
    release_key           hash32 PRIMARY KEY,
    software_id           ascii_id NOT NULL REFERENCES software(software_id),
    release_sequence      INTEGER NOT NULL CHECK (release_sequence > 0),
    version               TEXT NOT NULL,
    file_hash             hash32 NOT NULL UNIQUE,
    previous_release_key  hash32 NULL,                 
    publisher_id          ascii_id NOT NULL REFERENCES publishers(publisher_id),
    signer                eth_address NOT NULL,
    signature             TEXT NOT NULL CHECK (signature ~ '^0x[0-9a-f]{130}$'),
    status                TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','REVOKED')),
    registered_at         TIMESTAMPTZ NOT NULL,
    approved_at           TIMESTAMPTZ NULL,
    approved_by           eth_address NULL,
    revoked_at            TIMESTAMPTZ NULL,
    revoke_reason         TEXT NOT NULL DEFAULT 'NONE',
    revoked_by            eth_address NULL,
    registered_tx_hash    hash32 NOT NULL,
    registered_block      BIGINT NOT NULL,
    last_event_block      BIGINT NOT NULL,
    UNIQUE (software_id, release_sequence)
);

CREATE INDEX releases_status_idx ON releases (status);

CREATE TABLE release_signers (
    release_key   hash32 NOT NULL REFERENCES releases(release_key),
    idx           INTEGER NOT NULL,              
    signer        eth_address NOT NULL,
    tx_hash       hash32 NOT NULL,
    block_number  BIGINT NOT NULL,
    signed_at     TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (release_key, idx)
);

CREATE TABLE chain_events (                        
    tx_hash          hash32 NOT NULL,
    log_index        INTEGER NOT NULL,
    block_number     BIGINT NOT NULL,
    block_hash       hash32 NOT NULL,
    block_timestamp  TIMESTAMPTZ NOT NULL,
    contract         TEXT NOT NULL CHECK (contract IN ('PublisherRegistry','SoftwareRegistry','AuditAnchor')),
    event_name       TEXT NOT NULL,
    args             JSONB NOT NULL,               
    publisher_id     ascii_id NULL,                
    software_id      ascii_id NULL,
    release_key      hash32 NULL,
    device_id        ascii_id NULL,
    actor            eth_address NULL,
    PRIMARY KEY (tx_hash, log_index)
);

CREATE INDEX chain_events_block_idx    ON chain_events (block_number);

CREATE INDEX chain_events_release_idx  ON chain_events (release_key) WHERE release_key IS NOT NULL;

CREATE INDEX chain_events_publisher_idx ON chain_events (publisher_id) WHERE publisher_id IS NOT NULL;

CREATE INDEX chain_events_device_idx   ON chain_events (device_id) WHERE device_id IS NOT NULL;

CREATE INDEX chain_events_name_idx     ON chain_events (contract, event_name);

CREATE TABLE indexer_state (
    id                       SMALLINT PRIMARY KEY CHECK (id = 1),
    chain_id                 BIGINT NOT NULL,
    deployments_sha256       hash32 NOT NULL,      
    last_indexed_block       BIGINT NOT NULL,
    last_indexed_block_hash  hash32 NOT NULL,
    updated_at               TIMESTAMPTZ NOT NULL
);

CREATE TABLE users (
    id              UUID PRIMARY KEY,
    username        CITEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    password_hash   TEXT NOT NULL,                       
    role            TEXT NOT NULL CHECK (role IN
                      ('SYSTEM_ADMINISTRATOR','SECURITY_ADMINISTRATOR','PUBLISHER','FORENSIC_INVESTIGATOR')),
    publisher_id    ascii_id NULL REFERENCES publishers(publisher_id),   
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at   TIMESTAMPTZ NULL,
    CONSTRAINT publisher_link CHECK ((role = 'PUBLISHER') = (publisher_id IS NOT NULL))
);

CREATE TABLE chain_actions (
    id                UUID PRIMARY KEY,
    idempotency_key   TEXT NOT NULL UNIQUE,         
    requested_by      UUID NULL REFERENCES users(id),   
    action            TEXT NOT NULL,                
    params            JSONB NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('QUEUED','SUBMITTED','CONFIRMED','FAILED')),
    tx_hash           hash32 NULL,
    block_number      BIGINT NULL,
    error_code        TEXT NULL,                    
    error_detail      JSONB NULL,                   
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL,
    correlation_id    UUID NOT NULL
);

CREATE TABLE verification_results (             
    id                        UUID PRIMARY KEY,   
    source                    TEXT NOT NULL CHECK (source IN ('AGENT','API','REEVALUATION')),
    device_id                 ascii_id NULL,
    staging_id                UUID NULL,
    file_name                 TEXT NULL,
    file_hash                 hash32 NULL,
    release_key               hash32 NULL,        
    claimed_software_id       ascii_id NULL,
    claimed_release_sequence  INTEGER NULL,
    installed_sequence        INTEGER NOT NULL DEFAULT 0,
    verdict                   TEXT NOT NULL CHECK (verdict IN ('TRUSTED','UNKNOWN_RELEASE','HASH_MISMATCH',
                                'BAD_SIGNATURE','KEY_REVOKED','PUBLISHER_SUSPENDED','PUBLISHER_REVOKED',
                                'NOT_APPROVED','RELEASE_REVOKED','DOWNGRADE','VERIFICATION_UNAVAILABLE')),
    authenticity              TEXT NOT NULL CHECK (authenticity IN ('VALID','INVALID','NOT_CHECKED')),
    publisher_status          TEXT NULL,
    key_status                TEXT NULL,
    release_status            TEXT NULL,
    integrity                 TEXT NOT NULL CHECK (integrity IN ('MATCH','MISMATCH','NOT_CHECKED')),
    chain_block_number        BIGINT NULL,        
    installer_state           TEXT NULL,          
    evaluated_at              TIMESTAMPTZ NOT NULL,
    received_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    correlation_id            UUID NOT NULL,
    checks                    JSONB NOT NULL      
);

CREATE INDEX verification_device_idx ON verification_results (device_id, evaluated_at DESC);

CREATE INDEX verification_verdict_idx ON verification_results (verdict);
"""

IMMUTABLE_TABLES = ("chain_events", "verification_results")

GUARD = r"""
CREATE OR REPLACE FUNCTION blockos_immutable_guard() RETURNS trigger AS $$
BEGIN
    IF current_setting('blockos.allow_tamper', true) = 'on' THEN
        RETURN COALESCE(NEW, OLD);
    END IF;
    RAISE EXCEPTION 'BLK-DB-005: % rows are immutable', TG_TABLE_NAME USING ERRCODE = 'P0001';
END;
$$ LANGUAGE plpgsql;
"""

# Exists only in _dev/_demo/_eval databases; used solely by scripts/demo_tamper to simulate a malicious DBA.
ALLOW_TAMPER = r"""
DO $$
BEGIN
    IF current_database() ~ '_(dev|demo|eval)$' THEN
        EXECUTE $f$
            CREATE OR REPLACE FUNCTION blockos_allow_tamper() RETURNS void AS $g$
                SELECT set_config('blockos.allow_tamper', 'on', false);
            $g$ LANGUAGE sql;
        $f$;
    END IF;
END;
$$;
"""


def upgrade() -> None:
    op.execute(DDL)
    op.execute(GUARD)
    for table in IMMUTABLE_TABLES:
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION blockos_immutable_guard()"
        )
    op.execute(ALLOW_TAMPER)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS blockos_allow_tamper()")
    op.execute("""
DROP TABLE IF EXISTS verification_results CASCADE;
DROP TABLE IF EXISTS chain_actions CASCADE;
DROP TABLE IF EXISTS users CASCADE;
DROP TABLE IF EXISTS indexer_state CASCADE;
DROP TABLE IF EXISTS chain_events CASCADE;
DROP TABLE IF EXISTS release_signers CASCADE;
DROP TABLE IF EXISTS releases CASCADE;
DROP TABLE IF EXISTS software CASCADE;
DROP TABLE IF EXISTS publisher_keys CASCADE;
DROP TABLE IF EXISTS publishers CASCADE;
""")
    op.execute("DROP FUNCTION IF EXISTS blockos_immutable_guard()")
