"""M6 tables (T-M6-01): investigation findings and evidence reports.

DDL copied verbatim from docs/04 section 3.8. Immutability (docs/04 section 4):
- findings: APP — never updated or deleted (a correction is a new finding, docs/07 section 8);
- reports: IMM — each export is a new version.
Both use `blockos_immutable_guard()` from migration 0002, which honours blockos_allow_tamper().

Revision ID: 0006
Revises: 0005
Create Date: 2026-09-25
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DDL = r"""
CREATE TABLE findings (                          -- APP; immutable once the case is CONCLUDED
    id                UUID PRIMARY KEY,
    investigation_id  UUID NOT NULL REFERENCES investigations(id),
    created_by        UUID NOT NULL REFERENCES users(id),
    created_at        TIMESTAMPTZ NOT NULL,
    severity          TEXT NOT NULL CHECK (severity IN ('INFO','WARNING','HIGH','CRITICAL')),
    title             TEXT NOT NULL,
    body              TEXT NOT NULL,
    refs              JSONB NOT NULL DEFAULT '[]'::jsonb   -- [{"type":"event|batch|run|alert","id":...}]
);
CREATE INDEX findings_investigation_idx ON findings (investigation_id, created_at);

CREATE TABLE reports (                           -- IMM
    id                UUID PRIMARY KEY,
    investigation_id  UUID NOT NULL REFERENCES investigations(id),
    version           INTEGER NOT NULL,
    generated_by      UUID NOT NULL REFERENCES users(id),
    generated_at      TIMESTAMPTZ NOT NULL,
    html_path         TEXT NOT NULL,                -- under <BLOCKOS_DATA_DIR>\reports\
    json_path         TEXT NOT NULL,
    html_sha256       hash32 NOT NULL,
    json_sha256       hash32 NOT NULL,
    custody_seq       BIGINT NOT NULL,              -- CUSTODY-LOG seq of REPORT_EXPORTED action
    UNIQUE (investigation_id, version)
);

CREATE TRIGGER findings_immutable BEFORE UPDATE OR DELETE ON findings
    FOR EACH ROW EXECUTE FUNCTION blockos_immutable_guard();
CREATE TRIGGER reports_immutable BEFORE UPDATE OR DELETE ON reports
    FOR EACH ROW EXECUTE FUNCTION blockos_immutable_guard();
"""


def upgrade() -> None:
    op.execute(DDL)


def downgrade() -> None:
    op.execute("""
DROP TABLE IF EXISTS reports CASCADE;
DROP TABLE IF EXISTS findings CASCADE;
""")
