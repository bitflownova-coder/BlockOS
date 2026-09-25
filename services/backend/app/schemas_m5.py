"""Models added in M5: ingest (API-INGEST-01/02), audit (API-AUDIT-01...05), heartbeat (API-AGENT-03),
forensic runs (API-FOR-10, API-FOR-06)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from .common import ApiModel
from .schemas import Out

HEX32 = r"^0x[0-9a-f]{64}$"
ID = r"^[A-Za-z0-9._-]{1,31}$"


# ---------------------------------------------------------------- ingest
class IngestEvent(ApiModel):
    seq: int = Field(ge=1)
    canonical_json: str = Field(min_length=2, max_length=65536)
    event_hash: str = Field(pattern=HEX32)
    chain_hash: str = Field(pattern=HEX32)


class IngestEvents(ApiModel):
    device_id: str = Field(pattern=ID)
    epoch: int = Field(ge=1)
    events: list[IngestEvent] = Field(min_length=1)


class IngestEventsOut(Out):
    accepted: int
    duplicates: int
    last_ingested_seq: int


class IngestBatch(ApiModel):
    batch_id: str = Field(pattern=HEX32)
    device_id: str = Field(pattern=ID)
    epoch: int = Field(ge=1)
    first_seq: int = Field(ge=1)
    last_seq: int = Field(ge=1)
    event_count: int = Field(ge=1)
    merkle_root: str = Field(pattern=HEX32)
    last_chain_hash: str = Field(pattern=HEX32)
    previous_batch_root: str = Field(pattern=HEX32)
    state: Literal["SEALED", "PENDING_ANCHOR", "ANCHORED", "FAILED_ANCHOR"]
    sealed_at: str
    anchor_tx_hash: str | None = Field(default=None, pattern=HEX32)
    anchor_block: int | None = Field(default=None, ge=0)
    last_error_code: str | None = Field(default=None, max_length=32)


class IngestBatchOut(Out):
    batch_id: str
    chain_confirmed: bool


class Heartbeat(ApiModel):
    device_id: str = Field(pattern=ID)
    epoch: int = Field(ge=1)
    last_seq: int = Field(ge=0)
    last_batch_id: str | None = Field(default=None, pattern=HEX32)
    last_anchored_seq: int = Field(ge=0)
    agent_version: str = Field(max_length=32)
    status: Literal["RUNNING", "DEGRADED", "STOPPING"]
    collectors: dict[str, str]
    counters: dict[str, int]
    chain_reachable: bool
    sent_at: str


class HeartbeatOut(Out):
    server_time: str
    last_ingested_seq: int | None


# ---------------------------------------------------------------- audit
class AuditEventOut(Out):
    device_id: str
    epoch: int
    seq: int
    event_type: str
    occurred_at: str
    source: str
    severity: str
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str
    chain_hash: str
    batch_id: str | None
    received_at: str


class AuditEventDetailOut(AuditEventOut):
    canonical_json: str


class AuditBatchOut(Out):
    batch_id: str
    device_id: str
    epoch: int
    first_seq: int
    last_seq: int
    event_count: int
    merkle_root: str
    last_chain_hash: str
    previous_batch_root: str | None
    state: str
    sealed_at: str
    anchor_tx_hash: str | None
    anchor_block: int | None
    anchored_at: str | None
    chain_confirmed: bool
    last_verified_at: str | None
    last_forensic_run_id: str | None


class AuditBatchDetailOut(Out):
    batch: AuditBatchOut
    onchain: dict[str, Any] | None
    match: bool | None


class ProofOut(Out):
    leaf: str
    proof: list[dict[str, str]]
    computed_root: str
    onchain_root: str | None
    anchor_tx_hash: str | None
    anchor_block: int | None
    valid: bool


# ---------------------------------------------------------------- forensics
class ForensicVerifyBody(ApiModel):
    device_id: str = Field(pattern=ID)
    epoch: int = Field(ge=1)
    window_start: str
    window_end: str
    include_spool: bool = False


class RunCreatedOut(Out):
    run_id: str


class ForensicRunOut(Out):
    id: str
    investigation_id: str | None
    device_id: str
    epoch: int
    window_start: str
    window_end: str
    from_seq: int | None
    to_seq: int | None
    evidence_source: str
    chain_block_number: int | None
    started_by: str
    started_at: str
    completed_at: str | None
    overall_status: str | None
    summary: dict[str, Any] | None


class ForensicEventResultOut(Out):
    epoch: int
    seq: int
    status: str
    reason_code: str | None
    batch_id: str | None
    expected_hash: str | None
    actual_hash: str | None
    event_type: str | None = None  # M6 (additive): from the stored row, NULL when MISSING
    occurred_at: str | None = None


class ForensicBatchResultOut(Out):
    batch_id: str
    status: str
    onchain_root: str | None
    computed_root: str | None
    onchain_last_chain_hash: str | None
    computed_last_chain_hash: str | None
    linkage_ok: bool
    anchor_tx_hash: str | None
    anchor_block: int | None


class ForensicEventPage(Out):
    items: list[ForensicEventResultOut]
    next_cursor: str | None


class ForensicRunDetailOut(Out):
    run: ForensicRunOut
    batches: list[ForensicBatchResultOut]
    events: ForensicEventPage
