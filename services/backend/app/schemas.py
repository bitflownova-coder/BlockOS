"""Response models for the public API (docs/08). They generate the TypeScript types (docs/14 section 5) and
validate every response shape (extra fields are rejected), so the frozen API contract is explicit."""

from __future__ import annotations

from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

T = TypeVar("T")


class Out(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid")


class ErrorOut(Out):
    code: str
    message: str
    correlation_id: str
    details: dict[str, Any]


ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    status: {"model": ErrorOut} for status in (401, 403, 404, 409, 422, 429, 500, 503)
}


class Page(Out, Generic[T]):
    items: list[T]
    next_cursor: str | None


# ---------------------------------------------------------------- auth / users
class UserOut(Out):
    id: str
    username: str
    display_name: str
    role: str
    publisher_id: str | None


class UserRecordOut(UserOut):
    is_active: bool
    created_at: str | None
    last_login_at: str | None


class LoginOut(Out):
    access_token: str
    expires_at: str
    user: UserOut


# ---------------------------------------------------------------- chain / system
class ChainActionOut(Out):
    id: str
    action: str
    params: dict[str, Any]
    status: Literal["QUEUED", "SUBMITTED", "CONFIRMED", "FAILED"]
    tx_hash: str | None
    block_number: int | None
    indexed_block: int | None
    error_code: str | None
    error_detail: dict[str, Any] | None
    created_at: str
    updated_at: str
    correlation_id: str


class HealthOut(Out):
    status: str


class ReadyOut(Out):
    db: str
    chain: str
    indexer_lag_blocks: int | None
    deployments_match: bool


class ChainStatusOut(Out):
    chain_id: int | None
    latest_block: int | None
    indexed_block: int | None
    status: Literal["ONLINE", "LAGGING", "OFFLINE"]
    contracts: dict[str, str]
    relayer_address: str | None
    relayer_balance_wei: str | None
    custody_device_status: str | None
    indexer_halted: str | None = None


class ChainEventOut(Out):
    tx_hash: str
    log_index: int
    block_number: int
    block_timestamp: str | None
    contract: str
    event_name: str
    args: dict[str, Any]
    actor: str | None


# ---------------------------------------------------------------- publishers
class PublisherOut(Out):
    publisher_id: str
    name: str
    cert_fingerprint: str | None
    status: Literal["ACTIVE", "SUSPENDED", "REVOKED"]
    key_count: int | None
    software_count: int | None
    registered_at: str | None
    status_changed_at: str | None
    registered_tx_hash: str
    registered_block: int


class KeyOut(Out):
    key_address: str
    publisher_id: str
    status: Literal["ACTIVE", "REVOKED"]
    added_at: str | None
    revoked_at: str | None
    revocation_reason: str
    replacement_address: str | None
    added_tx_hash: str
    revoked_tx_hash: str | None


class SoftwareRefOut(Out):
    software_id: str
    name: str
    registered_at: str | None


class ChainStateOut(Out):
    status: str | None
    block: int
    matches_read_model: bool


class PublisherDetailOut(Out):
    publisher: PublisherOut
    keys: list[KeyOut]
    software: list[SoftwareRefOut]
    chain_state: ChainStateOut | None


# ---------------------------------------------------------------- software / releases
class LatestApprovedOut(Out):
    version: str
    release_key: str


class SoftwareOut(Out):
    software_id: str
    name: str
    publisher_id: str
    registered_at: str | None
    release_count: int
    latest_approved: LatestApprovedOut | None
    install_count: int


class SoftwareDetailOut(Out):
    software_id: str
    name: str
    publisher_id: str
    registered_at: str | None
    last_sequence: int
    last_release_key: str | None
    registered_tx_hash: str


class CurrentTrustOut(Out):
    publisher_status: str | None
    key_status: str | None
    signer: str | None = None


class ApprovalOut(Out):
    release_status: str | None


class DimensionsOut(Out):
    authenticity: Literal["VALID", "INVALID", "NOT_CHECKED"]
    current_trust: CurrentTrustOut
    approval: ApprovalOut
    verdict: str | None = None
    chain_block_number: int | None = None


class ReleaseOut(Out):
    release_key: str
    software_id: str
    release_sequence: int
    version: str
    file_hash: str
    previous_release_key: str | None
    publisher_id: str
    signer: str
    signature: str
    status: Literal["PENDING", "APPROVED", "REVOKED"]
    registered_at: str | None
    approved_at: str | None
    approved_by: str | None
    revoked_at: str | None
    revoke_reason: str
    revoked_by: str | None
    registered_tx_hash: str
    registered_block: int
    dimensions: DimensionsOut | None = None


class SignerOut(Out):
    idx: int
    signer: str
    tx_hash: str
    block_number: int
    signed_at: str | None


class ReleaseDetailOut(Out):
    release: ReleaseOut
    signer_history: list[SignerOut]
    installations: list[dict[str, Any]]
    dimensions: DimensionsOut | None
    chain_block: int | None
    read_model_matches_chain: bool | None  # additive since M3 (FAIL-08); None when the chain is unreachable


# ---------------------------------------------------------------- verification
class CheckOut(Out):
    step: str
    name: str
    result: Literal["PASS", "FAIL", "NOT_CHECKED", "INFO"]
    detail: str | None


class VerificationOut(Out):
    result_id: str
    correlation_id: str
    verdict: str
    blk_code: str
    release_key: str | None
    software_id: str | None
    release_sequence: int | None
    version: str | None
    dimensions: DimensionsOut
    integrity: Literal["MATCH", "MISMATCH", "NOT_CHECKED"]
    installed_sequence: int
    update_kind: str | None
    chain_block_number: int | None
    evaluated_at: str
    checks: list[CheckOut]
    user_message: str


class VerificationRecordOut(Out):
    result_id: str
    source: str
    device_id: str | None
    staging_id: str | None
    file_name: str | None
    file_hash: str | None
    release_key: str | None
    software_id: str | None
    release_sequence: int | None
    installed_sequence: int
    verdict: str
    dimensions: DimensionsOut
    integrity: str
    chain_block_number: int | None
    installer_state: str | None
    evaluated_at: str | None
    correlation_id: str
    checks: list[CheckOut]
    user_message: (
        str  # additive since M3 (SCR-17 "why" view); derived by blockos_core.verification.user_message
    )


# ---------------------------------------------------------------- dashboard
class CtiOut(Out):
    value: int | None
    band: str | None
    components: dict[str, float] | None


class SummaryCountsOut(Out):
    verified_software: int
    unknown_software: int
    revoked_software: int
    held_installers: int
    open_critical_alerts: int
    open_alerts_by_severity: dict[str, int]
    publishers: int
    pending_releases: int
    approved_releases: int
    revoked_releases: int


class AuditIntegrityOut(Out):
    status: str | None
    verified_batches: int
    tampered_batches: int
    pending_anchor: int
    last_run_at: str | None
    last_run_id: str | None = None  # M6 (additive): SCR-02 links to the last run
    failed_anchor_batches: int = 0


class SummaryChainOut(Out):
    status: str
    latest_block: int | None
    indexed_block: int | None
    lag_blocks: int | None


class DeviceHealthCountsOut(Out):
    online: int
    warning: int
    offline: int
    unknown: int


class SummaryOut(Out):
    cti: CtiOut
    counts: SummaryCountsOut
    audit_integrity: AuditIntegrityOut
    chain: SummaryChainOut
    devices: DeviceHealthCountsOut
    recent_alerts: list[dict[str, Any]]
    recent_events: list[dict[str, Any]]


class GraphNodeOut(Out):
    id: str
    type: Literal["publisher", "key", "software", "release", "device"]
    label: str
    status: str | None
    data: dict[str, Any]


class GraphEdgeOut(Out):
    source: str
    target: str
    type: str
    current: bool | None = None


class TrustGraphOut(Out):
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
