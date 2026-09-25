"""Models for verification-result ingest (API-INGEST-03) and alerts (API-ALR-01 ... 05)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from .common import ApiModel
from .schemas import Out, VerificationRecordOut

VERDICTS = Literal["TRUSTED", "UNKNOWN_RELEASE", "HASH_MISMATCH", "BAD_SIGNATURE", "KEY_REVOKED",
                   "PUBLISHER_SUSPENDED", "PUBLISHER_REVOKED", "NOT_APPROVED", "RELEASE_REVOKED", "DOWNGRADE",
                   "VERIFICATION_UNAVAILABLE"]  # fmt: skip
INSTALLER_STATES = Literal["DETECTED", "STAGING", "VERIFYING", "TRUSTED", "HELD", "PENDING_CHAIN", "QUARANTINED",
                           "INSTALLING", "INSTALLED", "INSTALL_FAILED"]  # fmt: skip
HEX32 = r"^0x[0-9a-f]{64}$"


class CheckIn(ApiModel):
    step: str = Field(max_length=4)
    name: str = Field(max_length=64)
    result: Literal["PASS", "FAIL", "NOT_CHECKED", "INFO"]
    detail: str | None = Field(default=None, max_length=1000)


class CurrentTrustIn(ApiModel):
    publisher_status: Literal["ACTIVE", "SUSPENDED", "REVOKED"] | None
    key_status: Literal["ACTIVE", "REVOKED"] | None
    signer: str | None = Field(default=None, pattern=r"^0x[0-9a-fA-F]{40}$")


class ApprovalIn(ApiModel):
    release_status: Literal["PENDING", "APPROVED", "REVOKED"] | None


class DimensionsIn(ApiModel):
    authenticity: Literal["VALID", "INVALID", "NOT_CHECKED"]
    current_trust: CurrentTrustIn
    approval: ApprovalIn


class IngestVerification(ApiModel):
    """A VerificationResult (docs/05 section 3.1) + {deviceId, stagingId, fileName, fileHash, installerState}."""

    result_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    correlation_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    verdict: VERDICTS
    blk_code: str = Field(pattern=r"^BLK-[A-Z]+-\d{3}$")
    release_key: str | None = Field(default=None, pattern=HEX32)
    software_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,31}$")
    release_sequence: int | None = Field(default=None, ge=1, le=4294967295)
    version: str | None = Field(default=None, max_length=64)
    dimensions: DimensionsIn
    integrity: Literal["MATCH", "MISMATCH", "NOT_CHECKED"]
    installed_sequence: int = Field(ge=0, le=4294967295)
    update_kind: Literal["INSTALL", "REINSTALL", "UPDATE", "DOWNGRADE"] | None
    chain_block_number: int | None = Field(default=None, ge=0)
    evaluated_at: str
    checks: list[CheckIn] = Field(max_length=16)
    user_message: str = Field(max_length=1000)
    device_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,31}$")
    staging_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    file_name: str = Field(min_length=1, max_length=260)
    file_hash: str = Field(pattern=HEX32)
    installer_state: INSTALLER_STATES


class IngestAckOut(Out):
    result_id: str
    duplicate: bool


class AlertOut(Out):
    id: str
    rule: str
    severity: str
    title: str
    description: str
    device_id: str | None
    related_events: list[dict[str, Any]]
    related_release_key: str | None
    related_batch_id: str | None
    related_verification_id: str | None
    error_code: str | None
    dedupe_key: str
    status: str
    occurrence_count: int
    first_seen_at: str
    last_seen_at: str
    acknowledged_by: str | None
    acknowledged_at: str | None
    resolved_by: str | None
    resolved_at: str | None
    resolution: str | None
    correlation_id: str | None


class AlertDetailOut(Out):
    alert: AlertOut
    verification: VerificationRecordOut | None


class AcknowledgeBody(ApiModel):
    note: str | None = Field(default=None, max_length=500)


class ResolveBody(ApiModel):
    resolution: str = Field(min_length=1, max_length=1000)


class FalsePositiveBody(ApiModel):
    reason: str = Field(min_length=1, max_length=1000)
