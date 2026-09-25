"""Response models for devices, enrolment and installations (docs/08 sections 4.5 and 4.6)."""

from __future__ import annotations

from typing import Any

from pydantic import Field

from .schemas import Out


class EnrollmentCreatedOut(Out):
    request_id: str
    status: str


class EnrollmentStatusOut(Out):
    status: str
    epoch: int | None
    device_id: str


class EnrollmentRequestOut(Out):
    id: str
    device_id: str
    agent_address: str
    key_fingerprint: str
    hostname: str
    os_version: str
    agent_version: str
    requested_at: str
    status: str
    decided_by: str | None
    decided_at: str | None
    decision_reason: str | None
    chain_action_id: str | None


class DeviceOut(Out):
    device_id: str
    lifecycle_status: str
    epoch: int
    agent_address: str | None
    key_fingerprint: str | None
    hostname: str | None
    os_version: str | None
    agent_version: str | None
    enrolled_at: str | None
    enrolled_tx_hash: str | None
    disabled_at: str | None
    last_heartbeat_at: str | None
    health_status: str
    last_ingested_seq: int | None
    is_virtual: bool
    last_reported_seq: int | None = None  # M5 (additive)
    last_reported_batch_id: str | None = None
    baseline_captured_at: str | None = None


class DeviceEpochOut(Out):
    epoch: int
    agent: str
    enrolled_at: str | None
    unenrolled_at: str | None


class ContinuityOut(Out):
    last_ingested_seq: int | None
    last_anchored_seq: int | None
    gaps: list[dict[str, Any]]
    unmonitored: list[dict[str, Any]] = Field(
        default_factory=list
    )  # M5 (additive): agent-down intervals, docs/17 FAIL-04


class DeviceDetailOut(Out):
    device: DeviceOut
    collectors: dict[str, Any]
    epochs: list[DeviceEpochOut]
    continuity: ContinuityOut
    chain_state: dict[str, Any] | None


class InstallationOut(Out):
    installation_id: str
    device_id: str
    epoch: int
    release_key: str
    verification_code: str
    install_nonce: str
    recorded_at: str
    tx_hash: str
    block_number: int


class DeviceSoftwareOut(Out):  # API-DEV-07 (M5)
    device_id: str
    software_key: str
    display_name: str
    display_version: str | None
    publisher_name: str | None
    install_location: str | None
    first_seen_at: str
    last_seen_at: str
    removed_at: str | None
    is_baseline: bool
    managed_release_key: str | None
    trust_category: str
    current_verdict: str | None
    verdict_checked_at: str | None


class HeartbeatRecordOut(Out):  # API-DEV-08 (M5)
    received_at: str
    sent_at: str
    status: str
    last_seq: int
    last_anchored_seq: int
    chain_reachable: bool
    collectors: dict[str, str]
    counters: dict[str, int]
