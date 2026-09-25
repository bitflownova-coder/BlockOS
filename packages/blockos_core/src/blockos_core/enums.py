"""Frozen enumerations (README glossary section 3.3). Ordinals match BlockOSTypes.sol exactly."""

from __future__ import annotations

from enum import IntEnum


class PublisherStatus(IntEnum):
    ACTIVE = 0
    SUSPENDED = 1
    REVOKED = 2


class KeyStatus(IntEnum):
    ACTIVE = 0
    REVOKED = 1


class ReleaseStatus(IntEnum):
    PENDING = 0
    APPROVED = 1
    REVOKED = 2


class RevocationReason(IntEnum):
    NONE = 0
    COMPROMISED = 1
    LOST = 2
    ROTATED = 3
    PUBLISHER_REVOKED = 4
    VULNERABLE = 5
    OTHER = 6


class DeviceStatus(IntEnum):
    ACTIVE = 0
    UNENROLLED = 1


class VerificationCode(IntEnum):
    TRUSTED = 0
    UNKNOWN_RELEASE = 1
    HASH_MISMATCH = 2
    BAD_SIGNATURE = 3
    KEY_REVOKED = 4
    PUBLISHER_SUSPENDED = 5
    PUBLISHER_REVOKED = 6
    NOT_APPROVED = 7
    RELEASE_REVOKED = 8
    DOWNGRADE = 9


# API/UI status only; never an on-chain VerificationCode (README glossary section 3.3).
VERIFICATION_UNAVAILABLE = "VERIFICATION_UNAVAILABLE"
