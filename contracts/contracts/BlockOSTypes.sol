// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// BlockOS shared types (docs/03 section 3). Enum ordinals are frozen (README glossary section 3.3).

enum PublisherStatus {
    ACTIVE,
    SUSPENDED,
    REVOKED
}

enum KeyStatus {
    ACTIVE,
    REVOKED
}

enum ReleaseStatus {
    PENDING,
    APPROVED,
    REVOKED
}

enum RevocationReason {
    NONE,
    COMPROMISED,
    LOST,
    ROTATED,
    PUBLISHER_REVOKED,
    VULNERABLE,
    OTHER
}

enum DeviceStatus {
    ACTIVE,
    UNENROLLED
}

enum VerificationCode {
    TRUSTED, // 0
    UNKNOWN_RELEASE, // 1
    HASH_MISMATCH, // 2
    BAD_SIGNATURE, // 3  (produced off-chain only; docs/03 section 6.6)
    KEY_REVOKED, // 4
    PUBLISHER_SUSPENDED, // 5
    PUBLISHER_REVOKED, // 6
    NOT_APPROVED, // 7
    RELEASE_REVOKED, // 8
    DOWNGRADE // 9
}

/// @dev docs/03 section 4.1
struct Publisher {
    bool exists;
    bytes32 publisherId;
    string name;
    bytes32 certFingerprint;
    PublisherStatus status;
    uint64 registeredAt;
    uint64 statusChangedAt;
}

/// @dev docs/03 section 4.1
struct SigningKey {
    bool exists;
    address key;
    bytes32 publisherId;
    KeyStatus status;
    uint64 addedAt;
    uint64 revokedAt;
    RevocationReason reason;
    address replacement;
}

/// @dev docs/03 section 6.1
struct Software {
    bool exists;
    bytes32 softwareId;
    bytes32 publisherId;
    string name;
    uint64 registeredAt;
    uint32 lastSequence;
    bytes32 lastReleaseKey;
}

/// @dev docs/03 section 6.1
struct Release {
    bool exists;
    bytes32 releaseKey;
    bytes32 softwareId;
    uint32 releaseSequence;
    string version;
    bytes32 fileHash;
    bytes32 previousReleaseKey;
    bytes32 publisherId;
    address signer;
    bytes signature;
    ReleaseStatus status;
    uint64 registeredAt;
    uint64 approvedAt;
    uint64 revokedAt;
    RevocationReason revokeReason;
    address approvedBy;
    address revokedBy;
}

/// @dev docs/03 section 7.1
struct Device {
    bool exists;
    bytes32 deviceId;
    address agent;
    DeviceStatus status;
    uint32 epoch;
    uint64 enrolledAt;
    uint64 unenrolledAt;
    bytes32 lastRoot;
    uint64 lastSeq;
    uint64 batchCount;
}

/// @dev docs/03 section 7.1
struct Batch {
    bool exists;
    bytes32 batchId;
    bytes32 deviceId;
    uint32 epoch;
    bytes32 merkleRoot;
    uint32 eventCount;
    uint64 firstSeq;
    uint64 lastSeq;
    bytes32 lastChainHash;
    bytes32 previousBatchRoot;
    uint64 anchoredAt;
}

/// @dev docs/03 section 7.1
struct Installation {
    bool exists;
    bytes32 deviceId;
    uint32 epoch;
    bytes32 releaseKey;
    VerificationCode code;
    bytes32 installNonce;
    uint64 recordedAt;
}

// Shared errors (docs/03 section 3; BLK-CHAIN-110 / BLK-CHAIN-109)
error InvalidField(string field);
error ZeroAddress();
