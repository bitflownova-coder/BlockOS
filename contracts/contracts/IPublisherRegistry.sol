// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {PublisherStatus, RevocationReason, Publisher, SigningKey} from "./BlockOSTypes.sol";

/// @title BlockOS publisher registry interface (docs/03 section 4.2) - FROZEN after M1 exit
interface IPublisherRegistry {
    event PublisherRegistered(
        bytes32 indexed publisherId,
        string name,
        bytes32 certFingerprint,
        address indexed initialKey,
        address indexed actor
    );
    event PublisherSuspended(bytes32 indexed publisherId, address indexed actor);
    event PublisherReinstated(bytes32 indexed publisherId, address indexed actor);
    event PublisherRevoked(bytes32 indexed publisherId, address indexed actor);
    event KeyAdded(bytes32 indexed publisherId, address indexed key, address indexed actor);
    event KeyRevoked(
        bytes32 indexed publisherId,
        address indexed key,
        RevocationReason reason,
        address replacement,
        uint64 revokedAt,
        address actor
    );

    error PublisherExists(bytes32 publisherId);
    error PublisherNotFound(bytes32 publisherId);
    error InvalidPublisherStatus(bytes32 publisherId, PublisherStatus current);
    error KeyAlreadyRegistered(address key);
    error KeyNotFound(address key);
    error KeyNotActive(address key);
    error InvalidRevocationReason(RevocationReason reason);
    error InvalidReplacementKey(address replacement);
    error TooManyKeys(bytes32 publisherId);

    /// @notice Register a publisher with its initial signing key (SECURITY_ADMIN_ROLE).
    function registerPublisher(
        bytes32 publisherId,
        string calldata name,
        bytes32 certFingerprint,
        address initialKey
    ) external;

    /// @notice Add a signing key to an ACTIVE or SUSPENDED publisher (SECURITY_ADMIN_ROLE).
    function addKey(bytes32 publisherId, address key) external;

    /// @notice Permanently revoke a signing key (SECURITY_ADMIN_ROLE).
    function revokeKey(address key, RevocationReason reason, address replacement) external;

    /// @notice ACTIVE -> SUSPENDED (SECURITY_ADMIN_ROLE).
    function suspendPublisher(bytes32 publisherId) external;

    /// @notice SUSPENDED -> ACTIVE (SECURITY_ADMIN_ROLE).
    function reinstatePublisher(bytes32 publisherId) external;

    /// @notice Permanently revoke a publisher and all of its keys (SECURITY_ADMIN_ROLE).
    function revokePublisher(bytes32 publisherId) external;

    /// @notice Publisher record (exists=false when unknown).
    function getPublisher(bytes32 publisherId) external view returns (Publisher memory);

    /// @notice Signing key record (exists=false when unknown).
    function getKey(address key) external view returns (SigningKey memory);

    /// @notice Every key ever added to a publisher (append-only).
    function keysOf(bytes32 publisherId) external view returns (address[] memory);

    /// @notice Number of registered publishers.
    function publisherCount() external view returns (uint256);

    /// @notice Publisher id at enumeration index.
    function publisherIdAt(uint256 index) external view returns (bytes32);

    /// @notice True iff the key exists, is ACTIVE, belongs to publisherId, and the publisher is ACTIVE.
    function isActiveKeyOf(address key, bytes32 publisherId) external view returns (bool);
}
