// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {VerificationCode, Device, Batch, Installation} from "./BlockOSTypes.sol";

/// @title BlockOS audit anchor interface (docs/03 section 7.2) - FROZEN after M1 exit
interface IAuditAnchor {
    event DeviceEnrolled(bytes32 indexed deviceId, address indexed agent, uint32 epoch, address indexed actor);
    event DeviceUnenrolled(bytes32 indexed deviceId, address indexed agent, uint32 epoch, address indexed actor);
    event BatchAnchored(
        bytes32 indexed batchId,
        bytes32 indexed deviceId,
        uint32 epoch,
        bytes32 merkleRoot,
        uint64 firstSeq,
        uint64 lastSeq,
        uint32 eventCount,
        bytes32 lastChainHash,
        bytes32 previousBatchRoot
    );
    event InstallationRecorded(
        bytes32 indexed installationId,
        bytes32 indexed deviceId,
        bytes32 indexed releaseKey,
        VerificationCode code,
        bytes32 installNonce,
        uint32 epoch
    );

    error DeviceAlreadyEnrolled(bytes32 deviceId);
    error DeviceNotFound(bytes32 deviceId);
    error DeviceNotActive(bytes32 deviceId);
    error AgentAddressInUse(address agent);
    error SenderNotDeviceAgent(address sender, bytes32 deviceId);
    error BatchExists(bytes32 batchId);
    error InvalidBatchId(bytes32 expected, bytes32 given);
    error InvalidBatchRange(uint64 firstSeq, uint64 lastSeq, uint32 eventCount);
    error SequenceDiscontinuity(uint64 expectedFirstSeq, uint64 givenFirstSeq);
    error PreviousRootMismatch(bytes32 expected, bytes32 given);
    error InstallationAlreadyRecorded(bytes32 installationId);
    error InvalidInstallNonce();

    /// @notice Bind a device to its agent address and start a new epoch (SECURITY_ADMIN_ROLE).
    function enrollDevice(bytes32 deviceId, address agent) external;

    /// @notice Unenrol an ACTIVE device; its later anchors revert (SECURITY_ADMIN_ROLE).
    function unenrollDevice(bytes32 deviceId) external;

    /// @notice Anchor a sealed audit batch; must be sent by the device's own agent key.
    function anchorAuditBatch(
        bytes32 batchId,
        bytes32 deviceId,
        bytes32 merkleRoot,
        uint32 eventCount,
        uint64 firstSeq,
        uint64 lastSeq,
        bytes32 lastChainHash,
        bytes32 previousBatchRoot
    ) external;

    /// @notice Record a blockos install outcome; idempotent on (deviceId, releaseKey, installNonce).
    function recordInstallation(
        bytes32 deviceId,
        bytes32 releaseKey,
        VerificationCode code,
        bytes32 installNonce
    ) external returns (bytes32 installationId);

    /// @notice Device record (exists=false when unknown).
    function getDevice(bytes32 deviceId) external view returns (Device memory);

    /// @notice Number of devices ever enrolled.
    function deviceCount() external view returns (uint256);

    /// @notice Device id at enumeration index.
    function deviceIdAt(uint256 index) external view returns (bytes32);

    /// @notice Device bound to an agent address (zero if none).
    function deviceOfAgent(address agent) external view returns (bytes32);

    /// @notice Batch record (exists=false when unknown).
    function getBatch(bytes32 batchId) external view returns (Batch memory);

    /// @notice Batch ids of a device epoch in anchoring order.
    function batchesOf(bytes32 deviceId, uint32 epoch) external view returns (bytes32[] memory);

    /// @notice keccak256(abi.encode(deviceId, epoch, firstSeq)).
    function computeBatchId(bytes32 deviceId, uint32 epoch, uint64 firstSeq) external pure returns (bytes32);

    /// @notice keccak256(abi.encode(deviceId, releaseKey, installNonce)).
    function computeInstallationId(
        bytes32 deviceId,
        bytes32 releaseKey,
        bytes32 installNonce
    ) external pure returns (bytes32);

    /// @notice Installation record (exists=false when unknown).
    function getInstallation(bytes32 installationId) external view returns (Installation memory);
}
