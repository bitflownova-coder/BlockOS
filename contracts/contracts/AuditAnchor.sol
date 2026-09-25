// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {DeviceStatus, VerificationCode, Device, Batch, Installation, InvalidField, ZeroAddress} from "./BlockOSTypes.sol";
import {IAuditAnchor} from "./IAuditAnchor.sol";

/// @title BlockOS AuditAnchor (docs/03 section 7)
/// @notice Device enrolment and epochs, linked audit-batch anchors, and installation records.
contract AuditAnchor is AccessControl, IAuditAnchor {
    bytes32 public constant SECURITY_ADMIN_ROLE = keccak256("SECURITY_ADMIN_ROLE");
    bytes32 public constant AGENT_ROLE = keccak256("AGENT_ROLE");
    /// @notice Role that nobody holds; admin of AGENT_ROLE so it cannot be granted manually.
    bytes32 public constant LOCKED_ROLE = keccak256("LOCKED_ROLE");
    uint32 public constant MAX_BATCH_EVENTS = 10_000;

    mapping(bytes32 => Device) private _devices;
    mapping(address => bytes32) private _deviceOfAgent;
    mapping(bytes32 => Batch) private _batches;
    mapping(bytes32 => mapping(uint32 => bytes32[])) private _batchesOf;
    mapping(bytes32 => Installation) private _installations;
    bytes32[] private _deviceIds;

    /// @param admin DEFAULT_ADMIN_ROLE holder (bootstrap deployer)
    /// @param securityAdmin SECURITY_ADMIN_ROLE holder (backend relayer)
    constructor(address admin, address securityAdmin) {
        if (admin == address(0) || securityAdmin == address(0)) revert ZeroAddress();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(SECURITY_ADMIN_ROLE, securityAdmin);
        _setRoleAdmin(AGENT_ROLE, LOCKED_ROLE);
    }

    /// @inheritdoc IAuditAnchor
    function enrollDevice(bytes32 deviceId, address agent) external onlyRole(SECURITY_ADMIN_ROLE) {
        if (deviceId == bytes32(0)) revert InvalidField("deviceId");
        if (agent == address(0)) revert ZeroAddress();
        Device storage d = _devices[deviceId];
        if (d.exists && d.status == DeviceStatus.ACTIVE) revert DeviceAlreadyEnrolled(deviceId);
        if (_deviceOfAgent[agent] != bytes32(0)) revert AgentAddressInUse(agent);

        if (!d.exists) {
            d.exists = true;
            d.deviceId = deviceId;
            d.epoch = 1;
            _deviceIds.push(deviceId);
        } else {
            d.epoch += 1;
            d.lastRoot = bytes32(0);
            d.lastSeq = 0;
            d.batchCount = 0;
        }
        d.agent = agent;
        d.status = DeviceStatus.ACTIVE;
        d.enrolledAt = uint64(block.timestamp);
        _deviceOfAgent[agent] = deviceId;
        _grantRole(AGENT_ROLE, agent);
        emit DeviceEnrolled(deviceId, agent, d.epoch, msg.sender);
    }

    /// @inheritdoc IAuditAnchor
    function unenrollDevice(bytes32 deviceId) external onlyRole(SECURITY_ADMIN_ROLE) {
        Device storage d = _devices[deviceId];
        if (!d.exists) revert DeviceNotFound(deviceId);
        if (d.status != DeviceStatus.ACTIVE) revert DeviceNotActive(deviceId);
        d.status = DeviceStatus.UNENROLLED;
        d.unenrolledAt = uint64(block.timestamp);
        _revokeRole(AGENT_ROLE, d.agent);
        emit DeviceUnenrolled(deviceId, d.agent, d.epoch, msg.sender);
    }

    /// @inheritdoc IAuditAnchor
    function anchorAuditBatch(
        bytes32 batchId,
        bytes32 deviceId,
        bytes32 merkleRoot,
        uint32 eventCount,
        uint64 firstSeq,
        uint64 lastSeq,
        bytes32 lastChainHash,
        bytes32 previousBatchRoot
    ) external onlyRole(AGENT_ROLE) {
        Device storage d = _requireActiveDeviceAgent(deviceId);
        if (_batches[batchId].exists) revert BatchExists(batchId);
        bytes32 expectedId = keccak256(abi.encode(deviceId, d.epoch, firstSeq));
        if (batchId != expectedId) revert InvalidBatchId(expectedId, batchId);
        if (merkleRoot == bytes32(0)) revert InvalidField("merkleRoot");
        if (lastChainHash == bytes32(0)) revert InvalidField("lastChainHash");
        if (lastSeq < firstSeq || uint64(eventCount) != lastSeq - firstSeq + 1 || eventCount > MAX_BATCH_EVENTS) {
            revert InvalidBatchRange(firstSeq, lastSeq, eventCount);
        }
        if (firstSeq != d.lastSeq + 1) revert SequenceDiscontinuity(d.lastSeq + 1, firstSeq);
        if (previousBatchRoot != d.lastRoot) revert PreviousRootMismatch(d.lastRoot, previousBatchRoot);

        _batches[batchId] = Batch({
            exists: true,
            batchId: batchId,
            deviceId: deviceId,
            epoch: d.epoch,
            merkleRoot: merkleRoot,
            eventCount: eventCount,
            firstSeq: firstSeq,
            lastSeq: lastSeq,
            lastChainHash: lastChainHash,
            previousBatchRoot: previousBatchRoot,
            anchoredAt: uint64(block.timestamp)
        });
        _batchesOf[deviceId][d.epoch].push(batchId);
        d.lastRoot = merkleRoot;
        d.lastSeq = lastSeq;
        d.batchCount += 1;
        emit BatchAnchored(
            batchId,
            deviceId,
            d.epoch,
            merkleRoot,
            firstSeq,
            lastSeq,
            eventCount,
            lastChainHash,
            previousBatchRoot
        );
    }

    /// @inheritdoc IAuditAnchor
    function recordInstallation(
        bytes32 deviceId,
        bytes32 releaseKey,
        VerificationCode code,
        bytes32 installNonce
    ) external onlyRole(AGENT_ROLE) returns (bytes32 installationId) {
        Device storage d = _requireActiveDeviceAgent(deviceId);
        if (releaseKey == bytes32(0)) revert InvalidField("releaseKey");
        if (installNonce == bytes32(0)) revert InvalidInstallNonce();
        installationId = keccak256(abi.encode(deviceId, releaseKey, installNonce));
        if (_installations[installationId].exists) revert InstallationAlreadyRecorded(installationId);
        _installations[installationId] = Installation({
            exists: true,
            deviceId: deviceId,
            epoch: d.epoch,
            releaseKey: releaseKey,
            code: code,
            installNonce: installNonce,
            recordedAt: uint64(block.timestamp)
        });
        emit InstallationRecorded(installationId, deviceId, releaseKey, code, installNonce, d.epoch);
    }

    /// @inheritdoc IAuditAnchor
    function getDevice(bytes32 deviceId) external view returns (Device memory) {
        return _devices[deviceId];
    }

    /// @inheritdoc IAuditAnchor
    function deviceCount() external view returns (uint256) {
        return _deviceIds.length;
    }

    /// @inheritdoc IAuditAnchor
    function deviceIdAt(uint256 index) external view returns (bytes32) {
        return _deviceIds[index];
    }

    /// @inheritdoc IAuditAnchor
    function deviceOfAgent(address agent) external view returns (bytes32) {
        return _deviceOfAgent[agent];
    }

    /// @inheritdoc IAuditAnchor
    function getBatch(bytes32 batchId) external view returns (Batch memory) {
        return _batches[batchId];
    }

    /// @inheritdoc IAuditAnchor
    function batchesOf(bytes32 deviceId, uint32 epoch) external view returns (bytes32[] memory) {
        return _batchesOf[deviceId][epoch];
    }

    /// @inheritdoc IAuditAnchor
    function computeBatchId(bytes32 deviceId, uint32 epoch, uint64 firstSeq) external pure returns (bytes32) {
        return keccak256(abi.encode(deviceId, epoch, firstSeq));
    }

    /// @inheritdoc IAuditAnchor
    function computeInstallationId(
        bytes32 deviceId,
        bytes32 releaseKey,
        bytes32 installNonce
    ) external pure returns (bytes32) {
        return keccak256(abi.encode(deviceId, releaseKey, installNonce));
    }

    /// @inheritdoc IAuditAnchor
    function getInstallation(bytes32 installationId) external view returns (Installation memory) {
        return _installations[installationId];
    }

    function _requireActiveDeviceAgent(bytes32 deviceId) private view returns (Device storage d) {
        d = _devices[deviceId];
        if (!d.exists) revert DeviceNotFound(deviceId);
        if (d.status != DeviceStatus.ACTIVE) revert DeviceNotActive(deviceId);
        if (msg.sender != d.agent) revert SenderNotDeviceAgent(msg.sender, deviceId);
    }
}
