// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {PublisherStatus, KeyStatus, RevocationReason, Publisher, SigningKey, InvalidField, ZeroAddress} from "./BlockOSTypes.sol";
import {IPublisherRegistry} from "./IPublisherRegistry.sol";

/// @title BlockOS PublisherRegistry (docs/03 section 4)
/// @notice Publisher identities, signing keys and their lifecycle. Non-upgradeable; nothing is ever deleted.
contract PublisherRegistry is AccessControl, IPublisherRegistry {
    bytes32 public constant SECURITY_ADMIN_ROLE = keccak256("SECURITY_ADMIN_ROLE");
    bytes32 public constant PUBLISHER_ROLE = keccak256("PUBLISHER_ROLE");
    /// @notice Role that nobody holds; admin of PUBLISHER_ROLE so it cannot be granted manually.
    bytes32 public constant LOCKED_ROLE = keccak256("LOCKED_ROLE");
    uint8 public constant MAX_KEYS_PER_PUBLISHER = 16;
    uint256 private constant MAX_NAME_BYTES = 64;

    mapping(bytes32 => Publisher) private _publishers;
    mapping(address => SigningKey) private _keys;
    mapping(bytes32 => address[]) private _keysOf;
    bytes32[] private _publisherIds;

    /// @param admin DEFAULT_ADMIN_ROLE holder (bootstrap deployer)
    /// @param securityAdmin SECURITY_ADMIN_ROLE holder (backend relayer)
    constructor(address admin, address securityAdmin) {
        if (admin == address(0) || securityAdmin == address(0)) revert ZeroAddress();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(SECURITY_ADMIN_ROLE, securityAdmin);
        _setRoleAdmin(PUBLISHER_ROLE, LOCKED_ROLE);
    }

    /// @inheritdoc IPublisherRegistry
    function registerPublisher(
        bytes32 publisherId,
        string calldata name,
        bytes32 certFingerprint,
        address initialKey
    ) external onlyRole(SECURITY_ADMIN_ROLE) {
        if (publisherId == bytes32(0)) revert InvalidField("publisherId");
        uint256 nameLength = bytes(name).length;
        if (nameLength == 0 || nameLength > MAX_NAME_BYTES) revert InvalidField("name");
        if (initialKey == address(0)) revert ZeroAddress();
        if (_publishers[publisherId].exists) revert PublisherExists(publisherId);
        if (_keys[initialKey].exists) revert KeyAlreadyRegistered(initialKey);

        uint64 nowTs = uint64(block.timestamp);
        _publishers[publisherId] = Publisher({
            exists: true,
            publisherId: publisherId,
            name: name,
            certFingerprint: certFingerprint,
            status: PublisherStatus.ACTIVE,
            registeredAt: nowTs,
            statusChangedAt: nowTs
        });
        _publisherIds.push(publisherId);
        emit PublisherRegistered(publisherId, name, certFingerprint, initialKey, msg.sender);
        _addKey(publisherId, initialKey);
    }

    /// @inheritdoc IPublisherRegistry
    function addKey(bytes32 publisherId, address key) external onlyRole(SECURITY_ADMIN_ROLE) {
        Publisher storage p = _publishers[publisherId];
        if (!p.exists) revert PublisherNotFound(publisherId);
        if (p.status == PublisherStatus.REVOKED) revert InvalidPublisherStatus(publisherId, p.status);
        if (key == address(0)) revert ZeroAddress();
        if (_keys[key].exists) revert KeyAlreadyRegistered(key);
        if (_keysOf[publisherId].length >= MAX_KEYS_PER_PUBLISHER) revert TooManyKeys(publisherId);
        _addKey(publisherId, key);
    }

    /// @inheritdoc IPublisherRegistry
    function revokeKey(
        address key,
        RevocationReason reason,
        address replacement
    ) external onlyRole(SECURITY_ADMIN_ROLE) {
        SigningKey storage k = _keys[key];
        if (!k.exists) revert KeyNotFound(key);
        if (k.status == KeyStatus.REVOKED) revert KeyNotActive(key);
        if (reason == RevocationReason.NONE || reason == RevocationReason.PUBLISHER_REVOKED) {
            revert InvalidRevocationReason(reason);
        }
        if (replacement != address(0)) {
            SigningKey storage r = _keys[replacement];
            if (!r.exists || r.status != KeyStatus.ACTIVE || r.publisherId != k.publisherId || replacement == key) {
                revert InvalidReplacementKey(replacement);
            }
        }
        _revokeKey(k, reason, replacement);
    }

    /// @inheritdoc IPublisherRegistry
    function suspendPublisher(bytes32 publisherId) external onlyRole(SECURITY_ADMIN_ROLE) {
        Publisher storage p = _requirePublisher(publisherId);
        if (p.status != PublisherStatus.ACTIVE) revert InvalidPublisherStatus(publisherId, p.status);
        p.status = PublisherStatus.SUSPENDED;
        p.statusChangedAt = uint64(block.timestamp);
        emit PublisherSuspended(publisherId, msg.sender);
    }

    /// @inheritdoc IPublisherRegistry
    function reinstatePublisher(bytes32 publisherId) external onlyRole(SECURITY_ADMIN_ROLE) {
        Publisher storage p = _requirePublisher(publisherId);
        if (p.status != PublisherStatus.SUSPENDED) revert InvalidPublisherStatus(publisherId, p.status);
        p.status = PublisherStatus.ACTIVE;
        p.statusChangedAt = uint64(block.timestamp);
        emit PublisherReinstated(publisherId, msg.sender);
    }

    /// @inheritdoc IPublisherRegistry
    function revokePublisher(bytes32 publisherId) external onlyRole(SECURITY_ADMIN_ROLE) {
        Publisher storage p = _requirePublisher(publisherId);
        if (p.status == PublisherStatus.REVOKED) revert InvalidPublisherStatus(publisherId, p.status);
        address[] storage keys = _keysOf[publisherId];
        for (uint256 i = 0; i < keys.length; ++i) {
            SigningKey storage k = _keys[keys[i]];
            if (k.status == KeyStatus.ACTIVE) {
                _revokeKey(k, RevocationReason.PUBLISHER_REVOKED, address(0));
            }
        }
        p.status = PublisherStatus.REVOKED;
        p.statusChangedAt = uint64(block.timestamp);
        emit PublisherRevoked(publisherId, msg.sender);
    }

    /// @inheritdoc IPublisherRegistry
    function getPublisher(bytes32 publisherId) external view returns (Publisher memory) {
        return _publishers[publisherId];
    }

    /// @inheritdoc IPublisherRegistry
    function getKey(address key) external view returns (SigningKey memory) {
        return _keys[key];
    }

    /// @inheritdoc IPublisherRegistry
    function keysOf(bytes32 publisherId) external view returns (address[] memory) {
        return _keysOf[publisherId];
    }

    /// @inheritdoc IPublisherRegistry
    function publisherCount() external view returns (uint256) {
        return _publisherIds.length;
    }

    /// @inheritdoc IPublisherRegistry
    function publisherIdAt(uint256 index) external view returns (bytes32) {
        return _publisherIds[index];
    }

    /// @inheritdoc IPublisherRegistry
    function isActiveKeyOf(address key, bytes32 publisherId) external view returns (bool) {
        SigningKey storage k = _keys[key];
        return
            k.exists &&
            k.status == KeyStatus.ACTIVE &&
            k.publisherId == publisherId &&
            _publishers[publisherId].status == PublisherStatus.ACTIVE;
    }

    function _requirePublisher(bytes32 publisherId) private view returns (Publisher storage p) {
        p = _publishers[publisherId];
        if (!p.exists) revert PublisherNotFound(publisherId);
    }

    function _addKey(bytes32 publisherId, address key) private {
        _keys[key] = SigningKey({
            exists: true,
            key: key,
            publisherId: publisherId,
            status: KeyStatus.ACTIVE,
            addedAt: uint64(block.timestamp),
            revokedAt: 0,
            reason: RevocationReason.NONE,
            replacement: address(0)
        });
        _keysOf[publisherId].push(key);
        _grantRole(PUBLISHER_ROLE, key);
        emit KeyAdded(publisherId, key, msg.sender);
    }

    function _revokeKey(SigningKey storage k, RevocationReason reason, address replacement) private {
        uint64 nowTs = uint64(block.timestamp);
        k.status = KeyStatus.REVOKED;
        k.revokedAt = nowTs;
        k.reason = reason;
        k.replacement = replacement;
        _revokeRole(PUBLISHER_ROLE, k.key);
        emit KeyRevoked(k.publisherId, k.key, reason, replacement, nowTs, msg.sender);
    }
}
