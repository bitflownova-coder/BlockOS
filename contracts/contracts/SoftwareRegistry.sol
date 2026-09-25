// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {
    PublisherStatus,
    KeyStatus,
    ReleaseStatus,
    RevocationReason,
    VerificationCode,
    Publisher,
    Software,
    Release,
    InvalidField,
    ZeroAddress
} from "./BlockOSTypes.sol";
import {IPublisherRegistry} from "./IPublisherRegistry.sol";
import {ISoftwareRegistry} from "./ISoftwareRegistry.sol";

/// @title BlockOS SoftwareRegistry (docs/03 section 6)
/// @notice Software products and releases. Publisher signatures are enforced on chain with ecrecover.
contract SoftwareRegistry is AccessControl, ISoftwareRegistry {
    bytes32 public constant SECURITY_ADMIN_ROLE = keccak256("SECURITY_ADMIN_ROLE");
    bytes32 public constant RELEASE_TYPEHASH = keccak256("BlockOS.Release.v1");
    uint256 private constant MAX_STRING_BYTES = 64;

    IPublisherRegistry public immutable publishers;

    mapping(bytes32 => Software) private _software;
    mapping(bytes32 => Release) private _releases;
    mapping(bytes32 => bytes32[]) private _releasesOf;
    mapping(bytes32 => address[]) private _signerHistory;
    mapping(bytes32 => bytes32) private _releaseByFileHash;
    bytes32[] private _softwareIds;

    /// @param admin DEFAULT_ADMIN_ROLE holder (bootstrap deployer)
    /// @param securityAdmin SECURITY_ADMIN_ROLE holder (backend relayer)
    /// @param publisherRegistry PublisherRegistry used for key and publisher status
    constructor(address admin, address securityAdmin, IPublisherRegistry publisherRegistry) {
        if (admin == address(0) || securityAdmin == address(0) || address(publisherRegistry) == address(0)) {
            revert ZeroAddress();
        }
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(SECURITY_ADMIN_ROLE, securityAdmin);
        publishers = publisherRegistry;
    }

    /// @inheritdoc ISoftwareRegistry
    function registerSoftware(bytes32 softwareId, bytes32 publisherId, string calldata name) external {
        uint256 nameLength = bytes(name).length;
        if (softwareId == bytes32(0)) revert InvalidField("softwareId");
        if (nameLength == 0 || nameLength > MAX_STRING_BYTES) revert InvalidField("name");
        if (_software[softwareId].exists) revert SoftwareExists(softwareId);
        if (!publishers.isActiveKeyOf(msg.sender, publisherId)) revert NotActivePublisherKey(msg.sender, publisherId);

        _software[softwareId] = Software({
            exists: true,
            softwareId: softwareId,
            publisherId: publisherId,
            name: name,
            registeredAt: uint64(block.timestamp),
            lastSequence: 0,
            lastReleaseKey: bytes32(0)
        });
        _softwareIds.push(softwareId);
        emit SoftwareRegistered(softwareId, publisherId, name, msg.sender);
    }

    /// @inheritdoc ISoftwareRegistry
    function registerRelease(
        bytes32 softwareId,
        uint32 releaseSequence,
        string calldata version,
        bytes32 fileHash,
        bytes32 previousReleaseKey,
        bytes calldata signature
    ) external returns (bytes32 releaseKey) {
        // Checks 1-6 (docs/03 section 6.4), then 7-8 (signature recovery and signer authorisation).
        bytes32 publisherId = _checkNewRelease(softwareId, releaseSequence, version, fileHash, previousReleaseKey);
        address signer = _recover(
            _releaseDigest(softwareId, releaseSequence, version, fileHash, previousReleaseKey),
            signature
        );
        if (!publishers.isActiveKeyOf(signer, publisherId)) revert SignerNotAuthorized(signer);

        releaseKey = _storeRelease(softwareId, releaseSequence, version, fileHash, previousReleaseKey);
        Release storage r = _releases[releaseKey];
        r.publisherId = publisherId;
        r.signer = signer;
        r.signature = signature;
        _signerHistory[releaseKey].push(signer);
        emit ReleaseRegistered(releaseKey, softwareId, releaseSequence, version, fileHash, previousReleaseKey, signer);
    }

    /// @inheritdoc ISoftwareRegistry
    function reSignRelease(bytes32 releaseKey, bytes calldata signature) external {
        Release storage r = _requireRelease(releaseKey);
        if (r.status == ReleaseStatus.REVOKED) revert InvalidReleaseStatus(releaseKey, r.status);
        if (!publishers.isActiveKeyOf(msg.sender, r.publisherId)) {
            revert NotActivePublisherKey(msg.sender, r.publisherId);
        }
        bytes32 digest = _releaseDigest(r.softwareId, r.releaseSequence, r.version, r.fileHash, r.previousReleaseKey);
        address signer = _recover(digest, signature);
        if (!publishers.isActiveKeyOf(signer, r.publisherId)) revert SignerNotAuthorized(signer);
        address previousSigner = r.signer;
        if (signer == previousSigner) revert SameSigner(signer);

        r.signer = signer;
        r.signature = signature;
        r.status = ReleaseStatus.PENDING;
        r.approvedAt = 0;
        r.approvedBy = address(0);
        _signerHistory[releaseKey].push(signer);
        emit ReleaseReSigned(releaseKey, previousSigner, signer, msg.sender);
    }

    /// @inheritdoc ISoftwareRegistry
    function approveRelease(bytes32 releaseKey) external onlyRole(SECURITY_ADMIN_ROLE) {
        Release storage r = _requireRelease(releaseKey);
        if (r.status != ReleaseStatus.PENDING) revert InvalidReleaseStatus(releaseKey, r.status);
        if (publishers.getPublisher(r.publisherId).status != PublisherStatus.ACTIVE) {
            revert PublisherNotActive(r.publisherId);
        }
        if (publishers.getKey(r.signer).status != KeyStatus.ACTIVE) revert SignerNotActive(r.signer);
        r.status = ReleaseStatus.APPROVED;
        r.approvedAt = uint64(block.timestamp);
        r.approvedBy = msg.sender;
        emit ReleaseApproved(releaseKey, msg.sender);
    }

    /// @inheritdoc ISoftwareRegistry
    function revokeRelease(bytes32 releaseKey, RevocationReason reason) external onlyRole(SECURITY_ADMIN_ROLE) {
        Release storage r = _requireRelease(releaseKey);
        if (r.status == ReleaseStatus.REVOKED) revert InvalidReleaseStatus(releaseKey, r.status);
        if (reason == RevocationReason.NONE || reason == RevocationReason.PUBLISHER_REVOKED) {
            revert InvalidRevocationReason(reason);
        }
        r.status = ReleaseStatus.REVOKED;
        r.revokedAt = uint64(block.timestamp);
        r.revokeReason = reason;
        r.revokedBy = msg.sender;
        emit ReleaseRevoked(releaseKey, reason, msg.sender);
    }

    /// @inheritdoc ISoftwareRegistry
    function getSoftware(bytes32 softwareId) external view returns (Software memory) {
        return _software[softwareId];
    }

    /// @inheritdoc ISoftwareRegistry
    function softwareCount() external view returns (uint256) {
        return _softwareIds.length;
    }

    /// @inheritdoc ISoftwareRegistry
    function softwareIdAt(uint256 index) external view returns (bytes32) {
        return _softwareIds[index];
    }

    /// @inheritdoc ISoftwareRegistry
    function getRelease(bytes32 releaseKey) external view returns (Release memory) {
        return _releases[releaseKey];
    }

    /// @inheritdoc ISoftwareRegistry
    function releasesOf(bytes32 softwareId) external view returns (bytes32[] memory) {
        return _releasesOf[softwareId];
    }

    /// @inheritdoc ISoftwareRegistry
    function signerHistory(bytes32 releaseKey) external view returns (address[] memory) {
        return _signerHistory[releaseKey];
    }

    /// @inheritdoc ISoftwareRegistry
    function releaseByFileHash(bytes32 fileHash) external view returns (bytes32) {
        return _releaseByFileHash[fileHash];
    }

    /// @inheritdoc ISoftwareRegistry
    function latestApproved(bytes32 softwareId) external view returns (bytes32) {
        bytes32[] storage keys = _releasesOf[softwareId];
        for (uint256 i = keys.length; i > 0; --i) {
            if (_releases[keys[i - 1]].status == ReleaseStatus.APPROVED) return keys[i - 1];
        }
        return bytes32(0);
    }

    /// @inheritdoc ISoftwareRegistry
    function computeReleaseKey(bytes32 softwareId, uint32 releaseSequence) external pure returns (bytes32) {
        return keccak256(abi.encode(softwareId, releaseSequence));
    }

    /// @inheritdoc ISoftwareRegistry
    function releaseDigest(
        bytes32 softwareId,
        uint32 releaseSequence,
        string calldata version,
        bytes32 fileHash,
        bytes32 previousReleaseKey
    ) external view returns (bytes32) {
        return _releaseDigest(softwareId, releaseSequence, version, fileHash, previousReleaseKey);
    }

    /// @inheritdoc ISoftwareRegistry
    function verifySoftware(
        bytes32 releaseKey,
        bytes32 fileHash,
        uint32 installedSequence
    ) external view returns (VerificationCode) {
        Release storage r = _releases[releaseKey];
        if (!r.exists) return VerificationCode.UNKNOWN_RELEASE; // 1
        if (r.status == ReleaseStatus.REVOKED) return VerificationCode.RELEASE_REVOKED; // 2
        if (r.status == ReleaseStatus.PENDING) return VerificationCode.NOT_APPROVED; // 2
        Publisher memory p = publishers.getPublisher(r.publisherId);
        if (p.status == PublisherStatus.REVOKED) return VerificationCode.PUBLISHER_REVOKED; // 3
        if (p.status == PublisherStatus.SUSPENDED) return VerificationCode.PUBLISHER_SUSPENDED; // 3
        if (publishers.getKey(r.signer).status == KeyStatus.REVOKED) return VerificationCode.KEY_REVOKED; // 4
        // 5a (signature) is an on-chain invariant; BAD_SIGNATURE is produced off-chain only (A-07).
        if (fileHash != r.fileHash) return VerificationCode.HASH_MISMATCH; // 5b
        if (installedSequence > r.releaseSequence) return VerificationCode.DOWNGRADE; // 6
        return VerificationCode.TRUSTED;
    }

    /// @dev registerRelease checks 1-6 in the frozen order; returns the owning publisher id.
    function _checkNewRelease(
        bytes32 softwareId,
        uint32 releaseSequence,
        string calldata version,
        bytes32 fileHash,
        bytes32 previousReleaseKey
    ) private view returns (bytes32 publisherId) {
        Software storage sw = _software[softwareId];
        if (!sw.exists) revert SoftwareNotFound(softwareId);
        publisherId = sw.publisherId;
        if (!publishers.isActiveKeyOf(msg.sender, publisherId)) revert NotActivePublisherKey(msg.sender, publisherId);
        uint256 versionLength = bytes(version).length;
        if (versionLength == 0 || versionLength > MAX_STRING_BYTES) revert InvalidField("version");
        if (fileHash == bytes32(0)) revert InvalidField("fileHash");
        if (releaseSequence <= sw.lastSequence) revert SequenceNotIncreasing(releaseSequence, sw.lastSequence);
        if (previousReleaseKey != sw.lastReleaseKey) {
            revert PreviousReleaseMismatch(sw.lastReleaseKey, previousReleaseKey);
        }
        bytes32 existing = _releaseByFileHash[fileHash];
        if (existing != bytes32(0)) revert FileHashAlreadyRegistered(fileHash, existing);
    }

    /// @dev Writes the release core fields and the append-only indexes; returns the releaseKey.
    function _storeRelease(
        bytes32 softwareId,
        uint32 releaseSequence,
        string calldata version,
        bytes32 fileHash,
        bytes32 previousReleaseKey
    ) private returns (bytes32 releaseKey) {
        releaseKey = keccak256(abi.encode(softwareId, releaseSequence));
        Release storage r = _releases[releaseKey];
        r.exists = true;
        r.releaseKey = releaseKey;
        r.softwareId = softwareId;
        r.releaseSequence = releaseSequence;
        r.version = version;
        r.fileHash = fileHash;
        r.previousReleaseKey = previousReleaseKey;
        r.status = ReleaseStatus.PENDING;
        r.registeredAt = uint64(block.timestamp);
        _releasesOf[softwareId].push(releaseKey);
        _releaseByFileHash[fileHash] = releaseKey;
        Software storage sw = _software[softwareId];
        sw.lastSequence = releaseSequence;
        sw.lastReleaseKey = releaseKey;
    }

    function _requireRelease(bytes32 releaseKey) private view returns (Release storage r) {
        r = _releases[releaseKey];
        if (!r.exists) revert ReleaseNotFound(releaseKey);
    }

    function _releaseDigest(
        bytes32 softwareId,
        uint32 releaseSequence,
        string memory version,
        bytes32 fileHash,
        bytes32 previousReleaseKey
    ) private view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    RELEASE_TYPEHASH,
                    block.chainid,
                    address(this),
                    softwareId,
                    releaseSequence,
                    keccak256(bytes(version)),
                    fileHash,
                    previousReleaseKey
                )
            );
    }

    function _recover(bytes32 digest, bytes memory signature) private pure returns (address signer) {
        ECDSA.RecoverError err;
        (signer, err, ) = ECDSA.tryRecover(MessageHashUtils.toEthSignedMessageHash(digest), signature);
        if (err != ECDSA.RecoverError.NoError) revert InvalidSignature();
    }
}
