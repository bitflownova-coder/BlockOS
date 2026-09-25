// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ReleaseStatus, RevocationReason, VerificationCode, Software, Release} from "./BlockOSTypes.sol";

/// @title BlockOS software registry interface (docs/03 section 6.2) - FROZEN after M1 exit
interface ISoftwareRegistry {
    event SoftwareRegistered(
        bytes32 indexed softwareId,
        bytes32 indexed publisherId,
        string name,
        address indexed actor
    );
    event ReleaseRegistered(
        bytes32 indexed releaseKey,
        bytes32 indexed softwareId,
        uint32 releaseSequence,
        string version,
        bytes32 fileHash,
        bytes32 previousReleaseKey,
        address indexed signer
    );
    event ReleaseReSigned(
        bytes32 indexed releaseKey,
        address indexed previousSigner,
        address indexed newSigner,
        address actor
    );
    event ReleaseApproved(bytes32 indexed releaseKey, address indexed actor);
    event ReleaseRevoked(bytes32 indexed releaseKey, RevocationReason reason, address indexed actor);

    error SoftwareExists(bytes32 softwareId);
    error SoftwareNotFound(bytes32 softwareId);
    error NotActivePublisherKey(address account, bytes32 publisherId);
    error PublisherNotActive(bytes32 publisherId);
    error SequenceNotIncreasing(uint32 given, uint32 last);
    error PreviousReleaseMismatch(bytes32 expected, bytes32 given);
    error FileHashAlreadyRegistered(bytes32 fileHash, bytes32 releaseKey);
    error InvalidSignature();
    error SignerNotAuthorized(address signer);
    error ReleaseNotFound(bytes32 releaseKey);
    error InvalidReleaseStatus(bytes32 releaseKey, ReleaseStatus current);
    error SameSigner(address signer);
    error SignerNotActive(address signer);
    error InvalidRevocationReason(RevocationReason reason);

    /// @notice Register a software product (msg.sender = ACTIVE key of the ACTIVE owning publisher).
    function registerSoftware(bytes32 softwareId, bytes32 publisherId, string calldata name) external;

    /// @notice Register a signed release; the signature is verified on chain with ecrecover.
    function registerRelease(
        bytes32 softwareId,
        uint32 releaseSequence,
        string calldata version,
        bytes32 fileHash,
        bytes32 previousReleaseKey,
        bytes calldata signature
    ) external returns (bytes32 releaseKey);

    /// @notice Re-sign a release with another ACTIVE key of the same publisher; status returns to PENDING.
    function reSignRelease(bytes32 releaseKey, bytes calldata signature) external;

    /// @notice PENDING -> APPROVED (SECURITY_ADMIN_ROLE).
    function approveRelease(bytes32 releaseKey) external;

    /// @notice PENDING|APPROVED -> REVOKED, terminal (SECURITY_ADMIN_ROLE).
    function revokeRelease(bytes32 releaseKey, RevocationReason reason) external;

    /// @notice Software record (exists=false when unknown).
    function getSoftware(bytes32 softwareId) external view returns (Software memory);

    /// @notice Number of registered software products.
    function softwareCount() external view returns (uint256);

    /// @notice Software id at enumeration index.
    function softwareIdAt(uint256 index) external view returns (bytes32);

    /// @notice Release record (exists=false when unknown).
    function getRelease(bytes32 releaseKey) external view returns (Release memory);

    /// @notice All release keys of a software product in registration order (authoritative history).
    function releasesOf(bytes32 softwareId) external view returns (bytes32[] memory);

    /// @notice Every signer a release has had (index 0 = original).
    function signerHistory(bytes32 releaseKey) external view returns (address[] memory);

    /// @notice Release key registered for a file hash, or zero.
    function releaseByFileHash(bytes32 fileHash) external view returns (bytes32);

    /// @notice Convenience view: most recent APPROVED release key, or zero.
    function latestApproved(bytes32 softwareId) external view returns (bytes32);

    /// @notice keccak256(abi.encode(softwareId, releaseSequence)).
    function computeReleaseKey(bytes32 softwareId, uint32 releaseSequence) external pure returns (bytes32);

    /// @notice EIP-191 payload digest that publishers sign (docs/03 section 5).
    function releaseDigest(
        bytes32 softwareId,
        uint32 releaseSequence,
        string calldata version,
        bytes32 fileHash,
        bytes32 previousReleaseKey
    ) external view returns (bytes32);

    /// @notice On-chain verdict using the frozen check order (docs/03 section 6.6).
    function verifySoftware(
        bytes32 releaseKey,
        bytes32 fileHash,
        uint32 installedSequence
    ) external view returns (VerificationCode);
}
