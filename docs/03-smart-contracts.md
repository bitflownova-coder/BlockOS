# 03 — Smart Contracts

**Status: specification (frozen public interface after M1 exit — see [26 §4](26-decision-log-and-change-control.md)).**

Three contracts on a single Hardhat node (chain ID `31337`), Solidity `0.8.x` (pinned at M0; target `0.8.28`), OpenZeppelin Contracts `5.x`.

| Contract | Responsibility |
|---|---|
| `PublisherRegistry` | Publisher identities, signing keys, publisher/key lifecycle, `PUBLISHER_ROLE` |
| `SoftwareRegistry` | Software products, releases, **on-chain signature enforcement (`ecrecover`)**, approval, revocation, re-signing, `verifySoftware` |
| `AuditAnchor` | Device enrolment/epochs, audit-batch anchoring, installation records, `AGENT_ROLE` |

Related: [02](02-architecture.md) · [05](05-verification-flows.md) · [25 BLK mapping](25-error-and-observability.md#4-solidity-custom-error-mapping)

---

## 1. Design rules

1. **Non-upgradeable.** No proxies. A redeployment is a **new trust root** (new addresses in `deployments/localhost.json`); old state is not migrated. Rationale: upgradability would let an admin change rules retroactively and weaken the immutability argument.
2. **Custom errors only** (no revert strings). Every error maps to exactly one `BLK-*` code ([25 §4](25-error-and-observability.md)).
3. **One event per state change**, past-tense names, indexed by primary identifiers so the indexer can filter.
4. **Existence via `bool exists`** — never infer existence from an enum's zero value.
5. **No deletion.** Keys, releases, signer history, batches and installations are never removed.
6. **Roles mirror state.** `PUBLISHER_ROLE` and `AGENT_ROLE` are granted/revoked **only** by contract logic. Their role-admin is set to `LOCKED_ROLE` (a role nobody holds), so no account can grant them manually.
7. **Bounded loops only.** `MAX_KEYS_PER_PUBLISHER = 16`. `latestApproved` scans backward over `releasesOf` (demo scale; documented as a view-only convenience).
8. **Timestamps** are `uint64(block.timestamp)`.
9. **Identifiers** `publisherId`, `softwareId`, `deviceId` are `bytes32` ASCII right-padded (`encodeBytes32String`), non-zero.

## 2. Roles

| Role | Constant | Held by | Admin role | Granted by |
|---|---|---|---|---|
| Default admin | `DEFAULT_ADMIN_ROLE` (`0x00`) | Deployer (Hardhat #0) | itself | constructor |
| Security admin | `keccak256("SECURITY_ADMIN_ROLE")` | Backend relayer (Hardhat #1 in dev) | `DEFAULT_ADMIN_ROLE` | constructor; later `grantRole` by default admin |
| Publisher key | `keccak256("PUBLISHER_ROLE")` | Each ACTIVE publisher key | `LOCKED_ROLE` | `registerPublisher`, `addKey` (revoked by `revokeKey`, `revokePublisher`) |
| Agent | `keccak256("AGENT_ROLE")` | Each ACTIVE device agent address | `LOCKED_ROLE` | `enrollDevice` (revoked by `unenrollDevice`) |

`LOCKED_ROLE = keccak256("LOCKED_ROLE")` is never granted.

Each contract inherits `AccessControl` independently; the deployer grants `SECURITY_ADMIN_ROLE` to the relayer in **all three** constructors.

## 3. Shared types — `BlockOSTypes.sol`

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

enum PublisherStatus  { ACTIVE, SUSPENDED, REVOKED }
enum KeyStatus        { ACTIVE, REVOKED }
enum ReleaseStatus    { PENDING, APPROVED, REVOKED }
enum RevocationReason { NONE, COMPROMISED, LOST, ROTATED, PUBLISHER_REVOKED, VULNERABLE, OTHER }
enum DeviceStatus     { ACTIVE, UNENROLLED }
enum VerificationCode {
    TRUSTED,             // 0
    UNKNOWN_RELEASE,     // 1
    HASH_MISMATCH,       // 2
    BAD_SIGNATURE,       // 3  (produced off-chain only; see §6.6)
    KEY_REVOKED,         // 4
    PUBLISHER_SUSPENDED, // 5
    PUBLISHER_REVOKED,   // 6
    NOT_APPROVED,        // 7
    RELEASE_REVOKED,     // 8
    DOWNGRADE            // 9
}

// Shared errors (used by all three contracts)
error InvalidField(string field);   // empty/oversized string, zero id, zero hash
error ZeroAddress();
```

`VERIFICATION_UNAVAILABLE` is **not** in this enum; it exists only at API/UI level.

The structs `Publisher`, `SigningKey`, `Software`, `Release`, `Device`, `Batch` and `Installation` (§4.1, §6.1, §7.1) are declared **at file level in `BlockOSTypes.sol`**. That lets the interfaces (`IPublisherRegistry`, `ISoftwareRegistry`, `IAuditAnchor`) return them, and lets `SoftwareRegistry` read `PublisherRegistry` structs.

## 4. `PublisherRegistry`

### 4.1 Storage

```solidity
struct Publisher {
    bool            exists;
    bytes32         publisherId;
    string          name;             // 1..64 bytes
    bytes32         certFingerprint;  // SHA-256 of publisher certificate/identity doc (0 allowed)
    PublisherStatus status;
    uint64          registeredAt;
    uint64          statusChangedAt;
}

struct SigningKey {
    bool             exists;
    address          key;
    bytes32          publisherId;
    KeyStatus        status;
    uint64           addedAt;
    uint64           revokedAt;       // 0 while ACTIVE
    RevocationReason reason;          // NONE while ACTIVE
    address          replacement;     // 0 if none
}

mapping(bytes32 => Publisher)  private _publishers;
mapping(address => SigningKey) private _keys;          // a key belongs to at most one publisher, ever
mapping(bytes32 => address[])  private _keysOf;        // append-only
bytes32[]                      private _publisherIds;  // enumeration
uint8 public constant MAX_KEYS_PER_PUBLISHER = 16;
```

### 4.2 Interface

```solidity
interface IPublisherRegistry {
    // --- events ---
    event PublisherRegistered(bytes32 indexed publisherId, string name, bytes32 certFingerprint,
                              address indexed initialKey, address indexed actor);
    event PublisherSuspended (bytes32 indexed publisherId, address indexed actor);
    event PublisherReinstated(bytes32 indexed publisherId, address indexed actor);
    event PublisherRevoked   (bytes32 indexed publisherId, address indexed actor);
    event KeyAdded  (bytes32 indexed publisherId, address indexed key, address indexed actor);
    event KeyRevoked(bytes32 indexed publisherId, address indexed key, RevocationReason reason,
                     address replacement, uint64 revokedAt, address actor);

    // --- errors ---
    error PublisherExists(bytes32 publisherId);
    error PublisherNotFound(bytes32 publisherId);
    error InvalidPublisherStatus(bytes32 publisherId, PublisherStatus current);
    error KeyAlreadyRegistered(address key);
    error KeyNotFound(address key);
    error KeyNotActive(address key);
    error InvalidRevocationReason(RevocationReason reason);
    error InvalidReplacementKey(address replacement);
    error TooManyKeys(bytes32 publisherId);

    // --- writes (SECURITY_ADMIN_ROLE) ---
    function registerPublisher(bytes32 publisherId, string calldata name,
                               bytes32 certFingerprint, address initialKey) external;
    function addKey(bytes32 publisherId, address key) external;
    function revokeKey(address key, RevocationReason reason, address replacement) external;
    function suspendPublisher(bytes32 publisherId) external;
    function reinstatePublisher(bytes32 publisherId) external;
    function revokePublisher(bytes32 publisherId) external;

    // --- views ---
    function getPublisher(bytes32 publisherId) external view returns (Publisher memory);
    function getKey(address key) external view returns (SigningKey memory);
    function keysOf(bytes32 publisherId) external view returns (address[] memory);
    function publisherCount() external view returns (uint256);
    function publisherIdAt(uint256 index) external view returns (bytes32);
    /// true iff key exists, key.status == ACTIVE, key.publisherId == publisherId,
    /// and publisher.status == ACTIVE
    function isActiveKeyOf(address key, bytes32 publisherId) external view returns (bool);
}
```

### 4.3 Function rules (checked in this order)

| Function | Checks → error | Effects | Event |
|---|---|---|---|
| `registerPublisher` | role → `AccessControlUnauthorizedAccount`; `publisherId==0` or `name` empty/>64 B → `InvalidField`; `initialKey==0` → `ZeroAddress`; exists → `PublisherExists`; `_keys[initialKey].exists` → `KeyAlreadyRegistered` | publisher ACTIVE; key ACTIVE; `_keysOf` push; grant `PUBLISHER_ROLE` | `PublisherRegistered`, `KeyAdded` |
| `addKey` | role; publisher missing → `PublisherNotFound`; publisher REVOKED → `InvalidPublisherStatus`; `key==0` → `ZeroAddress`; key exists → `KeyAlreadyRegistered`; count ≥ 16 → `TooManyKeys` | key ACTIVE; grant role | `KeyAdded` |
| `revokeKey` | role; key missing → `KeyNotFound`; key REVOKED → `KeyNotActive`; `reason ∈ {NONE, PUBLISHER_REVOKED}` → `InvalidRevocationReason`; `replacement != 0` and not (`exists` ∧ ACTIVE ∧ same publisher ∧ `≠ key`) → `InvalidReplacementKey` | status REVOKED, `revokedAt`, `reason`, `replacement`; revoke role | `KeyRevoked` |
| `suspendPublisher` | role; missing → `PublisherNotFound`; status ≠ ACTIVE → `InvalidPublisherStatus` | SUSPENDED (roles kept) | `PublisherSuspended` |
| `reinstatePublisher` | role; missing; status ≠ SUSPENDED → `InvalidPublisherStatus` | ACTIVE | `PublisherReinstated` |
| `revokePublisher` | role; missing; status == REVOKED → `InvalidPublisherStatus` | REVOKED; every ACTIVE key → REVOKED (reason `PUBLISHER_REVOKED`, `revokedAt`), roles revoked | `KeyRevoked` × n, then `PublisherRevoked` |

A suspended publisher's keys remain ACTIVE (so `reinstatePublisher` needs no re-grant), but `isActiveKeyOf` returns false while SUSPENDED, which blocks new software/releases.

## 5. Release signing format (EIP-191)

Publisher keys are **secp256k1**; a key's identity is its Ethereum address.

```solidity
bytes32 public constant RELEASE_TYPEHASH = keccak256("BlockOS.Release.v1");

function releaseDigest(bytes32 softwareId, uint32 releaseSequence, string memory version,
                       bytes32 fileHash, bytes32 previousReleaseKey) public view returns (bytes32) {
    return keccak256(abi.encode(
        RELEASE_TYPEHASH,
        block.chainid,
        address(this),          // SoftwareRegistry address
        softwareId,
        releaseSequence,
        keccak256(bytes(version)),
        fileHash,
        previousReleaseKey
    ));
}
// signed message = MessageHashUtils.toEthSignedMessageHash(digest)
//                = keccak256("\x19Ethereum Signed Message:\n32" ‖ digest)       (EIP-191 version 0x45)
```

Off-chain equivalent (`blockos_core.signing`, the **only** implementation):

```python
digest = keccak(
    eth_abi.encode(
        ["bytes32", "uint256", "address", "bytes32", "uint32", "bytes32", "bytes32", "bytes32"],
        [
            keccak(text="BlockOS.Release.v1"),
            chain_id,
            software_registry,
            software_id,
            release_sequence,
            keccak(text=version),
            file_hash,
            previous_release_key,
        ],
    )
)
signed = Account.sign_message(encode_defunct(primitive=digest), private_key)  # 65-byte r‖s‖v, v∈{27,28}
signer = Account.recover_message(encode_defunct(primitive=digest), signature=sig)
```

- `chainId` and contract address give **domain separation** (a signature cannot be replayed on another deployment or chain).
- Signatures must be 65 bytes, low-`s` (OpenZeppelin `ECDSA.tryRecover`); malformed → `InvalidSignature`.
- Known-answer vectors: [19 §4.1](19-test-strategy.md) (`TEST-CORE-010`).

## 6. `SoftwareRegistry`

### 6.1 Storage

```solidity
struct Software {
    bool    exists;
    bytes32 softwareId;
    bytes32 publisherId;
    string  name;             // 1..64 bytes
    uint64  registeredAt;
    uint32  lastSequence;     // 0 before first release
    bytes32 lastReleaseKey;   // 0 before first release
}

struct Release {
    bool             exists;
    bytes32          releaseKey;
    bytes32          softwareId;
    uint32           releaseSequence;
    string           version;             // 1..64 bytes, display only
    bytes32          fileHash;            // SHA-256
    bytes32          previousReleaseKey;  // 0 for first release
    bytes32          publisherId;
    address          signer;              // current signer (changes on reSignRelease)
    bytes            signature;           // current 65-byte signature
    ReleaseStatus    status;
    uint64           registeredAt;
    uint64           approvedAt;          // 0 unless APPROVED (reset on re-sign)
    uint64           revokedAt;
    RevocationReason revokeReason;
    address          approvedBy;
    address          revokedBy;
}

IPublisherRegistry public immutable publishers;
mapping(bytes32 => Software)   private _software;
mapping(bytes32 => Release)    private _releases;         // by releaseKey
mapping(bytes32 => bytes32[])  private _releasesOf;       // softwareId => releaseKeys, append-only
mapping(bytes32 => address[])  private _signerHistory;    // releaseKey => signers, append-only
mapping(bytes32 => bytes32)    private _releaseByFileHash;// fileHash => releaseKey
bytes32[]                      private _softwareIds;
```

### 6.2 Interface

```solidity
interface ISoftwareRegistry {
    event SoftwareRegistered(bytes32 indexed softwareId, bytes32 indexed publisherId, string name,
                             address indexed actor);
    event ReleaseRegistered(bytes32 indexed releaseKey, bytes32 indexed softwareId,
                            uint32 releaseSequence, string version, bytes32 fileHash,
                            bytes32 previousReleaseKey, address indexed signer);
    event ReleaseReSigned(bytes32 indexed releaseKey, address indexed previousSigner,
                          address indexed newSigner, address actor);
    event ReleaseApproved(bytes32 indexed releaseKey, address indexed actor);
    event ReleaseRevoked (bytes32 indexed releaseKey, RevocationReason reason, address indexed actor);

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

    // --- publisher writes (msg.sender = ACTIVE key of the owning ACTIVE publisher) ---
    function registerSoftware(bytes32 softwareId, bytes32 publisherId, string calldata name) external;
    function registerRelease(bytes32 softwareId, uint32 releaseSequence, string calldata version,
                             bytes32 fileHash, bytes32 previousReleaseKey, bytes calldata signature)
        external returns (bytes32 releaseKey);
    function reSignRelease(bytes32 releaseKey, bytes calldata signature) external;

    // --- security admin writes (SECURITY_ADMIN_ROLE) ---
    function approveRelease(bytes32 releaseKey) external;
    function revokeRelease(bytes32 releaseKey, RevocationReason reason) external;

    // --- views ---
    function getSoftware(bytes32 softwareId) external view returns (Software memory);
    function softwareCount() external view returns (uint256);
    function softwareIdAt(uint256 index) external view returns (bytes32);
    function getRelease(bytes32 releaseKey) external view returns (Release memory);
    function releasesOf(bytes32 softwareId) external view returns (bytes32[] memory);
    function signerHistory(bytes32 releaseKey) external view returns (address[] memory);
    function releaseByFileHash(bytes32 fileHash) external view returns (bytes32);
    function latestApproved(bytes32 softwareId) external view returns (bytes32); // 0 if none
    function computeReleaseKey(bytes32 softwareId, uint32 releaseSequence) external pure returns (bytes32);
    function releaseDigest(bytes32 softwareId, uint32 releaseSequence, string calldata version,
                           bytes32 fileHash, bytes32 previousReleaseKey) external view returns (bytes32);
    function verifySoftware(bytes32 releaseKey, bytes32 fileHash, uint32 installedSequence)
        external view returns (VerificationCode);
}
```

`releaseKey = keccak256(abi.encode(softwareId, releaseSequence))` (`computeReleaseKey`).

### 6.3 `registerSoftware` rules

1. `softwareId == 0` or `name` empty/>64 B → `InvalidField`
2. exists → `SoftwareExists`
3. `!publishers.isActiveKeyOf(msg.sender, publisherId)` → `NotActivePublisherKey(msg.sender, publisherId)`
4. Effects: store; `lastSequence = 0`; event `SoftwareRegistered`.

### 6.4 `registerRelease` rules (in order)

| # | Check | Error |
|---|---|---|
| 1 | software exists | `SoftwareNotFound` |
| 2 | `publishers.isActiveKeyOf(msg.sender, sw.publisherId)` | `NotActivePublisherKey` |
| 3 | `version` 1..64 bytes, `fileHash != 0` | `InvalidField` |
| 4 | `releaseSequence > sw.lastSequence` | `SequenceNotIncreasing(given, last)` |
| 5 | `previousReleaseKey == sw.lastReleaseKey` | `PreviousReleaseMismatch(expected, given)` |
| 6 | `_releaseByFileHash[fileHash] == 0` | `FileHashAlreadyRegistered` |
| 7 | `ECDSA.tryRecover(toEthSignedMessageHash(releaseDigest(...)), signature)` returns no error | `InvalidSignature` |
| 8 | `publishers.isActiveKeyOf(signer, sw.publisherId)` | `SignerNotAuthorized(signer)` |

Effects: store release (status `PENDING`), `_releasesOf` push, `_signerHistory` push, `_releaseByFileHash`, `sw.lastSequence`, `sw.lastReleaseKey`; emit `ReleaseRegistered`. The signer may differ from `msg.sender` as long as both are ACTIVE keys of the same publisher.

Consequence of rule 5: `previousReleaseKey` links to the last **registered** release regardless of its status, so revoked releases remain visible in provenance (e.g. 1.3 → 1.2 (revoked) → 1.1).

### 6.5 Lifecycle functions

| Function | Checks → error | Effects | Event |
|---|---|---|---|
| `reSignRelease(releaseKey, sig)` | release exists → `ReleaseNotFound`; status REVOKED → `InvalidReleaseStatus`; `isActiveKeyOf(msg.sender, rel.publisherId)` → `NotActivePublisherKey`; recover over the **same digest** → `InvalidSignature`; signer active key of publisher → `SignerNotAuthorized`; signer == current signer → `SameSigner` | signer, signature updated; history push; status `PENDING`; `approvedAt=0`, `approvedBy=0` | `ReleaseReSigned` |
| `approveRelease(releaseKey)` | role; exists; status ≠ PENDING → `InvalidReleaseStatus`; publisher ≠ ACTIVE → `PublisherNotActive`; signer key ≠ ACTIVE → `SignerNotActive` | APPROVED, `approvedAt`, `approvedBy` | `ReleaseApproved` |
| `revokeRelease(releaseKey, reason)` | role; exists; status == REVOKED → `InvalidReleaseStatus`; `reason ∈ {NONE, PUBLISHER_REVOKED}` → `InvalidRevocationReason`* | REVOKED (terminal), `revokedAt`, `revokeReason`, `revokedBy` | `ReleaseRevoked` |

\* `InvalidRevocationReason` is declared in `IPublisherRegistry`; `SoftwareRegistry` declares an identically named error of its own (same selector, same BLK code).

### 6.6 `verifySoftware` — on-chain verdict (deterministic order)

```solidity
function verifySoftware(bytes32 releaseKey, bytes32 fileHash, uint32 installedSequence)
    external view returns (VerificationCode)
{
    Release storage r = _releases[releaseKey];
    if (!r.exists)                               return VerificationCode.UNKNOWN_RELEASE;   // 1
    if (r.status == ReleaseStatus.REVOKED)       return VerificationCode.RELEASE_REVOKED;   // 2
    if (r.status == ReleaseStatus.PENDING)       return VerificationCode.NOT_APPROVED;      // 2
    Publisher memory p = publishers.getPublisher(r.publisherId);
    if (p.status == PublisherStatus.REVOKED)     return VerificationCode.PUBLISHER_REVOKED; // 3
    if (p.status == PublisherStatus.SUSPENDED)   return VerificationCode.PUBLISHER_SUSPENDED;// 3
    if (publishers.getKey(r.signer).status == KeyStatus.REVOKED)
                                                 return VerificationCode.KEY_REVOKED;       // 4
    // 5a signature: guaranteed valid on-chain by registerRelease/reSignRelease (invariant) —
    //    BAD_SIGNATURE is produced only by the off-chain engine (manifest/RPC cross-check)
    if (fileHash != r.fileHash)                  return VerificationCode.HASH_MISMATCH;     // 5b
    if (installedSequence > r.releaseSequence)   return VerificationCode.DOWNGRADE;         // 6
    return VerificationCode.TRUSTED;
}
```

`installedSequence = 0` means "not installed". The off-chain engine ([05 §3](05-verification-flows.md)) implements the identical order plus step 5a; conformance is tested by `TEST-INT-010`.

## 7. `AuditAnchor`

### 7.1 Storage

```solidity
struct Device {
    bool         exists;
    bytes32      deviceId;
    address      agent;          // current epoch's agent address
    DeviceStatus status;
    uint32       epoch;          // starts at 1
    uint64       enrolledAt;
    uint64       unenrolledAt;
    bytes32      lastRoot;       // last anchored merkleRoot in current epoch (0 at epoch start)
    uint64       lastSeq;        // last anchored seq in current epoch (0 at epoch start)
    uint64       batchCount;     // in current epoch
}

struct Batch {
    bool    exists;
    bytes32 batchId;
    bytes32 deviceId;
    uint32  epoch;
    bytes32 merkleRoot;
    uint32  eventCount;
    uint64  firstSeq;
    uint64  lastSeq;
    bytes32 lastChainHash;
    bytes32 previousBatchRoot;
    uint64  anchoredAt;
}

struct Installation {
    bool             exists;
    bytes32          deviceId;
    uint32           epoch;
    bytes32          releaseKey;
    VerificationCode code;
    bytes32          installNonce;
    uint64           recordedAt;
}

uint32 public constant MAX_BATCH_EVENTS = 10_000;   // operational batches use 100; E2 uses up to 1000
mapping(bytes32 => Device)       private _devices;
mapping(address => bytes32)      private _deviceOfAgent;   // agent addresses are never reused
mapping(bytes32 => Batch)        private _batches;
mapping(bytes32 => mapping(uint32 => bytes32[])) private _batchesOf; // deviceId => epoch => batchIds
mapping(bytes32 => Installation) private _installations;   // installationId => record
bytes32[]                        private _deviceIds;
```

### 7.2 Interface

```solidity
interface IAuditAnchor {
    event DeviceEnrolled  (bytes32 indexed deviceId, address indexed agent, uint32 epoch, address indexed actor);
    event DeviceUnenrolled(bytes32 indexed deviceId, address indexed agent, uint32 epoch, address indexed actor);
    event BatchAnchored(bytes32 indexed batchId, bytes32 indexed deviceId, uint32 epoch,
                        bytes32 merkleRoot, uint64 firstSeq, uint64 lastSeq, uint32 eventCount,
                        bytes32 lastChainHash, bytes32 previousBatchRoot);
    event InstallationRecorded(bytes32 indexed installationId, bytes32 indexed deviceId,
                               bytes32 indexed releaseKey, VerificationCode code,
                               bytes32 installNonce, uint32 epoch);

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

    // SECURITY_ADMIN_ROLE
    function enrollDevice(bytes32 deviceId, address agent) external;
    function unenrollDevice(bytes32 deviceId) external;

    // AGENT_ROLE and msg.sender == device.agent
    function anchorAuditBatch(bytes32 batchId, bytes32 deviceId, bytes32 merkleRoot, uint32 eventCount,
                              uint64 firstSeq, uint64 lastSeq, bytes32 lastChainHash,
                              bytes32 previousBatchRoot) external;
    function recordInstallation(bytes32 deviceId, bytes32 releaseKey, VerificationCode code,
                                bytes32 installNonce) external returns (bytes32 installationId);

    // views
    function getDevice(bytes32 deviceId) external view returns (Device memory);
    function deviceCount() external view returns (uint256);
    function deviceIdAt(uint256 index) external view returns (bytes32);
    function deviceOfAgent(address agent) external view returns (bytes32);
    function getBatch(bytes32 batchId) external view returns (Batch memory);
    function batchesOf(bytes32 deviceId, uint32 epoch) external view returns (bytes32[] memory);
    function computeBatchId(bytes32 deviceId, uint32 epoch, uint64 firstSeq) external pure returns (bytes32);
    function computeInstallationId(bytes32 deviceId, bytes32 releaseKey, bytes32 installNonce)
        external pure returns (bytes32);
    function getInstallation(bytes32 installationId) external view returns (Installation memory);
}
```

- `batchId = keccak256(abi.encode(deviceId, epoch, firstSeq))`
- `installationId = keccak256(abi.encode(deviceId, releaseKey, installNonce))`

### 7.3 Rules

| Function | Checks (in order) → error | Effects | Event |
|---|---|---|---|
| `enrollDevice(deviceId, agent)` | role; `deviceId==0` → `InvalidField`; `agent==0` → `ZeroAddress`; device ACTIVE → `DeviceAlreadyEnrolled`; `_deviceOfAgent[agent] != 0` → `AgentAddressInUse` | new device: `epoch=1`; existing UNENROLLED: `epoch += 1`, `lastRoot=0`, `lastSeq=0`, `batchCount=0`; `agent`, ACTIVE, `enrolledAt`; `_deviceOfAgent[agent]=deviceId`; grant `AGENT_ROLE` | `DeviceEnrolled` |
| `unenrollDevice(deviceId)` | role; missing → `DeviceNotFound`; not ACTIVE → `DeviceNotActive` | UNENROLLED, `unenrolledAt`; revoke `AGENT_ROLE` from agent | `DeviceUnenrolled` |
| `anchorAuditBatch(...)` | `AGENT_ROLE`; device missing → `DeviceNotFound`; not ACTIVE → `DeviceNotActive`; `msg.sender != agent` → `SenderNotDeviceAgent`; batch exists → `BatchExists`; `batchId != computeBatchId(deviceId, epoch, firstSeq)` → `InvalidBatchId`; `merkleRoot==0` or `lastChainHash==0` → `InvalidField`; `lastSeq < firstSeq` or `eventCount != lastSeq-firstSeq+1` or `eventCount > MAX_BATCH_EVENTS` → `InvalidBatchRange`; `firstSeq != lastSeq_dev + 1` → `SequenceDiscontinuity`; `previousBatchRoot != lastRoot_dev` → `PreviousRootMismatch` | store batch; `lastRoot=merkleRoot`; `lastSeq`; `batchCount++`; `_batchesOf` push | `BatchAnchored` |
| `recordInstallation(...)` | `AGENT_ROLE`; device missing/inactive; sender ≠ agent → `SenderNotDeviceAgent`; `releaseKey==0` → `InvalidField`; `installNonce==0` → `InvalidInstallNonce`; exists → `InstallationAlreadyRecorded` | store | `InstallationRecorded` |

The duplicate check (`BatchExists`) precedes continuity checks so that a replayed batch is reported as a duplicate rather than a discontinuity (idempotency, [24 §8](24-claude-execution-protocol.md)).

## 8. Error → BLK mapping (summary)

Full table in [25 §4](25-error-and-observability.md). Summary: `PublisherRegistry`/`SoftwareRegistry` errors → `BLK-CHAIN-1xx`; `AuditAnchor` errors → `BLK-ANCHOR-0xx`; `AccessControlUnauthorizedAccount` and `AccessControlBadConfirmation` (both inherited from OpenZeppelin) → `BLK-AUTH-006`; shared `InvalidField` → `BLK-CHAIN-110`, `ZeroAddress` → `BLK-CHAIN-109`.

## 9. Deployment

`contracts/scripts/deploy.ts` (Hardhat script, idempotent per fresh chain):

1. Deploy `PublisherRegistry(admin = #0, securityAdmin = relayer)`.
2. Deploy `SoftwareRegistry(admin, securityAdmin, publisherRegistry)`.
3. Deploy `AuditAnchor(admin, securityAdmin)`.
4. Write `deployments/localhost.json`; export ABIs to `packages/abi/`.

```json
{
  "chainId": 31337,
  "abiVersion": "1.0.0",
  "deployedAt": "2026-10-05T10:00:00.000000Z",
  "contracts": {
    "PublisherRegistry": { "address": "0x…", "deployBlock": 1 },
    "SoftwareRegistry":  { "address": "0x…", "deployBlock": 2 },
    "AuditAnchor":       { "address": "0x…", "deployBlock": 3 }
  },
  "roles": { "defaultAdmin": "0x…(#0)", "securityAdmin": "0x…(#1)" }
}
```

All components read `BLOCKOS_DEPLOYMENTS` (path to this file) and **must refuse to start** if the RPC `eth_chainId` differs from `chainId` (`BLK-CHAIN-003`) or if code is absent at an address (`BLK-CHAIN-004`).

### 9.1 Development accounts

| Account | Purpose | Source |
|---|---|---|
| Hardhat #0 | `DEFAULT_ADMIN_ROLE`, deployer, dev gas faucet | Hardhat default mnemonic (local only) |
| Hardhat #1 | Relayer (`SECURITY_ADMIN_ROLE`) | Hardhat default mnemonic (local only) |
| NovaSoft KEY-A, KEY-B | Demo publisher keys | `tests/fixtures/keys/` (LOCAL-TEST-ONLY keystores), funded by #0 in `seed_demo` |
| ShadowWare key | Attacker key (never registered) | `tests/fixtures/keys/` |
| LAB-PC-01, LAB-PC-02 agents | Demo device keys | `tests/fixtures/keys/`, funded on enrolment |
| CUSTODY-LOG | Custody chain device key | generated by `bootstrap_dev` into `C:\ProgramData\BlockOS\keys\backend\custody.json` |

## 10. Gas and size notes

- Strings (`name`, `version`) ≤ 64 bytes; signature stored as 65 bytes.
- `revokePublisher` loop ≤ 16 iterations.
- E2 measures gas per `anchorAuditBatch` at N = 1 (per-event) vs N = 10/100/1000 (constant-size calldata — the Merkle root is fixed-size, so gas is ~constant per batch).

## 11. Contract test obligations (summary)

Every function: happy path, each revert in the order table, event emission, role enforcement, and state after the call. Coverage ≥ 90 % lines/branches (NFR-010). The test IDs are the TEST-CONTRACT entries catalogued in [19 §3.1](19-test-strategy.md).
