# 05 — Verification Flows

This document specifies how BlockOS decides whether an artefact is trusted. It covers:
- the three trust dimensions;
- the deterministic check order;
- the master decision matrix (verdict → state → action → UI → alert);
- the sequence diagrams for publishing, approving, installing, updating and revoking.

The verdict logic has exactly **one implementation**: `blockos_core.verification.evaluate()`. The agent (gatekeeper and `blockos install`), the backend (`POST /api/v1/verify`, re-evaluation) and the evaluation harness all call it.

Related: [03 §6.6](03-smart-contracts.md) · [06](06-endpoint-agent.md) · [15 §6.5](15-product-requirements.md) · [16](16-event-and-alert-catalogue.md) · [25](25-error-and-observability.md)

---

## 1. Inputs

### 1.1 Observed State

```python
@dataclass(frozen=True)
class ObservedState:
    file_hash: bytes32  # SHA-256 of the artefact bytes, computed locally
    manifest: ReleaseManifest | None  # parsed sidecar, if present and well-formed
    installed_sequence: int  # installed releaseSequence of the same softwareId, 0 if none
    device_id: str | None  # context only
```

### 1.2 Release manifest (`<artefact>.blockos.json`)

The manifest is a **hint that is also signed**. The chain remains authoritative.

```json
{
  "schema": "blockos.manifest.v1",
  "publisherId": "PUB-001",
  "softwareId": "SW-001",
  "releaseSequence": 1,
  "version": "1.0.0",
  "fileName": "NovaEditor-1.0.0-setup.cmd",
  "fileHash": "0x…64 hex…",
  "previousReleaseKey": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "releaseKey": "0x…",
  "chainId": 31337,
  "softwareRegistry": "0x…",
  "signer": "0x…",
  "signature": "0x…130 hex…"
}
```

The JSON Schema is `packages/blockos_core/schemas/manifest.v1.json`. A missing, unreadable or schema-invalid manifest is treated as **absent**, and an INFO-level check entry `BLK-VERIFY-011` is recorded.

### 1.3 Chain snapshot

`ChainReader.snapshot(release_key)` reads the following at a **single pinned block number `B`** (`eth_blockNumber`, then every `eth_call` uses `block_identifier=B`):
- `getRelease`
- `getPublisher(release.publisherId)`
- `getKey(release.signer)`
- `signerHistory(releaseKey)`
- `releaseByFileHash(fileHash)`

Time limits:
- 3 s per call, 5 s in total.
- One retry after 250 ms.
- If either limit is exceeded, or the connection is refused, the snapshot is **unavailable** (§3, step 0).

## 2. Three trust dimensions

The three dimensions are **computed independently of the verdict and always reported with it**. They are never collapsed into a single boolean.

| Dimension | Question | Reported values | Computed from |
|---|---|---|---|
| **D1 Cryptographic authenticity** | Did the claimed key actually sign this release's metadata? | `VALID`, `INVALID`, `NOT_CHECKED` | §3 step 5a |
| **D2 Current trust** | Are the publisher and the signing key trusted *now*? | `publisherStatus` ∈ {ACTIVE, SUSPENDED, REVOKED}, `keyStatus` ∈ {ACTIVE, REVOKED} (or `null` when the release is unknown) | on-chain `getPublisher`, `getKey(signer)` |
| **D3 Release approval** | Has this specific release been approved, and is it still valid? | `releaseStatus` ∈ {PENDING, APPROVED, REVOKED} (or `null`) | on-chain `getRelease` |

The result also carries the **integrity** check (`MATCH`, `MISMATCH`, `NOT_CHECKED`), which compares the observed fileHash with the on-chain fileHash. It is displayed next to the dimensions.

Example from the specification: signature `VALID` + publisher `ACTIVE` + release `PENDING` → **`NOT_APPROVED`**.

## 3. Deterministic check order

The **verdict is the first failing step**. All steps whose inputs are available are still evaluated and recorded in `checks[]`, so the UI can show every dimension.

| Step | Name | Condition for failure | Verdict | BLK |
|---|---|---|---|---|
| 0 | Chain availability | snapshot unavailable | `VERIFICATION_UNAVAILABLE` (API/UI only) | BLK-CHAIN-001 / 002 |
| 0b | Release resolution | `releaseKey` = manifest `computeReleaseKey(softwareId, releaseSequence)` if a manifest is present, else `releaseByFileHash(fileHash)`; zero means unresolved | (continues to step 1) | — |
| 1 | Release exists | unresolved, or `!release.exists` | `UNKNOWN_RELEASE` | BLK-VERIFY-001 |
| 2 | Release status | `REVOKED` → `RELEASE_REVOKED`; `PENDING` → `NOT_APPROVED` | as stated | BLK-VERIFY-008 / 007 |
| 3 | Publisher status | `REVOKED` → `PUBLISHER_REVOKED`; `SUSPENDED` → `PUBLISHER_SUSPENDED` | as stated | BLK-VERIFY-006 / 005 |
| 4 | Signing-key status | `getKey(release.signer).status == REVOKED` | `KEY_REVOKED` | BLK-VERIFY-004 |
| 5a | Cryptographic authenticity | (i) the on-chain signature does not recover to `release.signer` over `releaseDigest(on-chain fields)`, **or** (ii) a manifest is present and its metadata (`softwareId`, `releaseSequence`, `version`, `fileHash`, `previousReleaseKey`, `chainId`, `softwareRegistry`) differs from the chain, or its signature does not recover to an address in `signerHistory(releaseKey)` | `BAD_SIGNATURE` | BLK-VERIFY-003 |
| 5b | File integrity | `observed.file_hash != release.fileHash` | `HASH_MISMATCH` | BLK-VERIFY-002 |
| 6 | Downgrade rule | `observed.installed_sequence > release.releaseSequence` | `DOWNGRADE` | BLK-VERIFY-009 |
| — | All passed | — | `TRUSTED` | BLK-VERIFY-000 (info) |

Notes:
1. Steps 1–4, 5b and 6 are **identical to on-chain `verifySoftware`** ([03 §6.6](03-smart-contracts.md)). Step 5a is off-chain only: the contract already guarantees (i) at registration and re-sign time, and (ii) involves the manifest, which only the endpoint has. The conformance test `TEST-INT-010` asserts `evaluate().verdict == verifySoftware(...)` for every fixture where step 5a passes.
2. **Manifest signatures from an earlier signer are acceptable** (5a-ii checks membership in `signerHistory`). After a re-sign, the artefact and its original manifest stay valid, and trust comes from the chain's *current* signer and status (steps 2–4).
3. **A consequence of the order.** A tampered file that claims a PENDING release is `NOT_APPROVED` (HELD), not `HASH_MISMATCH`. It can never be installed. `blockos install` requires TRUSTED, and re-verification after approval yields `HASH_MISMATCH` and quarantine. The UI still shows `integrity = MISMATCH` next to the HELD verdict.
4. **Update vs reinstall.** `installed_sequence` is the sequence of the currently installed release of the *same* `softwareId`, taken from the agent spool's `installed_releases`. `candidate > installed` is an **update**, `candidate == installed` is a **reinstall**, and `candidate < installed` is a **DOWNGRADE**. An update is allowed to skip versions. The UI shows the path of intermediate releases from `releasesOf` as information.
5. Any unexpected exception in `evaluate()` is a bug. It raises `BLK-VERIFY-012` and the result is treated as `VERIFICATION_UNAVAILABLE` (fail closed), never TRUSTED.

### 3.1 Result structure

```json
{
  "resultId": "7c0e…",               "correlationId": "…",
  "verdict": "KEY_REVOKED",          "blkCode": "BLK-VERIFY-004",
  "releaseKey": "0x…",               "softwareId": "SW-001", "releaseSequence": 2, "version": "1.1.0",
  "dimensions": {
    "authenticity": "VALID",
    "currentTrust": { "publisherStatus": "ACTIVE", "keyStatus": "REVOKED", "signer": "0x…" },
    "approval":     { "releaseStatus": "APPROVED" }
  },
  "integrity": "MATCH",
  "installedSequence": 1, "updateKind": "UPDATE",
  "chainBlockNumber": 57, "evaluatedAt": "2026-10-05T10:15:02.123456Z",
  "checks": [
    {"step":"1","name":"release_exists","result":"PASS"},
    {"step":"2","name":"release_status","result":"PASS","detail":"APPROVED"},
    {"step":"3","name":"publisher_status","result":"PASS","detail":"ACTIVE"},
    {"step":"4","name":"key_status","result":"FAIL","detail":"REVOKED (COMPROMISED) replaced by 0x…"},
    {"step":"5a","name":"authenticity","result":"PASS"},
    {"step":"5b","name":"integrity","result":"PASS"},
    {"step":"6","name":"downgrade","result":"PASS","detail":"UPDATE 1 → 2"}
  ],
  "userMessage": "The signature is mathematically valid, but the signing key was revoked (COMPROMISED). Installation blocked."
}
```

## 4. Master decision matrix

Legend for "recordInstallation": the agent calls `recordInstallation(deviceId, releaseKey, code, installNonce)` **only when a user runs `blockos install`** and a `releaseKey` is known (claimed or looked up). Staging-time verdicts are recorded in the audit chain as `VERIFICATION_RESULT` events, which are anchored in batches.

| Verdict | Typical trigger | Step | Installer state | Agent action | UI badge | Alert (rule / severity) | `blockos install` | recordInstallation | BLK | User message |
|---|---|---|---|---|---|---|---|---|---|---|
| `TRUSTED` | Registered, approved, active publisher and key, hash matches, not a downgrade | — | TRUSTED | Keep in staging; allow install | green ✓ TRUSTED | none | launches after re-verify | yes (code TRUSTED) | BLK-VERIFY-000 | "Verified against the BlockOS ledger. Run `blockos install` to install." |
| `UNKNOWN_RELEASE` | Unregistered release, fake update, unknown publisher | 1 | QUARANTINED | Move to quarantine | red ✕ UNKNOWN | ALR-03 HIGH | refused | yes, if a claimed key exists | BLK-VERIFY-001 | "This release does not exist in the trusted release registry. Installation blocked." |
| `RELEASE_REVOKED` | Release revoked (e.g. vulnerable) | 2 | QUARANTINED | quarantine | red ✕ REVOKED | ALR-06 HIGH | refused | yes | BLK-VERIFY-008 | "This release was revoked by the security administrator. Installation blocked." |
| `NOT_APPROVED` | Registered but PENDING (including after a re-sign) | 2 | HELD | Hold in staging; re-verify every 60 s | amber ⏸ PENDING APPROVAL | ALR-08 WARNING | refused | yes | BLK-VERIFY-007 | "Release is registered but not yet approved. Held until approval." |
| `PUBLISHER_REVOKED` | Publisher permanently revoked | 3 | QUARANTINED | quarantine | red ✕ PUBLISHER REVOKED | ALR-05 HIGH | refused | yes | BLK-VERIFY-006 | "The publisher's trust has been permanently revoked. Installation blocked." |
| `PUBLISHER_SUSPENDED` | Publisher temporarily suspended | 3 | HELD | hold; re-verify | amber ⏸ PUBLISHER SUSPENDED | ALR-08 WARNING | refused | yes | BLK-VERIFY-005 | "The publisher is suspended. Held until reinstated." |
| `KEY_REVOKED` | Signing key revoked (compromised, lost or rotated) and the release not yet re-signed | 4 | QUARANTINED | quarantine | red ✕ KEY REVOKED | ALR-04 HIGH | refused | yes | BLK-VERIFY-004 | "The signature is valid, but the signing key was revoked. Installation blocked." |
| `BAD_SIGNATURE` | Manifest metadata or signature forged or edited; on-chain signature inconsistent | 5a | QUARANTINED | quarantine | red ✕ BAD SIGNATURE | ALR-02 CRITICAL | refused | yes | BLK-VERIFY-003 | "The release signature does not match the trusted record. Installation blocked." |
| `HASH_MISMATCH` | Artefact bytes modified | 5b | QUARANTINED | quarantine | red ✕ TAMPERED | ALR-01 CRITICAL | refused | yes | BLK-VERIFY-002 | "File integrity check failed. Expected 0x…, got 0x…. Installation blocked." |
| `DOWNGRADE` | Candidate sequence lower than installed | 6 | QUARANTINED | quarantine | red ✕ DOWNGRADE | ALR-07 HIGH | refused | yes | BLK-VERIFY-009 | "This would downgrade NovaEditor from 1.1.0 to 1.0.0. Installation blocked." |
| `VERIFICATION_UNAVAILABLE` *(API/UI only)* | RPC unreachable or timed out | 0 | PENDING_CHAIN | Keep in staging; retry every 30 s; fail closed | grey ⧗ UNAVAILABLE | ALR-09 WARNING | refused | no (the chain is unreachable) | BLK-CHAIN-001 | "The trust ledger is unreachable. The file is held until verification is possible." |

**Hard failures** (quarantine): UNKNOWN_RELEASE, RELEASE_REVOKED, PUBLISHER_REVOKED, KEY_REVOKED, BAD_SIGNATURE, HASH_MISMATCH, DOWNGRADE.
**Holds**: NOT_APPROVED, PUBLISHER_SUSPENDED.
**Fail closed**: VERIFICATION_UNAVAILABLE.

A quarantined file is never re-verified automatically, because quarantine is final. An operator can explicitly re-stage it with `blockos-agent status --restage <stagingId>`, which is recorded as an audit event.

## 5. Sequence diagrams

### 5.1 Publisher registration (WF-01, DEMO-1)

```mermaid
sequenceDiagram
    autonumber
    actor Pub as Publisher
    actor SA as Security Administrator
    participant CLI as blockos-publish
    participant UI as Dashboard
    participant API as Backend API
    participant REL as Relayer
    participant PR as PublisherRegistry
    participant IDX as Indexer
    Pub->>CLI: keygen --out keyA.json
    CLI-->>Pub: address 0xA…, fingerprint
    Pub-->>SA: address + certificate fingerprint (out of band)
    SA->>UI: Register publisher (PUB-001, NovaSoft Demo Ltd, fp, 0xA…)
    UI->>API: POST /api/v1/publishers (Idempotency-Key)
    API->>API: RBAC SECURITY_ADMINISTRATOR, validate
    API->>REL: chain_action registerPublisher (QUEUED)
    REL->>PR: registerPublisher(PUB-001, name, fp, 0xA…)
    PR-->>REL: receipt status=1, PublisherRegistered, KeyAdded
    REL->>API: chain_action CONFIRMED (tx, block)
    API-->>UI: 202 → action CONFIRMED (poll/WS)
    IDX->>PR: eth_getLogs
    IDX->>IDX: upsert publishers, publisher_keys, chain_events
    UI->>API: GET /api/v1/publishers/PUB-001
    API-->>UI: status ACTIVE + tx + block
```

### 5.2 Software and release registration (WF-02, DEMO-2 and DEMO-5)

```mermaid
sequenceDiagram
    autonumber
    actor Pub as Publisher
    participant CLI as blockos-publish
    participant CORE as blockos_core
    participant SR as SoftwareRegistry
    participant PR as PublisherRegistry
    Pub->>CLI: register --software SW-001 --name NovaEditor --publisher PUB-001
    CLI->>SR: registerSoftware(SW-001, PUB-001, "NovaEditor") [tx signed by KEY-A]
    SR->>PR: isActiveKeyOf(msg.sender, PUB-001)
    SR-->>CLI: SoftwareRegistered
    Pub->>CLI: hash NovaEditor-1.0.0-setup.cmd
    CLI->>CORE: sha256(file)
    Pub->>CLI: sign --software SW-001 --seq 1 --version 1.0.0 --file … --key keyA.json
    CLI->>SR: getSoftware(SW-001) → lastReleaseKey (previousReleaseKey)
    CLI->>CORE: release_digest(...) and sign (EIP-191)
    CLI-->>Pub: NovaEditor-1.0.0-setup.cmd.blockos.json (manifest)
    Pub->>CLI: release --manifest …blockos.json --key keyA.json
    CLI->>SR: registerRelease(SW-001, 1, "1.0.0", fileHash, prevKey, sig)
    SR->>SR: checks 1–6 (sequence, linkage, fileHash unique)
    SR->>SR: ecrecover(toEthSignedMessageHash(digest), sig) → signer
    SR->>PR: isActiveKeyOf(signer, PUB-001)
    alt signer authorised
        SR-->>CLI: ReleaseRegistered (status PENDING), releaseKey
    else not authorised / bad signature
        SR-->>CLI: revert SignerNotAuthorized / InvalidSignature → BLK-CHAIN-128 / 127
    end
```

### 5.3 Release approval (WF-03)

```mermaid
sequenceDiagram
    autonumber
    actor SA as Security Administrator
    participant UI as Dashboard (SCR-05)
    participant API as Backend
    participant CORE as blockos_core
    participant REL as Relayer
    participant SR as SoftwareRegistry
    SA->>UI: open approval queue
    UI->>API: GET /api/v1/releases?status=PENDING
    API->>CORE: evaluate(trust-only) per release (fresh chain read)
    API-->>UI: releases + dimensions (authenticity VALID, publisher ACTIVE, key ACTIVE, PENDING)
    SA->>UI: Approve SW-001 #1
    UI->>API: POST /api/v1/releases/{releaseKey}/approve
    API->>REL: approveRelease(releaseKey)
    REL->>SR: approveRelease → checks PENDING, publisher ACTIVE, signer ACTIVE
    SR-->>REL: ReleaseApproved
    REL-->>API: CONFIRMED
    API-->>UI: APPROVED (after indexer catch-up, see 24 §6)
```

### 5.4 Install verification (WF-04, DEMO-2, 3 and 4)

```mermaid
sequenceDiagram
    autonumber
    actor U as Endpoint user
    participant FS as Downloads folder
    participant AG as blockos-agent (Gatekeeper)
    participant CORE as blockos_core
    participant CH as Chain (RPC)
    participant AA as AuditAnchor
    participant API as Backend
    U->>FS: download NovaEditor-1.0.0-setup.cmd (+ manifest)
    AG->>FS: detect, wait until stable (2 s)
    AG->>AG: move to staging\<id>\ (DETECTED→STAGING), placeholder note
    AG->>CORE: sha256(file)
    AG->>CORE: evaluate(observed, ChainReader)
    CORE->>CH: eth_blockNumber, eth_call × n @B
    alt RPC unreachable
        CORE-->>AG: VERIFICATION_UNAVAILABLE → PENDING_CHAIN
    else snapshot OK
        CORE-->>AG: VerificationResult
    end
    AG->>AG: apply decision matrix (§4) → TRUSTED / HELD / QUARANTINED
    AG->>AG: append VERIFICATION_RESULT event (hash chain)
    AG->>API: outbox → POST /api/v1/ingest/verification-results
    API->>API: store + alert rules (ALR-01…09)
    U->>AG: blockos install <stagingId>
    AG->>CORE: evaluate() again (fresh block)
    alt TRUSTED
        AG->>AG: launch installer (INSTALLING)
        AG->>AA: recordInstallation(deviceId, releaseKey, TRUSTED, nonce) [device key]
        AG->>AG: INSTALLED, INSTALL_EXECUTED event, installed_releases updated
    else not TRUSTED
        AG->>AA: recordInstallation(deviceId, releaseKey, code, nonce) (if releaseKey known)
        AG-->>U: refused + user message
    end
```

### 5.5 Update (WF-05, DEMO-5)

```mermaid
sequenceDiagram
    autonumber
    participant AG as Gatekeeper
    participant SP as Spool (installed_releases)
    participant CORE as blockos_core
    participant SR as SoftwareRegistry
    AG->>SP: installed_sequence(SW-001) = 1
    AG->>CORE: evaluate(observed{fileHash, manifest seq 2}, installed=1)
    CORE->>SR: getRelease(key(SW-001,2)), releasesOf(SW-001)
    CORE-->>AG: TRUSTED, updateKind=UPDATE (1 → 2), path [1.0.0 → 1.1.0]
    Note over AG: user later retries 1.0.0 installer
    AG->>CORE: evaluate(observed{seq 1}, installed=2)
    CORE-->>AG: DOWNGRADE (step 6) → QUARANTINED
```

### 5.6 Key compromise, revocation and re-sign (WF-06, DEMO-6)

```mermaid
sequenceDiagram
    autonumber
    actor SA as Security Administrator
    actor Pub as Publisher
    participant REL as Relayer
    participant PR as PublisherRegistry
    participant SR as SoftwareRegistry
    participant BE as Backend re-evaluation job
    participant AG as Gatekeeper
    SA->>REL: addKey(PUB-001, KEY-B)
    REL->>PR: addKey → KeyAdded
    SA->>REL: revokeKey(KEY-A, COMPROMISED, KEY-B)
    REL->>PR: revokeKey → KeyRevoked
    PR-->>BE: (indexer) KeyRevoked
    BE->>BE: re-evaluate installed releases signed by KEY-A → KEY_REVOKED → ALR-10 HIGH
    AG->>AG: verify NovaEditor 1.1.0 → authenticity VALID, key REVOKED → KEY_REVOKED
    Pub->>SR: reSignRelease(key(SW-001,2), sigByKeyB) [tx by KEY-B]
    SR-->>Pub: ReleaseReSigned (status → PENDING)
    AG->>AG: verify → NOT_APPROVED (HELD)
    SA->>REL: approveRelease(key(SW-001,2))
    AG->>AG: re-verify → TRUSTED
```

### 5.7 Release revocation and publisher suspension (WF-07, WF-12)

```mermaid
sequenceDiagram
    autonumber
    actor SA as Security Administrator
    participant REL as Relayer
    participant SR as SoftwareRegistry
    participant PR as PublisherRegistry
    participant AG as Gatekeeper
    SA->>REL: revokeRelease(key(SW-001,3), VULNERABLE)
    REL->>SR: ReleaseRevoked
    AG->>AG: verify 1.2.0 → RELEASE_REVOKED → QUARANTINED
    SA->>REL: suspendPublisher(PUB-001)
    REL->>PR: PublisherSuspended
    AG->>AG: verify 1.1.0 → PUBLISHER_SUSPENDED → HELD
    SA->>REL: reinstatePublisher(PUB-001)
    AG->>AG: re-verify (60 s) → TRUSTED
```

The forensic verification sequence is in [07 §6](07-audit-forensics.md), and device enrolment is in [06 §8](06-endpoint-agent.md).

## 6. Backend re-evaluation of installed releases (FR-044)

- **Triggers:** the indexer sees any of `KeyRevoked`, `PublisherSuspended`, `PublisherReinstated`, `PublisherRevoked`, `ReleaseRevoked`, `ReleaseReSigned` or `ReleaseApproved`, or the 60 s timer fires.
- **Scope:** every `device_software` row with a `managed_release_key`.
- **Method:** `evaluate()` in **trust-only mode**. The observed file hash is set to the on-chain fileHash, `integrity = NOT_CHECKED`, and `installed_sequence = 0`. Files already on disk are not re-hashed; this is a documented limitation.
- **Outcome:**
  - Update `trust_category` and `current_verdict`.
  - When a release moves from TRUSTED to anything else, raise ALR-10 `INSTALLED_RELEASE_TRUST_LOST` (HIGH).
  - When it moves back to TRUSTED, auto-resolve that ALR-10 with the resolution "trust restored at block N".
- A `verification_results` row with `source = REEVALUATION` is written for each **change**, not for each run.

## 7. `POST /api/v1/verify` (ad-hoc verification)

- **Input:** `fileHash` (required), optional `manifest` object, optional `installedSequence`, optional `deviceId`.
- **Behaviour:** the same `evaluate()`. The request is never answered from the cache (NFR-011).
- **Responses:**
  - 200 with the result (§3.1);
  - 503 with `{code: BLK-CHAIN-001, verdict: VERIFICATION_UNAVAILABLE}` when the chain is unreachable.

Details are in [08](08-backend-api.md).

## 8. Worked examples (Demo Master Dataset)

| # | Scenario | Authenticity | Publisher / Key | Release | Integrity | Verdict |
|---|---|---|---|---|---|---|
| 1 | 1.0.0 before approval | VALID | ACTIVE / ACTIVE | PENDING | MATCH | NOT_APPROVED |
| 2 | 1.0.0 after approval | VALID | ACTIVE / ACTIVE | APPROVED | MATCH | TRUSTED |
| 3 | 1.0.0 file with one byte appended, original manifest | VALID | ACTIVE / ACTIVE | APPROVED | MISMATCH | HASH_MISMATCH |
| 3b | tampered file, manifest `fileHash` edited to match | INVALID | ACTIVE / ACTIVE | APPROVED | MISMATCH | BAD_SIGNATURE |
| 4 | ShadowWare "1.2.0" claims SW-001 #3 before #3 exists | INVALID (signer not in history) | null | null | NOT_CHECKED | UNKNOWN_RELEASE |
| 5 | 1.1.0 over installed 1.0.0 | VALID | ACTIVE / ACTIVE | APPROVED | MATCH | TRUSTED (UPDATE) |
| 5b | 1.0.0 over installed 1.1.0 | VALID | ACTIVE / ACTIVE | APPROVED | MATCH | DOWNGRADE |
| 6 | 1.1.0 after KEY-A revoked | VALID | ACTIVE / REVOKED | APPROVED | MATCH | KEY_REVOKED |
| 6b | 1.1.0 after re-sign with KEY-B | VALID | ACTIVE / ACTIVE | PENDING | MATCH | NOT_APPROVED |
| 6c | 1.1.0 after re-approval | VALID | ACTIVE / ACTIVE | APPROVED | MATCH | TRUSTED |
| 6d | 1.2.0 (#3) after revokeRelease | VALID | ACTIVE / REVOKED | REVOKED | MATCH | RELEASE_REVOKED |
| 6e | 1.1.0 while NovaSoft suspended | VALID | SUSPENDED / ACTIVE | APPROVED | MATCH | PUBLISHER_SUSPENDED |
| T1 | a release of a revoked publisher (test only) | VALID | REVOKED / REVOKED | APPROVED | MATCH | PUBLISHER_REVOKED |
| T2 | Hardhat node stopped | NOT_CHECKED | null | null | NOT_CHECKED | VERIFICATION_UNAVAILABLE |

Every row is a known-answer fixture in `TEST-CORE-020 … TEST-CORE-030` and `TEST-DEMO-*`.
