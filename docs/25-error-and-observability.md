# 25 — Error Catalogue and Observability

Every component — logs, alerts, API responses, the CLI, the dashboard and demos — uses the same error language: `BLK-<AREA>-NNN`.

- **Areas:** `CHAIN`, `VERIFY`, `AGENT`, `ANCHOR`, `INGEST`, `AUTH`, `DB`, `CLI`, `FORENSIC`. No other area may be used.
- **Adding a code:** append the next free number to this document and record it in the dev log.
- **Changing a code:** a code's meaning is never changed after it is introduced.

---

## 1. API error response

```json
{
  "code": "BLK-CHAIN-130",
  "message": "Release is not in a state that allows this action.",
  "correlationId": "5b0d1c9e-6d0f-4a8a-9d55-0f7f3f0e2a11",
  "details": { "error": "InvalidReleaseStatus", "args": { "releaseKey": "0x…", "current": "APPROVED" } }
}
```

- `message` is safe to show to users. It never contains secrets, stack traces or SQL.
- `details` is structured, machine-readable data.

## 2. Catalogue

"HTTP" is the status used when the error surfaces through the API. "Alert" names the rule that it triggers, if any.

### 2.1 CHAIN — infrastructure (0xx)

| Code | Meaning | Raised where | HTTP | Alert |
|---|---|---|---|---|
| BLK-CHAIN-001 | RPC unavailable (connection refused or unreachable) | ChainReader, relayer, indexer, agent | 503 | ALR-09 (agent), ALR-23 (backend) |
| BLK-CHAIN-002 | RPC timeout (> 3 s per call or > 5 s per snapshot) | ChainReader | 503 | as 001 |
| BLK-CHAIN-003 | Chain ID mismatch with the deployments file | startup, all components | 500 (refuse to start) | — |
| BLK-CHAIN-004 | No contract code at a deployment address / invalid deployments file | startup | 500 | — |
| BLK-CHAIN-005 | Transaction reverted (generic; `details` carries the decoded custom error and its specific BLK code) | relayer, agent, CLI | 409 | — |
| BLK-CHAIN-006 | Receipt not received within 60 s | relayer, agent | 504 | — |
| BLK-CHAIN-007 | Insufficient funds for gas | relayer, agent, CLI | 503 | ALR-23 (HIGH) |
| BLK-CHAIN-008 | Indexer parent-hash mismatch (chain restarted or reorganised) | indexer | — | ALR-23 (HIGH) |
| BLK-CHAIN-009 | Deployments changed (new trust root); indexer refuses to run | indexer | — | ALR-23 (HIGH) |
| BLK-CHAIN-010 | Nonce conflict / replacement transaction underpriced (the relayer re-syncs the nonce and retries once) | relayer, agent | 409 | — |
| BLK-CHAIN-011 | Backend chain worker (indexer, chain monitor, re-evaluation) failed unexpectedly; logged with the exception and retried (added in M7, T-M7-02) | indexer, monitor, re-evaluation | — | — |

### 2.2 CHAIN — registry contract errors (1xx)

| Code | Solidity error | Contract | HTTP |
|---|---|---|---|
| BLK-CHAIN-101 | `PublisherExists` | PublisherRegistry | 409 |
| BLK-CHAIN-102 | `PublisherNotFound` | PublisherRegistry | 404 |
| BLK-CHAIN-103 | `InvalidPublisherStatus` | PublisherRegistry | 409 |
| BLK-CHAIN-104 | `KeyAlreadyRegistered` | PublisherRegistry | 409 |
| BLK-CHAIN-105 | `KeyNotFound` | PublisherRegistry | 404 |
| BLK-CHAIN-106 | `KeyNotActive` | PublisherRegistry | 409 |
| BLK-CHAIN-107 | `InvalidRevocationReason` | PublisherRegistry, SoftwareRegistry | 422 |
| BLK-CHAIN-108 | `InvalidReplacementKey` | PublisherRegistry | 422 |
| BLK-CHAIN-109 | `ZeroAddress` | all (shared) | 422 |
| BLK-CHAIN-110 | `InvalidField` | all (shared) | 422 |
| BLK-CHAIN-111 | `TooManyKeys` | PublisherRegistry | 409 |
| BLK-CHAIN-120 | `SoftwareExists` | SoftwareRegistry | 409 |
| BLK-CHAIN-121 | `SoftwareNotFound` | SoftwareRegistry | 404 |
| BLK-CHAIN-122 | `NotActivePublisherKey` | SoftwareRegistry | 403 |
| BLK-CHAIN-123 | `PublisherNotActive` | SoftwareRegistry | 409 |
| BLK-CHAIN-124 | `SequenceNotIncreasing` | SoftwareRegistry | 409 |
| BLK-CHAIN-125 | `PreviousReleaseMismatch` | SoftwareRegistry | 409 |
| BLK-CHAIN-126 | `FileHashAlreadyRegistered` | SoftwareRegistry | 409 |
| BLK-CHAIN-127 | `InvalidSignature` | SoftwareRegistry | 422 |
| BLK-CHAIN-128 | `SignerNotAuthorized` | SoftwareRegistry | 403 |
| BLK-CHAIN-129 | `ReleaseNotFound` | SoftwareRegistry | 404 |
| BLK-CHAIN-130 | `InvalidReleaseStatus` | SoftwareRegistry | 409 |
| BLK-CHAIN-131 | `SameSigner` | SoftwareRegistry | 409 |
| BLK-CHAIN-132 | `SignerNotActive` | SoftwareRegistry | 409 |

### 2.3 VERIFY
Verdict codes are **results, not failures of the API**. `POST /verify` returns them with HTTP 200, apart from 010.

| Code | Meaning | VerificationCode | HTTP | Alert |
|---|---|---|---|---|
| BLK-VERIFY-000 | Trusted (informational) | TRUSTED | 200 | — |
| BLK-VERIFY-001 | Release not found in the registry | UNKNOWN_RELEASE | 200 | ALR-03 |
| BLK-VERIFY-002 | File hash differs from the on-chain fileHash | HASH_MISMATCH | 200 | ALR-01 |
| BLK-VERIFY-003 | Signature or signed metadata inconsistent with the chain | BAD_SIGNATURE | 200 | ALR-02 |
| BLK-VERIFY-004 | Signing key revoked | KEY_REVOKED | 200 | ALR-04 |
| BLK-VERIFY-005 | Publisher suspended | PUBLISHER_SUSPENDED | 200 | ALR-08 |
| BLK-VERIFY-006 | Publisher revoked | PUBLISHER_REVOKED | 200 | ALR-05 |
| BLK-VERIFY-007 | Release not approved | NOT_APPROVED | 200 | ALR-08 |
| BLK-VERIFY-008 | Release revoked | RELEASE_REVOKED | 200 | ALR-06 |
| BLK-VERIFY-009 | Downgrade | DOWNGRADE | 200 | ALR-07 |
| BLK-VERIFY-010 | Verification unavailable: chain unreachable (`details.cause` = BLK-CHAIN-001/002) | *(API/UI status `VERIFICATION_UNAVAILABLE`)* | 503 | ALR-09 |
| BLK-VERIFY-011 | Manifest absent or invalid, so resolved by file hash (informational check entry) | — | — | — |
| BLK-VERIFY-012 | Internal verification error, treated as unavailable (fail closed) | *(VERIFICATION_UNAVAILABLE)* | 500 | ALR-09 |
| BLK-VERIFY-013 | Artefact unreadable or unstable (gatekeeper) | — | — | — |

### 2.4 AGENT

| Code | Meaning | Alert |
|---|---|---|
| BLK-AGENT-001 | Sequence gap: heartbeat `lastSeq` exceeds ingested seq beyond the threshold | ALR-22 |
| BLK-AGENT-002 | Local state missing or inconsistent with the key or chain; re-enrolment required (refuses to run) | ALR-15 when re-enrolled |
| BLK-AGENT-003 | Agent offline (no heartbeat past the threshold) | ALR-14 |
| BLK-AGENT-004 | Collector disabled: missing privilege | ALR-24 |
| BLK-AGENT-005 | Collector runtime failure | ALR-24 |
| BLK-AGENT-006 | Spool write or seal transaction failure | ALR-24 (if repeated) |
| BLK-AGENT-007 | Staging move failed (file locked) | — |
| BLK-AGENT-008 | Device not enrolled | — |
| BLK-AGENT-009 | Keystore unlock failed | — |
| BLK-AGENT-010 | Event queue overflow (file events dropped and counted) | ALR-24 |
| BLK-AGENT-011 | Enrolment request rejected or expired | — |
| BLK-AGENT-012 | Gatekeeper or installer processing failure (unexpected; the file stays staged and is retried) (added in M7, T-M7-02) | — |
| BLK-AGENT-013 | Backend unreachable: heartbeat or upload deferred to the outbox (added in M7, T-M7-02) | — |

### 2.5 ANCHOR

| Code | Meaning / Solidity error | HTTP | Alert |
|---|---|---|---|
| BLK-ANCHOR-001 | Anchor rejected (generic; specific code in `details`) | 409 | ALR-16 |
| BLK-ANCHOR-002 | `BatchExists` (same root → treated as success; different root → CRITICAL) | 409 | ALR-16 (CRITICAL if the roots differ) |
| BLK-ANCHOR-003 | `PreviousRootMismatch` | 409 | ALR-16 |
| BLK-ANCHOR-004 | `SequenceDiscontinuity` | 409 | ALR-16 |
| BLK-ANCHOR-005 | `InvalidBatchRange` | 422 | ALR-16 |
| BLK-ANCHOR-006 | Anchor pending: chain unreachable (informational) | — | — |
| BLK-ANCHOR-007 | Retries exhausted, so the batch is FAILED_ANCHOR | — | ALR-16 |
| BLK-ANCHOR-008 | `InstallationAlreadyRecorded` | 409 | — |
| BLK-ANCHOR-009 | Custody (CUSTODY-LOG) anchor failure | — | ALR-16 |
| BLK-ANCHOR-010 | `DeviceAlreadyEnrolled` | 409 | — |
| BLK-ANCHOR-011 | `DeviceNotFound` | 404 | — |
| BLK-ANCHOR-012 | `DeviceNotActive` | 409 | — |
| BLK-ANCHOR-013 | `AgentAddressInUse` | 409 | — |
| BLK-ANCHOR-014 | `SenderNotDeviceAgent` | 403 | ALR-16 |
| BLK-ANCHOR-015 | `InvalidBatchId` | 422 | ALR-16 |
| BLK-ANCHOR-016 | `InvalidInstallNonce` | 422 | — |

### 2.6 INGEST

| Code | Meaning | HTTP | Alert |
|---|---|---|---|
| BLK-INGEST-001 | Duplicate event accepted idempotently (informational) | 200 | — |
| BLK-INGEST-002 | Chain continuity violation or out-of-order upload (`details.lastIngestedSeq`) | 409 | ALR-22 after ×3 |
| BLK-INGEST-003 | Schema, canonicalisation or float validation failed | 422 | — |
| BLK-INGEST-004 | Unknown or inactive device | 403 | — |
| BLK-INGEST-005 | Device signature invalid | 401 | — |
| BLK-INGEST-006 | Timestamp skew > 120 s, or replayed signature | 401 | — |
| BLK-INGEST-007 | Batch metadata mismatch (recomputed Merkle root or count) | 409 | ALR-16 |
| BLK-INGEST-008 | Conflicting duplicate: a different content for an existing seq | 409 | ALR-22 (CRITICAL) |
| BLK-INGEST-009 | Batch references events not yet ingested (retry later) | 409 | — |
| BLK-INGEST-010 | Payload too large (> 200 events or > 5 MB) | 413 | — |

### 2.7 AUTH

| Code | Meaning | HTTP |
|---|---|---|
| BLK-AUTH-001 | Missing or malformed token | 401 |
| BLK-AUTH-002 | Forbidden for this role | 403 |
| BLK-AUTH-003 | Invalid credentials | 401 |
| BLK-AUTH-004 | Token expired or revoked | 401 |
| BLK-AUTH-005 | Account disabled | 403 |
| BLK-AUTH-006 | On-chain role missing (`AccessControlUnauthorizedAccount`) | 403 |
| BLK-AUTH-007 | Rate limited | 429 |
| BLK-AUTH-008 | Operation not allowed on own account (self-disable) | 409 |

### 2.8 DB

| Code | Meaning | HTTP |
|---|---|---|
| BLK-DB-001 | Database unavailable | 503 |
| BLK-DB-002 | Unique or constraint violation | 409 |
| BLK-DB-003 | Migration version mismatch (refuse to start) | 500 |
| BLK-DB-004 | Resource not found (also returned for out-of-scope PUBLISHER access) | 404 |
| BLK-DB-005 | Immutable record modification blocked by trigger (indicates a bug) | 500 |
| BLK-DB-006 | Invalid application state transition | 409 |
| BLK-DB-007 | Request validation failed | 422 |
| BLK-DB-008 | Backend worker failed unexpectedly (health monitor); logged with the exception and retried (added in M7, T-M7-02) | — |

### 2.9 CLI (`blockos-publish`)

Exit codes: 0 success · 1 usage error · 2 local error (codes 001–004, 006, 007) · 3 chain revert (005) · 4 chain unavailable (008).

| Code | Meaning |
|---|---|
| BLK-CLI-001 | Keystore file not found |
| BLK-CLI-002 | Wrong keystore passphrase |
| BLK-CLI-003 | Artefact file not found or unreadable |
| BLK-CLI-004 | Signing failed |
| BLK-CLI-005 | Transaction reverted (prints the decoded contract error and its `BLK-CHAIN-1xx` code) |
| BLK-CLI-006 | Manifest write failed |
| BLK-CLI-007 | Manifest invalid (schema) |
| BLK-CLI-008 | Chain unreachable |

`blockos install` exit codes: 0 installed · 2 refused (verdict not TRUSTED; prints the BLK-VERIFY code) · 4 chain unavailable · 5 installer exited non-zero.

### 2.10 FORENSIC

| Code | Meaning | Status produced | HTTP | Alert |
|---|---|---|---|---|
| BLK-FORENSIC-001 | Batch Merkle root differs from the on-chain anchor | batch TAMPERED | — | ALR-17 |
| BLK-FORENSIC-002 | Event hash, column copy or spool copy mismatch | event TAMPERED | — | ALR-17 |
| BLK-FORENSIC-003 | Hash-chain break | event CHAIN_INVALID | — | ALR-17 |
| BLK-FORENSIC-004 | Missing event in an anchored range | event MISSING | — | ALR-17 |
| BLK-FORENSIC-005 | Batch linkage broken (`previousBatchRoot` / `lastChainHash` boundary) | batch TAMPERED | — | ALR-17 |
| BLK-FORENSIC-006 | Batch not anchored | batch NOT_ANCHORED | — | — |
| BLK-FORENSIC-007 | Invalid investigation state transition | — | 409 | — |
| BLK-FORENSIC-008 | Report generation failed | — | 500 | — |
| BLK-FORENSIC-009 | Evidence source unavailable (chain unreachable) | run UNAVAILABLE | 503 | — |
| BLK-FORENSIC-010 | Batch-level tamper; event-level localisation needs a second evidence copy | events CHAIN_INVALID | — | ALR-17 |
| BLK-FORENSIC-011 | Stored report file hash mismatch (the file is not served) | — | 500 | ALR-17 |
| BLK-FORENSIC-012 | Spool export does not cover the requested range | — | 409 | — |

## 3. VerificationCode → BLK mapping (complete)

| VerificationCode | BLK |
|---|---|
| TRUSTED | BLK-VERIFY-000 |
| UNKNOWN_RELEASE | BLK-VERIFY-001 |
| HASH_MISMATCH | BLK-VERIFY-002 |
| BAD_SIGNATURE | BLK-VERIFY-003 |
| KEY_REVOKED | BLK-VERIFY-004 |
| PUBLISHER_SUSPENDED | BLK-VERIFY-005 |
| PUBLISHER_REVOKED | BLK-VERIFY-006 |
| NOT_APPROVED | BLK-VERIFY-007 |
| RELEASE_REVOKED | BLK-VERIFY-008 |
| DOWNGRADE | BLK-VERIFY-009 |
| *(API/UI)* VERIFICATION_UNAVAILABLE | BLK-VERIFY-010 (cause BLK-CHAIN-001/002) |

## 4. Solidity custom error mapping (complete)

| Contract | Error | BLK |
|---|---|---|
| shared | `InvalidField` | BLK-CHAIN-110 |
| shared | `ZeroAddress` | BLK-CHAIN-109 |
| OpenZeppelin | `AccessControlUnauthorizedAccount` | BLK-AUTH-006 |
| OpenZeppelin (`renounceRole` for another account) | `AccessControlBadConfirmation` | BLK-AUTH-006 |
| PublisherRegistry | `PublisherExists` | BLK-CHAIN-101 |
| PublisherRegistry | `PublisherNotFound` | BLK-CHAIN-102 |
| PublisherRegistry | `InvalidPublisherStatus` | BLK-CHAIN-103 |
| PublisherRegistry | `KeyAlreadyRegistered` | BLK-CHAIN-104 |
| PublisherRegistry | `KeyNotFound` | BLK-CHAIN-105 |
| PublisherRegistry | `KeyNotActive` | BLK-CHAIN-106 |
| PublisherRegistry / SoftwareRegistry | `InvalidRevocationReason` | BLK-CHAIN-107 |
| PublisherRegistry | `InvalidReplacementKey` | BLK-CHAIN-108 |
| PublisherRegistry | `TooManyKeys` | BLK-CHAIN-111 |
| SoftwareRegistry | `SoftwareExists` | BLK-CHAIN-120 |
| SoftwareRegistry | `SoftwareNotFound` | BLK-CHAIN-121 |
| SoftwareRegistry | `NotActivePublisherKey` | BLK-CHAIN-122 |
| SoftwareRegistry | `PublisherNotActive` | BLK-CHAIN-123 |
| SoftwareRegistry | `SequenceNotIncreasing` | BLK-CHAIN-124 |
| SoftwareRegistry | `PreviousReleaseMismatch` | BLK-CHAIN-125 |
| SoftwareRegistry | `FileHashAlreadyRegistered` | BLK-CHAIN-126 |
| SoftwareRegistry | `InvalidSignature` | BLK-CHAIN-127 |
| SoftwareRegistry | `SignerNotAuthorized` | BLK-CHAIN-128 |
| SoftwareRegistry | `ReleaseNotFound` | BLK-CHAIN-129 |
| SoftwareRegistry | `InvalidReleaseStatus` | BLK-CHAIN-130 |
| SoftwareRegistry | `SameSigner` | BLK-CHAIN-131 |
| SoftwareRegistry | `SignerNotActive` | BLK-CHAIN-132 |
| AuditAnchor | `DeviceAlreadyEnrolled` | BLK-ANCHOR-010 |
| AuditAnchor | `DeviceNotFound` | BLK-ANCHOR-011 |
| AuditAnchor | `DeviceNotActive` | BLK-ANCHOR-012 |
| AuditAnchor | `AgentAddressInUse` | BLK-ANCHOR-013 |
| AuditAnchor | `SenderNotDeviceAgent` | BLK-ANCHOR-014 |
| AuditAnchor | `BatchExists` | BLK-ANCHOR-002 |
| AuditAnchor | `InvalidBatchId` | BLK-ANCHOR-015 |
| AuditAnchor | `InvalidBatchRange` | BLK-ANCHOR-005 |
| AuditAnchor | `SequenceDiscontinuity` | BLK-ANCHOR-004 |
| AuditAnchor | `PreviousRootMismatch` | BLK-ANCHOR-003 |
| AuditAnchor | `InstallationAlreadyRecorded` | BLK-ANCHOR-008 |
| AuditAnchor | `InvalidInstallNonce` | BLK-ANCHOR-016 |

The mapping is implemented once in `blockos_core/errors.py` as `SOLIDITY_ERROR_TO_BLK`, keyed by the 4-byte selector computed from each ABI. `scripts/check_interfaces` fails if an ABI error has no mapping, or a mapping has no ABI error.

## 5. Observability

### 5.1 Structured logs (all services)
Every service writes **JSON lines**, one object per line, UTF-8, to `logs/<service>.jsonl`. Files rotate at 10 MB, and 5 files are kept. The log directory is `<BLOCKOS_DATA_DIR>\logs\` for the agent and backend, and `./logs/` for CLI runs.

| Field | Type | Required | Notes |
|---|---|---|---|
| `timestamp` | string | always | canonical RFC 3339 UTC with microseconds and `Z` |
| `service` | string | always | `agent`, `install`, `backend`, `indexer`, `relayer`, `custody`, `publisher-cli`, `scripts` |
| `level` | string | always | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |
| `code` | string | on warnings and errors | `BLK-*` |
| `message` | string | always | human-readable; no secrets |
| `correlationId` | UUID | when inside a correlated flow | see §5.2 |
| `requestId` | UUID | backend HTTP requests | one per request |
| `deviceId` | string | when relevant | |
| `batchId` | hash | when relevant | |
| `releaseKey` | hash | when relevant | |
| `txHash` | hash | when relevant | |
| `extra` | object | optional | further structured context (integers and strings) |

Fields without a value are **omitted from log lines**. That is allowed for logs, unlike canonical events.

Never logged:
- private keys, passphrases, JWTs or password hashes;
- full `canonical_json` bodies at INFO level (DEBUG only);
- personal data beyond what the event itself contains.

### 5.2 Correlation propagation

```text
agent: new correlationId per gatekeeper flow / upload batch / anchor attempt
   │   (logged; stored in spool outbox payload)
   ▼  HTTP header X-Correlation-Id
backend: requestId per request; correlationId from header (or new)
   │   → stored in verification_results.correlation_id, audit_events.correlation_id,
   │     alerts.correlation_id, chain_actions.correlation_id
   ▼
relayer / custody: chain action logs carry correlationId + txHash (tx ↔ correlation mapping)
   ▼
alert / report: alert rows and CUSTODY_ACTION payloads carry correlationId;
                API error bodies echo it; the dashboard error card shows it (copyable)
```

Debugging recipe (documented in the dev log when used): search every `*.jsonl` file for the correlationId to see the whole path, agent → API → database → chain → alert.

### 5.3 Health and status surfaces
- `GET /api/v1/health` for liveness, and `GET /api/v1/health/ready` for DB, chain, indexer lag and the deployments match.
- `GET /api/v1/chain/status`: chain ID, blocks, relayer balance, custody device status.
- `blockos-agent status --json`: collectors, queue and outbox depth, batch states, staged files, chain and backend reachability.
- The dashboard Security Center shows the chain, indexer and device health.

No external metrics stack (Prometheus and similar) is used in v1. That is outside the approved libraries.
