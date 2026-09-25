# 08 — Backend API

This document specifies the backend service: FastAPI on `127.0.0.1:8000`, SQLAlchemy 2.x, Alembic, web3.py 7.x and `blockos_core`. The **public API contract is frozen after M2 exit**. Changes follow [26](26-decision-log-and-change-control.md).

Related: [04](04-data-model.md) · [05](05-verification-flows.md) · [09](09-dashboard.md) · [10 §3](10-security-rbac.md) · [25](25-error-and-observability.md)

---

## 1. Modules

| Module | Package | Responsibility |
|---|---|---|
| auth | `app.auth` | Login, JWT, password hashing, RBAC dependency `require_roles(...)` |
| users | `app.users` | User management |
| publishers | `app.publishers` | Publisher and key reads; relayer actions for the lifecycle |
| software | `app.software` | Software and release reads, provenance, approval and revocation actions |
| verification | `app.verification` | `POST /verify`, verification-result reads, re-evaluation job |
| devices | `app.devices` | Enrolment requests, device lifecycle, inventory, health monitor job |
| agent_gateway | `app.agent` | Device-signed endpoints (enrolment, heartbeat, spool export) |
| ingest | `app.ingest` | Events, batches, verification results (device-signed) |
| audit | `app.audit` | Event and batch queries, Merkle proofs |
| forensics | `app.forensics` | Investigations, runs, findings, conclude, export |
| reports | `app.reports` | Report generation (Jinja2) and download |
| alerts | `app.alerts` | Rules engine ([16 §4](16-event-and-alert-catalogue.md)), lifecycle |
| dashboard | `app.dashboard` | Security Center summary, CTI, trust graph |
| explorer | `app.explorer` | Block and tx proxy with ABI decoding |
| chain | `app.chain` | `ChainReader` (wraps `blockos_core.chain_reader`), Relayer, Indexer |
| custody | `app.custody` | CUSTODY-LOG writer, sealer and anchorer (custody key) |
| ws | `app.ws` | WebSocket hub |
| system | `app.system` | Health, readiness, chain status |

Background workers run inside the backend process as asyncio tasks:

| Worker | Interval | Job |
|---|---|---|
| Indexer | 2 s | Copies contract events into read models |
| Relayer | queue | Submits relayer transactions |
| Health monitor | 15 s | Updates device health |
| Re-evaluation | 60 s, plus on events | Re-checks installed releases |
| Custody sealer | 5 min, or on demand | Seals and anchors CUSTODY-LOG batches |
| Retention purge | daily | Deletes heartbeats older than 7 days |

## 2. Conventions

| Item | Rule |
|---|---|
| Base path | `/api/v1` |
| Format | JSON, UTF-8; timestamps as RFC 3339 UTC with microseconds and `Z`; hashes as lowercase `0x`-hex |
| Auth (users) | `Authorization: Bearer <JWT>` (HS256, `BLOCKOS_JWT_SECRET`, 30 min, claims `sub`, `role`, `publisherId`, `jti`, `exp`) |
| Auth (agents) | Device signature headers (§3) |
| Correlation | `X-Correlation-Id` is accepted, or generated as UUIDv4. It is echoed in the response header and in every error body |
| Pagination | `?limit=` (default 50, max 200) and `?cursor=` (opaque). Responses are `{items, nextCursor}` |
| Errors | `{ "code": "BLK-…", "message": "…", "correlationId": "…", "details": {…} }` with the HTTP status from [25 §2](25-error-and-observability.md) |
| Chain-writing endpoints | Require `Idempotency-Key` (1–128 chars). Return **202** with a `ChainAction` (§5). A repeated key returns the existing action |
| Validation | Pydantic v2 models. IDs match `^[A-Za-z0-9._-]{1,31}$`, hashes `^0x[0-9a-f]{64}$`, addresses `^0x[0-9a-fA-F]{40}$` (normalised to lowercase) |
| Scoping | PUBLISHER users receive only their own `publisherId`'s data. Out-of-scope IDs return **404**, not 403, to avoid confirming that the resource exists |

## 3. Agent request authentication

Headers on every `/agent/*` and `/ingest/*` request:

```text
X-BlockOS-Device:    LAB-PC-01
X-BlockOS-Timestamp: 2026-10-05T10:15:00.000000Z
X-BlockOS-Signature: 0x<65-byte EIP-191 signature>
```

Signed message: `keccak256(UTF8(METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + hex(sha256(body))))`. It is signed with `encode_defunct(primitive=...)`, which `blockos_core.agent_auth` implements.

The backend checks the following, in order:
1. The timestamp is within ±120 s (`BLK-INGEST-006`).
2. The signature has not been seen in the last 10 minutes (replay cache, `BLK-INGEST-006`).
3. The recovered address equals `devices.agent_address`, and the device is `ACTIVE` (`BLK-INGEST-005`, `BLK-INGEST-004`).

Exception: `POST /agent/enrollment-requests` checks that the recovered address equals `agentAddress` **in the body**. Enrolment status polling checks against the request's own address.

## 4. Endpoint catalogue

Role abbreviations:
- **SYS** = SYSTEM_ADMINISTRATOR
- **SEC** = SECURITY_ADMINISTRATOR
- **PUB** = PUBLISHER (scoped)
- **FOR** = FORENSIC_INVESTIGATOR
- **ANY** = any authenticated user
- **DEV** = device signature
- **PUBLIC** = no auth

"Chain" states whether the endpoint reads (R) or writes (W, via the relayer) chain state, or uses only the database.

### 4.1 Auth and users

| ID | Method / path | Role | Description / request | Response | Validation and errors | Chain | Idempotency |
|---|---|---|---|---|---|---|---|
| API-AUTH-01 | `POST /auth/login` | PUBLIC | `{username, password}` | `200 {accessToken, expiresAt, user{id, username, displayName, role, publisherId}}` | 10 attempts/min per IP → `BLK-AUTH-007` (429); bad credentials `BLK-AUTH-003` (401); disabled `BLK-AUTH-005` (403) | — | n/a |
| API-AUTH-02 | `GET /auth/me` | ANY | — | `200 user` | expired `BLK-AUTH-004` (401) | — | safe |
| API-AUTH-03 | `POST /auth/logout` | ANY | — | `204` (the client discards the token; `jti` is added to an in-memory denylist until `exp`) | — | — | repeat → 204 |
| API-USER-01 | `GET /users` | SYS | `?role&isActive` | `200 {items:[user]}` | — | — | safe |
| API-USER-02 | `POST /users` | SYS | `{username, displayName, password(≥12), role, publisherId?}` | `201 user` | duplicate username `BLK-DB-002` (409); `publisherId` required iff role PUBLISHER and must exist `BLK-DB-004` (422) | — | unique username |
| API-USER-03 | `PATCH /users/{id}` | SYS | `{displayName?, role?, publisherId?, isActive?, password?}` | `200 user` | cannot disable self `BLK-AUTH-008` (409) | — | last-write-wins |

All user changes produce a CUSTODY_ACTION (`USER_CREATED`, `USER_UPDATED`).

### 4.2 Publishers and keys

| ID | Method / path | Role | Request | Response | Validation and errors | Chain | Idempotency |
|---|---|---|---|---|---|---|---|
| API-PUB-01 | `GET /publishers` | ANY (PUB scoped) | `?status` | `200 {items:[{publisherId, name, status, keyCount, softwareCount, registeredAt, registeredTxHash}]}` | — | — (read model) | safe |
| API-PUB-02 | `GET /publishers/{publisherId}` | ANY (PUB scoped) | — | `200 {publisher, keys:[…], software:[…], chainState:{status, block}}`. `chainState` is a **fresh chain read** for comparison | `404 BLK-DB-004` | R | safe |
| API-PUB-03 | `POST /publishers` | SEC | `{publisherId, name, certFingerprint?, initialKey}` | `202 ChainAction(registerPublisher)` | the `publisherId` pattern; an address; relayer pre-check with `eth_call` simulation → decoded error (for example `BLK-CHAIN-101` 409) | W `registerPublisher` | `Idempotency-Key`; chain `PublisherExists` |
| API-PUB-04 | `POST /publishers/{publisherId}/suspend` | SEC | `{note?}` | `202 ChainAction` | `BLK-CHAIN-103` (409) if not ACTIVE | W `suspendPublisher` | Idempotency-Key |
| API-PUB-05 | `POST /publishers/{publisherId}/reinstate` | SEC | `{note?}` | `202` | `BLK-CHAIN-103` | W `reinstatePublisher` | Idempotency-Key |
| API-PUB-06 | `POST /publishers/{publisherId}/revoke` | SEC | `{confirmPublisherId, note}` | `202` | `confirmPublisherId` must equal the path value (`BLK-DB-007`, 422) | W `revokePublisher` | Idempotency-Key |
| API-PUB-07 | `GET /publishers/{publisherId}/history` | ANY (PUB scoped) | cursor | `200 {items:[chainEvent]}` | — | — | safe |
| API-KEY-01 | `POST /publishers/{publisherId}/keys` | SEC | `{keyAddress}` | `202` | `BLK-CHAIN-104` (409), `BLK-CHAIN-111` | W `addKey` | Idempotency-Key |
| API-KEY-02 | `POST /publishers/{publisherId}/keys/{keyAddress}/revoke` | SEC | `{reason ∈ COMPROMISED, LOST, ROTATED, OTHER, replacementAddress?}` | `202` | `BLK-CHAIN-106`, `-107`, `-108` | W `revokeKey` | Idempotency-Key |
| API-KEY-03 | `GET /keys/{keyAddress}` | ANY (PUB scoped) | — | `200 {key, releasesSigned:[releaseKey]}` | 404 | — | safe |

### 4.3 Software and releases

| ID | Method / path | Role | Request | Response | Validation and errors | Chain | Idempotency |
|---|---|---|---|---|---|---|---|
| API-SW-01 | `GET /software` | ANY (PUB scoped) | `?publisherId` | `200 {items:[{softwareId, name, publisherId, releaseCount, latestApproved{version, releaseKey}, installCount}]}` | — | — | safe |
| API-SW-02 | `GET /software/{softwareId}` | ANY (PUB scoped) | — | `200 software` | 404 | — | safe |
| API-SW-03 | `GET /software/{softwareId}/releases` | ANY (PUB scoped) | — | `200 {items:[release]}` ordered by `releaseSequence` | — | — | safe |
| API-SW-04 | `GET /software/{softwareId}/provenance` | ANY (PUB scoped) | — | `200 {nodes:[release + status], edges:[{from: previousReleaseKey, to}], events:[{releaseKey, type ∈ REGISTERED, APPROVED, REVOKED, RESIGNED, SIGNER_KEY_REVOKED, txHash, block, at, actor}]}` | — | — | safe |
| API-REL-01 | `GET /releases` | SEC, SYS, FOR, PUB (scoped) | `?status&softwareId&withDimensions=bool` | `200 {items:[release + dimensions?]}`. With `withDimensions`, each item includes a **fresh** `evaluate(trust-only)` | chain down with `withDimensions` → items carry `dimensions:null` and the response header `X-BlockOS-Chain: UNAVAILABLE` | R (optional) | safe |
| API-REL-02 | `GET /releases/{releaseKey}` | ANY (PUB scoped) | — | `200 {release, signerHistory, installations, dimensions (fresh), chainBlock}` | 404 | R | safe |
| API-REL-03 | `POST /releases/{releaseKey}/approve` | SEC | `{note?}` | `202` | `BLK-CHAIN-130` (not PENDING), `-123`, `-132` | W `approveRelease` | Idempotency-Key |
| API-REL-04 | `POST /releases/{releaseKey}/revoke` | SEC | `{reason ∈ VULNERABLE, COMPROMISED, OTHER, note}` | `202` | `BLK-CHAIN-130` | W `revokeRelease` | Idempotency-Key |

Publishers register software and releases **only through `blockos-publish`** (their own key). The backend has no endpoint that submits a publisher transaction.

### 4.4 Verification

| ID | Method / path | Role | Request | Response | Validation and errors | Chain | Idempotency |
|---|---|---|---|---|---|---|---|
| API-VER-01 | `POST /verify` | ANY | `{fileHash, manifest?, installedSequence?=0, deviceId?}` | `200 VerificationResult` ([05 §3.1](05-verification-flows.md)); stored with `source=API` | the manifest schema (invalid → treated as absent, noted); chain down → `503 {code: BLK-CHAIN-001, verdict: VERIFICATION_UNAVAILABLE}` | **R (always, never the cache)** | stateless; each call is a new result |
| API-VER-02 | `GET /verifications` | SEC, SYS, FOR | `?deviceId&verdict&from&to&cursor` | `200 {items}` | — | — | safe |
| API-VER-03 | `GET /verifications/{id}` | SEC, SYS, FOR | — | `200 result (with checks[])` | 404 | — | safe |

### 4.5 Devices

| ID | Method / path | Role | Request | Response | Validation and errors | Chain | Idempotency |
|---|---|---|---|---|---|---|---|
| API-DEV-01 | `GET /devices` | SYS, SEC, FOR | `?lifecycleStatus&healthStatus` | `200 {items:[device + health]}` | — | — | safe |
| API-DEV-02 | `GET /devices/{deviceId}` | SYS, SEC, FOR | — | `200 {device, collectors, epochs:[{epoch, agent, enrolledAt, unenrolledAt}], continuity:{lastIngestedSeq, lastAnchoredSeq(chain), gaps:[…]}}` | 404 | R (`getDevice`) | safe |
| API-DEV-03 | `GET /devices/enrollment-requests` | SYS | `?status` | `200 {items}` | — | — | safe |
| API-DEV-04 | `POST /devices/enrollment-requests/{id}/approve` | SYS | `{confirmFingerprint}` | `202 ChainAction(enrollDevice)` (+ dev faucet on 31337) | the fingerprint must match (`BLK-DB-007`); not PENDING `BLK-DB-006` (409) | W `enrollDevice` | Idempotency-Key; chain `DeviceAlreadyEnrolled` |
| API-DEV-05 | `POST /devices/enrollment-requests/{id}/reject` | SYS | `{reason}` | `200` | not PENDING (409) | — | repeat → 409 |
| API-DEV-06 | `POST /devices/{deviceId}/disable` | SYS | `{confirmDeviceId, reason}` | `202` | `BLK-ANCHOR-012` if not active | W `unenrollDevice` | Idempotency-Key |
| API-DEV-07 | `GET /devices/{deviceId}/software` | SYS, SEC, FOR | `?trustCategory&includeBaseline` | `200 {items}` | — | — | safe |
| API-DEV-08 | `GET /devices/{deviceId}/heartbeats` | SYS | `?from&to` | `200 {items}` | — | — | safe |
| API-DEV-09 | `GET /devices/{deviceId}/installations` | SYS, SEC, FOR | — | `200 {items}` (read model of `InstallationRecorded`) | — | — | safe |

### 4.6 Agent gateway (device-signed)

| ID | Method / path | Auth | Request | Response | Validation and errors | Chain | Idempotency |
|---|---|---|---|---|---|---|---|
| API-AGENT-01 | `POST /agent/enrollment-requests` | DEV (self) | `{deviceId, agentAddress, keyFingerprint, hostname, osVersion, agentVersion}` | `201 {requestId, status}` | the signature must recover `agentAddress` (`BLK-INGEST-005`); an ACTIVE device with the same ID → `BLK-ANCHOR-010` (409) | — | the same `agentAddress` returns the existing request (200) |
| API-AGENT-02 | `GET /agent/enrollment-requests/{agentAddress}` | DEV (self) | — | `200 {status, epoch?, deviceId}` | 404 | — | safe |
| API-AGENT-03 | `POST /agent/heartbeat` | DEV | heartbeat ([06 §7.4](06-endpoint-agent.md)) | `200 {serverTime, lastIngestedSeq}` | schema `BLK-INGEST-003` (422) | — | **last-write-wins** by `sentAt`; an older heartbeat is ignored |
| API-AGENT-04 | `POST /agent/spool-export` | DEV | `{epoch, items:[{seq, eventHash}] (≤ 10 000)}` | `201 {exportId}` | the seq range must be covered by anchored batches | — | `(deviceId, epoch, firstSeq, lastSeq)`: a duplicate returns the existing `exportId` |

### 4.7 Ingest (device-signed)

| ID | Method / path | Request | Response | Validation and errors | Idempotency |
|---|---|---|---|---|---|
| API-INGEST-01 | `POST /ingest/events` | `{deviceId, epoch, events:[{seq, canonicalJson, eventHash, chainHash}] (≤200, ascending, contiguous)}` | `200 {accepted, duplicates, lastIngestedSeq}` | For each event: the canonical round-trip is exact (`BLK-INGEST-003`); `sha256(canonicalJson) == eventHash`; `prevHash` equals the stored `chain_hash` of `seq-1` (or the genesis) and `sha256(prev ‖ canon) == chainHash` (`BLK-INGEST-002`, 409, with details `{lastIngestedSeq}`); the first seq must be `lastIngestedSeq + 1` or a duplicate. Alert rules run **after** commit | **`(deviceId, epoch, seq)`**. A byte-identical duplicate is counted in `duplicates`; a different payload for an existing seq → `BLK-INGEST-008` (409) and ALR-22 CRITICAL |
| API-INGEST-02 | `POST /ingest/batches` | `{batchId, deviceId, epoch, firstSeq, lastSeq, eventCount, merkleRoot, lastChainHash, previousBatchRoot, state, anchorTxHash?, anchorBlock?}` | `200 {batchId, chainConfirmed}` | Recompute the Merkle root from stored events (`BLK-INGEST-007` on mismatch); the events must already be ingested (otherwise 409 `BLK-INGEST-009`, and the agent retries later). If `anchorTxHash` is present, the receipt is checked against the chain. `chain_confirmed` is set when the indexer sees `BatchAnchored` with an equal root | **`batchId`**. The same content is a no-op; a state progression (PENDING → ANCHORED) is an update |
| API-INGEST-03 | `POST /ingest/verification-results` | `VerificationResult + {deviceId, stagingId, fileName, installerState}` | `200` | schema | **`resultId`** (primary key); a duplicate → 200, no-op |

### 4.8 Audit

| ID | Method / path | Role | Request | Response | Chain |
|---|---|---|---|---|---|
| API-AUDIT-01 | `GET /audit/events` | SEC, SYS, FOR | `?deviceId&epoch&from&to&eventType&severity&cursor` | `200 {items:[event without canonicalJson]}` | — |
| API-AUDIT-02 | `GET /audit/events/{deviceId}/{epoch}/{seq}` | SEC, SYS, FOR | — | `200 event (+ canonicalJson, batchId, hashes)` | — |
| API-AUDIT-03 | `GET /audit/batches` | SEC, SYS, FOR | `?deviceId&epoch&state` | `200 {items}` | — |
| API-AUDIT-04 | `GET /audit/batches/{batchId}` | SEC, SYS, FOR | — | `200 {batch, onchain: getBatch() fresh, match: bool}` | R |
| API-AUDIT-05 | `GET /audit/batches/{batchId}/proof/{seq}` | FOR, SEC | — | `200 {leaf, proof:[{hash, position}], computedRoot, onchainRoot, anchorTxHash, anchorBlock, valid}`; leaves are `SHA-256(canonical_json)` of the stored rows (ADR-001) | R |

### 4.9 Investigations, forensics and reports

| ID | Method / path | Role | Request | Response | Validation and errors | Chain | Idempotency |
|---|---|---|---|---|---|---|---|
| API-FOR-01 | `POST /investigations` | FOR | `{title, description, deviceId, epoch?, windowStart, windowEnd}` | `201 investigation (DRAFT, caseNumber)` | window ≤ 31 days; the device must exist | — | client `Idempotency-Key` optional |
| API-FOR-02 | `GET /investigations` | FOR, SEC | `?status` | `200 {items}` | — | — | safe |
| API-FOR-03 | `GET /investigations/{id}` | FOR, SEC | — | `200 {investigation, runs, findings, reports}` | 404 | — | safe |
| API-FOR-04 | `PATCH /investigations/{id}` | FOR | scope fields | `200` | not DRAFT → `BLK-FORENSIC-007` (409) | — | last-write-wins |
| API-FOR-05 | `POST /investigations/{id}/verify` | FOR | `{includeSpool: bool}` | `202 {runId}`; progress over WS `investigations`, final result via API-FOR-06 | chain down → the run completes with `UNAVAILABLE` (`BLK-FORENSIC-009`); CONCLUDED → 409 | R | each call is a new run |
| API-FOR-06 | `GET /forensic-runs/{runId}` | FOR, SEC | `?status&cursor` (event results paged) | `200 {run, batches:[…], events:{items, nextCursor}}` | 404 | — | safe |
| API-FOR-07 | `POST /investigations/{id}/findings` | FOR | `{severity, title, body, refs[]}` | `201 finding` | the case must be IN_PROGRESS (`BLK-FORENSIC-007`) | — | optional Idempotency-Key |
| API-FOR-08 | `POST /investigations/{id}/conclude` | FOR | `{summary}` | `200 (CONCLUDED)` | at least 1 completed run; not IN_PROGRESS → 409 | — | a repeat → 409 |
| API-FOR-09 | `POST /investigations/{id}/export` | FOR | — | `201 report {id, version, htmlSha256, jsonSha256}` | not CONCLUDED/EXPORTED → 409; generation failure `BLK-FORENSIC-008` (500) | W (the custody seal and anchor) | each call is a new version |
| API-FOR-10 | `POST /forensics/verify` | FOR, SEC | `{deviceId, epoch, windowStart, windowEnd, includeSpool}` | `202 {runId}` (an ad-hoc run not linked to a case) | as API-FOR-05 | R | new run |
| API-RPT-01 | `GET /reports` | FOR, SEC | `?investigationId` | `200 {items}` | — | — | safe |
| API-RPT-02 | `GET /reports/{id}` | FOR, SEC | — | `200 report metadata` | 404 | — | safe |
| API-RPT-03 | `GET /reports/{id}/download` | FOR, SEC | `?format=html|json` | file (`Content-Disposition`), header `X-BlockOS-SHA256` | file hash ≠ stored → `BLK-FORENSIC-011` (500, never served) | — | safe |

### 4.10 Alerts, dashboard and explorer

| ID | Method / path | Role | Request | Response | Notes |
|---|---|---|---|---|---|
| API-ALR-01 | `GET /alerts` | SEC, SYS, FOR | `?status&severity&deviceId&rule&cursor` | `200 {items}` | — |
| API-ALR-02 | `GET /alerts/{id}` | SEC, SYS, FOR | — | `200 alert + related entities` | — |
| API-ALR-03 | `POST /alerts/{id}/acknowledge` | SEC, SYS | `{note?}` | `200` | only from OPEN; otherwise `BLK-DB-006` (409); custody `ALERT_ACKNOWLEDGED` |
| API-ALR-04 | `POST /alerts/{id}/resolve` | SEC | `{resolution}` (required) | `200` | from OPEN or ACKNOWLEDGED |
| API-ALR-05 | `POST /alerts/{id}/false-positive` | SEC | `{reason}` (required) | `200` | from OPEN or ACKNOWLEDGED |
| API-DASH-01 | `GET /dashboard/summary` | ANY (PUB gets a reduced view) | — | `200 {cti:{value, band, components}, counts:{verifiedSoftware, unknownSoftware, revokedSoftware, heldInstallers, openCriticalAlerts, openAlertsBySeverity}, auditIntegrity:{status, verifiedBatches, tamperedBatches, pendingAnchor, lastRunAt}, chain:{status, latestBlock, indexedBlock, lagBlocks}, devices:{online, warning, offline, unknown}, recentAlerts[10], recentEvents[10]}` | CTI formula in [09 §4](09-dashboard.md) |
| API-DASH-02 | `GET /trust-graph` | ANY (PUB scoped) | `?publisherId&softwareId&includeDevices=true` | `200 {nodes:[{id, type ∈ publisher, key, software, release, device, label, status, data}], edges:[{source, target, type}]}` | read models; node `data` carries the tx and block refs |
| API-EXP-01 | `GET /explorer/blocks` | ANY | `?fromBlock&limit≤50` (default latest) | `200 {items:[{number, hash, parentHash, timestamp, txCount, blockosTxCount}]}` | proxies `eth_getBlockByNumber`; chain down → 503 `BLK-CHAIN-001` |
| API-EXP-02 | `GET /explorer/blocks/{number}` | ANY | — | `200 {block, transactions:[{hash, from, to, contract?, function?, decodedArgs?, status}]}` | decoding uses the ABIs in `packages/abi` |
| API-EXP-03 | `GET /explorer/tx/{txHash}` | ANY | — | `200 {tx, receipt, decodedCall, decodedEvents[], decodedError?}` | — |
| API-EXP-04 | `GET /explorer/events` | ANY | `?contract&eventName&fromBlock&cursor` | `200 {items:[chainEvent]}` | from `chain_events` |

### 4.11 System and chain actions

| ID | Method / path | Role | Response |
|---|---|---|---|
| API-SYS-01 | `GET /health` | PUBLIC | `200 {status:"ok"}` (liveness) |
| API-SYS-02 | `GET /health/ready` | PUBLIC | `200/503 {db, chain, indexerLagBlocks, deploymentsMatch}` |
| API-SYS-03 | `GET /chain/status` | ANY | `200 {chainId, latestBlock, indexedBlock, contracts, relayerAddress, relayerBalanceWei, custodyDeviceStatus}` |
| API-ACT-01 | `GET /chain-actions/{id}` | the requester, SEC, SYS | `200 ChainAction` |
| API-ACT-02 | `GET /chain-actions` | SEC, SYS | `200 {items}` (`?status`) |

## 5. Relayer and `ChainAction`

```json
{
  "id": "uuid", "action": "approveRelease", "params": {"releaseKey": "0x…"},
  "status": "QUEUED | SUBMITTED | CONFIRMED | FAILED",
  "txHash": "0x…", "blockNumber": 42, "indexedBlock": 42,
  "errorCode": "BLK-CHAIN-130", "errorDetail": {"error": "InvalidReleaseStatus", "args": {...}},
  "createdAt": "…", "updatedAt": "…", "correlationId": "…"
}
```

- There is a single relayer worker. Transactions are sent **serially**, and the nonce is tracked locally and re-synced from `eth_getTransactionCount(pending)` on start.
- Before sending, an `eth_call` simulation runs. On a revert, the action becomes `FAILED` with the decoded custom error and the transaction is **not** sent. The pre-check is surfaced synchronously as a 4xx in the 202 response only if the simulation fails *before* queuing; otherwise the failure arrives asynchronously.
- The receipt is polled every 500 ms with a 60 s timeout (`BLK-CHAIN-006`).
- **Completion rule** (no fake success, [24 §6](24-claude-execution-protocol.md)): the action is `CONFIRMED` only when:
  1. the receipt has status 1;
  2. the expected event is decoded from the receipt logs;
  3. a fresh getter read shows the expected state;
  4. the indexer has processed that block, so `indexedBlock ≥ blockNumber`.
- Every action writes a CUSTODY_ACTION that holds the requesting user, the action, the params and the tx hash.
- **Dev faucet.** After `enrollDevice` is CONFIRMED **on chainId 31337 only**, the relayer asks account #0 (through `hardhat_setBalance` or a transfer) to fund the agent with 1 ETH. On any other chain ID this step is skipped and logged.

## 6. Indexer

```text
loop every 2 s:
  latest = eth_blockNumber
  from   = indexer_state.last_indexed_block + 1 (initially min(deployBlock))
  verify parentHash(from) == indexer_state.last_indexed_block_hash  (else BLK-CHAIN-008 → stop, alert ALR-23, require reset_dev)
  to     = min(latest, from + 499)
  logs   = eth_getLogs(address=[3 contracts], fromBlock=from, toBlock=to)
  one DB transaction:
      INSERT chain_events … ON CONFLICT (tx_hash, log_index) DO NOTHING
      apply projections in (block, logIndex) order (publishers, keys, software, releases,
        release_signers, devices chain columns, installations, audit_batches.chain_confirmed)
      UPDATE indexer_state (last block, hash)
  after commit: publish WS "chain" {indexedBlock}; trigger re-evaluation on relevant events
```

- Projections are **idempotent**: they upsert by natural key, and applying the same event twice gives the same row.
- On start, the indexer compares the `sha256` of the deployments file with `indexer_state.deployments_sha256`. A mismatch means a new trust root: the indexer refuses to run (`BLK-CHAIN-009`) until `scripts/reset_dev` runs.

## 7. WebSocket `/ws`

- Connect with `ws://127.0.0.1:8000/ws?token=<JWT>`. The Vite dev server proxies `/ws`.
- Client messages:
  - `{"action":"subscribe","channels":[...]}`
  - `{"action":"unsubscribe",...}`
  - `{"action":"ping"}`
- Server envelope: `{"channel","type","data","sentAt","correlationId"}`.

| Channel | Types | Roles | Payload |
|---|---|---|---|
| `alerts` | `alert.created`, `alert.updated` | SEC, SYS, FOR | alert |
| `verifications` | `verification.created` | SEC, SYS, FOR | a summary of the verification result |
| `devices` | `device.health`, `device.enrollment` | SYS, SEC | the device health change |
| `chain` | `chain.block`, `chain.indexed`, `chain.status` | ANY | `{latestBlock, indexedBlock, status}` |
| `chain-actions` | `action.updated` | the requester, SEC, SYS | ChainAction |
| `investigations` | `run.progress`, `run.completed` | FOR, SEC | `{runId, step, percent, status}` |

The server sends a ping every 20 s, and the client reconnects with backoff. Missed messages are **not** replayed: the dashboard refetches through REST after a reconnect.

## 8. OpenAPI and type generation

1. FastAPI generates `/openapi.json`. Every endpoint has an `operation_id` equal to its API ID in camelCase (for example `apiRel03ApproveRelease`), plus `response_model` and error responses.
2. `scripts/export_openapi.py` writes `services/backend/openapi.json` without running the server.
3. `npm run gen:api` in `dashboard/` runs `openapi-typescript services/backend/openapi.json -o src/api/schema.d.ts`.
4. `scripts/verify_all` regenerates both files and fails on a diff (**API contract drift check**).
5. A change to `openapi.json` after M2 exit that is not additive (a field or endpoint removed, or a type or semantic changed) requires an ADR.

## 9. Configuration

The backend reads `BLOCKOS_DB_URL`, `BLOCKOS_RPC_URL`, `BLOCKOS_DEPLOYMENTS`, `BLOCKOS_JWT_SECRET`, `BLOCKOS_DATA_DIR` and `BLOCKOS_KEYSTORE_PASS` (to unlock `keys\backend\relayer.json` and `custody.json`). It binds to the host and port in `BLOCKOS_API_URL` (default `http://127.0.0.1:8000`). There is **no other configuration source**. Constants such as the timeouts in this document live in `app/config.py` and are frozen.
