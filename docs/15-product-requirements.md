# 15 — Product Requirements

This document defines **what the finished BlockOS product contains and how it behaves**:
- the 18 product modules;
- every functional requirement (FR) and non-functional requirement (NFR), with traceability;
- human roles and end-to-end workflows;
- **every lifecycle state machine**.

Terminology follows the [README glossary](README.md#3-glossary-terminology-source-of-truth). Test IDs are defined in [19](19-test-strategy.md), screens in [09](09-dashboard.md), endpoints in [08](08-backend-api.md) and milestones in [13](13-milestones.md).

---

## 1. Module catalogue

| # | Module | Code | Purpose | Owning role | Depends on | Milestone |
|---|---|---|---|---|---|---|
| 1 | Publisher Management | MOD-PUB | Register, suspend, reinstate and revoke publishers on chain | SECURITY_ADMINISTRATOR | PublisherRegistry, Relayer, Indexer | M2 (register), M4 (lifecycle) |
| 2 | Key Management | MOD-KEY | Generate, add and revoke publisher signing keys; keep the full key history | SECURITY_ADMINISTRATOR (chain), PUBLISHER (keygen) | PublisherRegistry, `blockos-publish` | M2 (keygen), M4 (add/revoke) |
| 3 | Software Registry | MOD-SW | Register software products owned by a publisher | PUBLISHER | SoftwareRegistry, CLI | M2 |
| 4 | Release Management | MOD-REL | Sign, register, approve, revoke and re-sign releases | PUBLISHER, SECURITY_ADMINISTRATOR | SoftwareRegistry, CLI, Relayer | M2, M4 (re-sign) |
| 5 | Update Verification | MOD-UPD | Evaluate the verdict for a release and an update against chain state | system (`blockos_core`) | SoftwareRegistry, PublisherRegistry | M3 |
| 6 | Gatekeeper | MOD-GATE | Stage, verify, hold or quarantine installers; allow `blockos install` | system (agent) | MOD-UPD, AuditAnchor | M3 |
| 7 | Device Management | MOD-DEV | Enrol, approve, disable and re-enrol devices | SYSTEM_ADMINISTRATOR | AuditAnchor, Relayer | M3 (enrol), M5 (disable, epoch) |
| 8 | Endpoint Monitoring | MOD-MON | Collect Windows security-relevant events | system (agent) | Watchdog, pywin32, WMI | M5 |
| 9 | Audit Engine | MOD-AUD | Normalise, canonicalise, hash-chain, spool and upload events | system (agent + backend ingest) | `blockos_core` | M5 |
| 10 | Blockchain Anchoring | MOD-ANC | Seal Merkle batches; anchor with the device key; record installations | system (agent) | AuditAnchor | M3 (install record), M5 (batches) |
| 11 | Forensics | MOD-FOR | Verify evidence, localise tampering, run investigations | FORENSIC_INVESTIGATOR | MOD-AUD, MOD-ANC | M5 (verification), M6 (cases) |
| 12 | Alerts | MOD-ALR | Derive stateful alerts from events and verdicts; manage their lifecycle | SECURITY_ADMINISTRATOR | Backend rules engine, WebSocket | M3, M5 |
| 13 | Trust Graph | MOD-TG | Visualise publisher → keys → software → releases → devices | all (scoped) | Indexer read models | M2 (skeleton), M6 |
| 14 | Release Provenance | MOD-PROV | Visualise the release chain and its lifecycle events | all (scoped) | Indexer read models | M6 |
| 15 | Device Health | MOD-HLTH | Heartbeat, continuity, gaps, collector status | SYSTEM_ADMINISTRATOR | Heartbeat, ingest | M5 |
| 16 | Block Explorer | MOD-EXP | A BlockOS-oriented view of blocks, transactions and events | all | JSON-RPC, ABIs | M6 |
| 17 | Reports & Security Center | MOD-RPT | Security Center summary, CTI, evidence reports | all (scoped) | All read models | M6 |
| 18 | Authentication / RBAC | MOD-AUTH | Users, login, JWT, permission matrix | SYSTEM_ADMINISTRATOR | — | M2 (basic), M7 (hardening) |

**Module definition of done** (applies to every module, in addition to its specific FRs):
1. Every FR listed for the module passes its linked tests in CI (`scripts/verify_all`).
2. API endpoints and screens match [08](08-backend-api.md) and [09](09-dashboard.md) exactly, or an ACCEPTED ADR records the difference.
3. Error paths return the `BLK-*` codes defined in [25](25-error-and-observability.md).
4. Structured logs carry the context fields required by [25 §3](25-error-and-observability.md).
5. The observable completion criteria in [24 §6](24-claude-execution-protocol.md) are demonstrated.
6. The docs are updated where the implementation clarified something (no semantic change without an ADR).

---

## 2. Functional requirements

**Columns:**
- **MS** is the milestone that delivers the requirement.
- **Tests** lists the IDs of the tests that must pass.

### MOD-PUB — Publisher Management
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-001 | A SECURITY_ADMINISTRATOR registers a publisher (`publisherId`, `name`, `certFingerprint`, `initialKey`) from the dashboard. The backend relayer calls `registerPublisher`, and the publisher's status is ACTIVE. | M2 | TEST-CONTRACT-001, TEST-API-010, TEST-E2E-001 |
| FR-002 | Registering an existing `publisherId` is rejected (`PublisherExists` → BLK-CHAIN-101). | M1 | TEST-CONTRACT-002, TEST-API-011 |
| FR-003 | A SECURITY_ADMINISTRATOR can suspend an ACTIVE publisher and reinstate a SUSPENDED one. | M4 | TEST-CONTRACT-003, TEST-API-012 |
| FR-004 | A SECURITY_ADMINISTRATOR can revoke a publisher. This is permanent: every key of that publisher becomes REVOKED with reason `PUBLISHER_REVOKED`, and no further publisher transition is possible. | M4 | TEST-CONTRACT-004, TEST-API-014 |
| FR-005 | Publisher list and detail views show status, keys and full lifecycle history, with tx hash and block number for each change. | M2 | TEST-API-013, TEST-E2E-002 |
| FR-006 | Only `SECURITY_ADMIN_ROLE` can call `registerPublisher`. Publishers cannot self-register. | M1 | TEST-CONTRACT-005 |

### MOD-KEY — Key Management
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-010 | A SECURITY_ADMINISTRATOR adds a signing key to an ACTIVE or SUSPENDED publisher. The key is granted `PUBLISHER_ROLE`. | M4 | TEST-CONTRACT-010, TEST-API-020 |
| FR-011 | A SECURITY_ADMINISTRATOR revokes a key with a `RevocationReason` and an optional replacement key. `revokedAt` is recorded, `PUBLISHER_ROLE` is revoked, and revocation is permanent. | M4 | TEST-CONTRACT-011, TEST-API-021 |
| FR-012 | Key history is never deleted. `keysOf(publisherId)` returns every key ever added. | M1 | TEST-CONTRACT-012 |
| FR-013 | A key address can belong to only one publisher, ever (`KeyAlreadyRegistered`). | M1 | TEST-CONTRACT-013 |
| FR-014 | `blockos-publish keygen` creates a secp256k1 key in an encrypted (scrypt) JSON keystore and prints the address and fingerprint. | M2 | TEST-CLI-001 |

### MOD-SW — Software Registry
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-020 | A publisher registers software (`softwareId`, `name`, `publisherId`) through `blockos-publish register`, using its own ACTIVE key as `msg.sender`. | M2 | TEST-CONTRACT-020, TEST-CLI-002 |
| FR-021 | Registering an existing `softwareId` is rejected (`SoftwareExists`). | M1 | TEST-CONTRACT-021 |
| FR-022 | The software catalogue shows each product with its publisher, release count, latest approved version and install count. | M2 | TEST-API-030, TEST-E2E-003 |

### MOD-REL — Release Management
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-030 | `blockos-publish hash`, `sign` and `release` compute the SHA-256, sign the EIP-191 release digest ([03 §5](03-smart-contracts.md)) and write the release manifest. | M2 | TEST-CLI-003, TEST-CORE-010 |
| FR-031 | `registerRelease` checks the signature on chain with `ecrecover`. It rejects the release unless the signer is an ACTIVE key belonging to the software's publisher, and that publisher is ACTIVE. | M1 | TEST-CONTRACT-030, TEST-CONTRACT-031, TEST-CONTRACT-032, TEST-CONTRACT-033 |
| FR-032 | `releaseSequence` must be greater than the last registered sequence for that software. `previousReleaseKey` must equal the last registered `releaseKey`, or `bytes32(0)` for the first release. | M1 | TEST-CONTRACT-034, TEST-CONTRACT-035 |
| FR-033 | A `fileHash` can be registered only once across all releases (`FileHashAlreadyRegistered`). | M1 | TEST-CONTRACT-036 |
| FR-034 | New releases are PENDING. A SECURITY_ADMINISTRATOR approves them (APPROVED) or revokes them (REVOKED, terminal). Invalid transitions revert. | M1 / M2 | TEST-CONTRACT-037, TEST-CONTRACT-038, TEST-API-040, TEST-API-041 |
| FR-035 | `reSignRelease` by an ACTIVE key of the same publisher appends to the signer history and resets the status to PENDING. A REVOKED release cannot be re-signed. | M4 | TEST-CONTRACT-039, TEST-CLI-004 |
| FR-036 | The approval queue lists PENDING releases with their three trust dimensions and signer details. | M2 | TEST-API-042, TEST-E2E-005 |
| FR-037 | `releasesOf`, `getRelease` and `signerHistory` return the full history forever. `latestApproved` is a convenience view only. | M1 | TEST-CONTRACT-040 |

### MOD-UPD — Update Verification
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-040 | `blockos_core.verification.evaluate()` returns a `VerificationCode` using the deterministic check order ([05 §3](05-verification-flows.md)), plus the three trust dimensions. | M2 (TRUSTED, NOT_APPROVED, UNKNOWN_RELEASE, HASH_MISMATCH + dimensions) → M3 (all codes) | TEST-CORE-020 … TEST-CORE-029 |
| FR-041 | For every fixture with a valid signature, on-chain `verifySoftware` returns the same code as off-chain `evaluate()` (conformance). | M3 | TEST-INT-010 |
| FR-042 | An update candidate with the same `softwareId` and `releaseSequence` < installed gives `DOWNGRADE`. Equal is a reinstall, and greater is an update. | M3 | TEST-CORE-029, TEST-DEMO-005 |
| FR-043 | `POST /api/v1/verify` reads chain state directly. When the RPC cannot be reached it returns `VERIFICATION_UNAVAILABLE` (BLK-CHAIN-001) and never falls back to cached state. | M2 | TEST-API-050, TEST-FAIL-003 |
| FR-044 | The backend re-evaluates installed releases after relevant chain events and every 60 s. If an installed release loses trust, it raises ALR-10. | M4 | TEST-INT-020 |

### MOD-GATE — Gatekeeper
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-050 | The agent detects installer-type files in watched directories once their size has been stable for 2 s, and ignores partial downloads (`.crdownload`, `.part`, `.tmp`). | M3 | TEST-AGENT-010 |
| FR-051 | A detected file and its manifest are moved into `staging\<stagingId>\`, and a placeholder note is left in the original location. | M3 | TEST-AGENT-011 |
| FR-052 | The verdict drives the installer state according to the master decision matrix ([05 §4](05-verification-flows.md)): quarantine, hold, pending-chain or trusted. | M3 | TEST-AGENT-012, TEST-AGENT-013, TEST-AGENT-014, TEST-AGENT-015 |
| FR-053 | `blockos install <file|stagingId>` re-verifies at launch and launches only on TRUSTED. It records the outcome on chain with `recordInstallation` and emits INSTALL_EXECUTED. | M3 | TEST-AGENT-016, TEST-INT-011 |
| FR-054 | When the chain cannot be reached, installers stay in `PENDING_CHAIN` and `blockos install` refuses (fail closed). | M3 | TEST-FAIL-003 |
| FR-055 | HELD and PENDING_CHAIN files are re-evaluated every 60 s and on the operator command `blockos-agent status --reverify`. | M3 | TEST-AGENT-017 |

### MOD-DEV — Device Management
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-060 | `blockos-agent enroll` generates a device keypair (encrypted keystore) and submits a signed enrolment request showing the deviceId, address and fingerprint. | M3 | TEST-AGENT-001, TEST-API-060 |
| FR-061 | A SYSTEM_ADMINISTRATOR approves the request. The relayer calls `enrollDevice(deviceId, agentAddr)` and, **on chain 31337 only**, funds the agent address with gas. | M3 | TEST-API-061, TEST-CONTRACT-050 |
| FR-062 | A SYSTEM_ADMINISTRATOR can disable a device, which calls `unenrollDevice`. Its later anchors revert. | M5 | TEST-CONTRACT-051, TEST-API-062 |
| FR-063 | Re-enrolling an UNENROLLED device increments `epoch` and restarts the sequence at 1. Earlier epochs stay queryable. | M5 | TEST-CONTRACT-052, TEST-API-063 |
| FR-064 | At enrolment the agent records a baseline software inventory. Baseline items are excluded from the "unknown software" metrics. | M5 | TEST-AGENT-030 |

### MOD-MON — Endpoint Monitoring
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-070 | File create, modify and delete events on configured watch paths come from Watchdog, debounced over 500 ms. | M5 | TEST-AGENT-020 |
| FR-071 | Security log events 4624 (USER_LOGON), 4672 (ADMIN_LOGON) and 4719 (AUDIT_POLICY_CHANGED) are read through pywin32. This requires administrator rights. | M5 | TEST-AGENT-021 |
| FR-072 | System log event 7045 (SERVICE_INSTALLED) is read through pywin32. | M5 | TEST-AGENT-022 |
| FR-073 | USB volume arrival (USB_INSERTED) is detected through WMI `Win32_VolumeChangeEvent` (EventType 2). | M5 | TEST-AGENT-023 |
| FR-074 | Process creation comes from WMI `Win32_ProcessStartTrace` (admin), scoped to executables in user-writable paths. An unverified executable raises UNVERIFIED_EXECUTION. | M5 | TEST-AGENT-024 |
| FR-075 | The registry Uninstall keys (HKLM 64/32-bit and HKCU) are polled every 60 s and produce SOFTWARE_INSTALLED and SOFTWARE_REMOVED. | M5 | TEST-AGENT-025 |
| FR-076 | Collectors whose privileges are missing are disabled and reported in the heartbeat `collectors` field. Their events are never faked. | M5 | TEST-AGENT-026 |

### MOD-AUD — Audit Engine
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-080 | Every event is normalised to the envelope ([16 §2](16-event-and-alert-catalogue.md)) and serialised canonically ([07 §2](07-audit-forensics.md)). | M5 | TEST-CORE-001 … TEST-CORE-005 |
| FR-081 | The agent maintains a per-device, per-epoch hash chain from a device-specific genesis value. | M5 | TEST-CORE-006 |
| FR-082 | Sequence allocation, chain-hash computation and spool insertion happen in one SQLite transaction, so no gaps or duplicates arise. | M5 | TEST-AGENT-031 |
| FR-083 | Events are uploaded to `POST /api/v1/ingest/events` idempotently on `(deviceId, epoch, seq)`. The backend checks chain continuity on ingest. | M5 | TEST-API-070, TEST-API-071 |
| FR-084 | The agent sends a heartbeat every 30 s. | M5 | TEST-AGENT-032, TEST-API-072 |

### MOD-ANC — Blockchain Anchoring
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-090 | A batch seals at 100 events, after 5 minutes, or on the operator command `seal-now`, whichever comes first. The agent computes the Merkle root with `blockos_core`. | M5 | TEST-AGENT-033, TEST-CORE-007 |
| FR-091 | The agent calls `anchorAuditBatch` signed with its device key. The contract enforces the sender binding, `previousBatchRoot`, `firstSeq == lastAnchoredSeq + 1`, a unique `batchId` and the range rules. | M5 (contract M1) | TEST-CONTRACT-053 … TEST-CONTRACT-057 |
| FR-092 | Anchoring retries with backoff (10 s, 30 s, 90 s). After three failed attempts on a revert, the batch becomes FAILED_ANCHOR and raises ALR-16. On a linkage mismatch the agent resyncs from chain state. | M5 | TEST-AGENT-034, TEST-FAIL-006 |
| FR-093 | `recordInstallation` is idempotent on `(deviceId, releaseKey, installNonce)` and requires the device's own agent address as sender. | M3 (contract M1) | TEST-CONTRACT-058 |

### MOD-FOR — Forensics
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-100 | Forensic verification of a device and time window checks event hashes, the hash chain, Merkle roots against on-chain anchors, and batch linkage. It returns a per-event status (VERIFIED, TAMPERED, CHAIN_INVALID, MISSING) and a per-batch status. | M5 | TEST-CORE-040, TEST-TAMPER-001 … TEST-TAMPER-005 |
| FR-101 | A Merkle membership proof can be produced and checked for any single anchored event. | M5 | TEST-CORE-008, TEST-API-080 |
| FR-102 | Investigation cases follow DRAFT → IN_PROGRESS → CONCLUDED → EXPORTED, with the steps in [07 §8](07-audit-forensics.md). | M6 | TEST-API-081, TEST-E2E-010 |
| FR-103 | Investigators record findings that are linked to events, batches and verification runs. | M6 | TEST-API-082 |
| FR-104 | Every investigator and administrator action is appended to the CUSTODY-LOG hash chain and anchored. | M6 | TEST-API-083 |
| FR-105 | When the agent spool copy of a batch is available, verification compares event hashes against it, which localises a fully consistent database rewrite down to the event. | M6 | TEST-TAMPER-006 |

### MOD-ALR — Alerts
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-110 | Alerts are created by the rules ALR-01 … ALR-24 ([16 §4](16-event-and-alert-catalogue.md)) and deduplicated on `(rule, dedupeKey)` within each rule's window. | M3 / M5 | TEST-API-090, TEST-API-091 |
| FR-111 | Alert lifecycle: OPEN → ACKNOWLEDGED → RESOLVED, or FALSE_POSITIVE. Each transition records the actor and a timestamp. | M3 | TEST-API-092 |
| FR-112 | New and updated alerts are pushed over the WebSocket `alerts` channel. | M3 | TEST-API-093, TEST-PERF-004 |

### MOD-TG / MOD-PROV / MOD-HLTH / MOD-EXP / MOD-RPT / MOD-AUTH
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-120 | The Trust Graph renders publisher → keys → software → releases → devices with state badges. Selecting a node shows the tx hash, block, signer, hashes, timestamps and status. | M6 (skeleton M2) | TEST-API-100, TEST-E2E-020 |
| FR-130 | The Release Provenance Timeline follows `previousReleaseKey` and shows registration, approval, revocation, key changes and re-sign events. | M6 | TEST-API-101, TEST-E2E-021 |
| FR-140 | Device Health derives ONLINE, WARNING and OFFLINE from the heartbeat age, and shows the agent version, last seq, last batch, gaps, continuity issues and collector status. | M5 | TEST-API-073, TEST-E2E-022 |
| FR-150 | The Block Explorer lists blocks through `eth_getBlockByNumber` and decodes BlockOS transactions and events with the contract ABIs. | M6 | TEST-API-110, TEST-E2E-023 |
| FR-160 | An evidence report is exported as self-contained HTML plus a JSON evidence bundle. The SHA-256 of each is stored and shown. | M6 | TEST-API-120 |
| FR-161 | The Security Center shows the CTI, computed exactly as in [09 §4](09-dashboard.md), with its components. | M6 | TEST-CORE-050, TEST-API-121 |
| FR-170 | Users log in with a username and password (argon2id) and receive a JWT access token (30 min). | M2 | TEST-API-001 |
| FR-171 | Every endpoint enforces the permission matrix in [10 §3](10-security-rbac.md). | M2 / M7 | TEST-API-002, TEST-API-130 |
| FR-172 | A SYSTEM_ADMINISTRATOR manages users (create, disable, set role, link a PUBLISHER user to a `publisherId`). | M2 | TEST-API-003 |
| FR-173 | PUBLISHER users can only see their own publisher's keys, software, releases and provenance. | M7 | TEST-API-004 |

### Cross-cutting tooling
| ID | Requirement | MS | Tests |
|---|---|---|---|
| FR-180 | `scripts/seed_demo`, `reset_demo` and `certify_demo` reproduce the Demo Master Dataset ([11](11-demo-script.md)) deterministically. | M2 (partial) → M5 (complete) | TEST-DEMO-001 … TEST-DEMO-008 |
| FR-181 | `scripts/bootstrap_dev` creates a clean, runnable development environment with one command. | M0 | TEST-DEMO-009 |

---

## 3. Non-functional requirements

Performance NFRs are **NFR TARGETS**. They are design goals, **not achieved claims**, until the linked experiment measures them. The report may only quote measured values.

| ID | Type | Requirement | Measured by | Status |
|---|---|---|---|---|
| NFR-001 | TARGET | Gatekeeper verdict ≤ 2 s from a stable staged file (≤ 50 MB) to a stored verdict | E1 (gatekeeper column), TEST-PERF-001 | **NOT met** — worst case 3762.6 ms (typical 106 ms, p95 500 ms for 50 MB; 1 KB/1 MB max 76 ms); judged on the worst case (owner's decision 2026-09-26); E1, `evaluation/results/2026-09-26-m7` |
| NFR-002 | TARGET | Agent CPU < 5 % averaged over 10 min at idle | E4 | **met** — idle mean 0.01–0.07 % over 3 × 10 min (collectors requiring admin were off); E4, `evaluation/results/2026-09-26-m7` |
| NFR-003 | TARGET | Agent resident memory < 150 MB at idle | E4 | **met** — idle RSS max 93.4 MB; E4, `evaluation/results/2026-09-26-m7` |
| NFR-004 | TARGET | Alert propagation (ingest received → alert visible in the dashboard) < 3 s | TEST-PERF-004 | **met** — worst case 96 ms (10 runs); TEST-PERF-004, `evaluation/results/2026-09-26-m7/perf` |
| NFR-005 | TARGET | `scripts/reset_demo` completes in < 2 min | TEST-DEMO-008 | **met** — 27.3 s and 26.8 s; TEST-DEMO-008, `evaluation/results/2026-09-26-m7/perf` |
| NFR-006 | TARGET | Ingest throughput ≥ 200 events/s sustained on the development laptop | E6 | **met** — ≥ 951 events/s in every run (1 and 4 devices), 0 errors; E6, `evaluation/results/2026-09-26-m7` |
| NFR-007 | TARGET | Dashboard list pages render in ≤ 2 s for 10 000 rows with server-side pagination | TEST-PERF-005 | **met** — worst case 206 ms, 200 rows per page of 10 000; TEST-PERF-005, `evaluation/results/2026-09-26-m7/perf` |
| NFR-010 | QUALITY | Contract line coverage ≥ 90 % | `npx hardhat coverage` | Gate (M1 exit) |
| NFR-011 | QUALITY | Trust verdicts never use the PostgreSQL cache | TEST-FAIL-008 | Gate (M3 exit) |
| NFR-012 | QUALITY | Fail closed: installers are never allowed while the chain is unreachable | TEST-FAIL-003 | Gate (M3 exit) |
| NFR-013 | QUALITY | No secrets in the repository | `scripts/check_secrets` | Gate (every milestone) |
| NFR-014 | QUALITY | Every verdict shown to users includes the three trust dimensions and a user message | TEST-E2E-005, TEST-E2E-006 | Gate (M6 exit) |
| NFR-015 | QUALITY | Every service writes structured JSON logs ([25](25-error-and-observability.md)) | TEST-API-140 | Gate (M7 exit) |
| NFR-016 | QUALITY | Dashboard usable at 1280×720 and above. Narrower layouts degrade to a single column; the product is not mobile-first | TEST-E2E-030 | Gate (M6 exit) |

---

## 4. Human roles

| Role | Primary goals | Main screens | Main tools |
|---|---|---|---|
| SYSTEM_ADMINISTRATOR | Keep endpoints enrolled and healthy; manage users | SCR-02, SCR-09, SCR-10, SCR-16 | Dashboard |
| SECURITY_ADMINISTRATOR | Decide which publishers, keys and releases are trusted; respond to alerts | SCR-02, SCR-03–SCR-08, SCR-11 | Dashboard (relayer signs on chain) |
| PUBLISHER | Publish authentic releases; watch the approval status | SCR-03 (own), SCR-05–SCR-08 (own) | `blockos-publish` CLI (own key) + dashboard (read-only) |
| FORENSIC_INVESTIGATOR | Establish what happened and whether the evidence is intact | SCR-12–SCR-15, SCR-06, SCR-14 | Dashboard |

The full permission matrix (screen × action × API) is in [10 §3](10-security-rbac.md).

---

## 5. End-to-end workflows

Sequence diagrams for WF-01 … WF-07 are in [05](05-verification-flows.md), for WF-08 and WF-09 in [06](06-endpoint-agent.md), and for WF-10 in [07](07-audit-forensics.md).

| ID | Workflow | Actors | Steps (summary) | Demo |
|---|---|---|---|---|
| WF-01 | Publisher onboarding | Publisher, Security Admin | 1. Publisher runs `keygen` and sends its address and cert fingerprint out of band. 2. Security Admin fills in "Register publisher" (SCR-03). 3. The relayer calls `registerPublisher`. 4. The indexer updates. 5. The publisher appears as ACTIVE in SCR-03 and SCR-06. | DEMO-1 |
| WF-02 | Software and release publication | Publisher | 1. `register` (software). 2. `hash`. 3. `sign` produces the manifest. 4. `release` calls `registerRelease`, which checks `ecrecover`. 5. Status PENDING. 6. The artefact and manifest are distributed. | DEMO-2, DEMO-5 |
| WF-03 | Release approval | Security Admin | 1. Open the approval queue (SCR-05). 2. Inspect the three dimensions, signer, hash and provenance. 3. Approve (or revoke). 4. The relayer calls `approveRelease`. 5. The status becomes APPROVED everywhere. | DEMO-2, DEMO-5 |
| WF-04 | Install verification | Endpoint user, Agent | 1. Download to Downloads. 2. The agent detects and stages the file. 3. `evaluate()` runs against the chain. 4. Depending on the verdict: quarantine, hold, pending-chain or TRUSTED. 5. `blockos install`. 6. `recordInstallation`. 7. INSTALL_EXECUTED. | DEMO-2, DEMO-3, DEMO-4 |
| WF-05 | Update | Endpoint user, Agent | Same as WF-04, plus the installed-sequence comparison: DOWNGRADE when lower. | DEMO-5 |
| WF-06 | Key-compromise response | Security Admin, Publisher | 1. `addKey` (KEY-B). 2. `revokeKey`(KEY-A, COMPROMISED, KEY-B). 3. Affected installs raise ALR-10. 4. Publisher runs `resign` with KEY-B, so the release goes back to PENDING. 5. Security Admin approves again, so the release is TRUSTED again. | DEMO-6 |
| WF-07 | Release revocation | Security Admin | Revoke a vulnerable release. Installed copies raise ALR-10, and new installs return RELEASE_REVOKED. | DEMO-6 |
| WF-08 | Device enrolment | System Admin, Agent | 1. `blockos-agent enroll`. 2. The request appears in SCR-10. 3. Approve. 4. The relayer calls `enrollDevice` and funds the address (dev chain only). 5. The agent polls and becomes ACTIVE. 6. The baseline inventory is recorded. | DEMO-2 setup |
| WF-09 | Audit capture and anchoring | Agent | 1. Collect. 2. Normalise. 3. Chain. 4. Spool. 5. Upload. 6. Seal. 7. Merkle. 8. `anchorAuditBatch` with the device key. 9. `POST /ingest/batches` with the tx hash. | DEMO-7 |
| WF-10 | Forensic investigation | Investigator | Create case → select device and window → load → verify → localise → findings → conclude → export ([07 §8](07-audit-forensics.md)). | DEMO-7 |
| WF-11 | Alert triage | Security Admin | 1. An alert appears live. 2. Acknowledge. 3. Investigate (optionally open a case). 4. Resolve or mark as a false positive, with a note. | DEMO-3, DEMO-7 |
| WF-12 | Publisher suspension | Security Admin | Suspend: new verifications return PUBLISHER_SUSPENDED (hold). Reinstate: verifications return to their previous verdicts. | DEMO-6 |

---

## 6. State machines

Every state has an **entry trigger**, its **exit triggers** and a **UI representation**. The badge colours are defined in [09 §2](09-dashboard.md).

### 6.1 Publisher (on chain)

```mermaid
stateDiagram-v2
    [*] --> ACTIVE : registerPublisher (SECURITY_ADMIN_ROLE)
    ACTIVE --> SUSPENDED : suspendPublisher
    SUSPENDED --> ACTIVE : reinstatePublisher
    ACTIVE --> REVOKED : revokePublisher
    SUSPENDED --> REVOKED : revokePublisher
    REVOKED --> [*]
```

| State | Entry | Exit | UI |
|---|---|---|---|
| ACTIVE | `registerPublisher`, `reinstatePublisher` | suspend, revoke | green badge "ACTIVE" |
| SUSPENDED | `suspendPublisher` | reinstate, revoke | amber badge "SUSPENDED"; releases are shown as held |
| REVOKED | `revokePublisher` | none (terminal) | red badge "REVOKED"; the graph node is struck through |

### 6.2 Signing key (on chain)

```mermaid
stateDiagram-v2
    [*] --> ACTIVE : registerPublisher(initialKey) / addKey
    ACTIVE --> REVOKED : revokeKey(reason, replacement) / revokePublisher
    REVOKED --> [*]
```

| State | Entry | Exit | UI |
|---|---|---|---|
| ACTIVE | `registerPublisher` (initial key), `addKey` | `revokeKey`, `revokePublisher` | green key badge |
| REVOKED | `revokeKey` (reason ≠ NONE) or publisher revocation (reason PUBLISHER_REVOKED) | none (terminal) | red key badge with the reason and a "replaced by" link |

### 6.3 Release (on chain)

```mermaid
stateDiagram-v2
    [*] --> PENDING : registerRelease (ecrecover OK)
    PENDING --> APPROVED : approveRelease
    PENDING --> REVOKED : revokeRelease
    APPROVED --> REVOKED : revokeRelease
    APPROVED --> PENDING : reSignRelease (new active key)
    PENDING --> PENDING : reSignRelease
    REVOKED --> [*]
```

| State | Entry | Exit | UI |
|---|---|---|---|
| PENDING | `registerRelease`, `reSignRelease` | approve, revoke, re-sign | amber "PENDING", shown in the approval queue |
| APPROVED | `approveRelease` | revoke, re-sign | green "APPROVED" |
| REVOKED | `revokeRelease` | none (terminal) | red "REVOKED" with the reason; the provenance node is crossed |

### 6.4 Device lifecycle (backend + chain)

```mermaid
stateDiagram-v2
    [*] --> PENDING_ENROLMENT : agent enroll request
    PENDING_ENROLMENT --> ACTIVE : SYSTEM_ADMINISTRATOR approves → enrollDevice
    PENDING_ENROLMENT --> REJECTED : SYSTEM_ADMINISTRATOR rejects
    ACTIVE --> DISABLED : disable → unenrollDevice
    DISABLED --> PENDING_ENROLMENT : new enroll request (next epoch)
    REJECTED --> [*]
```

Device **health** (ONLINE / WARNING / OFFLINE / UNKNOWN) is a *derived view* of an ACTIVE device, not a lifecycle state:

```mermaid
stateDiagram-v2
    [*] --> UNKNOWN : device ACTIVE, no heartbeat yet
    UNKNOWN --> ONLINE : heartbeat received
    ONLINE --> WARNING : last heartbeat ≥ 60 s
    WARNING --> OFFLINE : last heartbeat ≥ 10 min
    WARNING --> ONLINE : heartbeat received
    OFFLINE --> ONLINE : heartbeat received (continuity check runs)
```

| State | Entry | Exit | UI |
|---|---|---|---|
| PENDING_ENROLMENT | a signed enrol request passes validation | approve, reject | grey "PENDING" row in SCR-10 with Approve and Reject buttons |
| ACTIVE | an `enrollDevice` receipt plus the `DeviceEnrolled` event is indexed | disable | shown with its health badge |
| DISABLED | an `unenrollDevice` receipt | re-enrolment request | dark-grey "DISABLED" |
| REJECTED | admin rejects | none | hidden from default lists; visible under the "rejected" filter |
| ONLINE / WARNING / OFFLINE / UNKNOWN | heartbeat age thresholds | as in the diagram | green / amber / red / grey dot in SCR-09 |

### 6.5 Installer (agent spool `staged_files.state`)

```mermaid
stateDiagram-v2
    [*] --> DETECTED : watched file stable 2 s
    DETECTED --> STAGING : move to staging\<stagingId>
    STAGING --> VERIFYING : moved + hashed
    VERIFYING --> TRUSTED : verdict TRUSTED
    VERIFYING --> HELD : NOT_APPROVED / PUBLISHER_SUSPENDED
    VERIFYING --> PENDING_CHAIN : VERIFICATION_UNAVAILABLE
    VERIFYING --> QUARANTINED : UNKNOWN_RELEASE / HASH_MISMATCH / BAD_SIGNATURE / KEY_REVOKED / PUBLISHER_REVOKED / RELEASE_REVOKED / DOWNGRADE
    HELD --> VERIFYING : 60 s re-verify / chain event / operator
    PENDING_CHAIN --> VERIFYING : chain reachable again
    TRUSTED --> INSTALLING : blockos install (re-verify TRUSTED)
    TRUSTED --> VERIFYING : blockos install re-verify not TRUSTED
    INSTALLING --> INSTALLED : process exit code 0
    INSTALLING --> INSTALL_FAILED : non-zero exit / launch error
    QUARANTINED --> [*]
    INSTALLED --> [*]
    INSTALL_FAILED --> TRUSTED : user may retry
```

| State | Entry | Exit | UI (agent `status` + dashboard SCR-17 Verifications) |
|---|---|---|---|
| DETECTED | the file matches the installer filter and has been stable for 2 s | staging succeeded | "Detected" |
| STAGING | the move started | moved and hashed | "Staging" |
| VERIFYING | hash computed, or a re-verify trigger | a verdict | spinner "Verifying" |
| TRUSTED | verdict TRUSTED | install command | green "TRUSTED — run `blockos install`" |
| HELD | NOT_APPROVED or PUBLISHER_SUSPENDED | re-verify | amber "HELD — awaiting approval / publisher suspended" |
| PENDING_CHAIN | VERIFICATION_UNAVAILABLE | chain reachable | grey "Verification unavailable — held (fail closed)" |
| QUARANTINED | a hard-failure verdict | none (an administrator may delete the file manually) | red "QUARANTINED" with the verdict |
| INSTALLING | `blockos install` launched the process | the process exits | "Installing" |
| INSTALLED | exit code 0 | none | green "Installed" |
| INSTALL_FAILED | non-zero exit | retry | red "Install failed (exit n)" |

### 6.6 Audit batch (agent spool + backend)

```mermaid
stateDiagram-v2
    [*] --> OPEN : first event after previous seal
    OPEN --> SEALED : 100 events / 5 min / seal-now
    SEALED --> PENDING_ANCHOR : Merkle root computed, tx queued
    PENDING_ANCHOR --> ANCHORED : receipt status 1 + BatchAnchored event
    PENDING_ANCHOR --> PENDING_ANCHOR : RPC unavailable (retry)
    PENDING_ANCHOR --> FAILED_ANCHOR : revert ×3
    FAILED_ANCHOR --> PENDING_ANCHOR : resync / operator retry
    ANCHORED --> VERIFIED : forensic verification OK
    ANCHORED --> TAMPERED : forensic verification mismatch
    VERIFIED --> TAMPERED : later verification mismatch
    TAMPERED --> VERIFIED : evidence restored and re-verified (recorded as finding)
```

| State | Entry | Exit | UI (SCR-13, SCR-14) |
|---|---|---|---|
| OPEN | the first event of a new batch | seal trigger | "Open (n events)" |
| SEALED | a seal trigger fired (atomic) | tx queued | "Sealed" |
| PENDING_ANCHOR | tx queued or retrying | receipt, or 3 reverts | amber "Pending anchor" |
| ANCHORED | receipt success | verification | blue "Anchored" with tx and block |
| FAILED_ANCHOR | 3 reverts | resync or retry | red "Anchor failed" plus ALR-16 |
| VERIFIED | the last verification matched | a later mismatch | green "Verified" |
| TAMPERED | a verification mismatch | re-verification after restoration | red "TAMPERED" plus ALR-17 |

`VERIFIED` and `TAMPERED` record the **most recent** verification result. The full history is kept in `forensic_runs`.

### 6.7 Alert

```mermaid
stateDiagram-v2
    [*] --> OPEN : rule fires (dedupe miss)
    OPEN --> ACKNOWLEDGED : acknowledge
    OPEN --> RESOLVED : resolve
    OPEN --> FALSE_POSITIVE : mark false positive
    ACKNOWLEDGED --> RESOLVED : resolve
    ACKNOWLEDGED --> FALSE_POSITIVE : mark false positive
    RESOLVED --> [*]
    FALSE_POSITIVE --> [*]
```

| State | Entry | Exit | UI |
|---|---|---|---|
| OPEN | a rule fires and no open alert has the same `(rule, dedupeKey)` in the window (otherwise `occurrence_count` is incremented) | ack, resolve, false positive | severity-coloured row, bold |
| ACKNOWLEDGED | ack (actor, time) | resolve, false positive | normal weight with an "ACK by …" label |
| RESOLVED | resolve (actor, time, resolution text required) | none | greyed, in the history view |
| FALSE_POSITIVE | marked as such (actor, reason required) | none | greyed and struck through |

### 6.8 Investigation

```mermaid
stateDiagram-v2
    [*] --> DRAFT : create case
    DRAFT --> IN_PROGRESS : first verification run
    IN_PROGRESS --> IN_PROGRESS : verify / add finding
    IN_PROGRESS --> CONCLUDED : conclude (summary required)
    CONCLUDED --> EXPORTED : export evidence report
    EXPORTED --> EXPORTED : re-export (new report version)
```

| State | Entry | Exit | UI (SCR-12, SCR-13) |
|---|---|---|---|
| DRAFT | `POST /investigations` | first verify run | grey "Draft"; scope is editable |
| IN_PROGRESS | first verification run | conclude | blue "In progress"; scope is locked |
| CONCLUDED | conclude | export | purple "Concluded"; read-only |
| EXPORTED | a report was generated | re-export | green "Exported" with the report hash |

### 6.9 Enrolment request (backend)

`PENDING_ENROLMENT → APPROVED | REJECTED | EXPIRED` (EXPIRED after 24 h). Rendered in SCR-10.
