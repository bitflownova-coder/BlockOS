# BlockOS — Specification Repository

> **BlockOS: A Blockchain-Backed Software Trust, Update Verification, System Audit and Digital Forensics Framework**

**Central thesis**

> BlockOS establishes a blockchain-backed chain of trust from **publisher → signing key → software → release → update → endpoint installation → subsequent forensic audit evidence**.

BlockOS is a security framework that runs **on top of Windows**. It is not an operating system. It is not antivirus, not malware detection and not a kernel enforcement product. It keeps an independent, append-only trust record on an EVM blockchain, then uses that record to:

- verify software and updates before they are installed;
- record what happened on the endpoint afterwards;
- prove later whether that record was altered.

Status of this repository: **specification phase**. No product code exists yet. These documents are the development source of truth, the source material for the report, the milestone plan, the test and evaluation plan, the viva preparation material, and the rules Claude follows during development (see [24](24-claude-execution-protocol.md)).

---

## 1. How to read these documents

File numbers are **stable identifiers**, not reading order. The table below shows the documents in reading order, grouped by purpose.

| Group | Doc | Purpose |
|---|---|---|
| **WHY** | [01-overview](01-overview.md) | Problem, motivation, objectives, RQ1–RQ4, scope, non-goals, claims we never make |
| | [20-research-and-literature](20-research-and-literature.md) | Literature plan, positioning, comparison table (citations marked TO VERIFY) |
| **WHAT** | [15-product-requirements](15-product-requirements.md) | 18 modules, FR/NFR catalogue, human roles, workflows, all state machines |
| | [02-architecture](02-architecture.md) | Components, deployment, Observed State vs Blockchain Trust State, data placement |
| | [03-smart-contracts](03-smart-contracts.md) | Contract interfaces, structs, enums, errors, events, roles, signing format |
| | [04-data-model](04-data-model.md) | PostgreSQL DDL, SQLite spool schema, read models, retention, migrations |
| **HOW** | [05-verification-flows](05-verification-flows.md) | Three trust dimensions, check order, master decision matrix, sequences |
| | [06-endpoint-agent](06-endpoint-agent.md) | Collectors, gatekeeper, installer lifecycle, heartbeat, spool, anchoring |
| | [07-audit-forensics](07-audit-forensics.md) | Canonical serialisation, evidence layers, batching, localisation, investigations |
| | [08-backend-api](08-backend-api.md) | FastAPI modules, full endpoint table, WebSocket, indexer, relayer |
| | [09-dashboard](09-dashboard.md) | Sitemap, per-screen specification, wireframes, Composite Trust Indicator |
| | [16-event-and-alert-catalogue](16-event-and-alert-catalogue.md) | Event types and schemas, alert model, alert rules |
| **SECURITY** | [10-security-rbac](10-security-rbac.md) | Roles, permission matrix, key custody, trust and assumption model |
| | [17-failure-and-recovery](17-failure-and-recovery.md) | FAIL-01…FAIL-16: detection, behaviour, recovery, tests |
| | [18-threat-scenarios](18-threat-scenarios.md) | ATTACK-01…ATTACK-13 plus out-of-scope attacks |
| **PROOF** | [19-test-strategy](19-test-strategy.md) | Test layers, known-answer vectors, failure injection, demo certification |
| | [11-demo-script](11-demo-script.md) | Demo Master Dataset and Demos 1–7 |
| | [12-evaluation](12-evaluation.md) | Experiments E1–E6 mapped to RQ1–RQ4 |
| **ACADEMIC** | [21-report-and-viva](21-report-and-viva.md) | Report chapter plan, viva question bank |
| **EXECUTION** | [13-milestones](13-milestones.md) | M0–M8 with entry and exit gates |
| | [22-risk-register](22-risk-register.md) | RISK-001… |
| | [23-work-breakdown](23-work-breakdown.md) | Epic → Feature → Task |
| | [14-repo-and-tooling](14-repo-and-tooling.md) | Environment contract, repo layout, conventions, secrets, scripts |
| | [24-claude-execution-protocol](24-claude-execution-protocol.md) | **Rules for autonomous development** |
| | [25-error-and-observability](25-error-and-observability.md) | `BLK-*` error catalogue, structured logging |
| | [26-decision-log-and-change-control](26-decision-log-and-change-control.md) | ADR process, interface freeze, spec-phase assumptions |

Supporting folders:
- `docs/decisions/` holds the ADRs (Architecture Decision Records).
- `docs/dev-log/` holds the development session reports.

---

## 2. Source-of-truth precedence

When documents conflict, the higher item wins:

1. An **ACCEPTED** ADR in `docs/decisions/`.
2. A frozen public contract, API or event-schema specification ([03](03-smart-contracts.md), [08](08-backend-api.md), [16](16-event-and-alert-catalogue.md)).
3. Product requirements ([15](15-product-requirements.md)).
4. The architecture and security specification ([02](02-architecture.md), [10](10-security-rbac.md)).
5. The verification-flow specification ([05](05-verification-flows.md)).
6. The work breakdown and milestone plan ([13](13-milestones.md), [23](23-work-breakdown.md)).
7. Source-code comments.

If a conflict cannot be resolved using this order, **write an ADR and mark the task BLOCKED**. Never guess silently. See [26](26-decision-log-and-change-control.md).

---

## 3. Glossary (terminology source of truth)

Every document and every line of code **must** use these names exactly, including their case.

### 3.1 Identity and naming

| Term | Definition |
|---|---|
| **publisherId** | Human-readable publisher identifier such as `PUB-001`. On chain it is a `bytes32` holding the ASCII string right-padded with zeros (ethers `encodeBytes32String`, web3.py equivalent). At most 31 bytes. |
| **softwareId** | Software product identifier such as `SW-001`. Encoded as `bytes32` in the same way. |
| **deviceId** | Endpoint identifier such as `LAB-PC-01`. Encoded as `bytes32` in the same way. |
| **epoch** | `uint32` enrolment generation of a device. It starts at 1 and increases each time a device is re-enrolled after an unenrolment (for example after an agent reinstall). Audit sequences restart at 1 in each epoch. |
| **seq** | Per-device, per-epoch audit event sequence number (`uint64`). It starts at 1 and increases by exactly 1 with no gaps. |
| **releaseSequence** | `uint32` release ordering number for a software product. Strictly increasing per `softwareId`. It drives ordering and downgrade decisions. |
| **version** | Human-readable semantic version string such as `1.1.0`. **Display only.** It is never compared in Solidity or in trust logic. |
| **releaseKey** | `keccak256(abi.encode(softwareId, releaseSequence))` as `bytes32`. It is the single release identifier across contracts, backend, PostgreSQL, CLI, agent, dashboard and installation records. |
| **previousReleaseKey** | The `releaseKey` of the release registered immediately before this one for the same software, or `bytes32(0)` for the first release. It forms the provenance chain. |
| **fileHash** | The SHA-256 digest of the artefact bytes, as `bytes32`. |
| **batchId** | `keccak256(abi.encode(deviceId, epoch, firstSeq))` as `bytes32`. |
| **installNonce** | A random `bytes32` the agent generates for each `blockos install` attempt. |
| **Spelling** | Prose uses British "enrolment". **Code identifiers** keep the contract's American spelling: `enrollDevice`, `unenrollDevice`, `enrollment_requests`, `/enrollment-requests`, `device.enrollment`. The frozen state name is `PENDING_ENROLMENT`. |
| **Hex encoding** | Off chain, every hash, key and address is stored and transmitted as lowercase `0x`-prefixed hex. Addresses are shown with EIP-55 checksum only in the UI. |

### 3.2 Trust concepts

| Term | Definition |
|---|---|
| **Observed State** | What exists on the endpoint: the file, its fileHash, the claimed release manifest and signature, the installed releaseSequence, and device context. |
| **Blockchain Trust State** | What the contracts record: the publisher and its PublisherStatus, the signing key and its KeyStatus, the software, the release and its ReleaseStatus, and the provenance chain. |
| **Cryptographic authenticity** | Trust dimension 1: did the claimed signing key actually sign this release's metadata? Values: `VALID`, `INVALID`, `NOT_CHECKED`. |
| **Current trust** | Trust dimension 2: are the publisher and the signing key trusted right now? It is reported as the pair (PublisherStatus, KeyStatus). |
| **Release approval** | Trust dimension 3: is this specific release APPROVED and not revoked? It is reported as the ReleaseStatus. |
| **Verdict** | The single `VerificationCode` produced by the deterministic check order in [05 §3](05-verification-flows.md). The three dimensions are **always shown alongside** the verdict. |
| **Release manifest** | Sidecar file `<artefact>.blockos.json` shipped with an artefact. It contains `softwareId`, `releaseSequence`, `version`, `fileHash`, `previousReleaseKey`, `publisherId`, `signer` and `signature`. |
| **Gatekeeper** | The agent function that stages, verifies, holds or quarantines downloaded installers, and launches them only through `blockos install`. **Not** kernel enforcement. |
| **Composite Trust Indicator (CTI)** | A project-defined operational indicator from 0 to 100 ([09 §4](09-dashboard.md)). It is **not** a measure of overall security. |

### 3.3 Enumerations (frozen)

```text
PublisherStatus   { ACTIVE, SUSPENDED, REVOKED }
KeyStatus         { ACTIVE, REVOKED }
ReleaseStatus     { PENDING, APPROVED, REVOKED }
RevocationReason  { NONE, COMPROMISED, LOST, ROTATED, PUBLISHER_REVOKED, VULNERABLE, OTHER }
DeviceStatus      { ACTIVE, UNENROLLED }                     // on chain
VerificationCode  { TRUSTED, UNKNOWN_RELEASE, HASH_MISMATCH, BAD_SIGNATURE, KEY_REVOKED,
                    PUBLISHER_SUSPENDED, PUBLISHER_REVOKED, NOT_APPROVED, RELEASE_REVOKED, DOWNGRADE }
```

- Solidity enum ordinals follow the order listed.
- `PublisherStatus`, `KeyStatus`, `ReleaseStatus` and `DeviceStatus` have no "none" value. A record's existence is tracked with a separate `bool exists` field. Code must never infer existence from an enum's default value of 0.
- **`VERIFICATION_UNAVAILABLE`** is an **API and UI status only**. It means the blockchain RPC cannot be reached. It is **never** an on-chain `VerificationCode`.

### 3.4 Roles

| On-chain role (OpenZeppelin `AccessControl`) | Holder |
|---|---|
| `DEFAULT_ADMIN_ROLE` | Bootstrap deployer account (Hardhat account #0) |
| `SECURITY_ADMIN_ROLE` | Backend relayer key (Hardhat account #1 in development) |
| `PUBLISHER_ROLE` | Each ACTIVE publisher signing key |
| `AGENT_ROLE` | Each enrolled device agent address |

| Application role (JWT / RBAC) | Summary |
|---|---|
| `SYSTEM_ADMINISTRATOR` | Device enrolment, device management, user management, operational monitoring |
| `SECURITY_ADMINISTRATOR` | Publisher and key lifecycle, release approval and revocation, alert handling |
| `PUBLISHER` | Views its own publisher, keys, software and provenance. Signs and submits through the CLI with its own key |
| `FORENSIC_INVESTIGATOR` | Read-only trust access, investigations, evidence verification, findings, export |

### 3.5 Lifecycle states (frozen names)

| Entity | States |
|---|---|
| Publisher | `ACTIVE`, `SUSPENDED`, `REVOKED` |
| Key | `ACTIVE`, `REVOKED` |
| Release | `PENDING`, `APPROVED`, `REVOKED` |
| Device lifecycle | `PENDING_ENROLMENT`, `ACTIVE`, `DISABLED` (plus `REJECTED` for a refused request) |
| Device health | `ONLINE` (<60 s), `WARNING` (<10 min), `OFFLINE` (≥10 min), `UNKNOWN` (never seen) |
| Installer | `DETECTED`, `STAGING`, `VERIFYING`, `TRUSTED`, `HELD`, `PENDING_CHAIN`, `QUARANTINED`, `INSTALLING`, `INSTALLED`, `INSTALL_FAILED` |
| Audit batch | `OPEN`, `SEALED`, `PENDING_ANCHOR`, `ANCHORED`, `FAILED_ANCHOR`, `VERIFIED`, `TAMPERED` |
| Event forensic status | `VERIFIED`, `TAMPERED`, `CHAIN_INVALID`, `MISSING` |
| Alert | `OPEN`, `ACKNOWLEDGED`, `RESOLVED`, `FALSE_POSITIVE` |
| Investigation | `DRAFT`, `IN_PROGRESS`, `CONCLUDED`, `EXPORTED` |
| Gate status (milestones) | `PASS`, `PARTIAL`, `BLOCKED`, `FAIL` |
| Task status | `TODO`, `IN_PROGRESS`, `DONE`, `PARTIAL`, `BLOCKED` |
| ADR status | `PROPOSED`, `ACCEPTED`, `REJECTED` |

### 3.6 Components

| Name | What it is |
|---|---|
| `PublisherRegistry`, `SoftwareRegistry`, `AuditAnchor` | The three Solidity contracts |
| `blockos_core` | Python package. The **only** implementation of signature verification, canonical serialisation, hashing, hash chain, Merkle trees and proofs, and verdict evaluation |
| `blockos-agent` | Endpoint agent service and CLI (`enroll`, `run`, `status`, `seal-now`) |
| `blockos install <file>` | Gatekeeper launcher command, shipped with the agent |
| `blockos-publish` | Publisher CLI (`keygen`, `register`, `hash`, `sign`, `release`, `resign`, `status`) |
| Backend | FastAPI service on port 8000 |
| Indexer | Backend worker that copies contract events into PostgreSQL read models |
| Relayer | Backend component holding the `SECURITY_ADMIN_ROLE` key |
| Dashboard | React + Vite app on port 5173 |
| Spool | The agent's local SQLite database at `C:\ProgramData\BlockOS\spool\agent.db` |
| `CUSTODY-LOG` | A virtual device identity whose hash chain records human actions (chain of custody). It is anchored like any device ([07 §9](07-audit-forensics.md)) |

### 3.7 ID schemes (traceability)

| Prefix | Meaning | Defined in |
|---|---|---|
| `FR-NNN` / `NFR-NNN` | Functional / non-functional requirement | 15 |
| `RQn` | Research question | 01 |
| `E1`–`E6` | Experiment | 12 |
| `ATTACK-NN` | Threat scenario | 18 |
| `FAIL-NN` | Failure scenario | 17 |
| `TEST-<LAYER>-NNN` | Test case | 19 |
| `DEMO-n` | Demonstration | 11 |
| `RISK-NNN` | Risk | 22 |
| `ALR-NN` | Alert rule | 16 |
| `BLK-<AREA>-NNN` | Error code | 25 |
| `SCR-NN` | Dashboard screen | 09 |
| `API-<GROUP>-NN` | API endpoint | 08 |
| `M0`–`M8`, `T-Mx-NN` | Milestone, task | 13, 23 |
| `ADR-NNN` | Architecture decision record | 26 |
| `A-NN` | Specification-phase assumption | 26 |
