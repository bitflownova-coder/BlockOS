# 26 — Decision Log and Change Control

The architecture is **frozen**. This document defines how conflicts between the implementation and the specification are handled, and how the frozen interfaces may change. It also records the assumptions made while writing the specification, which the user should review.

---

## 1. When an implementation conflicts with the specification

**Do not redesign automatically.** Instead:

1. Stop work on the affected task.
2. Create `docs/decisions/ADR-NNN-<kebab-title>.md` from the template (§2). `NNN` is the next free number.
3. Mark the task `BLOCKED` in [23](23-work-breakdown.md), with the ADR ID.
4. List the ADR under "Decisions required" in the development report.
5. **Continue with unrelated work** on another track ([24 §5](24-claude-execution-protocol.md)).
6. When the user sets the status to ACCEPTED or REJECTED:
   - **ACCEPTED:** update the affected specification documents in the same change. That includes the glossary, the interfaces and the tests. Then unblock the task.
   - **REJECTED:** record the reason, and implement the original specification.

**Only the user accepts or rejects ADRs.** Claude writes ADRs with the status PROPOSED only.

Things that **always require an ADR**:
- a change to contract, API or event-schema semantics;
- a new framework or library (outside [14 §3](14-repo-and-tooling.md));
- a change to ports, folders or env vars;
- a change to verdict semantics, the check order or the revocation policy;
- a change to the demo dataset, its expected outcomes or the evaluation methodology;
- a change to frozen constants (batch 100 / 5 min, heartbeat 30 s, thresholds 60 s / 10 min, CTI weights);
- anything touching the security model.

## 2. ADR template

```markdown
# ADR-NNN: <Title>

- **Status:** PROPOSED | ACCEPTED | REJECTED
- **Date:** YYYY-MM-DD
- **Author:** Claude / <name>
- **Related tasks:** T-…, F-…
- **Related documents:** 03 §…, 08 §…

## Problem
What is blocked, and the observed evidence (error, test output, measurement).

## Current specification
Exact quote or reference of what the specification says.

## Why implementation is blocked
Why the specification cannot be implemented as written, or why doing so would be incorrect or unsafe.

## Options
1. <Option A> — pros / cons / effort
2. <Option B> — pros / cons / effort
3. Keep the specification (do nothing) — consequences

## Recommendation
Which option, and why.

## Impact
Security model · data model · API · contracts · events · tests · demo · evaluation · schedule.

## Files affected
List of documents and code paths.

## Decision (filled in by the user)
ACCEPTED / REJECTED — date — notes.
```

## 3. ADR index

| ADR | Title | Status | Date |
|---|---|---|---|
| [ADR-001](decisions/ADR-001-batch-root-from-stored-vs-recomputed-leaves.md) | Forensic batch root: stored vs recomputed leaves (DEMO-7 vs docs/07 §6.2) | ACCEPTED (Option 1) | 2026-09-25 |
| [ADR-002](decisions/ADR-002-trust-graph-export-png-dependency.md) | Trust Graph Export PNG needs `html-to-image` (not on docs/14 §3) | ACCEPTED (Option 1) | 2026-09-25 |
| [ADR-003](decisions/ADR-003-scr14-role-visibility.md) | SCR-14 role visibility: docs/09 and docs/10 said SYS may view it, API-FOR-06 does not allow SYS | ACCEPTED (Option 1: align the screens with the API) | 2026-09-26 |

## 4. Interface freeze and change cascade

| Interface | Frozen at | Snapshot artefact |
|---|---|---|
| Public smart-contract interfaces (functions, events, errors, structs, enums) | **M1 exit** | `packages/abi/*.json` + [03](03-smart-contracts.md) |
| Public API contract (endpoints delivered so far) | M2 exit, and each later milestone exit for the endpoints it delivers | `services/backend/openapi.json` + [08](08-backend-api.md) |
| Event schema version 1 | **M5 exit** | `packages/blockos_core/schemas/events/*.v1.json` + [16](16-event-and-alert-catalogue.md) |

**Freeze record:** public contract interfaces were frozen on **2026-09-25 at the M1 exit (gate PASS)**. The snapshot is `packages/abi/{PublisherRegistry,SoftwareRegistry,AuditAnchor}.json` (abiVersion 1.0.0), enforced by `scripts/check_interfaces` (ABI == compiled, ABI <-> docs/03, errors <-> docs/25).

**Freeze record:** the public API contract for the 27 operations delivered in M2 was frozen on **2026-09-25 at the M2 exit (gate PASS)**. They cover:
- auth: login, logout, me
- users: list, create, patch
- publishers: list, detail, history, `POST`
- software: list, detail, releases
- releases: list, detail, approve, revoke
- `POST /verify` and verifications: list, detail
- chain-actions: list, detail
- chain/status, dashboard/summary, trust-graph
- health and health/ready

The snapshot is `services/backend/openapi.json`. `scripts/check_interfaces` enforces it (OpenAPI == app, TS types == OpenAPI). Adding a new endpoint in a later milestone is not a change. Changing the shape or semantics of a frozen operation requires an ACCEPTED ADR.

**Freeze record:** the 14 operations delivered in M3 were frozen on **2026-09-25 at the M3 exit**. They are:
- API-AGENT-01/02
- API-DEV-01…05 and 09
- API-INGEST-03
- API-ALR-01…05

Two additive fields were also frozen: `VerificationRecordOut.userMessage` and `ReleaseDetailOut.readModelMatchesChain`. The snapshots are `services/backend/openapi.frozen-m2.json` and `openapi.frozen-m3.json`.

**Freeze record:** the 7 operations delivered in M4 were frozen on **2026-09-25 at the M4 exit**. They are:
- API-PUB-04/05/06
- API-KEY-01/02/03
- API-SW-04

The snapshot is `services/backend/openapi.frozen-m4.json`. `check_interfaces` ("frozen API contract (additive only)") fails the build when anything in a snapshot is removed or changed; new fields and operations are allowed, as docs/08 §8 permits.

**Freeze record:** the 13 operations delivered in M5 were frozen on **2026-09-25 at the M5 exit (gate PASS, elevated run)**. They are:
- API-AGENT-03 (heartbeat)
- API-INGEST-01/02
- API-AUDIT-01…05
- API-DEV-06/07/08
- API-FOR-06, API-FOR-10

The snapshot is `services/backend/openapi.frozen-m5.json`. M5 also added fields to earlier operations (DeviceOut `lastReportedSeq`, `lastReportedBatchId`, `baselineCapturedAt`; API-DEV-02 `continuity.gaps` and `continuity.unmonitored`); all additive. API-AUDIT-05's `leaf` is derived from the evidence bytes (ADR-001, ACCEPTED).

**Freeze record:** event schema version 1 was frozen on **2026-09-25 at the M5 exit**: the envelope and the 19 event types in `packages/blockos_core/schemas/events/*.v1.json`. `check_interfaces` ("event-schema drift") fails the build when a schema and the docs/16 §3 catalogue disagree. Any change follows the cascade below with a new schema version (v2), never an edit of a v1 file.

**Freeze record:** the 16 operations delivered in M6 were frozen on **2026-09-26 at the M6 exit (gate PASS)**. They are:
- API-AGENT-04 (spool export)
- API-EXP-01…04 (explorer)
- API-FOR-01…05, API-FOR-07/08/09 (investigations, findings, conclude, export)
- API-RPT-01…03 (reports and verified download)

The snapshot is `services/backend/openapi.frozen-m6.json`. M6 also added fields to earlier operations, all additive:
- API-DASH-01: the CTI components and band, `auditIntegrity.lastRunId` and `failedAnchorBatches`
- `/chain/status`: `custodyDeviceStatus`
- forensic run event results: `eventType` and `occurredAt`
- forensic batch results: the anchoring tx and block
- run summaries: `spoolExport`
- API-EXP-02/03: `labels`

An **ACCEPTED** change to a frozen **contract** interface requires the complete cascade, in this order, within one change set:

1. Modify the contract, together with its NatSpec.
2. Regenerate the ABIs (`packages/abi/`) and the deployments; re-run the vector generators if the digests are affected.
3. Update the `blockos_core` bindings and the error mapping (`SOLIDITY_ERROR_TO_BLK`).
4. Update the backend: relayer, indexer projections, read models and migrations if needed.
5. Update the CLI.
6. Update the agent.
7. Update the dashboard: regenerate the TS types; update the decoders.
8. Update the tests: contract, core, integration, API, E2E and demo certification.
9. Update the docs: 03, 04, 05, 08, 16, 25 and the glossary as applicable.

`scripts/check_interfaces` enforces that the snapshots, the docs and the code agree. It fails on any drift.

The same principle applies to the **public API**:
- **additive** changes (a new optional field, a new endpoint) are allowed with a doc update;
- **breaking** changes need an ADR, and the cascade covers backend, dashboard types and tests.

The same applies to the **event schema**: any change creates `schemaVersion = 2`. Version-1 events stay verifiable forever.

## 5. Specification maintenance

- Wording clarifications that do not change semantics may be made at any time, and are recorded in the dev log.
- Every document keeps using the glossary names. The consistency review (§7) is re-run at every milestone exit.

## 6. Specification-phase assumptions (for user review)

These are **resolutions made while writing the specification**. Each one elaborates the frozen baseline without contradicting it. They are listed so that the user can confirm them. None of them changes the frozen architecture. If the user disagrees with one, an ADR is created and the affected documents are updated.

| ID | Assumption / resolution | Where | Rationale |
|---|---|---|---|
| A-01 | Release signing digest includes the domain tag `keccak256("BlockOS.Release.v1")` in addition to the required fields, and hashes `version` with keccak before encoding | 03 §5 | Standard domain separation and fixed-width ABI encoding; all the required fields are still included |
| A-02 | A **release manifest sidecar** (`<file>.blockos.json`) carries the claimed release identity and signature. Without it, the release is resolved by `releaseByFileHash` | 05 §1.2 | The endpoint needs to know which `releaseKey` a downloaded file claims |
| A-03 | The **backend relayer** holds `SECURITY_ADMIN_ROLE` and submits every security-administrator action (not only `enrollDevice`). Accountability comes from RBAC, `chain_actions` and anchored custody records. Per-admin wallets / multi-sig are future work | 10 §1 | Consistent with "backend uses SECURITY_ADMIN authority"; avoids browser wallets in v1 |
| A-04 | **Device epochs**: re-enrolment increments `epoch` and restarts `seq`. The idempotency key `(deviceId, seq)` becomes `(deviceId, epoch, seq)` | 03 §7, 06 §8.1, 24 §8 | Required to handle "sequence reset after reinstall" without weakening continuity |
| A-05 | **Operator seal** (`blockos-agent seal-now`) is added as a third seal trigger, alongside N = 100 and T = 5 min | 06 §7.1, 07 §5 | Deterministic demos and tests; it does not change the frozen N/T rule |
| A-06 | **CUSTODY-LOG** virtual device: human actions are hash-chained and anchored with a dedicated backend custody key (separate from the relayer). It never anchors endpoint batches | 07 §9 | Implements "investigator actions are audit events" for chain of custody |
| A-07 | The on-chain `verifySoftware` never returns BAD_SIGNATURE, because the signature is enforced at registration. BAD_SIGNATURE comes from the off-chain step 5a (manifest and snapshot cross-check). The step order is otherwise identical | 03 §6.6, 05 §3 | On-chain re-verification of a stored, already-verified signature is redundant |
| A-08 | Test-only fault-injection variable `BLOCKOS_TEST_FAULT`, honoured only against `blockos_test`; RPC pause proxy on test-only port 8546 | 14 §1, 17 | Enables FAIL tests without adding runtime configuration |
| A-09 | Demo installers are deterministic, harmless `.cmd` scripts that write a HKCU Uninstall entry | 11 §2.3 | Deterministic hashes; registry-inventory demonstration; no compiled binaries needed |
| A-10 | M2 delivers a **partial** verification engine (4 codes) and `POST /verify`, so that DEMO-2 can be certified in M2 (Part A). The gatekeeper parts of DEMO-2 are certified in M3 (Part B). Likewise, DEMO-7 is split: Part A in M5, Part B in M6 | 13, 15, 19 | Reconciles "M2: Demos 1–2" with "M3: verification engine and gatekeeper" |
| A-11 | Hardhat **2.x** is used (not 3.x), because the specified solidity-coverage and hardhat-toolbox chai workflow targets it | 14 §1 | Tooling compatibility |
| A-12 | `KeyStatus`, `ReleaseStatus`, `PublisherStatus` and `DeviceStatus` have no "none" member; existence uses `bool exists` | README §3.3, 03 | Keeps the frozen enum values exactly |
| A-13 | `approveRelease` additionally requires the publisher to be ACTIVE and the signer key to be ACTIVE | 03 §6.5 | Prevents approving a release that could never verify as TRUSTED; consistent with the trust model |
| A-14 | A key address may belong to only one publisher, ever. Agent addresses are never reused across devices or epochs | 03 §4, §7 | Unambiguous attribution |
| A-15 | The CTI population is **managed inventory** (non-baseline software items). Baseline software present at enrolment is excluded. Rounding is half up | 09 §4, 06 §11 | Otherwise every pre-existing Windows application would count as "unknown" |
| A-16 | Evidence reports are self-contained HTML plus a JSON bundle (PDF by browser print). The HTML file's own hash is stored and shown outside the file | 07 §10 | No extra PDF library; a file cannot contain its own hash |
| A-17 | The dashboard adds `dagre` for graph layout, `jsonschema` is used for schema validation in Python, and `python-dotenv` loads `.env` | 14 §3 | Small, necessary utilities, listed explicitly in the approved-library list |
| A-18 | ALR-22 is defined as **SEQUENCE_GAP**, and it also covers conflicting duplicates (CRITICAL) | 16 §4.3 | Covers the required derived signal SEQUENCE_GAP |
| A-19 | Order-of-checks consequence: a tampered file claiming a PENDING release is **HELD** (NOT_APPROVED), not quarantined. It can never be installed, and after approval it becomes HASH_MISMATCH | 05 §3 note 3 | A direct consequence of the frozen check order; documented rather than changed |

## 7. Specification consistency review record

The review is run after the specification is written and at every milestone exit. The latest result is kept in [README](README.md) and in the dev log.

| Date | Scope | Result | Notes |
|---|---|---|---|
| 2026-09-25 | Initial specification (27 docs + CLAUDE.md, .gitignore, .env.example) | **PASS** | Automated checks: 194/194 referenced test IDs defined; 75 FRs each mapped to module, milestone and existing tests; 120 BLK codes, every reference defined, only the 9 allowed areas; 36/36 Solidity errors and 10/10 VerificationCodes mapped to BLK; ALR-01…24, SCR-01…19 and 77 API IDs all defined; every ATTACK and FAIL has a test; every VerificationCode plus VERIFICATION_UNAVAILABLE is in the decision matrix; every referenced `/api/v1` path exists; no broken doc links; **27/27 Mermaid diagrams parse with Mermaid 11**; forbidden-claim scan finds matches only in negated or "never say" contexts. Fixes made during the review: sequence-diagram semicolons, range-style test references, a WS channel name, ALR-22 defined as SEQUENCE_GAP. |
