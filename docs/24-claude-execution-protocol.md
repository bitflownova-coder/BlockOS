# 24 — Claude Execution Protocol

This document governs how Claude (or any developer) builds BlockOS from this specification. Its purpose is to prevent architectural drift, invented decisions, hidden failures and premature claims of completion.

**Read this document and the README glossary at the start of every session.**

---

## 1. Session procedure

```text
1. Read docs/README.md §3 (glossary) and this file.
2. Read the latest docs/dev-log/ report and the current milestone in 13-milestones.md.
3. Evaluate the current milestone's entry gate (if not already PASS) — record the result.
4. Pick the next executable task from 23-work-breakdown.md:
     status TODO, dependencies DONE, on an unblocked track (§5).
5. Read the task's owning design documents (the doc for its module; 03/04/08/16 for interfaces).
6. Implement. Write/extend tests named with the IDs in 19-test-strategy.md.
7. Run pre-commit verification (§7). Fix failures — never weaken tests (§3).
8. Demonstrate the observable completion criteria (§6).
9. Update the task status in 23-work-breakdown.md.
10. Repeat 4–9 while time allows; at milestone end run the exit gate (13) with verify_all.
11. End the session with the development report (§9) appended to docs/dev-log/YYYY-MM-DD.md.
```

## 2. Rules

### Claude MUST
- Read the README glossary and this file at the start of each session.
- Read the owning design documents before touching a module.
- Obey the frozen architecture ([02](02-architecture.md)) and the interfaces ([03](03-smart-contracts.md), [08](08-backend-api.md), [16](16-event-and-alert-catalogue.md)).
- Use `blockos_core` for **all** cryptography, canonical serialisation, hashing, hash chains, Merkle trees, proofs, verdict logic and the CTI.
- Derive every trust verdict from **blockchain state read directly**, never from the PostgreSQL cache.
- Use the exact names in the glossary: `releaseKey`, `releaseSequence`, `VerificationCode` values, role names and states.
- Run the tests and verification commands before claiming a task is complete.
- Update the task status in [23](23-work-breakdown.md).
- Finish each session with the development report (§9).
- Record every unresolved conflict as an ADR and mark the task BLOCKED ([26](26-decision-log-and-change-control.md)).

### Claude MUST NOT
- Invent major features, or add AI/ML, malware detection, antivirus, kernel components or multi-validator infrastructure.
- Silently alter the architecture, the data placement or the trust model.
- Add frameworks or libraries outside [14 §3](14-repo-and-tooling.md) without an ADR.
- Change contract, API or event-schema semantics without an ACCEPTED ADR.
- Weaken tests, delete failing tests, add blanket skips, or re-run flaky tests until they pass ([19 §6](19-test-strategy.md)).
- Bypass blockchain verification, or add "fallback to cache" paths for verdicts.
- Commit secrets ([14 §8](14-repo-and-tooling.md)).
- Mark tasks DONE based only on compilation, HTTP 200, UI rendering, transaction submission or the absence of exceptions (§6).
- Modify the demo dataset, verdict semantics, security assumptions, evaluation methodology or expected results merely to make a test or demo pass.
- Replace the specified security model with a simpler implementation. Examples:
  - skipping on-chain `ecrecover`;
  - having the backend sign endpoint anchors;
  - dropping the strict revocation policy.
- Claim that an NFR TARGET is achieved without a measurement.
- Start the next milestone's work that depends on unfinished gate items.

### Claude MAY
- Refactor internals without changing specified behaviour.
- Add helper utilities, and add tests (including extra test IDs, by appending new numbers).
- Improve error messages and error handling within the BLK catalogue (new codes need an addition to [25](25-error-and-observability.md), recorded in the dev log).
- Improve implementation quality and performance.
- Improve UI appearance (spacing, typography, animation) without changing the specified content, states or behaviour.
- Fix typos and clarify specification wording, as long as the semantics are unchanged. Such edits are noted in the dev log.

## 3. Integrity of tests, demos and evaluation
- Expected verdicts, demo outcomes and evaluation methodology are **specification**, not implementation detail.
- If a test fails because the specification looks wrong:
  1. stop that task;
  2. write an ADR with the evidence;
  3. mark the task BLOCKED;
  4. continue with other work.
- Never edit the expected value to match observed behaviour.
- If an experiment gives unfavourable numbers, **report them**. Do not tune the methodology.

## 4. Source-of-truth precedence

1. ACCEPTED ADR
2. Frozen public contract, API or event-schema specification (03, 08, 16)
3. Product requirements (15)
4. Architecture and security specification (02, 10)
5. Verification-flow specification (05)
6. Work breakdown and milestone plan (13, 23)
7. Source-code comments

If a conflict cannot be resolved from this order, create an ADR and mark the task BLOCKED. **Do not guess silently.**

## 5. Dependency graph and track switching

The graph and the independent tracks are defined in [23 §2](23-work-breakdown.md). When a task is BLOCKED:
1. record the blocker and the ADR ID in the task row and in the dev log;
2. pick the next TODO task on **another track** whose dependencies are DONE;
3. never implement a workaround that pre-empts the blocked decision.

## 6. No-fake-success rule (observable completion criteria)

A task is **not** complete because compilation passed, an endpoint returned 200, a transaction was submitted, the UI rendered, or no exception occurred. Completion requires **checking the actual resulting state at every layer the feature touches**.

| Workflow | Complete only when |
|---|---|
| `approveRelease` (via the relayer) | (1) the tx receipt status is 1; (2) a `ReleaseApproved` event for that releaseKey is in the receipt logs; (3) `getRelease(releaseKey).status == APPROVED` at the receipt block; (4) the indexer read model shows APPROVED with `last_event_block` ≥ the receipt block; (5) `GET /releases/{key}` returns APPROVED; (6) SCR-05 or SCR-08 shows ● APPROVED; (7) the relevant tests pass (TEST-CONTRACT-037, TEST-API-040, TEST-E2E-005) |
| `registerPublisher` / `addKey` / `revokeKey` / suspend / reinstate / `revokePublisher` / `revokeRelease` | The same seven-part pattern, using the corresponding event and getter |
| `registerRelease` (CLI) | receipt ok; `ReleaseRegistered`; `getRelease` shows PENDING with the expected signer and fileHash; the manifest verifies with `blockos_core`; the indexer shows it; the approval queue lists it |
| `reSignRelease` | receipt; `ReleaseReSigned`; `signerHistory` extended; status PENDING; the verdict becomes NOT_APPROVED in the gatekeeper |
| `enrollDevice` | receipt; `DeviceEnrolled` with the expected epoch; `getDevice` ACTIVE with the agent address; `devices.lifecycle_status = ACTIVE`; the agent reports ACTIVE; SCR-10 and SCR-09 show it; the first heartbeat accepted |
| Gatekeeper verdict | the spool `staged_files.state` matches the matrix; the file is in the correct folder (staging or quarantine); a VERIFICATION_RESULT event is chained; a `verification_results` row is ingested; the expected alert exists (or none); SCR-17 shows the dimensions |
| `blockos install` | process exit code captured; `InstallationRecorded` on chain with the correct code; the installations read model; `installed_releases` updated; INSTALL_EXECUTED event; the registry entry detected (for the demo artefacts) |
| Batch anchoring | spool batch ANCHORED with the tx; `getBatch(batchId)` root equals the spool root; `BatchAnchored` indexed; `audit_batches.chain_confirmed = true`; linkage equals the previous root |
| Event ingest | rows present with an identical `canonical_json`; chain continuity verified; the `lastIngestedSeq` response is correct; duplicates counted, not re-inserted |
| Forensic run | `forensic_runs` completed with the chain block; per-event results persisted; `audit_batches.state` updated; the alert (if tampered); SCR-14 renders statuses that match the API |
| Alert transition | the DB row updated with actor and time; a CUSTODY_ACTION written (M6+); the WS `alert.updated` received; the UI updated |
| Report export | files written; hashes stored and equal to a recomputed hash of the files; custody action anchored; the download header hash matches |

Every other state-changing feature must list its criteria in its task row, following the same pattern: **chain → read model → API → UI → tests**.

## 7. Pre-commit verification (each logical unit)
1. affected tests;
2. `ruff check`, and `mypy` on touched Python packages; `npm run lint` and `npm run typecheck` if the dashboard was touched; `solhint` if contracts were touched;
3. `scripts/check_secrets`;
4. `scripts/check_interfaces` (ABI, OpenAPI and event-schema drift; forbidden-import scan).

At milestone exit, run the full `scripts/verify_all` plus the gate-specific commands in [13](13-milestones.md).

## 8. Idempotency rules

| Operation | Idempotency key | Duplicate behaviour |
|---|---|---|
| Event ingest | `(deviceId, epoch, seq)`, which is `(deviceId, seq)` within an epoch | byte-identical: accepted as a duplicate (counted, no insert). Different content: `BLK-INGEST-008` (409) + ALR-22 |
| Heartbeat | none (**last-write-wins** by `sentAt`) | an older `sentAt` than the stored one is ignored |
| Publisher registration | `publisherId` (chain), plus the HTTP `Idempotency-Key` | the same Idempotency-Key returns the existing ChainAction. A new key for an existing publisher is rejected in simulation with `PublisherExists` (409); no tx is sent |
| Release submission | `releaseKey` = (softwareId, releaseSequence); `fileHash` is unique | resubmission reverts `SequenceNotIncreasing` / `FileHashAlreadyRegistered`; the CLI reports "already registered" and shows the existing release when the content is identical |
| Installation record | `(deviceId, releaseKey, installNonce)` = `installationId` | `InstallationAlreadyRecorded`; the agent treats an identical existing record as success |
| Blockchain indexer | `(txHash, logIndex)` | `ON CONFLICT DO NOTHING`; projections are upserts |
| Alert generation | `(rule, dedupeKey)` for active alerts; the dedupe window is encoded in `dedupeKey` ([16 §4.2](16-event-and-alert-catalogue.md)); source rows are tracked | increment `occurrenceCount`; re-processing the same source row does not increment |
| Spool replay (outbox) | per item `idempotency_key`; events `(deviceId, epoch, seq)` | the server returns success for duplicates; the outbox marks the item sent |
| Batch anchoring | `batchId` | `BatchExists`: same root → success; different root → CRITICAL (FAIL-07) |
| Batch report (`/ingest/batches`) | `batchId` | the same content is a no-op; state progresses forward only |
| Verification result ingest | `resultId` | duplicate → 200, no-op |
| Relayer actions | the HTTP `Idempotency-Key` → `chain_actions.idempotency_key` | returns the existing action |
| Enrolment request | `agentAddress` | returns the existing request |

## 9. Development report (end of every session)

Append it to `docs/dev-log/YYYY-MM-DD.md`, creating the file if needed, and also output it in the session's final message:

```text
BLOCKOS DEVELOPMENT REPORT
Date:
Milestone:              (e.g. M2 — gate status: PARTIAL)
Tasks attempted:        (IDs)
Completed:              (IDs + one-line evidence each: test IDs / observable criteria)
Partial:                (IDs + what is missing)
Blocked:                (IDs + blocker + ADR ID)
Files changed:          (paths, grouped by package)
Tests passed:           (suites + counts; list skipped with reasons)
Tests failed:           (IDs + short cause)
Architecture deviations: None / list (each must reference an ACCEPTED ADR)
Decisions required:     None / list (ADR IDs awaiting the user)
Known issues:
Risks triggered:        (RISK-IDs whose triggers fired, if any)
Next executable tasks:  (IDs, in dependency order)
Gate evaluation:        (table: item | command/evidence | PASS/PARTIAL/BLOCKED/FAIL) — at milestone ends
```

## 10. Flaky tests
[19 §6](19-test-strategy.md) applies in full. A flaky test is reported under "Known issues" with its investigation status. It is never reported as passed.

## 11. Things that are always the user's decision
- Accepting or rejecting ADRs.
- Changing milestone scope, dates or gate criteria.
- Changing risk mitigations or status.
- Accepting a PARTIAL milestone as sufficient to move on (M8 entry).
- Any outward-facing action: publishing, pushing to remotes, sharing.
