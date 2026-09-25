# 17 — Failure and Recovery

This document defines the behaviour for every failure scenario required by the specification, plus the infrastructure failures that follow from the architecture. Each scenario has an ID `FAIL-NN`, a failure-injection method, and a test with the same number (`TEST-FAIL-0NN`, [19 §8](19-test-strategy.md)).

Two principles govern everything here:
- **Fail closed on trust, fail soft on operations** ([02 P6](02-architecture.md)).
- **Never present stale or cached data as a fresh trust verdict.**

---

## 1. Summary

| ID | Failure | Trust impact | Operational impact | Test |
|---|---|---|---|---|
| FAIL-01 | PostgreSQL down | none (verdicts come from the chain) | API 503; the agent spools | TEST-FAIL-001 |
| FAIL-02 | Backend down | none for the gatekeeper | no dashboard; the agent spools | TEST-FAIL-002 |
| FAIL-03 | Blockchain RPC down | **fail closed** (VERIFICATION_UNAVAILABLE) | anchors queue | TEST-FAIL-003 |
| FAIL-04 | Agent down or killed | uncaptured events are lost | the gap is detected | TEST-FAIL-004 |
| FAIL-05 | Audit batch sealing failure | none (atomic) | retry | TEST-FAIL-005 |
| FAIL-06 | Blockchain transaction revert (anchor or relayer) | action not applied | FAILED state + alert | TEST-FAIL-006 |
| FAIL-07 | Duplicate batch | none (idempotent) | none, or a CRITICAL alert if the content conflicts | TEST-FAIL-007 |
| FAIL-08 | Read model diverges from the chain (stale or tampered cache) | none (never used for verdicts) | UI shows the mismatch | TEST-FAIL-008 |
| FAIL-09 | Publisher loses its key | releases signed by the lost key become KEY_REVOKED once it is revoked | re-sign and re-approve | TEST-FAIL-009 |
| FAIL-10 | Signing key compromised | as FAIL-09, plus alerts on installed copies | re-sign and re-approve | TEST-FAIL-010 |
| FAIL-11 | Duplicate software registration | rejected on chain | CLI error | TEST-FAIL-011 |
| FAIL-12 | Sequence reset after agent reinstall | continuity preserved by the epoch mechanism | re-enrolment required | TEST-FAIL-012 |
| FAIL-13 | Duplicate or non-increasing release sequence | rejected on chain | CLI error | TEST-FAIL-013 |
| FAIL-14 | Direct installer execution outside BlockOS | not prevented | detected + alert | TEST-FAIL-014 |
| FAIL-15 | Indexer halted or contracts redeployed | none (verdicts use the chain) | read models frozen, alert | TEST-FAIL-015 |
| FAIL-16 | Relayer transaction timeout or insufficient gas | action not applied | FAILED + alert | TEST-FAIL-016 |

## 2. Detailed scenarios

### FAIL-01 — PostgreSQL down
- **Injection:** `Stop-Service postgresql-x64-16` (or the Docker fallback: `docker stop blockos-pg`).
- **Detection:**
  - The backend DB pool raises an error, which is reported as `BLK-DB-001`.
  - `GET /health/ready` returns 503 with `db: down`.
  - The agent receives 503 from ingest.
- **Behaviour:**
  - Every API endpoint that needs the DB returns 503 `BLK-DB-001`. `POST /verify` also returns 503, because results cannot be stored. Nothing is ever answered from memory as if it were persisted.
  - **The agent keeps gatekeeping**: `evaluate()` reads the chain directly (P5/P6). It also keeps chaining, sealing and anchoring with the device key.
  - The outbox accumulates EVENTS, BATCH and VERIFICATION items, with backoff up to 5 min.
  - The indexer pauses. It keeps no in-memory backlog; it resumes from `indexer_state`.
- **Recovery:**
  - When the DB is back, the indexer catches up from `last_indexed_block`.
  - The agent outbox replays in `seq` order. Ingest is idempotent on `(deviceId, epoch, seq)`, batches on `batchId` and results on `resultId`.
  - Alert rules run on the replayed rows, so ALR-* are raised with a delay but never lost.
- **User-visible state:** the dashboard shows the full-page error "Backend database unavailable (BLK-DB-001)", with a retry every 10 s. `blockos-agent status` shows `backend: UNAVAILABLE, outbox: n`.
- **Test (TEST-FAIL-001):**
  1. Stop PG.
  2. Drop an approved installer, then a tampered one.
  3. Assert the local verdicts are TRUSTED and HASH_MISMATCH, that the anchor txs succeed, and that the outbox is > 0.
  4. Start PG.
  5. Assert that within 60 s every event, batch and result is ingested exactly once and ALR-01 exists once.

### FAIL-02 — Backend down
- **Injection:** stop the uvicorn process.
- **Detection:** the agent's HTTP calls are refused, the heartbeat fails, and the dashboard fetches fail.
- **Behaviour:**
  - The agent behaves as in FAIL-01. **Enrolment** cannot complete, so `enroll` keeps polling.
  - Relayer actions cannot be requested.
  - The **CLI is unaffected**, because it talks to the chain directly. Publishers can still register releases, which the indexer picks up later.
- **Recovery:**
  - When the backend restarts, the indexer catches up.
  - Health derivation resumes. A device whose last heartbeat is older than 10 min becomes OFFLINE until its next heartbeat. That is a false positive caused by backend downtime.
  - To avoid raising ALR-14 for backend downtime, the health monitor skips OFFLINE transitions for the first **2 minutes after backend start** (grace period) and records `BLK-AGENT-003` only if no heartbeat arrives within the grace period.
- **User-visible state:** the dashboard shows "Cannot reach BlockOS backend". The agent shows `backend: UNAVAILABLE`.
- **Test (TEST-FAIL-002):** kill the backend, register release #2 through the CLI, restart, and assert that the read model shows #2 PENDING and that no ALR-14 was raised during the grace period.

### FAIL-03 — Blockchain RPC down
- **Injection:** stop `npx hardhat node`. *Note:* the Hardhat node keeps state in memory, so tests use a **state-preserving pause**: `scripts/chain_ctl.ps1 pause|resume` blocks port 8545 with a local TCP proxy (`scripts/rpc_proxy.py`). Components point at the proxy port 8546 during failure tests only. This avoids losing chain state.
- **Detection:** `ChainReader` gets a timeout or refused connection → `BLK-CHAIN-001` / `002`.
- **Behaviour:**
  - The gatekeeper puts new installers in `PENDING_CHAIN` and **fails closed**: `blockos install` refuses, and there is no cached verdict.
  - `POST /verify` returns 503 VERIFICATION_UNAVAILABLE.
  - Batches stay PENDING_ANCHOR. The attempt counter does not increase for connectivity errors.
  - Relayer actions stay QUEUED; there is no send.
  - The indexer pauses.
  - The dashboard shows the chain-offline banner and disables chain actions. Fresh reads show ⧗.
  - ALR-09 is raised per device per hour, and ALR-23 after 60 s.
- **Recovery:**
  - PENDING_CHAIN files are re-verified every 30 s.
  - Anchors are sent in order, and `previousBatchRoot` linkage keeps continuity.
  - Queued relayer actions are submitted in FIFO order after a fresh simulation.
  - The indexer catches up.
  - ALR-09 and ALR-23 auto-resolve.
- **User-visible state:** the installer shows "Verification unavailable — held (fail closed)". The Security Center Blockchain card turns red.
- **Test (TEST-FAIL-003):** pause the proxy, drop an approved installer, and assert PENDING_CHAIN and install refused. Call `/verify` and assert 503. Resume and assert TRUSTED within 45 s, all batches ANCHORED, and the alerts auto-resolved.

### FAIL-04 — Agent down (stopped or killed)
- **Injection:** `Stop-Process -Name python -Force` for the agent PID (a kill), or `blockos-agent` Ctrl+C (clean).
- **Detection:**
  - The backend health monitor marks the device WARNING at ≥ 60 s (ALR-13) and OFFLINE at ≥ 10 min (ALR-14).
  - After a kill: `AGENT_STARTED.previousShutdownClean = false` (ALR-24) when the agent returns.
  - After a clean stop: an AGENT_STOPPED event is followed by AGENT_STARTED.
  - When the agent returns, the backend compares the heartbeat `lastSeq` with its ingested seq. Any events missing from the ingest stream arrive through the outbox. A *seq gap on chain* is impossible because of the contract continuity rule.
- **Behaviour:** events that happened while the agent was down are **not captured**, and BlockOS makes no claim about them. The investigation view marks the time between the last event before the stop and AGENT_STARTED as an **"unmonitored interval"** in SCR-15 and SCR-14.
- **Recovery:** the agent resumes from `agent_state`, seals and anchors any open batch, and flushes its outbox.
- **User-visible state:** the device shows WARNING or OFFLINE, and the timeline shows the unmonitored interval, hatched.
- **Test (TEST-FAIL-004):** kill the agent, wait past 60 s (WARNING and ALR-13) and past 10 min (OFFLINE and ALR-14; the test uses `agent.test.toml` and a backend test config with thresholds scaled ×0.1), restart, and assert AGENT_STARTED with `previousShutdownClean=false`, ALR-24, and the unmonitored interval exposed by API-DEV-02.

### FAIL-05 — Audit batch sealing failure
- **Injection:** the test hook `BLOCKOS_TEST_FAULT=seal_after_merkle` raises an exception after the Merkle root is computed but before commit.
- **Detection:** the exception is caught and `BLK-AGENT-006` is logged.
- **Behaviour:** the sealing transaction rolls back completely. There is no batch row, and `events.batch_id` is unchanged. The open batch stays open.
- **Recovery:** the next sealer tick (5 s) retries and produces the **same** batchId and root, because it is deterministic over the same events.
- **User-visible state:** nothing, unless it fails three times in a row, in which case the heartbeat status becomes DEGRADED (ALR-24).
- **Test (TEST-FAIL-005):** inject a single fault and assert exactly one batch with the expected root, and no gaps.

### FAIL-06 — Blockchain transaction revert
- **Anchor revert:**
  - The decoded custom error is stored.
  - The batch retries at 10 s, 30 s and 90 s, then becomes FAILED_ANCHOR (ALR-16, `BLK-ANCHOR-001` plus the specific code).
  - `PreviousRootMismatch` and `SequenceDiscontinuity` trigger a resync from `getDevice()` ([06 §7.2](06-endpoint-agent.md)).
  - Later batches wait, because anchoring is strictly ordered.
- **Relayer revert:**
  - The `eth_call` simulation normally catches it before sending, and the ChainAction becomes FAILED with the decoded error and its BLK code.
  - If the revert happens on chain, the receipt status is 0 and the action becomes FAILED with the decoded error.
  - The UI shows "Failed: BLK-CHAIN-130 InvalidReleaseStatus(current=APPROVED)".
- **Recovery:**
  - FAILED_ANCHOR: the operator runs `blockos-agent status --retry-anchor <batchId>` after the cause is fixed (for example after re-enrolment).
  - A relayer action is re-requested by the user with a new Idempotency-Key.
- **Test (TEST-FAIL-006):**
  1. Unenroll the device (so anchors revert with `DeviceNotActive`).
  2. Seal a batch and assert FAILED_ANCHOR after 3 attempts, ALR-16 raised, and no later batch anchored.
  3. Re-enrol, which starts a new epoch, and assert the old epoch's FAILED batch is reported as a forensic `NOT_ANCHORED` gap.
  4. Relayer: approve an already-approved release and assert FAILED with BLK-CHAIN-130 and no tx sent.

### FAIL-07 — Duplicate batch
- **Cause:** the agent lost the receipt (for example it crashed after sending) and re-sends the same batch.
- **Detection:** the contract reverts with `BatchExists` (the duplicate check comes before the continuity checks).
- **Behaviour:** the agent reads `getBatch(batchId)`:
  - The same root → ANCHORED (an idempotent success; the tx hash comes from the `BatchAnchored` log lookup).
  - A different root → FAILED_ANCHOR, `BLK-ANCHOR-002`, ALR-16 escalated to CRITICAL. That would mean two different batch contents for the same seq range, which indicates spool tampering or a bug.
- **Backend:** `POST /ingest/batches` is idempotent on `batchId`.
- **Test (TEST-FAIL-007):** send the same anchor twice and assert a single on-chain batch and the agent state ANCHORED. Forge a different root with the same batchId and assert the CRITICAL path.

### FAIL-08 — Read model diverges from the chain
- **Cause:** indexer lag, or a malicious edit of `releases.status` in PostgreSQL.
- **Behaviour:**
  - Verdicts are unaffected: `evaluate()` never reads the database (NFR-011).
  - Detail screens compare `chainState` (fresh) with the read model and show "⚠ read model differs from chain" when they differ.
  - The indexer never overwrites a read model from the database; it only applies chain events.
  - `scripts/reindex` rebuilds the read models from `deployBlock`.
- **Test (TEST-FAIL-008):** set `releases.status='APPROVED'` directly in the database for a PENDING release, then call `/verify` and the gatekeeper, and assert `NOT_APPROVED`. Assert that `API-REL-02` returns a mismatch flag.

### FAIL-09 — Publisher loses its key
- **Detection:** the publisher reports the loss out of band.
- **Behaviour and recovery:**
  1. The SECURITY_ADMINISTRATOR runs `addKey(PUB, newKey)`.
  2. Then `revokeKey(lostKey, LOST, newKey)`.
  3. Every release signed by the lost key now verifies as `KEY_REVOKED` (strict policy).
  4. The publisher runs `blockos-publish resign` for each affected release that should stay trusted, using the new key. Each goes back to PENDING and needs re-approval.
  5. Installed copies raise ALR-10 until they are re-approved, then auto-resolve.
- **User-visible state:** the key shows REVOKED (LOST) with a replacement link. The Trust Graph shows re-sign edges.
- **Test (TEST-FAIL-009):** run the full flow and assert the verdict sequence KEY_REVOKED → NOT_APPROVED → TRUSTED.

### FAIL-10 — Signing key compromised
- Same mechanics as FAIL-09, with reason `COMPROMISED`.
- Additional guidance, shown on SCR-03 when reason = COMPROMISED:
  - review every release the key signed (listed through `API-KEY-03`);
  - revoke any release not made by the legitimate publisher, instead of re-signing it (the attacker may have registered releases, which the chain attributes to that key);
  - re-sign only releases confirmed genuine.
- **Test (TEST-FAIL-010):** with KEY-A, register a rogue release #4, then revoke KEY-A. Assert that #4 → KEY_REVOKED, and after `revokeRelease(#4)` → RELEASE_REVOKED. Assert that genuine #2 re-signed and re-approved → TRUSTED. Same as DEMO-6 plus the rogue release.

### FAIL-11 — Duplicate software registration
- **Detection:** `registerSoftware` reverts with `SoftwareExists` → `BLK-CHAIN-120`.
- **Behaviour:** the CLI prints "Software SW-001 is already registered (by PUB-001 at block 9)" and exits with code 3. No state changes.
- **Test (TEST-FAIL-011):** register SW-001 twice and assert the revert, the error decoded by the CLI, and exit code 3.

### FAIL-12 — Sequence reset after agent reinstall
- **Detection:** the reinstalled agent has no spool and no key.
  - If an operator copies back an old key without its state, the agent refuses to run (`BLK-AGENT-002`).
  - A fresh enrolment request for a deviceId that is still ACTIVE → `BLK-ANCHOR-010` (409) with the hint "disable device first".
- **Behaviour and recovery:**
  1. The SYSTEM_ADMINISTRATOR disables the old device (`unenrollDevice`).
  2. They approve the new request.
  3. `enrollDevice` gives it `epoch + 1`.
  4. The agent emits SEQUENCE_RESET (seq 1 of the new epoch), then AGENT_STARTED.
  5. ALR-15 is raised.
  6. Earlier epochs stay verifiable, and their unanchored tail (if any) is reported as NOT_ANCHORED.
- **Test (TEST-FAIL-012):** delete the spool and key, re-enrol and assert epoch 2, SEQUENCE_RESET at seq 1, ALR-15, and that forensic runs over epoch 1 still verify.

### FAIL-13 — Duplicate or non-increasing release sequence
- **Detection:** `registerRelease` reverts with `SequenceNotIncreasing(given, last)` → `BLK-CHAIN-124`. A stale `previousReleaseKey` reverts with `PreviousReleaseMismatch` → `BLK-CHAIN-125`.
- **Behaviour:** the CLI explains "Release sequence must be > 2 (last registered). Next sequence: 3; previousReleaseKey: 0x…" and exits with code 3.
- **Test (TEST-FAIL-013):** register seq 2 twice, and register seq 1 after 2. Assert both reverts and the decoded messages.

### FAIL-14 — Direct installer execution outside BlockOS
- **Behaviour:** BlockOS **does not prevent** it. That is a documented limitation.
- **Detection:**
  1. If the file was staged, its original is gone from Downloads (it was moved). A user would have to run it from staging or quarantine, or from a copy. The ProcessCollector (admin) sees the process path and hash, and a match with a QUARANTINED, HELD or PENDING_CHAIN hash emits `UNVERIFIED_EXECUTION` (ALR-11).
  2. Unstaged installers (from an unwatched folder, or run before staging) that have an installer extension and no TRUSTED verification also emit `UNVERIFIED_EXECUTION`.
  3. Resulting software appears through registry polling → SOFTWARE_INSTALLED, not baseline, not managed → ALR-12.
  4. Without admin rights (ProcessCollector disabled), only (3) applies. The collector matrix shows the reduced coverage.
- **Test (TEST-FAIL-014):**
  1. Copy a quarantined demo installer to the Desktop and run it with `cmd /c`.
  2. Assert UNVERIFIED_EXECUTION with `matchedState=QUARANTINED` and ALR-11.
  3. Assert the registry entry leads to SOFTWARE_INSTALLED and ALR-12.
  4. Repeat without admin and assert that only ALR-12 appears.

### FAIL-15 — Indexer halted or contracts redeployed
- **Detection:** a parent-hash mismatch (`BLK-CHAIN-008`), or a deployments hash mismatch (`BLK-CHAIN-009`).
- **Behaviour:** the indexer stops and ALR-23 is raised as HIGH. Read models freeze, and the dashboard shows "⚠ indexer halted". Verdicts, gatekeeping and anchoring are unaffected.
- **Recovery:** `scripts/reset_dev`. A redeploy means a new trust root. There is no automatic migration of trust state, by design ([03 §1](03-smart-contracts.md)).
- **Test (TEST-FAIL-015):** restart Hardhat (which loses its state), redeploy, and assert that the backend refuses to index with `BLK-CHAIN-009`.

### FAIL-16 — Relayer transaction timeout or insufficient gas
- **Detection:** no receipt within 60 s (`BLK-CHAIN-006`), or `insufficient funds` (`BLK-CHAIN-007`).
- **Behaviour:** the ChainAction becomes FAILED with the code. ALR-23 is raised as HIGH for insufficient funds. `GET /chain/status` shows the relayer balance.
- **Recovery:** in dev, `scripts/fund_accounts`. For a timeout, the relayer re-checks the nonce: if the tx was later mined, the action is corrected to CONFIRMED during the next reconciliation pass (every 30 s for actions FAILED with `BLK-CHAIN-006` in the last hour).
- **Test (TEST-FAIL-016):** drain the relayer balance with `hardhat_setBalance`, request approval, and assert FAILED `BLK-CHAIN-007` and ALR-23.

## 3. Expected system state matrix (during and after failure)

| Component ↓ / Failure → | PG down | Backend down | Chain down | Agent down |
|---|---|---|---|---|
| Gatekeeper verdicts | ✓ normal | ✓ normal | ⧗ PENDING_CHAIN (fail closed) | ✕ none |
| `blockos install` | ✓ | ✓ | ✕ refused | ✕ (the agent's CLI is part of the agent package; it still works if the agent is stopped, verifying directly) |
| Event capture and chaining | ✓ | ✓ | ✓ | ✕ **lost** |
| Anchoring | ✓ | ✓ | ⧗ queued | ✕ (resumes later for captured events) |
| Upload | ⧗ outbox | ⧗ outbox | ✓ | ✕ |
| Dashboard | ✕ DB error | ✕ | ✓ (offline banner, stale marks) | ✓ device WARNING/OFFLINE |
| Relayer actions | ✕ | ✕ | ⧗ queued (UI disables new ones) | ✓ |
| Indexer | paused | stopped | paused | ✓ |
| After recovery | idempotent replay | catch-up, grace period | re-verify, ordered anchors | resume, gap shown, ALR-13/14/24 |
