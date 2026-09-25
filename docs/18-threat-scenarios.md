# 18 — Threat Scenarios

This document describes each attacker scenario in the same structure:
- the attacker's **goal**;
- the **steps** they take;
- how BlockOS **detects** it;
- how BlockOS **responds**;
- the **remaining limitation**;
- the **test and demo** that prove the behaviour.

Mitigation IDs refer to the design documents. The STRIDE summary is in [10 §6](10-security-rbac.md).

---

## 1. Scenario catalogue

| ID | Attack | Primary defence | Verdict / result | Tests | Demo |
|---|---|---|---|---|---|
| ATTACK-01 | Tampered installer | fileHash vs on-chain release | HASH_MISMATCH → quarantine | TEST-AGENT-012, TEST-CORE-022, TEST-DEMO-003 | DEMO-3 |
| ATTACK-02 | Fake software update | Release registry (no record) | UNKNOWN_RELEASE → quarantine | TEST-CORE-021, TEST-DEMO-004 | DEMO-4 |
| ATTACK-03 | Compromised signing key | Key revocation (strict policy) | KEY_REVOKED; re-sign plus re-approval | TEST-CONTRACT-011, TEST-FAIL-010, TEST-DEMO-006 | DEMO-6 |
| ATTACK-04 | Revoked software still circulating | Release revocation + re-evaluation | RELEASE_REVOKED; ALR-10 on installed copies | TEST-CORE-027, TEST-INT-020, TEST-DEMO-006 | DEMO-6 |
| ATTACK-05 | DB audit row modified | Event hash, column check, chain, anchor | TAMPERED (localised) | TEST-TAMPER-001, TEST-DEMO-007 | DEMO-7 |
| ATTACK-06 | Audit event deleted | Seq range from the anchor + chain | MISSING, then CHAIN_INVALID | TEST-TAMPER-002 | DEMO-7 (variant) |
| ATTACK-07 | Fake audit event inserted | Chain + anchored count + device-signed ingest | CHAIN_INVALID / batch TAMPERED; forged submission rejected | TEST-TAMPER-003, TEST-API-071, TEST-CONTRACT-055 | — |
| ATTACK-08 | Audit events reordered | Hash chain | CHAIN_INVALID from the first swapped seq | TEST-TAMPER-004 | — |
| ATTACK-09 | Agent killed | Heartbeat, continuity, unclean-stop flag | WARNING/OFFLINE, ALR-13/14/24, unmonitored interval | TEST-FAIL-004 | — |
| ATTACK-10 | PostgreSQL fully compromised | Chain-authoritative verification; anchors | Verdicts unaffected; consistent rewrite → batch TAMPERED | TEST-TAMPER-005, TEST-FAIL-008 | DEMO-7 (discussion) |
| ATTACK-11 | Blockchain unavailable | Fail closed | VERIFICATION_UNAVAILABLE; no install | TEST-FAIL-003 | — |
| ATTACK-12 | Unauthorised publisher registration or release | `SECURITY_ADMIN_ROLE`; `ecrecover` + `isActiveKeyOf` | Transaction reverts | TEST-CONTRACT-005, TEST-CONTRACT-031, TEST-CONTRACT-032, TEST-DEMO-004 | DEMO-4 |
| ATTACK-13 | Downgrade or rollback | `releaseSequence` vs installed | DOWNGRADE → quarantine | TEST-CORE-029, TEST-DEMO-005 | DEMO-5 |

## 2. Scenarios

### ATTACK-01 — Tampered installer
- **Goal:** get a modified installer (with a backdoor) installed while it looks like genuine NovaEditor 1.0.0.
- **Steps:**
  1. Obtain the genuine installer and its manifest.
  2. Modify the bytes.
  3. Deliver both (mirror site, shared drive, email).
- **Detection:** the gatekeeper computes SHA-256 and resolves the release through the manifest. Steps 1–5a pass; **step 5b** (the observed hash differs from the on-chain `fileHash`) fails.
- **Response:**
  - Verdict HASH_MISMATCH and QUARANTINED.
  - ALR-01 CRITICAL, with the expected and actual hash shown.
  - `blockos install` refuses.
  - A VERIFICATION_RESULT event is anchored.
- **Variant 3b:** the attacker also edits the manifest `fileHash`. Step 5a fails because the manifest metadata no longer matches the chain, giving BAD_SIGNATURE (ALR-02 CRITICAL).
- **Limitation:** if the user bypasses the gatekeeper, the install is not prevented, but it is detected as FAIL-14 (UNVERIFIED_EXECUTION).
- **Tests / demo:** TEST-AGENT-012, TEST-CORE-022, TEST-CORE-023 (3b), TEST-DEMO-003; DEMO-3.

### ATTACK-02 — Fake software update
- **Goal:** trick users with a "critical NovaEditor 1.2.0 security update" built by ShadowWare.
- **Steps:**
  1. Build `NovaEditor-1.2.0-setup.cmd`.
  2. Write a manifest that claims SW-001 #3.
  3. Sign it with the ShadowWare key.
  4. Distribute it.
- **Detection:** `releaseKey(SW-001, 3)` does not exist on chain, so step 1 gives UNKNOWN_RELEASE. The authenticity dimension also shows INVALID, because the signer is in no signer history.
- **Response:** quarantine; ALR-03 HIGH; the user message says "This release does not exist in the trusted release registry".
- **Limitation:** BlockOS does not stop phishing in general. It stops the user from *trusting* the fake update, when the update is installed through the gatekeeper.
- **Tests / demo:** TEST-CORE-021, TEST-DEMO-004; DEMO-4.

### ATTACK-03 — Compromised signing key
- **Goal:** use the stolen KEY-A to publish a malicious release that looks authentic.
- **Steps:**
  1. Steal KEY-A.
  2. Call `registerRelease` for SW-001 #4 with malicious content. This **succeeds**, because the key is ACTIVE.
  3. The release is PENDING until a security administrator approves it.
- **Detection:**
  - Before approval, the release stays PENDING and verifies as NOT_APPROVED (held). Security administrators see an unexpected entry in the approval queue.
  - After the compromise is reported, `revokeKey(KEY-A, COMPROMISED, KEY-B)` makes every release signed by KEY-A verify as KEY_REVOKED.
- **Response:**
  - Rogue releases are revoked.
  - Genuine ones are re-signed with KEY-B and re-approved.
  - Installed copies raise ALR-10.
- **Limitation:**
  - If a security administrator *approves* the rogue release before the compromise is known, it is trusted until the key is revoked. That is the "malicious but approved" out-of-scope case, but it remains attributable: signer, `approvedBy` and the custody record.
  - The strict policy also disrupts genuine releases until they are re-signed.
- **Tests / demo:** TEST-CONTRACT-011, TEST-FAIL-010, TEST-DEMO-006; DEMO-6.

### ATTACK-04 — Revoked software still circulating
- **Goal:** keep distributing and installing NovaEditor 1.2.0 after it was revoked as vulnerable.
- **Detection:**
  - New installs fail at step 2 with RELEASE_REVOKED.
  - Installed copies are re-evaluated when the `ReleaseRevoked` event is indexed and become RELEASE_REVOKED, raising ALR-10 HIGH.
- **Response:** quarantine new copies; alert on installed copies; the CTI U-component drops.
- **Limitation:** BlockOS does not uninstall software automatically. Remediation is manual.
- **Tests / demo:** TEST-CORE-027, TEST-INT-020, TEST-DEMO-006; DEMO-6.

### ATTACK-05 — Database audit row modified
- **Goal:** hide evidence. For example, change a `SERVICE_INSTALLED` event's `imagePath`, or change an event's `payload` in PostgreSQL.
- **Steps:** as a DBA, disable the protective trigger (simulated with `blockos_allow_tamper()`) and then `UPDATE audit_events SET payload=… WHERE …`.
- **Detection:**
  - The column check (step 2b) or the hash check (2c) marks the event TAMPERED.
  - The batch Merkle root is still intact, because it is computed from stored `event_hash` values. If the attacker also edits `event_hash`, the root differs from the on-chain root and the batch is TAMPERED.
  - ALR-17 CRITICAL is raised.
- **Response:** the Forensic Integrity View pinpoints the seq, and the investigation records the finding.
- **Limitation:** the original content cannot be recovered from the chain, which holds only hashes. It can be recovered from the agent spool if it is still retained.
- **Tests / demo:** TEST-TAMPER-001, TEST-DEMO-007; DEMO-7.

### ATTACK-06 — Audit event deleted
- **Goal:** remove a record, for example an ADMIN_LOGON.
- **Detection:** the anchored range `firstSeq..lastSeq` covers the missing seq, so it is MISSING. Later events are CHAIN_INVALID, because the next event's `prevHash` no longer matches. The batch root differs, so the batch is TAMPERED.
- **Response:** ALR-17; the event is localised.
- **Limitation:** if the event was deleted **before it was anchored**, and on the endpoint by a local administrator, BlockOS cannot see the deletion ([07 §7](07-audit-forensics.md)).
- **Test:** TEST-TAMPER-002.

### ATTACK-07 — Fake audit event inserted
- **Goal:** fabricate an alibi event.
- **Paths:**
  - **(a) Via the database.** Insert a row and renumber later rows. The anchored `eventCount` or seq range no longer matches, the chain walk gives CHAIN_INVALID from the insertion point, and the batch root differs.
  - **(b) Via ingest.** Submit events for a device. This is rejected, because the request must be signed by the device key (`BLK-INGEST-005`) and must continue the chain (`BLK-INGEST-002`).
  - **(c) Via the chain.** Anchor a forged batch from a different account. The contract rejects it with `SenderNotDeviceAgent` (`TEST-CONTRACT-055`).
- **Limitation:** an attacker holding the **device key and spool** could fabricate *future* events before they are anchored. That is endpoint compromise (§3).
- **Tests:** TEST-TAMPER-003, TEST-API-071, TEST-CONTRACT-055.

### ATTACK-08 — Audit events reordered
- **Goal:** change the apparent order of actions, for example so that an install seems to happen before a login.
- **Steps:** swap the seq values or contents of two rows.
- **Detection:** the chain walk gives CHAIN_INVALID from the first swapped position, the column and hash checks catch any renumbering, and the batch root differs.
- **Test:** TEST-TAMPER-004.

### ATTACK-09 — Agent killed
- **Goal:** do malicious work unobserved.
- **Steps:** as a local administrator, stop or kill the agent, do the work, then restart the agent.
- **Detection:** heartbeat WARNING/OFFLINE (ALR-13/14); `AGENT_STARTED.previousShutdownClean=false` (ALR-24); an unmonitored interval on the timeline.
- **Response:** an investigator treats the interval as a forensic gap.
- **Limitation:** **the activity during the gap is unknown and cannot be reconstructed.** BlockOS only proves that monitoring disappeared.
- **Test:** TEST-FAIL-004.

### ATTACK-10 — PostgreSQL fully compromised
- **Goal:** rewrite trust and evidence records, for example mark a rogue release APPROVED, or rewrite an audit batch consistently.
- **Steps:** full DBA control. Edit read models; recompute every audit `event_hash` and `chain_hash` consistently; edit `audit_batches`.
- **Detection:**
  - Trust verdicts are **unaffected**: they read the chain directly (FAIL-08).
  - The consistent evidence rewrite is caught because the recomputed Merkle root and `lastChainHash` differ from the on-chain anchor, so the batch is TAMPERED and its events CHAIN_INVALID (BLK-FORENSIC-010).
  - `audit_batches` rows are ignored in favour of the chain.
  - With a spool copy, the change is localised to the event.
- **Response:** ALR-17; an investigation; restore the evidence from the spool if possible.
- **Limitation:** without the spool copy, localisation stops at batch level. This is the headline RQ3 comparison: the DB-only baseline in E3 **misses** this attack entirely.
- **Tests:** TEST-TAMPER-005, TEST-FAIL-008.

### ATTACK-11 — Blockchain unavailable
- **Goal:** force the endpoint to fall back to a weaker check, or to allow installs, by taking the chain offline.
- **Detection:** RPC failure → VERIFICATION_UNAVAILABLE.
- **Response:**
  - **Fail closed**: PENDING_CHAIN, and install is refused.
  - There is **no fallback to the cache**.
  - Anchors queue.
  - ALR-09 and ALR-23 are raised.
- **Limitation:** availability. Users cannot install through BlockOS until the chain returns. That is an intended trade-off.
- **Test:** TEST-FAIL-003.

### ATTACK-12 — Unauthorised publisher registration or release
- **Goal:** register ShadowWare as a publisher, or publish a release for SW-001 without being NovaSoft.
- **Paths and results:**

  | Attempt | Result |
  |---|---|
  | ShadowWare calls `registerPublisher` | reverts with `AccessControlUnauthorizedAccount` (`BLK-AUTH-006`, TEST-CONTRACT-005) |
  | ShadowWare calls `registerRelease(SW-001, …)` | reverts with `NotActivePublisherKey` (TEST-CONTRACT-031) |
  | A NovaSoft key submits with a ShadowWare signature | reverts with `SignerNotAuthorized` (TEST-CONTRACT-032) |
  | A dashboard user without SECURITY_ADMINISTRATOR calls `POST /publishers` | 403 `BLK-AUTH-002` (TEST-API-130) |

- **Limitation:** a compromised relayer host could register publishers. See ATTACK-10 and [10 §1](10-security-rbac.md).
- **Tests / demo:** as above; DEMO-4 shows ShadowWare's on-chain registration attempt failing.

### ATTACK-13 — Downgrade or rollback
- **Goal:** reinstall an older, genuinely approved but vulnerable version (1.0.0) over 1.1.0.
- **Detection:** step 6 (`installed_sequence 2 > candidate 1`) gives DOWNGRADE.
- **Response:** quarantine; ALR-07.
- **Limitation:** installed-sequence tracking is local to the agent spool. If the spool is lost, the device is re-enrolled with an empty install history, so the downgrade check restarts. In that case the registry inventory (DisplayVersion) is shown for information.
- **Tests / demo:** TEST-CORE-029, TEST-DEMO-005; DEMO-5.

## 3. Explicitly out of scope

| Threat | Why out of scope | What BlockOS still provides |
|---|---|---|
| **Kernel rootkit / full endpoint compromise** | It can subvert any user-mode agent, including hiding processes, faking events and stealing the device key | Anchored history before the compromise stays verifiable; heartbeat anomalies may be visible |
| **Compromised bootstrap administrator** (deployer / `DEFAULT_ADMIN_ROLE`, or the security administrator at setup) | Root of trust | On-chain history of every grant and action is visible and cannot be erased |
| **A malicious release that was correctly approved** (insider or supply-chain governance failure) | The trust chain works as designed; the humans made a bad decision | Full attribution: publisher, signer key, approver (relayer + custody record naming the user), timestamps; it can be revoked afterwards with installed-copy alerts |
| **Malicious single node operator** | A single Hardhat node has no consensus | Stated limitation; the multi-validator Besu extension is future work |
| **General phishing, malware detection** | Not the thesis | — |
| **Network attacks on unencrypted local HTTP** | Development deployment | TLS is future work |
