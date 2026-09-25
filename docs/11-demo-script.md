# 11 — Demonstration Script and Demo Master Dataset

The demonstration is **one escalating story** told with **one deterministic dataset**. Each demo answers the next question in the chain of trust:

```text
DEMO-1 Who is trusted?                         → publisher registry
DEMO-2 Can trusted software be verified?       → signed release, approval, gatekeeper, install record
DEMO-3 Can modification be detected?           → HASH_MISMATCH (and BAD_SIGNATURE)
DEMO-4 Can fake releases be detected?          → UNKNOWN_RELEASE; on-chain rejection of ShadowWare
DEMO-5 Can legitimate updates work?            → update TRUSTED; DOWNGRADE blocked
DEMO-6 What happens when trust is revoked?     → KEY_REVOKED (signature VALID), re-sign, RELEASE_REVOKED, suspension
DEMO-7 Can historical evidence be tampered?    → anchored audit batch, DB tamper, forensic localisation, evidence report
```

Related: [05 §8](05-verification-flows.md) (worked verdicts) · [19 §3.12](19-test-strategy.md) (certification) · [09](09-dashboard.md) (screens)

---

## 1. Environment

| Item | Value |
|---|---|
| Profile | Single-host (default) or two-host with LAB-PC-02 in a VM ([02 §4](02-architecture.md)) |
| Screens | Browser (dashboard) on the left; PowerShell terminals on the right: **T1** `blockos-publish` (publisher), **T2** LAB-PC-01 agent logs, **T3** LAB-PC-01 user commands |
| Chain | Hardhat node, chain ID 31337, freshly deployed by `reset_demo` |
| Reset | `scripts/reset_demo` (NFR TARGET < 2 min) followed by `scripts/certify_demo --dry` to preview |
| Rehearsal | `scripts/seed_demo --stage N` jumps to the state immediately before DEMO-N |
| Presenting (aid, added M7) | Double-click `present.bat` (project root or `scripts/`): a local web app (127.0.0.1) with four pages. **Demo**: Start / Run scene / Stop, a plain-language *what happens* and *why it matters* per scene, every check with its evidence as it runs, the agent's live log and the dashboard screen to open. **Blockchain**: contracts, functions and who may call them, roles, everything the chain records (publishers, keys, releases, devices, audit anchors, installations), the latest transactions decoded with their events and errors, and the cryptography, all read live from the node. **Checks**: runs the project's verification tools (environment, interfaces, secrets, contract tests, demo certification, evaluation smoke, full gate) with live output. **About**: components, trust dimensions, glossary, limits. `present.bat --terminal` is the console version. It runs the same certified steps and tools; it adds narration, control and read-only views only |
| Fallback | A VM snapshot "demo-ready", plus a pre-recorded screen capture of each demo |

## 2. Demo Master Dataset

The dataset is defined in `demo/dataset.yaml` and built by `scripts/build_demo_artefacts`. After the first build, the computed hashes are frozen in `demo/dataset.lock.json`. `certify_demo` fails if a rebuilt artefact's hash differs from the lock file.

### 2.1 Identities

| Kind | Name | ID | Key / address source | Notes |
|---|---|---|---|---|
| Publisher | **NovaSoft Demo Ltd** | `PUB-001` | KEY-A: `tests/fixtures/keys/LOCAL-TEST-ONLY-novasoft-key-a.json`; KEY-B: `…-key-b.json` | `certFingerprint` = SHA-256 of `demo/novasoft-identity.txt` |
| Fake publisher | **ShadowWare** | (never registered) | `…-shadowware.json` | the attacker |
| Software | **NovaEditor** | `SW-001` | — | owned by PUB-001 |
| Device | **LAB-PC-01** | `LAB-PC-01` | `…-lab-pc-01.json` | the primary endpoint (admin collectors on) |
| Device | **LAB-PC-02** | `LAB-PC-02` | `…-lab-pc-02.json` | secondary endpoint (DEMO-6 installed copy) |
| Custody | CUSTODY-LOG | `CUSTODY-LOG` | generated at bootstrap | virtual device |

Keystore passphrase for every fixture key: `blockos-demo-only`. It is **LOCAL-TEST-ONLY** and documented in `tests/fixtures/keys/README.md`.

### 2.2 Dashboard users (demo only)

| Username | Role | Password (demo only) |
|---|---|---|
| `sysadmin` | SYSTEM_ADMINISTRATOR | `Demo-SysAdmin-2026` |
| `secadmin` | SECURITY_ADMINISTRATOR | `Demo-SecAdmin-2026` |
| `novasoft` | PUBLISHER (PUB-001) | `Demo-Publisher-2026` |
| `investigator` | FORENSIC_INVESTIGATOR | `Demo-Investigator-2026` |

They are created by `seed_demo` only when the database name is `blockos_dev`, `blockos_demo` or `blockos_eval`.

### 2.3 Releases and artefacts

| Artefact file (as delivered) | Content source | Release | Signed by | Registered in | Final state |
|---|---|---|---|---|---|
| `NovaEditor-1.0.0-setup.cmd` | `demo/artefacts/NovaEditor-1.0.0-setup.cmd` | SW-001 **#1** `1.0.0` | KEY-A | DEMO-2 | APPROVED |
| `NovaEditor-1.0.0-setup.cmd` (**tampered**) | the genuine file plus one appended line `REM injected-payload-marker` | claims #1 | (original manifest) | — | HASH_MISMATCH |
| `NovaEditor-1.0.0-setup.cmd` (**tampered + edited manifest**) | as above; manifest `fileHash` edited | claims #1 | (edited) | — | BAD_SIGNATURE |
| `NovaEditor-1.1.0-setup.cmd` | `demo/artefacts/NovaEditor-1.1.0-setup.cmd` | **#2** `1.1.0` | KEY-A, re-signed by KEY-B in DEMO-6 | DEMO-5 | APPROVED (after re-approval) |
| `NovaEditor-1.2.0-setup.cmd` (**fake**) | `demo/artefacts/fake/NovaEditor-1.2.0-setup.cmd` | claims #3 | ShadowWare | never | UNKNOWN_RELEASE |
| `NovaEditor-1.2.0-setup.cmd` (genuine) | `demo/artefacts/NovaEditor-1.2.0-setup.cmd` | **#3** `1.2.0` | KEY-A | DEMO-6 (start) | **REVOKED (VULNERABLE)** |

**Artefact format.** Deterministic, harmless Windows batch scripts: ASCII, CRLF line endings, no timestamps. Example for 1.0.0:

```bat
@echo off
REM NovaEditor 1.0.0 demo installer - BlockOS demonstration artefact (harmless)
set APPDIR=%ProgramData%\BlockOS\demo-apps\NovaEditor
if not exist "%APPDIR%" mkdir "%APPDIR%"
echo 1.0.0> "%APPDIR%\version.txt"
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NovaEditor" /v DisplayName /t REG_SZ /d "NovaEditor" /f >nul
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NovaEditor" /v DisplayVersion /t REG_SZ /d "1.0.0" /f >nul
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NovaEditor" /v Publisher /t REG_SZ /d "NovaSoft Demo Ltd" /f >nul
echo NovaEditor 1.0.0 installed.
exit /b 0
```

The fake 1.2.0 script is equally harmless. It prints "ShadowWare demo — this would be malicious" and changes nothing.

### 2.4 Seed stages (`seed_demo --stage N`)

| Stage | State produced (all through real transactions) |
|---|---|
| 0 | Fresh chain and contracts; backend DB migrated; users created; CUSTODY-LOG enrolled; LAB-PC-01 and LAB-PC-02 **enrolled** (fixture keys, epoch 1, baseline inventory captured, NovaEditor uninstalled); indexer caught up |
| 1 | = 0 (DEMO-1 starts here) |
| 2 | + PUB-001 registered with KEY-A |
| 3 | + SW-001, release #1 APPROVED, installed on LAB-PC-01 |
| 4 | = 3 |
| 5 | = 4 (fake file prepared in `demo/drop/`) |
| 6 | + #2 registered and APPROVED, installed on LAB-PC-01 and LAB-PC-02 |
| 7 | + DEMO-6 end state (KEY-B added, KEY-A revoked, #2 re-signed and re-approved, #3 revoked) |

## 3. Demonstrations

Each demo is described with:
- **Goal**
- **Preconditions** (seed stage)
- **Steps** (operator → expected result)
- **Implementation mapping**: contract functions / API endpoints / screens / tests
- **Talking points**
- **Fallback**

### DEMO-1 — Register a trusted publisher (≈ 2 min)
- **Goal:** show that trust starts with an on-chain publisher identity that only a security administrator can create.
- **Preconditions:** stage 1.
- **Steps:**
  1. T1: `blockos-publish keygen --out …key-a.json` shows the address `0xA…` and its fingerprint. With fixture keys, `blockos-publish status --key …` prints the same.
  2. Dashboard as `secadmin`: open SCR-03 → **Register publisher**, fill in PUB-001, "NovaSoft Demo Ltd", the cert fingerprint and KEY-A, then confirm. The modal shows `registerPublisher(PUB-001, …)` and walks through Queued → Submitted (tx) → Confirmed (block N, indexed).
  3. The list shows `PUB-001 ● ACTIVE`, and the detail view shows KEY-A ● ACTIVE and the history `PublisherRegistered` block N.
  4. Open SCR-18 Explorer → block N → decoded `registerPublisher` with its args and events.
  5. SCR-06 Trust Graph shows a single publisher node and its key node.
- **Mapping:**
  - Contract: `PublisherRegistry.registerPublisher`.
  - API: API-PUB-03, API-ACT-01, API-PUB-01/02/07, API-EXP-02.
  - Screens: SCR-03, SCR-18, SCR-06.
  - Tests: TEST-DEMO-001, TEST-E2E-001.
- **Talking points:**
  - Publishers cannot self-register (FR-006).
  - The record is append-only and visible in the explorer.
  - "Database for operations, blockchain for trust."
- **Fallback:** `seed_demo --stage 2`.

### DEMO-2 — Legitimate software: sign, register, approve, verify, install (≈ 4 min)
> **Milestone note:** this is the final (M3+) form of the demo. At the M2 gate, DEMO-2 is certified as **Part A**: steps 1, 2 and 5, with verification through `POST /api/v1/verify` in place of the gatekeeper (TEST-DEMO-002 Part A). Steps 3, 4, 6, 7 and 8 are **Part B**, certified at the M3 gate ([13](13-milestones.md), assumption A-10).

- **Goal:** the full trust path for a genuine release, and the difference between *signed* and *approved*.
- **Preconditions:** stage 2. The agent is running on LAB-PC-01 (T2 shows its logs).
- **Steps:**
  1. T1:
     ```text
     blockos-publish register --software SW-001 --name NovaEditor --publisher PUB-001 --key …key-a.json
     blockos-publish hash demo\artefacts\NovaEditor-1.0.0-setup.cmd
     blockos-publish sign --software SW-001 --seq 1 --version 1.0.0 --file … --key …key-a.json
     ```
     This writes the manifest.
  2. T1: `blockos-publish release --manifest …blockos.json --key …key-a.json` prints `ReleaseRegistered releaseKey 0x… status PENDING`. *Talking point:* the contract ran `ecrecover` and checked KEY-A is an ACTIVE key of an ACTIVE publisher.
  3. Copy the artefact and its manifest to `%USERPROFILE%\Downloads`. T2 shows `INSTALLER_DETECTED` → staged → **NOT_APPROVED → HELD**.
  4. Dashboard SCR-02 feed shows "Installer held". SCR-17 shows the dimensions: **Authenticity ✓ VALID · Publisher ● ACTIVE · Key ● ACTIVE · Release ◐ PENDING**, so the verdict is NOT_APPROVED.
  5. As `secadmin`, SCR-05 Approvals → **Approve** NovaEditor 1.0.0 → Confirmed.
  6. Within 60 s (or run `blockos-agent status --reverify`), T2 shows **TRUSTED**.
  7. T3: `blockos install <stagingId>` re-verifies, runs the installer, and prints "NovaEditor 1.0.0 installed", then `recordInstallation` tx 0x….
  8. SCR-06 Trust Graph shows PUB-001 → KEY-A → NovaEditor 1.0.0 ● APPROVED → LAB-PC-01. Click the release node to see tx, block, signer and fileHash.
- **Mapping:**
  - Contracts: `registerSoftware`, `registerRelease`, `approveRelease`, `recordInstallation`, `verifySoftware`.
  - API: API-REL-01/03, API-INGEST-03, API-VER-02, API-DASH-02.
  - Screens: SCR-05, SCR-17, SCR-06, SCR-02.
  - Tests: TEST-DEMO-002, TEST-E2E-005, TEST-AGENT-013/016.
- **Talking points:**
  - This demonstrates the three trust dimensions.
  - The installer bytes never go on chain; only the hash and metadata do.
  - The gatekeeper holds the file, so the user cannot install it until it is approved.
- **Fallback:** `seed_demo --stage 3`.

### DEMO-3 — Tampered installer (≈ 2 min)
- **Goal:** show that modification is detected.
- **Preconditions:** stage 3.
- **Steps:**
  1. T3: `scripts\demo_drop.ps1 tampered-1.0.0` copies the tampered file and the *original* manifest into Downloads.
  2. T2 shows **HASH_MISMATCH → QUARANTINED**. The dashboard shows a CRITICAL alert, ALR-01 "Tampered installer", with expected `0x…` and actual `0x…`.
  3. T3: `blockos install <stagingId>` is refused: "File integrity check failed … Installation blocked." (exit code 2).
  4. Variant: `scripts\demo_drop.ps1 tampered-1.0.0-edited-manifest` gives **BAD_SIGNATURE** (ALR-02). The manifest's signed claim no longer matches the chain.
- **Mapping:**
  - Contract: `getRelease` (read).
  - API: API-INGEST-03, API-ALR-01.
  - Screens: SCR-02, SCR-11, SCR-17.
  - Tests: TEST-DEMO-003, TEST-AGENT-012, TEST-CORE-022/023.
- **Talking point:** in a database-only design, an attacker who can edit both the file and the stored reference hash would pass. Here the reference lives on chain.
- **Fallback:** show SCR-17 entries from the certification run.

### DEMO-4 — Fake update and unauthorised publisher (≈ 2 min)
- **Goal:** show that fake updates are detected, and that the chain refuses unauthorised publishers.
- **Preconditions:** stage 4.
- **Steps:**
  1. T3: `scripts\demo_drop.ps1 fake-1.2.0` delivers ShadowWare's "critical NovaEditor 1.2.0 update" with a manifest that claims SW-001 #3.
  2. T2 shows **UNKNOWN_RELEASE → QUARANTINED**, and ALR-03 is raised. SCR-17 shows Authenticity ✕ INVALID (the signer is not in any signer history), and the release is not found.
  3. T1, as the attacker:
     ```text
     blockos-publish release --manifest fake…blockos.json --key …shadowware.json
     ```
     This reverts with `NotActivePublisherKey`, which the CLI prints as `BLK-CHAIN-122`. The attacker then attempts `registerPublisher` through a helper script signed by the ShadowWare key, which reverts with `AccessControlUnauthorizedAccount` (`BLK-AUTH-006`).
  4. SCR-18 shows the reverted transactions with their decoded errors.
- **Mapping:**
  - Contracts: `registerRelease` (revert), `registerPublisher` (revert).
  - API: API-EXP-03.
  - Screens: SCR-17, SCR-11, SCR-18.
  - Tests: TEST-DEMO-004, TEST-CONTRACT-005/031.
- **Talking point:** "BlockOS does not prevent phishing in general; it prevents users from trusting fake software updates."
- **Fallback:** `seed_demo --stage 5`.

### DEMO-5 — Legitimate update and downgrade protection (≈ 3 min)
- **Goal:** show that a genuine update verifies and that a rollback is blocked.
- **Preconditions:** stage 5.
- **Steps:**
  1. T1: sign and release **1.1.0 as #2**. `previousReleaseKey` is the key of #1, which the CLI reads from the chain. The release is PENDING.
  2. As `secadmin`: approve it (SCR-05).
  3. T3: drop 1.1.0. The result is **TRUSTED (UPDATE 1 → 2)**, and SCR-17 shows the update path `1.0.0 → 1.1.0`. `blockos install` succeeds.
  4. SCR-07 Provenance shows #1 → #2, each with its registered and approved entries and tx links.
  5. T3: re-drop the genuine **1.0.0**. The result is **DOWNGRADE → QUARANTINED** (ALR-07): "This would downgrade NovaEditor from 1.1.0 to 1.0.0."
- **Mapping:**
  - Contracts: `registerRelease`, `approveRelease`, `releasesOf`.
  - API: API-SW-04, API-REL-03.
  - Screens: SCR-07, SCR-17.
  - Tests: TEST-DEMO-005, TEST-CORE-029, TEST-E2E-004.
- **Talking point:** `releaseSequence` drives ordering. Semantic-version strings are never compared on chain.

### DEMO-6 — Revocation: valid signature, but no longer trusted (≈ 5 min)
- **Goal:** show the difference between **cryptographic validity** and **current trust**, then recovery, release revocation and suspension.
- **Preconditions:** stage 6. #2 (1.1.0) is installed on LAB-PC-01 and LAB-PC-02.
- **Steps:**
  1. T1: sign and release **1.2.0 as #3** with KEY-A. `secadmin` approves it. (This sets up the later release revocation.)
  2. As `secadmin` on SCR-03: **Add key** KEY-B (FR-010), then **Revoke key** KEY-A with reason COMPROMISED and replacement KEY-B.
  3. The dashboard raises ALR-10 "Installed NovaEditor 1.1.0 is no longer trusted (KEY_REVOKED)" for both devices. SCR-06 shows the KEY-A node struck through ⊘ REVOKED, and the affected releases highlighted.
  4. T3: drop 1.1.0 again on LAB-PC-01. SCR-17 shows:

     ```text
     Signature (authenticity):  ✓ VALID
     Key:                       ⊘ REVOKED (COMPROMISED, replaced by KEY-B)
     Final verdict:             ✕ KEY_REVOKED — installation blocked
     ```
  5. T1: `blockos-publish resign --release <key #2> --key …key-b.json`, which emits `ReleaseReSigned`. Re-verifying gives **NOT_APPROVED (HELD)**.
  6. As `secadmin`: approve #2 again. Re-verifying gives **TRUSTED**, and ALR-10 auto-resolves for both devices. SCR-07 shows the markers "KEY-A revoked", "re-signed by KEY-B" and "approved".
  7. As `secadmin`: **Revoke release** #3 (VULNERABLE). Dropping 1.2.0 gives **RELEASE_REVOKED**.
  8. As `secadmin`: **Suspend** PUB-001. Re-verifying 1.1.0 gives **PUBLISHER_SUSPENDED (HELD)**. **Reinstate** gives TRUSTED again.
- **Mapping:**
  - Contracts: `addKey`, `revokeKey`, `reSignRelease`, `approveRelease`, `revokeRelease`, `suspendPublisher`, `reinstatePublisher`.
  - API: API-KEY-01/02, API-REL-03/04, API-PUB-04/05.
  - Screens: SCR-03, SCR-05, SCR-06, SCR-07, SCR-17, SCR-11.
  - Tests: TEST-DEMO-006, TEST-INT-020, TEST-FAIL-010.
- **Talking points:**
  - The strict v1 policy.
  - The documented alternative (time-based validity) and why it was not chosen ([10 §5.1](10-security-rbac.md)).
  - The chain keeps the key's entire lifecycle, so nobody can later claim "KEY-A was never compromised".
- **Fallback:** `seed_demo --stage 7`, then walk through the resulting screens.

### DEMO-7 — Audit evidence tampering and forensic verification (≈ 5 min)
> **Milestone note:** Part A (steps 1, 2 and 4, plus a forensic run through API-FOR-10) is certified at the M5 gate. Part B (the investigation workflow in SCR-12 to SCR-14, the report and the custody trail) is certified at the M6 gate.

- **Goal:** connect software trust with digital forensics. Show that anchored evidence cannot be altered undetected, and that tampering is **localised**.
- **Preconditions:** any stage ≥ 3. The LAB-PC-01 agent runs elevated.
- **Steps:**
  1. T3: `python scripts\demo_generate_events.py --device LAB-PC-01 --count 100` creates, modifies and deletes files in `%USERPROFILE%\Documents\BlockOS-Watched` at 600 ms intervals, including the file `demo-042.txt`. Live activity (logons, the earlier installs) also appears.
  2. T3: `blockos-agent seal-now`. T2 shows batch sealed → `anchorAuditBatch` tx → ANCHORED. SCR-18 shows `BatchAnchored` with the root, the seq range and `previousBatchRoot`.
  3. SCR-15 Audit Timeline: follow the incident in time order. Each item has an ⚓ chip.
  4. **Tamper**, playing a malicious DBA: `python scripts\demo_tamper.py --device LAB-PC-01 --mode modify --match-path demo-042.txt --set-path demo-042-harmless.txt`. The script calls `blockos_allow_tamper()` to bypass the application-bug guard trigger, then edits the PostgreSQL row. The timeline now shows the "harmless" name.
  5. As `investigator`: SCR-12 → **New investigation** "Suspected log tampering", device LAB-PC-01, window = the last 30 min. In SCR-13, click **Verify evidence**. The stepper shows step 5 ✕, step 6 ⚠ and step 8 ✕.
  6. SCR-14 Forensic Integrity View shows:
     - the batch: on-chain root `0x7a…` versus computed root `0x91…`, **TAMPERED**;
     - the sequence strip, with **✕ at the exact seq** of `demo-042.txt`;
     - the table row: expected hash vs actual hash;
     - the "Proof" dialog shows a sibling path that does **not** verify against the on-chain root.
  7. Add a finding, **Conclude**, then **Export**. The report shows its SHA-256, and the custody trail shows each action anchored in CUSTODY-LOG.
  8. *Discussion (optional, 1 min):* `demo_tamper --mode rewrite` recomputes every hash consistently. BlockOS then reports the batch TAMPERED, with events CHAIN_INVALID at batch level. Running again with **☑ include agent spool** pinpoints the event. The DB-only baseline would say VERIFIED (E3).
- **Mapping:**
  - Contracts: `anchorAuditBatch`, `getBatch`, `batchesOf`.
  - API: API-INGEST-01/02, API-FOR-01/05/06/07/08/09, API-AUDIT-05, API-RPT-03.
  - Screens: SCR-15, SCR-12, SCR-13, SCR-14, SCR-18, SCR-19.
  - Tests: TEST-DEMO-007, TEST-TAMPER-001/005/006, TEST-E2E-010.
- **Talking point:** RQ3. A database administrator who controls both the evidence and its reference hash cannot defeat an independently anchored Merkle root.
- **Fallback:** show the pre-generated report from the certification run.

## 4. Demo → implementation traceability

| Demo | Contract functions | API endpoints | Screens | Tests |
|---|---|---|---|---|
| DEMO-1 | `registerPublisher` | API-PUB-03, API-ACT-01, API-PUB-01/02/07, API-EXP-02 | SCR-03, SCR-06, SCR-18 | TEST-DEMO-001, TEST-E2E-001, TEST-CONTRACT-001 |
| DEMO-2 | `registerSoftware`, `registerRelease`, `approveRelease`, `recordInstallation` | API-REL-01/03, API-INGEST-03, API-VER-02, API-DASH-02 | SCR-02, SCR-05, SCR-06, SCR-17 | TEST-DEMO-002, TEST-E2E-005, TEST-INT-011 |
| DEMO-3 | `getRelease` | API-INGEST-03, API-ALR-01 | SCR-02, SCR-11, SCR-17 | TEST-DEMO-003, TEST-CORE-022/023 |
| DEMO-4 | `registerRelease` (revert), `registerPublisher` (revert) | API-EXP-03 | SCR-11, SCR-17, SCR-18 | TEST-DEMO-004, TEST-CONTRACT-005/031 |
| DEMO-5 | `registerRelease`, `approveRelease`, `releasesOf` | API-SW-04, API-REL-03 | SCR-07, SCR-17 | TEST-DEMO-005, TEST-CORE-029, TEST-E2E-004 |
| DEMO-6 | `addKey`, `revokeKey`, `reSignRelease`, `approveRelease`, `revokeRelease`, `suspendPublisher`, `reinstatePublisher` | API-KEY-01/02, API-REL-03/04, API-PUB-04/05 | SCR-03, SCR-05, SCR-06, SCR-07, SCR-11, SCR-17 | TEST-DEMO-006, TEST-INT-020, TEST-FAIL-010 |
| DEMO-7 | `anchorAuditBatch`, `getBatch`, `batchesOf` | API-INGEST-01/02, API-FOR-01/05/06/07/08/09, API-AUDIT-05, API-RPT-03 | SCR-12, SCR-13, SCR-14, SCR-15, SCR-18, SCR-19 | TEST-DEMO-007, TEST-TAMPER-001/005/006, TEST-E2E-010 |

## 5. Rules

- The dataset, verdicts and expected results in this document are **frozen**. They must not be changed to make a demo or test pass ([24 §3](24-claude-execution-protocol.md)). A genuine change requires an ADR.
- `certify_demo` must PASS on the presentation machine on the day, after `reset_demo`.
