# 13 — Milestones (M0–M8)

The plan runs for about **14 weeks**. The planned dates assume M0 starts on **Monday 28 September 2026**. Adjust them to the academic calendar; the ordering and the gates do not change.

Tasks are in [23](23-work-breakdown.md). Execution rules are in [24](24-claude-execution-protocol.md).

## Gate status vocabulary (the only allowed values)

| Status | Meaning |
|---|---|
| **PASS** | Every exit-gate item has been verified by its command or observable state |
| **PARTIAL** | Some items pass. The failing or missing items are listed explicitly, and the milestone is **not** complete |
| **BLOCKED** | The gate cannot be evaluated or satisfied because of a documented blocker (ADR pending, environment issue) |
| **FAIL** | Items were evaluated and failed |

Phrases like "basically complete" or "nearly done" are never used. A later milestone may **start** while an earlier one is PARTIAL only when the dependency graph ([24 §5](24-claude-execution-protocol.md)) shows that the new work does not depend on the failing items. The earlier milestone stays PARTIAL until it is fixed.

Every gate evaluation is recorded in the development report ([24 §9](24-claude-execution-protocol.md)) as a table: item, command or evidence, and result.

---

## Timeline

```mermaid
gantt
    title BlockOS milestones (planned)
    dateFormat YYYY-MM-DD
    axisFormat %d %b
    section Build
    M0 Repo & infrastructure          :m0, 2026-09-28, 7d
    M1 Smart contracts                :m1, after m0, 14d
    M2 CLI, backend core, Demos 1–2A  :m2, after m1, 14d
    M3 Verification & gatekeeper      :m3, after m2, 14d
    M4 Revocation (Demo 6)            :m4, after m3, 7d
    M5 Agent audit & anchoring (Demo 7A):m5, after m4, 14d
    M6 Dashboard & forensics UI (7B)  :m6, after m5, 14d
    section Harden & evaluate
    M7 RBAC hardening & experiments   :m7, after m6, 7d
    M8 Report & viva                  :m8, after m7, 7d
```

---

## M0 — Repository and infrastructure (week 1)
- **Entry gate:**
  - The specification is frozen: the user has reviewed `docs/` and approved entry to M0.
  - Python ≥ 3.11, Node ≥ 20, PostgreSQL 16 and Git are installed.
- **Tasks:** T-M0-01 … T-M0-12.
- **Dependencies:** none.
- **Acceptance criteria:**
  - The monorepo layout matches [14 §2](14-repo-and-tooling.md).
  - `scripts/bootstrap_dev` goes from a clean clone to a Hardhat node running, the databases `blockos_dev`, `blockos_test` and `blockos_eval` created and migrated, the backend `/health` returning 200, and the dashboard dev server serving its shell.
  - `scripts/check_env` passes.
  - `scripts/verify_all` runs, even though the test suites are nearly empty.
  - `scripts/check_secrets` is clean.
- **Verification commands:**
  ```text
  scripts\check_env.ps1
  scripts\bootstrap_dev.ps1
  scripts\verify_all.ps1
  scripts\check_secrets.ps1
  ```
- **Exit gate:** every acceptance item PASS; the dev-log report is written.

## M1 — Smart contracts and contract tests (weeks 2–3)
- **Entry gate:**
  - M0 PASS.
  - Hardhat node starts; PostgreSQL is reachable; migrations run; `check_env` passes.
- **Tasks:** T-M1-01 … T-M1-11.
- **Dependencies:** M0.
- **Acceptance criteria:**
  - The three contracts implement [03](03-smart-contracts.md) exactly: names, signatures, errors, events and check order.
  - Every TEST-CONTRACT test catalogued in [19 §3.1](19-test-strategy.md) passes.
  - Coverage is ≥ 90 % for lines and branches.
  - solhint is clean.
  - The deployment is reproducible: running `deploy` twice on fresh nodes gives the same addresses (deterministic deployer nonce).
  - ABIs are exported to `packages/abi/`.
  - The TypeScript crypto vectors are generated (TEST-CONTRACT-041).
- **Verification commands:**
  ```text
  cd contracts; npx hardhat compile; npx hardhat test; npx hardhat coverage; npx solhint "contracts/**/*.sol"
  npx hardhat run scripts/deploy.ts --network localhost
  scripts\check_interfaces.ps1   (ABI snapshot committed)
  ```
- **Exit gate:**
  - All of the above PASS.
  - The docs still match the implementation: [03](03-smart-contracts.md) has been diffed against the ABI by `check_interfaces`.
  - **The public contract interface is frozen from this point** ([26 §4](26-decision-log-and-change-control.md)).

## M2 — Publisher CLI, backend core, Demos 1–2 Part A, dashboard skeletons (weeks 4–5)
- **Entry gate:** M1 PASS; ABIs frozen.
- **Tasks:** T-M2-01 … T-M2-16.
- **Dependencies:** M1 (ABIs, deployment).
- **Acceptance criteria:**
  - `blockos_core` covers `ids`, `enums`, `canonical`, `hashing`, `signing`, `chain_reader` and `verification` (partial: TRUSTED, NOT_APPROVED, UNKNOWN_RELEASE and HASH_MISMATCH, plus the dimensions). TEST-CORE-001…005, 009, 010, 011, 020, 021, 022, 028, 033 and TEST-INT-012 pass.
  - The Python and TypeScript crypto vectors agree.
  - The `blockos-publish` subcommands `keygen`, `register`, `hash`, `sign`, `release` and `status` work (TEST-CLI-001…003, 005).
  - Backend:
    - auth, users, publishers and software/releases read models, with the indexer for PublisherRegistry and SoftwareRegistry;
    - the relayer, with the completion rule;
    - `POST /publishers`, release approve and revoke, and `POST /verify`.

    TEST-API-001…003, 010, 011, 013, 030, 040, 041, 042 and 050, TEST-DB-001…003 and TEST-INT-021 (projections for the first two contracts) all pass.
  - OpenAPI is exported, the TS types are generated, and the drift check passes.
  - The dashboard skeleton has the layout, auth, badges, the chain pill, the offline banner, `ChainActionModal`, SCR-01, SCR-02 (skeleton), SCR-03, SCR-04, SCR-05 and SCR-06 (skeleton without devices). TEST-E2E-001 and 005 pass.
  - `seed_demo` stages 1–3 (without devices) and `build_demo_artefacts` exist, with the lock file.
  - **TEST-DEMO-001 PASS; TEST-DEMO-002 Part A PASS.**
- **Verification commands:**
  ```text
  scripts\verify_all.ps1
  scripts\certify_demo.ps1 --demos 1,2A
  ```
- **Exit gate:** all PASS. **The public API contract is frozen for the endpoints delivered so far.** Later endpoints are frozen at the exit of the milestone that delivers them.

## M3 — Verification engine and gatekeeper; Demos 2 Part B, 3, 4, 5 (weeks 6–7)
- **Entry gate:** M2 PASS; Windows development machine available, with administrator rights.
- **Tasks:** features F-M3-01 … F-M3-08 (broken down into tasks at milestone start).
- **Dependencies:** M2 (`blockos_core`, backend, relayer).
- **Acceptance criteria:**
  - Verification is complete: all codes, precedence and conformance (TEST-CORE-020…033, TEST-INT-010).
  - The agent works:
    - `enroll`;
    - enrolment API and SCR-10;
    - `enrollDevice` plus the dev faucet;
    - the gatekeeper watch → stage → verify → hold, quarantine or pending path;
    - `blockos install` plus `recordInstallation`.

    TEST-AGENT-001, 010…017, TEST-API-060, 061 and TEST-INT-011 pass.
  - Verification-result ingest works, alerts ALR-01…09 are raised, and the alerts API and WebSocket work. SCR-11 (basic) and SCR-17 are in place. TEST-API-090, 092 and 093 pass.
  - FAIL-03 and FAIL-08 behaviour is correct (TEST-FAIL-003, 008). **NFR-011 and NFR-012 hold.**
  - `seed_demo` stages 0–5 now include device enrolment.
  - **TEST-DEMO-002 (Parts A and B), 003, 004 and 005 PASS.**
- **Verification:**
  ```text
  scripts\verify_all.ps1
  scripts\certify_demo.ps1 --demos 1,2,3,4,5
  ```
- **Exit gate:** all PASS.

## M4 — Revocation; Demo 6 (week 8)
- **Entry gate:** M3 PASS.
- **Tasks:** F-M4-01 … F-M4-06.
- **Dependencies:** M3.
- **Acceptance criteria:**
  - Key add and revoke, and publisher suspend, reinstate and revoke, work through the API and SCR-03 (TEST-API-012, 014, 020, 021).
  - `blockos-publish resign` works (TEST-CLI-004).
  - The re-evaluation job runs, ALR-10 is raised and auto-resolves, and minimal `device_software` exists for BlockOS-installed items (TEST-INT-020).
  - SCR-07 is at skeleton level.
  - TEST-FAIL-009, 010, 011 and 013 pass.
  - **TEST-DEMO-006 PASS.**
- **Verification:**
  ```text
  scripts\verify_all.ps1
  scripts\certify_demo.ps1 --demos 1-6
  ```
- **Exit gate:** all PASS.

## M5 — Agent monitoring, heartbeat, audit chain, Merkle anchoring; Demo 7 Part A (weeks 9–10)
- **Entry gate:** M4 PASS.
- **Tasks:** F-M5-01 … F-M5-09.
- **Dependencies:** M3 (agent base), M1 (AuditAnchor).
- **Acceptance criteria:**
  - All six collectors work, with privilege detection (TEST-AGENT-020…026, **including the windows and admin tiers run on the dev machine**).
  - The AuditWriter, spool, sealing and anchoring work (TEST-AGENT-030…034), with core Merkle and chain support (TEST-CORE-006…008).
  - Upload works, and ingest continuity and idempotency hold (TEST-API-070…073).
  - Heartbeat and health work (ALR-13/14).
  - `verify_window`, the proof endpoint and API-FOR-10 work (TEST-CORE-040, 041, TEST-API-080, TEST-TAMPER-001…005).
  - Re-enrolment and epochs work (TEST-CONTRACT-052 already; TEST-API-062, 063).
  - TEST-FAIL-001, 002, 004, 005, 006, 007, 012 and 014 pass.
  - The event schema is frozen.
  - **TEST-DEMO-007 Part A PASS.**
- **Verification:**
  ```text
  scripts\verify_all.ps1 -IncludeWindowsAdmin
  scripts\certify_demo.ps1 --demos 1-6,7A
  ```
- **Exit gate:** all PASS. **The event schema version 1 is frozen.**

## M6 — Complete dashboard, visualisations and forensics UI; Demo 7 Part B (weeks 11–12)
- **Entry gate:** M5 PASS.
- **Tasks:** F-M6-01 … F-M6-10.
- **Dependencies:** M5 (data), M4 (lifecycle).
- **Acceptance criteria:**
  - Every screen SCR-01…SCR-19 is implemented to [09](09-dashboard.md), including the loading, empty, error and chain-offline states.
  - The investigations workflow, CUSTODY-LOG, report export and spool export work (TEST-API-081…083, 120, TEST-TAMPER-006).
  - The trust graph, provenance and explorer work (TEST-API-100, 101, 110).
  - The CTI works (TEST-CORE-050, TEST-API-121).
  - Every TEST-E2E test catalogued in [19 §3.8](19-test-strategy.md) passes.
  - **TEST-DEMO-007 Part B PASS; the full `certify_demo` passes.**
- **Verification:**
  ```text
  scripts\verify_all.ps1
  scripts\certify_demo.ps1 --all
  ```
- **Exit gate:** all PASS.

## M7 — RBAC hardening, observability and research experiments (week 13)
- **Entry gate:** M6 PASS.
- **Tasks:** F-M7-01 … F-M7-06.
- **Dependencies:** M6.
- **Acceptance criteria:**
  - The permission sweep TEST-API-130 passes, and PUBLISHER scoping passes (TEST-API-004).
  - Logging and correlation pass (TEST-API-140).
  - Every TEST-FAIL-* passes.
  - Experiments E1–E6 have been executed, with raw CSVs, charts and `env.json` committed under `evaluation/results/`.
  - Each NFR TARGET is reported as met or not met, with its measured value.
  - TEST-DEMO-008 (reset time) and TEST-DEMO-009 pass.
- **Verification:**
  ```text
  scripts\verify_all.ps1
  scripts\run_eval.ps1 all
  scripts\certify_demo.ps1 --all
  ```
- **Exit gate:** all PASS. Experiment deviations, if any, are recorded in `DEVIATIONS.md`.

## M8 — Report and viva preparation (week 14)
- **Entry gate:** M7 PASS (or PARTIAL, with the missing items explicitly accepted by the user).
- **Tasks:** F-M8-01 … F-M8-05.
- **Acceptance criteria:**
  - The report has all 15 chapters and the appendices.
  - Every citation is VERIFIED.
  - The figures are generated from scripts.
  - The viva bank is updated with measured results.
  - The demo has been rehearsed three times with `certify_demo` PASS on the presentation machine.
  - The VM snapshot and recorded fallback videos exist.
- **Exit gate:** PASS as confirmed by the user.
