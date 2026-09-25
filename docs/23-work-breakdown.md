# 23 — Work Breakdown (Epic → Feature → Task)

**Task status values:** `TODO`, `IN_PROGRESS`, `DONE`, `PARTIAL`, `BLOCKED` ([README §3.5](README.md)).

A task is `DONE` only when its acceptance criteria and tests pass, and its observable completion criteria are shown ([24 §6](24-claude-execution-protocol.md)).

**Refinement rule.** M0–M2 are broken down to task level now. M3–M8 are broken down to feature level. At the **start** of each of those milestones, Claude breaks its features into tasks (T-Mx-NN) in this document. Nothing is added beyond the specification, and the break-down is recorded in the development report.

Effort is estimated in focused hours.

---

## 1. Epics

| Epic | Name | Milestones | Modules |
|---|---|---|---|
| EP-01 | Foundation and tooling | M0 | — |
| EP-02 | Smart contracts | M1 | MOD-PUB, MOD-KEY, MOD-SW, MOD-REL, MOD-DEV, MOD-ANC |
| EP-03 | Core library `blockos_core` | M2, M3, M5 | MOD-UPD, MOD-AUD, MOD-FOR |
| EP-04 | Publisher CLI | M2, M4 | MOD-KEY, MOD-SW, MOD-REL |
| EP-05 | Backend platform | M2–M7 | all server modules |
| EP-06 | Dashboard | M2–M6 | MOD-TG, MOD-PROV, MOD-HLTH, MOD-EXP, MOD-RPT |
| EP-07 | Agent and gatekeeper | M3 | MOD-GATE, MOD-DEV |
| EP-08 | Revocation lifecycle | M4 | MOD-PUB, MOD-KEY, MOD-REL, MOD-UPD |
| EP-09 | Endpoint monitoring, audit and anchoring | M5 | MOD-MON, MOD-AUD, MOD-ANC, MOD-HLTH |
| EP-10 | Forensics, custody and reports | M5, M6 | MOD-FOR, MOD-RPT |
| EP-11 | Hardening and evaluation | M7 | MOD-AUTH, all |
| EP-12 | Academic deliverables | M1–M8 (parallel) | — |

## 2. Dependency graph

```mermaid
flowchart LR
    M0[EP-01 Foundation] --> C[EP-02 Contracts + ABI]
    C --> CORE[EP-03 blockos_core]
    CORE --> CLI[EP-04 Publisher CLI]
    CORE --> BE[EP-05 Backend core<br/>auth · indexer · relayer]
    C --> BE
    BE --> UI0[EP-06 Dashboard skeleton]
    CORE --> VER[Verification engine]
    VER --> GATE[EP-07 Gatekeeper]
    BE --> ENR[Enrolment API/relayer]
    ENR --> GATE
    GATE --> INST[blockos install + recordInstallation]
    VER --> REV[EP-08 Revocation + re-evaluation]
    INST --> REV
    CORE --> AUD[EP-09 Event schema → collectors → spool]
    AUD --> ANC[Seal + anchor]
    ANC --> ING[Backend ingest]
    ING --> FOR[EP-10 Forensics]
    FOR --> RPT[Investigations · custody · reports]
    UI0 --> UI[EP-06 Full dashboard]
    RPT --> UI
    REV --> UI
    UI --> H[EP-11 Hardening + evaluation]
```

**Independent tracks** (usable when one track is blocked):
- **Trust:** EP-02 → EP-03 (signing, verification) → EP-04 → EP-07 → EP-08.
- **Audit:** EP-03 (canonical, Merkle) → EP-09 → EP-10.
- **UI:** EP-06 screens can proceed against **mocked API fixtures** generated from `openapi.json` while the backend endpoints are in progress.
- **Academic:** EP-12 is independent throughout.

---

## 3. M0 — Foundation (EP-01)

| Task | Description | Depends | Acceptance criteria | Test / check | Effort | Status |
|---|---|---|---|---|---|---|
| T-M0-01 | Initialise the git repository; add `.gitignore`, `.env.example` and `CLAUDE.md`, which already exist from the spec phase (verify them) | — | `git status` clean after the first commit; `.env` is ignored | `scripts/check_secrets` | 1 h | DONE |
| T-M0-02 | Create the monorepo directory skeleton ([14 §2](14-repo-and-tooling.md)) with a README in each package | T-M0-01 | The tree matches 14 §2 | manual diff | 2 h | DONE |
| T-M0-03 | Python tooling: root `.venv`; `pyproject.toml` per package (hatchling); editable installs; ruff, mypy and pytest config; `requirements-dev.txt` with pinned versions | T-M0-02 | `ruff check`, `mypy` and `pytest` run (empty suites allowed) | `scripts/verify_all` | 3 h | DONE |
| T-M0-04 | Initialise the Hardhat 2.x project in `contracts/` with hardhat-toolbox, solidity-coverage and solhint; pin solc to the exact 0.8.x version; lock files committed | T-M0-02 | `npx hardhat compile` and `npx hardhat node` work | `check_env` | 2 h | DONE |
| T-M0-05 | Backend skeleton: FastAPI app with `/api/v1/health`, config loader (env contract only), Alembic initialised, first migration (domains, `citext`) | T-M0-03 | `/health` → 200; `alembic upgrade head` on `blockos_dev` and `blockos_test` | TEST-DB-001 (initial) | 4 h | DONE |
| T-M0-06 | Dashboard skeleton: Vite + React 18 + TS strict, ESLint, Prettier, Tailwind, Vitest, Playwright installed, proxy config for `/api` and `/ws` | T-M0-02 | `npm run lint`, `typecheck` and `test` pass; the dev server serves a shell | `verify_all` | 3 h | DONE |
| T-M0-07 | `scripts/check_env`: tool versions, ports 5173/8000/5432/8545 free or owned by BlockOS, PostgreSQL reachable, required env vars present, data directory exists, audit-policy **report** (read-only) | T-M0-03 | Clear PASS/FAIL table output; non-zero exit on FAIL | run it | 3 h | DONE |
| T-M0-08 | `scripts/bootstrap_dev` and `reset_dev`: install dependencies, create the databases (`blockos_dev`, `blockos_test`, `blockos_eval`), migrate, create `C:\ProgramData\BlockOS\` with its ACLs, generate `.env` from `.env.example` with a random JWT secret, start the Hardhat node in the background | T-M0-04, 05, 07 | One command from a clean clone gives a running environment | TEST-DEMO-009 (initial form) | 5 h | DONE |
| T-M0-09 | `scripts/check_secrets` (a regex scanner for private keys, mnemonics and `.env` content, with an allow-list for `tests/fixtures/keys/LOCAL-TEST-ONLY-*`); a `scripts/check_interfaces` stub; `scripts/verify_all` running every available check | T-M0-03 | `verify_all` exits 0 on a clean repository and non-zero on an injected fake secret | self-test | 3 h | DONE |
| T-M0-10 | Stubs for `seed_demo`, `reset_demo` and `certify_demo`. Certification reports unimplemented demos as **BLOCKED (not implemented)**, never PASS | T-M0-02 | Output lists DEMO-1…7 as BLOCKED | run it | 1 h | DONE |
| T-M0-11 | Structured-logging foundation: `blockos_core.logging` (a JSON formatter with the [25 §3](25-error-and-observability.md) fields) and backend `structlog` config; log files `logs/<service>.jsonl` with rotation | T-M0-03, 05 | A backend request writes a JSON log line with `correlationId` | unit test | 2 h | DONE |
| T-M0-12 | First development report in `docs/dev-log/`, including the M0 gate table | all | The report follows [24 §9](24-claude-execution-protocol.md) | — | 0.5 h | DONE |

## 4. M1 — Smart contracts (EP-02)

| Task | Description | Depends | Acceptance criteria | Tests | Effort | Status |
|---|---|---|---|---|---|---|
| T-M1-01 | `BlockOSTypes.sol`: enums, shared errors and file-level structs ([03 §3](03-smart-contracts.md)) | M0 | Compiles | — | 1 h | DONE |
| T-M1-02 | `PublisherRegistry` implementation (roles incl. `LOCKED_ROLE`, rules in check order, events) | T-M1-01 | Matches [03 §4](03-smart-contracts.md) exactly | T-M1-03 | 6 h | DONE |
| T-M1-03 | PublisherRegistry tests | T-M1-02 | All pass | TEST-CONTRACT-001…007, 010…014 | 6 h | DONE |
| T-M1-04 | `SoftwareRegistry` implementation: `releaseDigest`, `ecrecover` (`ECDSA.tryRecover`), lifecycle, views, `verifySoftware` | T-M1-02 | Matches [03 §6](03-smart-contracts.md) | T-M1-05 | 8 h | DONE |
| T-M1-05 | SoftwareRegistry tests (table-driven `verifySoftware`) | T-M1-04 | All pass | TEST-CONTRACT-020…022, 030…042 | 10 h | DONE |
| T-M1-06 | `AuditAnchor` implementation | T-M1-01 | Matches [03 §7](03-smart-contracts.md) | T-M1-07 | 6 h | DONE |
| T-M1-07 | AuditAnchor tests | T-M1-06 | All pass | TEST-CONTRACT-050…058 | 6 h | DONE |
| T-M1-08 | `scripts/deploy.ts`: deploy the 3 contracts, grant the relayer role, write `deployments/localhost.json`, export ABIs to `packages/abi/` | T-M1-02, 04, 06 | Deterministic addresses on a fresh node; the JSON matches [03 §9](03-smart-contracts.md) | manual + TEST-INT (M2) | 3 h | DONE |
| T-M1-09 | Vector generators `scripts/vectors/gen_crypto.ts` and `merkle_ref.ts`; commit `crypto.v1.json` and `merkle.v1.json` (the TS side) | T-M1-04 | The digest vector equals the contract `releaseDigest` | TEST-CONTRACT-041 | 4 h | DONE |
| T-M1-10 | Coverage ≥ 90 % and solhint clean | T-M1-03, 05, 07 | Coverage report committed under `contracts/coverage-summary.json` | NFR-010 | 3 h | DONE |
| T-M1-11 | `scripts/check_interfaces`: compares the ABI function, event and error signatures with the committed snapshot and with the names listed in [03](03-smart-contracts.md) | T-M1-08 | A drift exits non-zero | self-test | 2 h | DONE |

## 5. M2 — CLI, backend core, Demos 1 and 2A, dashboard skeleton (EP-03, 04, 05, 06)

| Task | Description | Depends | Acceptance criteria | Tests | Effort | Status |
|---|---|---|---|---|---|---|
| T-M2-01 | `blockos_core`: `ids`, `enums`, `canonical`, `hashing`, JSON Schemas folder | M1 | Vectors pass | TEST-CORE-001…005, 009 | 8 h | DONE |
| T-M2-02 | `blockos_core`: `signing` (release digest, EIP-191 sign and recover), `agent_auth`; Python vector generator; cross-check with the TS vectors | T-M2-01, T-M1-09 | The Python and TS generators agree byte for byte | TEST-CORE-010, 011 | 6 h | DONE |
| T-M2-03 | `blockos_core.chain_reader`: deployments loader, chainId and code checks (`BLK-CHAIN-003/004`), pinned-block snapshot, timeouts and retry (`BLK-CHAIN-001/002`) | T-M2-01 | Snapshot consistency under concurrent writes | TEST-INT-012 | 6 h | DONE |
| T-M2-04 | `blockos_core.verification` (partial): result structure, three dimensions, `checks[]`, codes TRUSTED, NOT_APPROVED, UNKNOWN_RELEASE, HASH_MISMATCH; manifest parsing and resolution by hash | T-M2-02, 03 | The known-answer fixtures pass | TEST-CORE-020, 021, 022, 028, 033, 051 (manifest) | 8 h | DONE |
| T-M2-05 | `blockos-publish keygen` and `status` | T-M2-02 | Encrypted keystore; the address and fingerprint are printed | TEST-CLI-001 | 3 h | DONE |
| T-M2-06 | `blockos-publish register`, `hash`, `sign`, `release`; decoding custom errors into BLK messages; exit codes | T-M2-05, 03 | Real transactions on Hardhat; manifests written | TEST-CLI-002, 003, 005 | 8 h | DONE |
| T-M2-07 | Fixture keystores (LOCAL-TEST-ONLY) + `demo/dataset.yaml` + `scripts/build_demo_artefacts` + `dataset.lock.json` | T-M2-05 | Deterministic artefact hashes that match the lock on rebuild | certify check | 4 h | DONE |
| T-M2-08 | Backend migrations for M2 tables (users, publishers, publisher_keys, software, releases, release_signers, chain_events, indexer_state, chain_actions, verification_results) + immutability triggers + `blockos_allow_tamper()` guard | M0 | Upgrade, downgrade, upgrade round trip | TEST-DB-001, 002, 003 | 6 h | DONE |
| T-M2-09 | Auth (argon2id, JWT, denylist, rate limit) + users API + RBAC dependency | T-M2-08 | Endpoints per [08 §4.1](08-backend-api.md) | TEST-API-001, 002, 003 | 6 h | DONE |
| T-M2-10 | Indexer (PublisherRegistry and SoftwareRegistry projections), idempotent, with a parent-hash check and a deployments-hash check | T-M2-08, 03 | Re-indexing from `deployBlock` reproduces the read models | TEST-INT-021 (first two contracts) | 8 h | DONE |
| T-M2-11 | Relayer: queue, simulation, serial nonce, receipt polling, custom-error decoding, **4-part completion rule**; ChainAction API | T-M2-10 | CONFIRMED only after receipt + event + getter + indexer | TEST-API-010, 011 | 8 h | DONE |
| T-M2-12 | Publisher, software and release APIs (reads, `POST /publishers`, approve and revoke, approval queue `withDimensions`) + `POST /verify` | T-M2-11, 04 | Endpoints per [08](08-backend-api.md) | TEST-API-013, 030, 040, 041, 042, 050 | 10 h | DONE |
| T-M2-13 | OpenAPI export + TS type generation + drift check in `verify_all` | T-M2-12 | Drift detection works | TEST-API-141 | 2 h | DONE |
| T-M2-14 | Dashboard shell: layout, login flow, routing, `permissions.ts`, badges, chain pill (WS `chain`), offline banner, `ChainActionModal`, `DimensionStrip`, error card | T-M0-06, T-M2-13 | Vitest domain tests; the offline banner appears when the chain is paused | Vitest; TEST-E2E-031 (initial) | 10 h | DONE |
| T-M2-15 | Screens SCR-01, SCR-02 (skeleton), SCR-03, SCR-04, SCR-05, SCR-06 (skeleton: publisher, key, software, release nodes) | T-M2-14 | Per [09 §5](09-dashboard.md) for the listed screens | TEST-E2E-001, 005 | 14 h | DONE |
| T-M2-16 | `seed_demo` stages 1–3 (without devices), `reset_demo`, and `certify_demo` for DEMO-1 and DEMO-2 Part A | T-M2-06, 07, 12 | `certify_demo --demos 1,2A` PASS | TEST-DEMO-001, 002 (Part A) | 6 h | DONE |

**M2 implementation notes (2026-09-25).** None of these is an architecture deviation, and none needs an ADR:
- **T-M2-04:** `blockos_core.verification.evaluate` already implements the full frozen check order (every `VerificationCode`). M2 claims only the test IDs listed above; the remaining codes are claimed by F-M3-01 once their tests exist.
- **T-M2-12:** `POST /verify` returns HTTP 503 with a `VERIFICATION_UNAVAILABLE` body when the RPC is down. It never falls back to the read models.
- **T-M2-12:** API responses use Pydantic response models (camelCase aliases, `extra=forbid`), so the OpenAPI schema and the generated TS types are exact.
- **T-M2-12:** writing custody fields for devices is deferred to M6 (F-M6), because devices do not exist before M5.
- **T-M2-14:** `react-router` is pinned to v7 (v8 requires React 19; docs/14 pins React 18).
- **T-M2-14/15:** the added dev-only packages are `@xyflow/react`, `dagre`, `openapi-typescript` and `@playwright/test`, all within the docs/14 stack.
- **T-M2-15:** the part of TEST-E2E-005 that checks "Approve is disabled when the signing key is revoked" needs `revokeKey` through the relayer, so it moves to F-M4-02.
- **T-M2-15:** E2E tests run against the real dev stack (chain, backend and PostgreSQL), and `scripts/e2e_setup.py` creates unique data for each run. `verify_all` reports E2E as FAIL, not as a skip, when the chain is down.

## 5a. M3 — Task breakdown (refined at M3 start, 2026-09-25)

| Task | Feature | Description | Depends | Acceptance criteria | Tests | Status |
|---|---|---|---|---|---|---|
| T-M3-01 | F-M3-01 | Verification engine complete (every code, precedence, earlier-signer manifests) + on-chain conformance | M2 | `evaluate()` == `verifySoftware` for every conformance fixture | TEST-CORE-023…027, 029…032, TEST-INT-010 | DONE |
| T-M3-02 | (F-M5-01/02, pulled forward) | `blockos_core.hashchain` (genesis, eventHash, chain hash) + agent spool (the full docs/04 §6 schema) + a single-writer `AuditWriter` (one SQLite transaction per event). Merkle, the event JSON Schemas and the collectors stay in M5 | T-M3-01 | Genesis and chain vectors; `seq` contiguous, and the stored hashes recompute | TEST-CORE-006 | DONE |
| T-M3-03 | F-M3-02 | Agent skeleton: `agent.toml` + environment + test override, device keystore, JSON-lines logging, device-signed API client, `blockos-agent enroll` and `status` | T-M3-02 | Encrypted keystore; signed request; fingerprint format; polls until APPROVED/REJECTED | TEST-AGENT-001 | DONE |
| T-M3-04 | F-M3-03 | Migration 0003 (M3 subset of docs/04: `devices`, `enrollment_requests`, `installations`, `alerts`); device-signature auth (docs/08 §3); API-AGENT-01/02, API-DEV-01…05, 09; relayer `enrollDevice` + dev faucet (31337 only); indexer projections `DeviceEnrolled`, `DeviceUnenrolled`, `InstallationRecorded` | T-M3-03 | Approve → CONFIRMED only after the 4-part rule; `devices` chain columns from the indexer | TEST-API-060, 061 | DONE |
| T-M3-05 | F-M3-04 | Gatekeeper: watch + filter + 2 s stability + manifest pairing; staging move, read-only, placeholder, locked-file retry; hashing; `evaluate()`; decision matrix; quarantine + `quarantine.json`; re-verify scheduler (60 s held, 30 s pending, block change, operator); VERIFICATION_RESULT events + VERIFICATION outbox items | T-M3-02, 03 | Installer state machine (docs/15 §6.5) exactly | TEST-AGENT-010…015, 017 | DONE |
| T-M3-06 | F-M3-05 | `blockos install`: re-verify at a fresh block, launch by extension, `recordInstallation` with the device key, spool `installations` and `installed_releases`, INSTALL_EXECUTED; installations read model | T-M3-04, 05 | `InstallationRecorded` on chain with the right code and indexed into `installations` | TEST-AGENT-016, TEST-INT-011 | DONE |
| T-M3-07 | F-M3-06 | Outbox uploader (VERIFICATION kind; EVENTS and BATCH arrive in M5); API-INGEST-03; alert engine ALR-01…09 (generated only for newly inserted rows); ALR-23 (FAIL-03); API-ALR-01…05; WS channels `alerts`, `verifications`, `devices` | T-M3-04, 05 | Alerts dedupe and auto-resolve per docs/16 §4 | TEST-API-090, 092, 093 | DONE |
| T-M3-08 | F-M3-07 | Dashboard SCR-10 Device Enrolment, SCR-11 Alerts (basic), SCR-17 Verifications Log | T-M3-04, 07 | Per docs/09 for these screens | TEST-E2E-006 | DONE |
| T-M3-09 | F-M3-08 | `scripts/rpc_proxy.py` + `chain_ctl` (state-preserving pause); FAIL-03 and FAIL-08 behaviour; read-model mismatch flag on release detail | T-M3-05…07 | NFR-011 and NFR-012 hold | TEST-FAIL-003, 008 | DONE |
| T-M3-10 | F-M3-08 | `seed_demo` stages 0–5 with device enrolment; `demo_drop`; certify DEMO-2 (A+B), 3, 4, 5 | T-M3-06…09 | `certify_demo --demos 1,2,3,4,5` PASS | TEST-DEMO-002…005 | DONE |

**M3 implementation notes (2026-09-25).** None of these is an architecture deviation, and none needs an ADR:
- **T-M3-02 (pulled forward from F-M5-01/02):** the gatekeeper's events need the hash chain, so these arrive now:
  - `blockos_core.hashchain`, whose TEST-CORE-006 vectors come from an independent stdlib-only generator (`scripts/vectors/gen_hashchain.py`);
  - the spool;
  - the single-writer AuditWriter.

  Merkle, event JSON-Schema validation, collectors, sealing and anchoring stay in M5.
- **T-M3-05:** operator re-stage (`blockos-agent status --restage`, docs/05 §4) is not in any M3 feature or test, so it is not implemented yet. It must be assigned in the M4/M5 breakdown. The same applies to `--retry-anchor`, `--export-spool` and `seal-now` (M5/M6).
- **T-M3-05:** the DOWNGRADE user message names release sequences ("sequence 2 to 1"). `evaluate()` has no installed version string, so it cannot name versions the way the docs/05 example does ("NovaEditor from 1.1.0 to 1.0.0").
- **T-M3-07:** API-INGEST-03 also carries `fileHash`, an additive field needed by `verification_results.file_hash` and the ALR-01/02/03 dedupe keys.
- **T-M3-07:** ALR-01…09 apply to agent-sourced results only, because they describe an endpoint incident and their dedupe keys need a `deviceId`. An ad-hoc `POST /verify` by a user raises no endpoint alert.
- **T-M3-07:** alert idempotency is achieved by generating alerts only for newly inserted `verification_results` rows. docs/16 §4.2's `details.sources` has no column in the `alerts` DDL, and none is needed.
- **T-M3-07:** custody records for alert and enrolment actions are written by the CUSTODY-LOG writer in M6 (F-M6-02).
- **T-M3-08/09 additive API fields:** `VerificationRecordOut.userMessage` (derived by `blockos_core.verification.user_message`, the single source) and `ReleaseDetailOut.readModelMatchesChain`, plus 14 new operations.
- **Frozen-API guard:** `check_interfaces` compares against `services/backend/openapi.frozen-m2.json` and `openapi.frozen-m3.json` under the docs/08 §8 additive rule.
- **T-M3-09 (FAIL-03):** with the chain unreachable, chain-writing endpoints accept the action as QUEUED. The relayer re-simulates before any send and submits in FIFO order on recovery. FAIL-03's batch assertions ("batches stay PENDING_ANCHOR / all ANCHORED") join TEST-FAIL-003 in M5, when batches exist.
- **T-M3-10:** certification runs the real `blockos-agent run`. It watches a dedicated drop folder through an explicit `agent.test.toml` (docs/06 §9), never the operator's real Downloads; the live demo uses Downloads as specified.
- **T-M3-10:** the demo agents keep the LOCAL-TEST-ONLY fixture keys re-encrypted with the fixture passphrase. LAB-PC-02 uses `<data dir>-LAB-PC-02`.
- **T-M3-10:** `reset_demo` wipes agent spools (new trust root) and uninstalls the harmless NovaEditor demo app (docs/11 stage 0).
- **T-M3-10:** baseline inventory at stage 0 is reported SKIPPED until the registry collector (F-M5-04).

## 5b. M4 — Task breakdown (refined at M4 start, 2026-09-25)

| Task | Feature | Description | Depends | Acceptance criteria | Tests | Status |
|---|---|---|---|---|---|---|
| T-M4-01 | F-M4-01, 02 | Relayer actions `addKey`, `revokeKey`, `suspendPublisher`, `reinstatePublisher` and `revokePublisher` (4-part rule, each with a getter check), plus API-PUB-04/05/06, API-KEY-01/02 and API-KEY-03 | M3 | Each action is CONFIRMED only when the receipt, event, getter and indexer all agree; `confirmPublisherId` is enforced | TEST-API-012, 014, 020, 021 | DONE |
| T-M4-02 | F-M4-03, 06 | `blockos-publish resign` and the FAIL-11/13 CLI explanations (already registered by …; next sequence and `previousReleaseKey`) | M3 | Re-sign appends to the signer history and sets the status back to PENDING; exit code 3 with decoded messages | TEST-CLI-004, TEST-FAIL-011, 013 | DONE |
| T-M4-03 | F-M4-04 | `blockos_core.verification.evaluate_trust_only`; migration 0004 (`device_software`, docs/04 §3.4); a managed row projected from TRUSTED `InstallationRecorded`; the re-evaluation job (indexer-event and 60 s triggers); REEVALUATION results written on change; ALR-10 with auto-resolve | T-M4-01 | docs/05 §6 exactly | TEST-INT-020 | DONE |
| T-M4-04 | F-M4-05 | API-SW-04 provenance (REGISTERED, APPROVED, REVOKED, RESIGNED and SIGNER_KEY_REVOKED events) + SCR-07 skeleton | T-M4-01 | The provenance timeline renders from chain-event read models | (E2E in M6) | DONE |
| T-M4-05 | F-M4-01, 02 | SCR-03 lifecycle actions: suspend, reinstate, revoke (type-to-confirm), add key, revoke key (reason + replacement, COMPROMISED guidance listing signed releases) | T-M4-01 | Per docs/09 SCR-03 | E2E smoke | DONE |
| T-M4-06 | F-M4-06 | FAIL-09 (lost key) and FAIL-10 (compromised key, rogue release) flows | T-M4-01…03 | The verdict sequences in docs/17 | TEST-FAIL-009, 010 | DONE |
| T-M4-07 | F-M4-06 | `seed_demo` stages 6–7; `demo_drop genuine-1.2.0`; certify DEMO-6 | T-M4-01…06 | `certify_demo --demos 1-6` PASS | TEST-DEMO-006 | DONE |

**M4 implementation notes (2026-09-25).** None of these is an architecture deviation, and none needs an ADR:
- **T-M4-01:** API-KEY-03 (`GET /keys/{keyAddress}`) and API-SW-04 (`GET /software/{id}/provenance`) are docs/08 endpoints that had not been delivered. M4 adds them because SCR-03 (the FAIL-10 review list) and SCR-07 need them.
- **T-M4-03, managed items:** minimal `device_software` rows for BlockOS-installed items are projected by the indexer from TRUSTED `InstallationRecorded` events, which are chain-sourced; docs/04 §4 lists "ingest, re-evaluation" as writers. The row key is `sha256("blockos-managed/" + softwareId)`. The M5 registry collector (F-M5-04) must link or merge these rows with their Uninstall entries.
- **T-M4-03, re-evaluation:** the job uses `blockos_core.verification.evaluate_trust_only`, the frozen check order with the on-chain fileHash (integrity NOT_CHECKED). An unreachable chain skips the whole pass, so the chain never produces a verdict change it can't back.
- **T-M4-03, ALR-10:** ALR-10 also auto-resolves when the release is no longer the installed one (an upgrade), which keeps its dedupe key `{deviceId}|{releaseKey}` meaningful.
- **T-M4-03, defect fixed:** the M2 `ReleaseReSigned` projection used one SQL parameter as both a value and a comparison. PostgreSQL rejected it with AmbiguousParameter, which stalled the indexer on the first re-sign. The fix uses separate parameters, and TEST-INT-020 now asserts the signer-history read model.
- **T-M4-06:** FAIL-10's rogue release is modelled as one approved before the compromise was discovered. Only an APPROVED release can verify as KEY_REVOKED; a PENDING one stops at step 2 (NOT_APPROVED).
- **T-M4-07:** the E2E helper reuses one session per role, because the growing suite exceeded the docs/10 login limit of 10 per minute per IP. The backend limit is unchanged.

## 5c. M5 — Task breakdown (refined at M5 start, 2026-09-25)

"Admin" marks work whose live test tier needs an elevated session (docs/19 §1). Its non-elevated tier (recorded fixtures, mocks, privilege detection) is delivered and run regardless.

| Task | Feature | Description | Depends | Acceptance criteria | Tests | Status |
|---|---|---|---|---|---|---|
| T-M5-01 | F-M5-01 | `blockos_core.merkle` (root, proof, verify) and `blockos_core.forensics.verify_window` (docs/07 §6) | M4 | Matches the independent TS Merkle vectors; the full scenario table of docs/07 §6.4 | TEST-CORE-007, 008, 040, 041 | DONE |
| T-M5-02 | F-M5-02 | Event JSON Schemas v1 (one per type, docs/16 §3); validation before chaining; the AuditWriter as a single writer thread with a bounded queue and overflow counter; event-schema drift check | T-M5-01 | Invalid events are never chained; no seq gaps under concurrency or a crash | TEST-CORE-051 (event schemas), TEST-AGENT-031 | DONE |
| T-M5-03 | F-M5-03 | Collectors: Watchdog (500 ms debounce), SecurityLog (4624/4672/4719), SystemLog (7045), USB (WMI), Process (scope, UNVERIFIED_EXECUTION); privilege detection → `DISABLED_NO_PRIVILEGE` | T-M5-02 | docs/06 §4 matrix | TEST-AGENT-020…024, 026 (fixtures/mocks; **admin**: live 021, 024) | DONE |
| T-M5-04 | F-M5-04 | Registry inventory (60 s poll), baseline at enrolment, SOFTWARE_INSTALLED/REMOVED, backend managed/unknown matching, ALR-12 | T-M5-03, 06 | docs/06 §11 | TEST-AGENT-025, 030 | DONE |
| T-M5-05 | F-M5-05 | Sealer (100 / 300 s / `seal-now`), anchorer (strict order, retry 10/30/90 s, resync, BatchExists), `--retry-anchor` | T-M5-02 | docs/06 §7.1–7.2 | TEST-AGENT-033, 034 | DONE |
| T-M5-06 | F-M5-06 | Migration 0005 (`audit_events`, `audit_batches`, `heartbeats`, `investigations`, `forensic_*` DDL); EVENTS/BATCH outbox; API-INGEST-01/02; `BatchAnchored` projection; API-AUDIT-01…05 (Merkle proof); API-FOR-10 + API-FOR-06; ALR-17 | T-M5-01, 05 | docs/08 §4.7–4.9 | TEST-API-070, 071, 080 | DONE |
| T-M5-07 | F-M5-07 | Heartbeat (30 s) and API-AGENT-03; health monitor (ONLINE/WARNING/OFFLINE, 2 min start grace); ALR-13/14/24; SCR-09 (basic) | T-M5-06 | docs/06 §7.4, docs/17 FAIL-02/04 | TEST-AGENT-032, TEST-API-072, 073 | DONE |
| T-M5-08 | F-M5-08 | API-DEV-06 disable (`unenrollDevice`); re-enrolment with a new epoch and SEQUENCE_RESET; alert rules ALR-11…22 (and the "auto: …" resolution rule) | T-M5-06, 07 | docs/06 §8.1, docs/16 §4.3 | TEST-API-062, 063, 091 | DONE |
| T-M5-09 | F-M5-09 | `demo_generate_events`, `demo_tamper`; tamper tests; FAIL-01/02/04/05/06/07/12/14; certify DEMO-7A | T-M5-01…08 | docs/17, docs/11 DEMO-7 Part A | TEST-TAMPER-001…005, TEST-FAIL-001, 002, 004…007, 012, 014 (**admin**: 014 process part), TEST-DEMO-007 A | DONE |

**M5 implementation notes (2026-09-25):**
- **Pulled forward:** the hash chain and the AuditWriter entered in M3 (the gatekeeper's events needed them). The DB-only log-verification baseline (`evaluation/baselines/db_only_log_verify.py`) was pulled forward from F-M7-04 so that TEST-TAMPER-005 can show the baseline being fooled by a consistent rewrite.
- **T-M5-06, TEST-TAMPER-003 (insert):** a planted event that links validly to its predecessor is itself VERIFIED at the chain level; the break is localised at seq + 1, where the next stored event no longer links. The batch is TAMPERED because its Merkle root differs from the anchor.
- **T-M5-06, canonical-only edit:** editing only `canonical_json` while keeping the stored hashes leaves step 4 (stored-hash chain) VERIFIED; step 5 recomputes the hashes from the bytes and marks the event TAMPERED (docs/07 §6).
- **T-M5-06:** API-FOR-10 refuses `includeSpool` with `BLK-FORENSIC-012` until spool export (API-AGENT-04) arrives in M6.
- **T-M5-04:** `SOFTWARE_REMOVED.registryPath` is known only for entries seen by the running agent; an entry removed while the agent was stopped reports the placeholder "(unknown: removed while the agent was not running)", because the spool inventory stores no path (docs/04 §5).
- **T-M5-04, managed matching:** trust still requires a TRUSTED chain installation of that software on the device. The 10-minute window is checked against the block time **or** the agent's own INSTALL_EXECUTED event for that installation. A Hardhat dev node mines several blocks per second with timestamps +1 s each, so its block time runs ahead of the wall clock; the INSTALL_EXECUTED time is on the same clock as SOFTWARE_INSTALLED.
- **T-M5-03:** the live admin tier (TEST-AGENT-021 Security log, TEST-AGENT-024 WMI process trace) is skipped in a non-elevated session and recorded BLOCKED; recorded fixtures, mocks and privilege detection run everywhere. The System log (TEST-AGENT-022) and registry (TEST-AGENT-025) live reads run as a standard user.
- **T-M5-07, ALR-24 from heartbeats:** "a collector changes to disabled" is read as a transition from ENABLED; a collector that starts DISABLED_NO_PRIVILEGE (a standard-user agent) is expected, not degraded. FAILED/DEGRADED collectors and an increase of the cumulative `overflowDropped` counter re-raise on every heartbeat, so the alert only auto-resolves after 10 clean minutes.
- **T-M5-07, health:** devices that have never sent a heartbeat stay UNKNOWN (no derivation). During the 2-minute start grace a stale device can move to WARNING but never to OFFLINE.
- **T-M5-07:** API-DEV-07 (inventory) and API-DEV-08 (heartbeats, SYS only) are docs/08 endpoints delivered here because SCR-09 needs them. DeviceOut gained `lastReportedSeq`, `lastReportedBatchId` and `baselineCapturedAt` (additive). The SCR-09 heartbeat strip is plain markup; the Recharts `HeartbeatSparkline` arrives with the M6 dashboard work.
- **Environment:** `verify_all` now runs `alembic upgrade head` before the Playwright E2E: the E2E drives the dev backend against the dev database, which had not been migrated to 0005.
- **docs/17 FAIL-06 precision:** after `unenrollDevice` an anchor attempt reverts with `AccessControlUnauthorizedAccount` (`BLK-AUTH-006`), because the AGENT role check precedes `DeviceNotActive`.
- **T-M5-08, re-enrolment:** `unenrollDevice` keeps the old agent address bound on chain (`AgentAddressInUse`), so re-enrolment always uses a new key, as in the FAIL-12 reinstall. The new epoch's first event is SEQUENCE_RESET (`previousEpoch` from the spool, or epoch − 1 for a lost spool). A kept spool moving to a newer epoch keeps the old epoch's events; its unanchored batches are no longer retried (the old key lost the AGENT role), so forensics reports them NOT_ANCHORED. ALR-15 is raised by the indexer on the new epoch and deduplicates with the SEQUENCE_RESET event rule (`{deviceId}|{epoch}`).
- **T-M5-08, known limitation:** an operator who keeps the old key and runs `enroll` again gets the old (APPROVED, epoch 1) request back; `run` then refuses with BLK-AGENT-008. The supported path is the spec's reinstall with a new key (docs/17 FAIL-12).
- **T-M5-08, "auto: " rule:** `alerts.auto_resolve` now applies the docs/16 §4.3 `auto: <condition>` prefix to every system resolution. The two M3/M4 test expectations that asserted the unprefixed text were updated to the spec. The CUSTODY_ACTION for auto-resolution arrives with the CUSTODY-LOG writer (F-M6-02).
- **T-M5-08, ALR-22 (b):** the count of consecutive BLK-INGEST-002 refusals is kept in backend memory per (device, epoch) and reset by a successful ingest; a backend restart resets it (it is an operational counter, not evidence).
- **T-M5-08, TEST-API-091:** the sweep drives the event rules (ALR-11, 16, 18–21, 24) through the real agent pipeline; the other rules are asserted in their dedicated tests, and `test_every_rule_has_a_test` checks that ALR-01…24 all appear in a backend test.
- **T-M5-09 (early), AuditWriter:** a persistent spool write failure is now retried with backoff (0.5 s doubling to 5 s) instead of being re-queued in a tight loop, which TEST-FAIL-004's in-process kill exposed. API-DEV-02 `continuity.unmonitored` (additive) lists the agent-down intervals (FAIL-04).
- **T-M5-09, defects found by the FAIL tests and certification (fixed):** (1) a lost database made the API hang instead of answering 503: psycopg on Windows waits indefinitely on a refused connection, so the engine now sets `connect_timeout` 3 s and a global handler maps `OperationalError`/invalidated connections to 503 `BLK-DB-001` (FAIL-01); (2) a batch report whose root differs from the ingested events raised ALR-16 inside the transaction that the 409 then rolled back, so the alert was lost; it now commits before the refusal and is CRITICAL when the agent reports `BLK-ANCHOR-002` (FAIL-07); (3) the watchdog debounce could merge a write made 600 ms after a creation into it, because the flush polled every 250 ms; the 500 ms window is now enforced exactly in `record()` and the poll is 100 ms (DEMO-7).
- **T-M5-09, certification environment:** the certify agent's `agent.test.toml` now also sets `[audit] file_watch_paths` to `<data dir>\certify-watched`, never the operator's Documents or Downloads; `reset_demo` wipes that folder so DEMO-7's files are new, not rewrites. Seed stage 0 now captures the baseline inventory with the agent's RegistryInventoryCollector at enrolment (docs/06 §11) instead of reporting SKIPPED.
- **T-M5-09, TEST-FAIL-001:** PostgreSQL is made unreachable through a local TCP proxy (`rpc_proxy.RpcProxy` in front of 5432) instead of `Stop-Service`, which needs elevation; the observable behaviour is the same (refused connections).
- **T-M5-09, TEST-FAIL-004 / FAIL-02:** the health monitor uses an injected clock instead of docs/17's "thresholds scaled ×0.1"; the frozen thresholds are unchanged.
- **T-M5-09, TEST-FAIL-006:** the anchor revert after unenrolment is `BLK-AUTH-006` (see the FAIL-06 note). NOT_ANCHORED is a batch-level result (docs/07 step 4); the old epoch's unanchored batch is reported as a NOT_ANCHORED batch and the run is INCOMPLETE. The failed batch's report reaches the backend after re-enrolment, because a disabled device cannot ingest.
- **T-M5-09, BLOCKED:** DEMO-7 Part A certifies 80/82: the batch-root and Merkle-proof rows fail because docs/07 §6.2 step 4 (stored `event_hash` leaves) contradicts docs/11 DEMO-7 for the documented `--mode modify` tamper: see ADR-001 (PROPOSED). The admin tier of TEST-FAIL-014 (and the live tiers of TEST-AGENT-021/024) needs an elevated session.
- **ADR-001 ACCEPTED (2026-09-25, Option 1):** forensic step 4 and API-AUDIT-05 recompute the Merkle leaves as `SHA-256(canonical_json)` of the stored rows. TEST-CORE-040's canonical-only edit now expects the batch TAMPERED, and TEST-API-080 tampers with the evidence bytes (a hash-only edit no longer affects the proof; step 2c still flags it). DEMO-7 Part A certifies 82/82.

## 5d. M6 — Task breakdown (refined at M6 start, 2026-09-25)

M5 is PASS (elevated gate). The gap analysis at M6 start found 16 docs/08 operations not yet delivered (API-AGENT-04, API-EXP-01…04, API-FOR-01…05/07…09, API-RPT-01…03), no CUSTODY-LOG, no CTI (`/dashboard/summary` returns `cti: null`), tables `findings` and `reports` missing, and screens SCR-08, 12–16, 18 and 19 missing.

| Task | Feature | Description | Depends | Acceptance criteria | Tests | Status |
|---|---|---|---|---|---|---|
| T-M6-01 | F-M6-02 | Migration 0006 (`findings`, `reports` DDL from docs/04); custody key `keys\backend\custody.json` created by `bootstrap_dev`/`reset_dev` and enrolled on chain as the virtual device `CUSTODY-LOG` through the relayer (`is_virtual = true`); `/chain/status.custodyDeviceStatus` | M5 | `getDevice(CUSTODY-LOG)` ACTIVE with the custody address; the custody key is not the relayer key | TEST-API-083 (setup part) | DONE |
| T-M6-02 | F-M6-02 | CUSTODY-LOG writer: CUSTODY_ACTION events chained with the `blockos_core` hash chain into `audit_events`; sealer (100 / 5 min / explicit) and anchorer signed with the custody key; custody actions wired across the API (investigations, alerts incl. auto-resolve as `system`, chain actions requested/confirmed/failed, enrolment, users, login) | T-M6-01 | Each action type produces one chained event; batches anchor on chain; the forensic engine verifies device CUSTODY-LOG | TEST-API-083 | DONE |
| T-M6-03 | F-M6-01 | Investigations API: API-FOR-01…05, 07, 08 with the docs/07 §8 state rules (scope editable only in DRAFT; first run → IN_PROGRESS; findings immutable; CONCLUDED read-only except export); `includeSpool` enabled | T-M6-02 | State machine enforced with BLK codes; each step writes its custody action | TEST-API-081, 082 | DONE |
| T-M6-04 | F-M6-03 | Evidence reports: API-FOR-09 export (seals and anchors the custody batch holding REPORT_EXPORTED), Jinja2 HTML (self-contained) + JSON bundle, API-RPT-01…03 with download hash verification, `reports.version` | T-M6-03 | Hashes stored and re-verified on download; JSON bundle re-verifies with `verify_window` | TEST-API-120 | DONE |
| T-M6-05 | F-M6-04 | Spool export: API-AGENT-04 (device-signed) + `blockos-agent status --export-spool --from-seq --to-seq`; forensic runs with `includeSpool` use the latest covering export; custody action | T-M6-03 | A consistent rewrite is localised to the exact seq with the spool copy | TEST-TAMPER-006 | DONE |
| T-M6-06 | F-M6-09 | `blockos_core.cti.compute()` (Decimal, half-up), API-DASH-01 CTI components and band | M5 | The five docs/09 §4.2 worked examples reproduce exactly | TEST-CORE-050, TEST-API-121 | DONE |
| T-M6-07 | F-M6-08 | Explorer API-EXP-01…04: blocks, tx decoded against the frozen ABIs (functions, events, custom errors), events | M5 | A reverted tx shows its decoded custom error and BLK code | TEST-API-110 | DONE |
| T-M6-08 | F-M6-05/06 | Trust-graph and provenance API assertions for the demo dataset | M4 | Nodes/edges match chain state | TEST-API-100, 101 | DONE |
| T-M6-09 | F-M6-07 | Forensic screens SCR-12 (list), SCR-13 (workspace, stepper, findings, custody trail), SCR-14 (integrity view, proof dialog), SCR-15 (timeline incl. unmonitored intervals), SCR-19 (reports) | T-M6-03…05 | docs/09 screen specs incl. loading/empty/error/offline | TEST-E2E-010 | DONE |
| T-M6-10 | F-M6-05/06/08/09 | SCR-06 complete, SCR-07 complete + SCR-08, SCR-09 complete (Recharts sparkline), SCR-18 Explorer, SCR-02 CTI + tiles, SCR-16 admin users | T-M6-06…08 | docs/09 specs | TEST-E2E-002…005, 020…023 | DONE |
| T-M6-11 | F-M6-10 | Responsive (1280×720, 1024, 768) and chain-offline E2E; certify DEMO-7 Part B; `certify_demo --all`; gate | all | docs/13 M6 exit | TEST-E2E-030, 031, TEST-DEMO-007 (Part B) | DONE |

**M6 implementation notes (2026-09-25):**
- **T-M6-01, custody enrolment:** the backend itself creates the custody key if missing and, when CUSTODY-LOG is not enrolled with it, asks the relayer to `enrollDevice` it at start (docs/07 §9 "through the relayer"); `bootstrap_dev`/`reset_dev` therefore need no extra step. The custody epoch is the device row's epoch (1 on a fresh chain).
- **T-M6-02, custody coverage:** CUSTODY_ACTION is recorded in the same transaction as the action for chain actions (requested/confirmed/failed), alert transitions (incl. every auto-resolution as `system`), enrolment decisions, user create/update (field names only), login success/failure (never the password), forensic runs, investigation steps and report export/download. The relayer now runs a confirmation hook (e.g. the dev faucet) *before* the action becomes CONFIRMED, so CONFIRMED implies its side effects.
- **T-M6-03:** an investigation with `epoch = NULL` is verified against the device's current epoch.
- **T-M6-04, report ordering:** REPORT_EXPORTED must carry the report hashes, so the files are rendered before that custody record; the report's custody trail therefore lists every action up to the export, and the export's own record (seq + anchor) is the report receipt. If the chain is down at export, the report is created and the custody worker anchors the batch later.
- **T-M6-05, spool storage:** docs/04 defines no table for a spool export before a run uses it, so each export is an immutable JSON file under `<BLOCKOS_DATA_DIR>\spool-exports\` with an idempotent id (uuid5 of deviceId/epoch/firstSeq/lastSeq). The run that uses it records it in `forensic_runs.summary.spoolExport`; the frozen CUSTODY_ACTION v1 enum has no export action, so the export is recorded through that run's FORENSIC_RUN custody entry (`details.spoolExportId`).
- **T-M6-07, explorer labels:** SCR-18 names known addresses from the read models; API-EXP-02/03 carry an additive `labels` map (publisher keys as KEY-A/B… in order of addition, device agents, the relayer, the contracts).
- **T-M6-09, sitemap vs API roles:** docs/09 §3 lists SCR-14 as viewable by SYS, but API-FOR-06 (docs/08) allows only FOR and SEC; the backend is the enforcement point, so for SYS the route shows the standard error card. Reconciled by ADR-003 (ACCEPTED 2026-09-26): SCR-14 is "—" for SYS in docs/09 and docs/10; the Security Center hides the last-run link from SYS.
- **T-M6-09/10, additive API fields for the screens:** run event results carry `eventType`/`occurredAt` (SCR-14 table), the summary's `auditIntegrity` carries `lastRunId` and `failedAnchorBatches` (SCR-02 tile link), and forensic batch results carry the anchoring tx/block taken from the indexed `BatchAnchored` event (the on-chain Batch struct has no tx hash; the SCR-14 rows previously showed anchored batches as "not anchored").
- **T-M6-10:** SCR-06 "Export PNG" was BLOCKED on ADR-002; ADR-002 was ACCEPTED on 2026-09-25 and the button now uses `html-to-image` 1.11.13 (pinned) with React Flow's documented fit-to-image approach; TEST-E2E-020 asserts a non-empty PNG download. Recharts (approved) is pinned at 3.10.1.
- **T-M6-11, DEMO-7 Part B:** certification drives docs/11 steps 5–7 through the API over Part A's tampered evidence (selecting 7B runs 7A first); the same workflow in the UI is TEST-E2E-010. The certify test that guards "unimplemented demos are BLOCKED" now withdraws 7B from IMPLEMENTED, because every demo is implemented.

## 5e. M7 — Task breakdown (refined at M7 start, 2026-09-26)

M6 is PASS. The user approved "start M7". The gap analysis at M7 start found:
- **Tests:** no TEST-API-004/130/140, TEST-FAIL-015/016, TEST-TAMPER-007, TEST-PERF-* or TEST-DEMO-008/009.
- **Relayer:** "insufficient funds" is raised by web3 7 as `Web3RPCError`, which is not a `ValueError`, so the BLK-CHAIN-007 mapping never fires and the action stays QUEUED. There is no ALR-23 for insufficient funds and no reconciliation pass for BLK-CHAIN-006.
- **Correlation IDs:**
  - the agent sends no `X-Correlation-Id`;
  - `audit_events.correlation_id` is never written;
  - a non-UUID header would reach UUID columns;
  - the indexer, relayer and custody workers log as `backend` without `txHash` or `correlationId`.
- **Evaluation:** the harness is absent apart from the DB-only log baseline, and pandas/matplotlib/numpy (approved in docs/14 §3) are not installed.

| Task | Feature | Description | Depends | Acceptance criteria | Tests | Status |
|---|---|---|---|---|---|---|
| T-M7-01 | F-M7-01 | Permission sweep: every docs/08 operation × {anonymous, SYS, SEC, PUB, FOR} against docs/10 §3.1 (2xx/404 vs 401/403); PUBLISHER scoping sweep over every "own" endpoint with an out-of-scope publisher | M6 | Every cell matches the matrix; any code mismatch fixed in code (the matrix is the spec) | TEST-API-130, TEST-API-004 | DONE |
| T-M7-02 | F-M7-02 | Correlation propagation and structured logs:<br>• a malformed `X-Correlation-Id` is replaced by a new UUID, and a WARNING is logged;<br>• the agent sends `X-Correlation-Id` per upload batch, anchor attempt and gatekeeper flow;<br>• ingest stores it in `audit_events.correlation_id`, and ingest-derived alerts carry it;<br>• the relayer, indexer and custody log as their own services (`logs/<service>.jsonl`), with `txHash`, `correlationId` and the action id on every state transition | M6 | One correlationId is found in agent log → backend request log → DB rows → alert; one relayer flow is traced request → chain_actions → relayer log with txHash → CUSTODY_ACTION payload; every log line satisfies docs/25 §5.1 (required fields; a `BLK-*` code on WARNING and above) | TEST-API-140 | DONE |
| T-M7-03 | F-M7-03 | FAIL-15 and FAIL-16:<br>• FAIL-15: a dedicated Hardhat node is restarted and the contracts redeployed, so the backend refuses to index (BLK-CHAIN-009), with ALR-23 HIGH, `/health/ready` 503 and `/chain/status.indexerHalted`.<br>• FAIL-16: the relayer maps `Web3RPCError` insufficient funds to FAILED BLK-CHAIN-007 and raises ALR-23 HIGH; BLK-CHAIN-006 actions from the last hour are reconciled every 30 s (mined later → CONFIRMED).<br>• Full FAIL regression. | M6 | docs/17 §2 FAIL-15/16 behaviour observed; every TEST-FAIL-001…016 passes | TEST-FAIL-015, 016 (+ all) | DONE |
| T-M7-04 | F-M7-04 | Evaluation harness:<br>• `scripts/eval_env.py`, `scripts/run_eval.ps1` (+ `run_eval.py`), seed 20261005;<br>• `evaluation/baselines/db_only_verify.py` (`db_only_registry` in `blockos_eval`);<br>• E1–E6 drivers, `evaluation/load/agent_load.py`, `ingest_replay.py`;<br>• the TEST-TAMPER-007 campaign harness;<br>• `evaluation/analysis/*.py` (pandas + matplotlib; bootstrap CI with numpy);<br>• pandas, matplotlib and numpy installed at pinned versions | T-M7-02 | Each experiment runs end to end at reduced size (smoke) in pytest; the analysis regenerates every chart from CSVs only | TEST-PERF-001…008 (smoke), TEST-TAMPER-007 | TODO |
| T-M7-05 | F-M7-05 | Run E1–E6 with the docs/12 §2 methodology (full sizes); commit raw CSVs, charts and `env.json` under `evaluation/results/<run>/`; deviations in `DEVIATIONS.md` | T-M7-04 | Results reproduce from `run_eval.ps1 all`; nothing edited by hand | — | TODO |
| T-M7-06 | F-M7-06 | NFR measured-value report (docs/15 §3 status column: met / not met with the value and its source); TEST-DEMO-008 (`reset_demo` returns to the post-seed state reproducibly, with the duration asserted against NFR-005 and recorded); TEST-DEMO-009 (`bootstrap_dev` from a clean clone → running environment, `check_env` PASS) | T-M7-05 | Each NFR TARGET has a measured value; both demo tests pass | TEST-DEMO-008, 009, TEST-PERF-004, 005 | TODO |

**M7 implementation notes (2026-09-26):**
- **T-M7-01:**
  - The sweep derives the operation list from the application's OpenAPI document, so a new endpoint without a matrix row fails the test.
  - Writes are probed with a missing resource or an invalid body, so no state changes; an allowed role gets 404/409/422 (authorised), a forbidden one 403 BLK-AUTH-002.
  - The code matched docs/10 §3.1 on every cell, and no code change was needed.
- **T-M7-02, service names:** the indexer, relayer and custody workers run inside the backend process, and now log as their own services to `logs/indexer|relayer|custody.jsonl` (`blockos_core.logging.configure_logging(routes=…)`).
  - `blockos install` logs as `install`.
  - The publisher CLI and the scripts use `service_logger` (their own `./logs/<service>.jsonl`, console unchanged).
- **T-M7-02, correlation IDs:**
  - A malformed `X-Correlation-Id` is replaced by a fresh UUID with a WARNING (BLK-DB-007), because the DB columns are UUID. The M2 health tests used non-UUID sample values; they now use UUIDs with the same assertions, and a new test covers the replacement.
  - The agent keeps an anchor attempt's correlationId in the BATCH outbox payload under the reserved key `_correlationId`, removed before upload (the frozen API bodies forbid extra fields), and sends it as the header.
- **T-M7-02, new codes:** four codes were added to docs/25 (docs/24 §2 MAY): BLK-CHAIN-011, BLK-DB-008, BLK-AGENT-012 and BLK-AGENT-013 (unexpected worker failures, and "backend unreachable"). The static half of TEST-API-140 requires a code on every WARNING-or-higher log call, and every code literal must be catalogued exactly once.
- **T-M7-03, FAIL-16:** web3 7 raises node refusals as `Web3RPCError`, not `ValueError`, and Hardhat's wording is "doesn't have enough funds". Both are now mapped to BLK-CHAIN-007.
  - The insufficient-funds ALR-23 uses dedupe `relayer|{hour}` rather than docs/16's `chain|{hour}`: the chain monitor auto-resolves `chain|…` on reachability, which would clear a funding problem within seconds. It resolves on the next successful send.
  - The monitor now resolves only `chain|…` keys.
- **T-M7-03, FAIL-15:**
  - A restart under a running backend leaves the chain shorter than the indexed height. The indexer now halts with BLK-CHAIN-008 (previously it waited silently until the new chain grew past the old height).
  - A backend started after a redeploy halts with BLK-CHAIN-009 (the deployments file carries `deployedAt`).
  - `/chain/status` no longer returns 500 when the deployment's contracts are gone (custody status is `null`).
  - The dashboard shows "⚠ indexer halted (BLK-…)".
  - The test runs its own Hardhat node on a free port, so the shared node is never restarted.
- **T-M7-04, isolation:** every experiment runs on its own Hardhat node (free port) and the dedicated `blockos_eval` database. E3–E6 use `evaluation/stack.py`: the real backend (uvicorn on a free port) and real agents enrolled through the real flow (request → SYS approval → `enrollDevice`). The development environment is never used.
- **T-M7-04, baselines:** the E1 DB-only baseline is `blockos_core.verification.evaluate()` with a PostgreSQL-backed `SnapshotSource` (`db_only_registry`), so the "same check order" of docs/12 is literally the same code; the E3 baseline is `verify_window` with DB-held references. No verdict or hash logic exists outside `blockos_core`.
- **T-M7-04, measurement details (recorded per run in DEVIATIONS.md):**
  - E2's Merkle CPU time is the wall time of the single-threaded `merkle_root()` call, because the Windows process CPU clock ticks every 15.6 ms.
  - E4 samples the agent's whole process tree, because a venv `python.exe` is a launcher whose child is the real interpreter (the first smoke run measured only the ~5 MB launcher).
  - E4's process starts run from a sibling folder of the drop folder.
  - E5's raw transaction bytes are re-encoded from the mined transaction and accepted only if their keccak equals the transaction hash, because Hardhat lacks `eth_getRawTransactionByHash`.
  - The power plan and AC state are checked automatically.
- **T-M7-04, dashboard and environment measurements:** TEST-PERF-004 and TEST-PERF-005 are Playwright tests (`dashboard/e2e/perf.spec.ts`), with the device side in `scripts/e2e_perf.py`; each uses its own fresh device. TEST-DEMO-008 and TEST-DEMO-009 are `scripts/certify_env.py reset|bootstrap`. They are environment certifications, not docs/11 demos, so `certify_demo`'s registry is unchanged. The TEST-DEMO-009 clone gets its own `BLOCKOS_DATA_DIR`, so it cannot overwrite the dev keys.

- **T-M7-05, results (run `evaluation/results/2026-09-26-m7`):**
  - E1 BlockOS was correct in every scenario with a consistent and a compromised registry; the DB-only baseline was wrong in 5 of 10 when compromised; lookup about 27 ms vs 7 ms.
  - E2 gas per event fell from 275,282 (N = 1) to 306 (N = 1,000).
  - E3 BlockOS detected 500/500 attacks (DB-only 400/500, missing every consistent rewrite), with 0 false positives on 100 controls; with the spool copy, every localisation was exact.
  - E4 idle CPU 0.01–0.07 %, RSS at most 93.4 MB.
  - E5 about 10.2 MB (N = 1) vs 0.1 MB (N = 100) on chain per 10,000 events; a release registration is 503 raw bytes for 1 KB and 50 MB alike.
  - E6 at least 951 events/s, 0 errors.
  - E4 and E5 were re-run after two harness defects that only appear at full size (session-token expiry; device funding); recorded in the run's DEVIATIONS.md.
- **T-M7-06, NFR criteria:** the project owner decided on 2026-09-26 that latency targets are judged on the **worst case**, not a percentile. NFR-001 is therefore **NOT met**: worst case 3762.6 ms for a 50 MB artefact, typical 106 ms, p95 500 ms. The report must state the value and analyse the cause. NFR-002 to NFR-007 are met (docs/15 §3 status column).

## 6. M3–M8 — Features (refined at each milestone start)

| Feature | Milestone | Description | Tests | Status |
|---|---|---|---|---|
| F-M3-01 | M3 | Verification engine complete (all codes, precedence, earlier-signer manifests) + on-chain conformance | TEST-CORE-023…027, 029…032, TEST-INT-010 | DONE |
| F-M3-02 | M3 | Agent skeleton: config, keystore, `enroll`, logging, `status` | TEST-AGENT-001 | DONE |
| F-M3-03 | M3 | Enrolment API, relayer `enrollDevice`, dev faucet, device projections, SCR-10 | TEST-API-060, 061 | DONE |
| F-M3-04 | M3 | Gatekeeper: watch, stability, staging, decision matrix, quarantine, hold, pending-chain, re-verify | TEST-AGENT-010…015, 017 | DONE |
| F-M3-05 | M3 | `blockos install` + `recordInstallation` + the installations projection | TEST-AGENT-016, TEST-INT-011 | DONE |
| F-M3-06 | M3 | Verification-result ingest, alert engine (ALR-01…09), alerts API, WebSocket hub | TEST-API-090, 092, 093 | DONE |
| F-M3-07 | M3 | SCR-11 (basic), SCR-17 | TEST-E2E-006 | DONE |
| F-M3-08 | M3 | FAIL-03 and FAIL-08 behaviour and tests; `chain_ctl` and RPC proxy; seed stages 0–5 with devices; certify DEMO-2B … 5 | TEST-FAIL-003, 008, TEST-DEMO-002…005 | DONE |
| F-M4-01 | M4 | Key management API and UI | TEST-API-020, 021 | DONE |
| F-M4-02 | M4 | Publisher lifecycle API and UI (suspend, reinstate, revoke) | TEST-API-012, 014 | DONE |
| F-M4-03 | M4 | `blockos-publish resign` | TEST-CLI-004 | DONE |
| F-M4-04 | M4 | Re-evaluation job, minimal `device_software` for managed items, ALR-10 with auto-resolve | TEST-INT-020 | DONE |
| F-M4-05 | M4 | SCR-07 skeleton | — (E2E in M6) | DONE |
| F-M4-06 | M4 | FAIL-09, 10, 11, 13; certify DEMO-6 | TEST-FAIL-009…011, 013, TEST-DEMO-006 | DONE |
| F-M5-01 | M5 | Core: Merkle, hash chain, `forensics.verify_window` | TEST-CORE-006…008, 040, 041 | DONE |
| F-M5-02 | M5 | Event schemas v1, normaliser, AuditWriter, spool | TEST-CORE-051, TEST-AGENT-031 | DONE |
| F-M5-03 | M5 | Collectors: Watchdog, Security, System, USB, Process (+ UNVERIFIED_EXECUTION), privilege matrix | TEST-AGENT-020…024, 026 | DONE |
| F-M5-04 | M5 | Registry inventory, baseline, managed/unknown matching, ALR-12 | TEST-AGENT-025, 030 | DONE |
| F-M5-05 | M5 | Sealer, anchorer (strict order, retry, resync) | TEST-AGENT-033, 034 | DONE |
| F-M5-06 | M5 | Outbox upload; ingest of events and batches; audit API; Merkle proof endpoint; API-FOR-10 | TEST-API-070, 071, 080 | DONE |
| F-M5-07 | M5 | Heartbeat, health monitor, ALR-13/14/24, SCR-09 (basic) | TEST-AGENT-032, TEST-API-072, 073 | DONE |
| F-M5-08 | M5 | Device disable and re-enrolment (epochs), SEQUENCE_RESET, alert rules ALR-11 … 22 | TEST-API-062, 063, 091 | DONE |
| F-M5-09 | M5 | Tamper harness and scripts (`demo_generate_events`, `demo_tamper`); FAIL tests; certify DEMO-7A | TEST-TAMPER-001…005, TEST-FAIL-001, 002, 004…007, 012, 014, TEST-DEMO-007 (Part A) | DONE |
| F-M6-01 | M6 | Investigations API, runs, findings, conclude | TEST-API-081, 082 | DONE |
| F-M6-02 | M6 | CUSTODY-LOG writer, sealer and anchorer; custody actions across the API | TEST-API-083 | DONE |
| F-M6-03 | M6 | Evidence reports (HTML + JSON) and download verification | TEST-API-120 | DONE |
| F-M6-04 | M6 | Spool export and spool-assisted localisation | TEST-TAMPER-006 | DONE |
| F-M6-05 | M6 | Trust Graph complete (SCR-06) | TEST-API-100, TEST-E2E-020 | DONE |
| F-M6-06 | M6 | Provenance complete (SCR-07), SCR-08 | TEST-API-101, TEST-E2E-004, 021 | DONE |
| F-M6-07 | M6 | Forensic screens SCR-12, 13, 14, 15, 19 | TEST-E2E-010 | DONE |
| F-M6-08 | M6 | SCR-09 complete, SCR-18 Explorer | TEST-API-110, TEST-E2E-022, 023 | DONE |
| F-M6-09 | M6 | Security Center complete + CTI; SCR-16 admin | TEST-CORE-050, TEST-API-121, TEST-E2E-002, 003 | DONE |
| F-M6-10 | M6 | Responsive and offline E2E; certify DEMO-7B; full certification | TEST-E2E-030, 031, TEST-DEMO-007 (Part B) | DONE |
| F-M7-01 | M7 | Permission sweep and PUBLISHER scoping | TEST-API-004, 130 | TODO |
| F-M7-02 | M7 | Observability completeness and correlation propagation | TEST-API-140 | DONE |
| F-M7-03 | M7 | Remaining failure tests (FAIL-15, 16) and a full FAIL regression | TEST-FAIL-015, 016 (+ all) | DONE |
| F-M7-04 | M7 | Evaluation harness and baselines (DB-only verifier, DB-only log verifier, load generators) | TEST-PERF-001…008 | TODO |
| F-M7-05 | M7 | Run E1–E6; analysis scripts; charts | — | TODO |
| F-M7-06 | M7 | NFR measured-value report; reset-time and bootstrap certification | TEST-DEMO-008, 009 | TODO |
| F-M8-01 | M8 | Report chapters 1–8, 10, 11 from the docs | — | TODO |
| F-M8-02 | M8 | Chapters 9, 12–15 and appendices | — | TODO |
| F-M8-03 | M8 | Bibliography fully VERIFIED | — | TODO |
| F-M8-04 | M8 | Viva bank updated; 3 rehearsals with `certify_demo` PASS | TEST-DEMO-001…007 | TODO |
| F-M8-05 | M8 | Demo fallback assets (VM snapshot, recorded videos) | — | TODO |
| F-ACAD-01 | M1–M6 | Literature review per [20 §4](20-research-and-literature.md) | — | TODO |

## 7. FR coverage check

Every FR in [15 §2](15-product-requirements.md) is delivered by at least one task or feature above:

| Requirements | Delivered by |
|---|---|
| FR-001…006 | T-M1-02/03, T-M2-11/12/15, F-M4-02 |
| FR-010…014 | T-M1-02/03, T-M2-05, F-M4-01 |
| FR-020…022 | T-M1-04/05, T-M2-06/12/15 |
| FR-030…037 | T-M1-04/05, T-M2-06/12/15, F-M4-03 |
| FR-040…044 | T-M2-04/12, F-M3-01, F-M4-04 |
| FR-050…055 | F-M3-04, F-M3-05, F-M3-08 |
| FR-060…064 | F-M3-02/03, F-M5-04, F-M5-08 |
| FR-070…076 | F-M5-03, F-M5-04 |
| FR-080…084 | F-M5-02, F-M5-06, F-M5-07 |
| FR-090…093 | T-M1-06/07, F-M3-05, F-M5-05 |
| FR-100…105 | F-M5-01, F-M5-06, F-M6-01…04 |
| FR-110…112 | F-M3-06, F-M5-08 |
| FR-120 | T-M2-15, F-M6-05 |
| FR-130 | F-M4-05, F-M6-06 |
| FR-140 | F-M5-07, F-M6-08 |
| FR-150 | F-M6-08 |
| FR-160, 161 | F-M6-03, F-M6-09 |
| FR-170…173 | T-M2-09, F-M7-01 |
| FR-180, 181 | T-M0-08/10, T-M2-16, F-M3-08, F-M5-09, F-M7-06 |
