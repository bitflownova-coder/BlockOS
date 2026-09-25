# 22 — Risk Register

**Owner:** the student developer (the "Owner" column names who acts). Claude may *raise* a risk trigger in a development report, but only the user changes a risk's status or mitigation.

**Review cadence:** at every milestone exit, and whenever a trigger fires.

**Scales:**
- Likelihood (L) and Impact (I) are each rated 1 (low) to 5 (high).
- Score = L × I.
- Scores ≥ 15 are reviewed weekly.

| ID | Risk | L | I | Score | Mitigation | Trigger (early-warning signal) | Owner | Review date |
|---|---|---|---|---|---|---|---|---|
| RISK-001 | **Windows event permissions.** The Security log and `Win32_ProcessStartTrace` need admin rights, and audit policy may not be enabled | 4 | 4 | 16 | Run the agent elevated through Task Scheduler. `check_env` reports the audit policy. Collector matrix with `DISABLED_NO_PRIVILEGE`. Recorded event fixtures for the unit tests. A demo fallback that relies only on the Watchdog and registry collectors | `security_log` shows `DISABLED_NO_PRIVILEGE` on the dev machine; 4719 never appears | Developer | M0 exit, M5 start |
| RISK-002 | **Solidity complexity and bugs** (signature enforcement, check order) | 3 | 5 | 15 | Interfaces frozen in [03](03-smart-contracts.md); OpenZeppelin primitives; table-driven tests; ≥ 90 % coverage; cross-language vectors | Coverage < 90 % at the mid-point of M1; a test repeatedly needs redesign | Developer | M1 mid, M1 exit |
| RISK-003 | **High event volume** (process and file events) floods the spool or the chain | 3 | 3 | 9 | Scoped process capture; debouncing; bounded queue with counted drops; batching (100 events / 5 min) | Queue overflow counter > 0 during normal use; ingest lag > 1 min | Developer | M5 |
| RISK-004 | **Blockchain unavailable** during development or the demo (Hardhat crash loses in-memory state) | 3 | 4 | 12 | `reset_demo` and `seed_demo --stage`; state-preserving pause proxy for failure tests; fail-closed design; VM snapshot | Node crash more than once a week; reset > 2 min | Developer | each milestone |
| RISK-005 | **Dashboard delayed** (visualisation is a key deliverable) | 4 | 4 | 16 | Skeletons from M2; screens fully specified ([09](09-dashboard.md)); API types generated; React Flow and Recharts only | At M4 exit, fewer than 6 screens have skeletons | Developer | M2, M4, M6 |
| RISK-006 | **Demo machine failure** on presentation day | 2 | 5 | 10 | VM snapshot "demo-ready"; recorded videos; `certify_demo` on the day; a second machine prepared | `certify_demo` fails on the presentation machine | Developer | M8 |
| RISK-007 | **Key loss** (fixture or development keystores, passphrase) | 2 | 3 | 6 | Fixture keys are committed as LOCAL-TEST-ONLY; bootstrap regenerates backend keys; documented passphrase for demo keys | A keystore fails to unlock | Developer | M2 |
| RISK-008 | **PostgreSQL corruption or installation problems** on Windows | 2 | 3 | 6 | `reset_dev` recreates everything from migrations and seed; Docker PostgreSQL fallback | Migration errors; service will not start | Developer | M0 |
| RISK-009 | **Scope creep** (adding AI, malware detection, kernel work, a multi-node chain) | 4 | 5 | 20 | The architecture is frozen; ADR required for any change; the execution protocol forbids unrequested features | Any task not traceable to an FR | Developer + user | every milestone |
| RISK-010 | **Research and literature workload** squeezed by implementation | 4 | 4 | 16 | Literature deliverables scheduled from M1 ([20 §4](20-research-and-literature.md)); ≥ 2 h per week reserved | Fewer than 8 sources VERIFIED by M3 exit | Developer | M3, M6 |
| RISK-011 | **Solo developer bandwidth** (14 weeks, broad scope) | 4 | 5 | 20 | Strict milestone gates; demo parts split (2A/2B, 7A/7B); M3–M8 tasks refined at each milestone start; drop only "nice-to-have" UI polish, never gates | Any milestone overruns by > 3 days | Developer | weekly |
| RISK-012 | **Integration complexity** (agent ↔ backend ↔ chain ↔ indexer) | 4 | 4 | 16 | A single `blockos_core`; correlation IDs; structured logs; integration tests on a live node from M2; idempotency rules | TEST-INT or TEST-API failures that cannot be reproduced in unit tests | Developer | M2, M3, M5 |
| RISK-013 | **Windows-specific inconsistencies** (path formats, file locks, WMI flakiness, Defender quarantining demo `.cmd` files) | 3 | 3 | 9 | Path normalisation rules; locked-file retries; harmless deterministic artefacts; Defender exclusion **not** configured by BlockOS (the user may add one manually, documented) | Flaky collector tests; artefact deleted by Defender | Developer | M3, M5 |
| RISK-014 | **Hardhat or toolchain version drift** breaks builds | 2 | 3 | 6 | Pin exact versions at M0 (lock files committed); `check_env` verifies them | Build fails after an install | Developer | M0 |
| RISK-015 | **Evaluation results unfavourable** (NFR targets not met) | 3 | 2 | 6 | NFRs are labelled targets; results are reported honestly with an analysis; no methodology changes to improve numbers | E4 or E1 exceed targets in pilot runs | Developer | M7 |
