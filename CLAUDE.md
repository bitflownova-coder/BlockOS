# CLAUDE.md — BlockOS

**BlockOS: A Blockchain-Backed Software Trust, Update Verification, System Audit and Digital Forensics Framework** is a final-year engineering project. It is a security framework that runs *on* Windows, not an operating system.

> Thesis: BlockOS establishes a blockchain-backed chain of trust from publisher → signing key → software → release → update → endpoint installation → subsequent forensic audit evidence.

## Current phase
Development is in progress. M0, M1, M2, M3, M4, M5, M6 and M7 are PASS; the current milestone is recorded in the latest report in `docs/dev-log/`. Start a milestone only when the user explicitly approves entry to it.

## Before doing anything in a session
1. Read [`docs/README.md`](docs/README.md) §3, the glossary. It is the terminology source of truth.
2. Read [`docs/24-claude-execution-protocol.md`](docs/24-claude-execution-protocol.md). It holds the rules you must follow.
3. Read the latest report in `docs/dev-log/` and the current milestone in [`docs/13-milestones.md`](docs/13-milestones.md).
4. Read the owning design document before touching any module.

## Golden rules (the full list is in docs/24)
- The architecture is **frozen**. When the implementation conflicts with the spec, write `docs/decisions/ADR-NNN-*.md` with status PROPOSED, mark the task BLOCKED, and continue with other work. Only the user accepts ADRs.
- `blockos_core` is the **only** implementation of cryptography, canonical JSON, hashing, hash chains, Merkle trees, proofs, verdicts and the CTI.
- Trust verdicts come **only from chain state read directly**. PostgreSQL is never authoritative for trust.
- Publishers sign with **their own keys** through the CLI. Agents anchor with **their own device keys**. The backend relayer performs security-admin actions only.
- Never weaken or delete tests. Never change expected verdicts, demo data or evaluation methodology to get green. Never claim an NFR TARGET without a measurement.
- Nothing counts as done because it compiled, returned 200, rendered or submitted a transaction. Verify the observable state: chain → read model → API → UI → tests (docs/24 §6).
- Never commit secrets (docs/14 §8). Only libraries in docs/14 §3 may be used.
- Gate statuses are only PASS / PARTIAL / BLOCKED / FAIL.
- End every session with the development report (docs/24 §9), appended to `docs/dev-log/YYYY-MM-DD.md`.

## Environment contract (docs/14)
| Item | Value |
|---|---|
| Ports | dashboard 5173 · backend 8000 · PostgreSQL 5432 · Hardhat RPC 8545 (chainId 31337) |
| Data directory | `C:\ProgramData\BlockOS\` (staging, quarantine, spool, logs, keys) |
| Watched directory | `%USERPROFILE%\Downloads` |
| Env vars | `BLOCKOS_RPC_URL`, `BLOCKOS_DB_URL`, `BLOCKOS_API_URL`, `BLOCKOS_JWT_SECRET`, `BLOCKOS_DEPLOYMENTS`, `BLOCKOS_DATA_DIR`, `BLOCKOS_DEVICE_ID`, `BLOCKOS_KEYSTORE_PASS` |

## Verification command set
Run the whole set with `scripts\verify_all.ps1`. It covers:
- `ruff check`, `mypy`, `pytest`
- `npx hardhat test`, `npx hardhat coverage`
- `npm run lint`, `npm run typecheck`, `npm test`
- `alembic upgrade head`
- `scripts/check_interfaces`, `scripts/check_secrets`
- `scripts/certify_demo`

## Out of scope (do not add)
AI/ML, malware detection, antivirus scanning, custom OS work, kernel drivers or minifilters, AppLocker/WDAC/Defender integration, and a production multi-validator chain (Besu QBFT is documented as future work only).
