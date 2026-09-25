# 14 — Repository, Tooling and Environment Contract

This document freezes the development environment, so that no port, folder, variable, library or convention is invented during implementation. Any change requires an ADR ([26](26-decision-log-and-change-control.md)).

---

## 1. Environment contract

### 1.1 Tool versions

| Tool | Requirement | Pinning |
|---|---|---|
| Windows | 10 22H2 or 11 (the development machine is Windows 11) | — |
| Python | ≥ 3.11 (3.11.x or 3.12.x) | `.python-version` records the exact version used at M0 |
| Node.js | ≥ 20 LTS | `.nvmrc` records the exact version; `package-lock.json` committed |
| PostgreSQL | 16.x, native Windows install | `check_env` verifies `server_version_num` ≥ 160000 |
| Hardhat | 2.x (latest 2.x at M0, exact version in `contracts/package-lock.json`) | locked |
| Solidity | 0.8.x, exact version pinned in `hardhat.config.ts` at M0 (target 0.8.28) | locked |
| OpenZeppelin Contracts | 5.x | locked |
| Chain ID | **31337** | frozen |
| Docker Desktop | optional (PostgreSQL fallback only) | — |

### 1.2 Ports (frozen)

| Service | Address |
|---|---|
| Dashboard (Vite dev server) | `127.0.0.1:5173` |
| Backend (FastAPI / uvicorn) | `127.0.0.1:8000` |
| PostgreSQL | `127.0.0.1:5432` |
| Hardhat JSON-RPC | `127.0.0.1:8545` |
| *Test-only*: RPC pause proxy | `127.0.0.1:8546`, used only by TEST-FAIL suites ([17](17-failure-and-recovery.md)) |

In the two-host demo profile, the backend and Hardhat bind to the host-only adapter IP in addition to 127.0.0.1. That is configured through `BLOCKOS_API_URL` and a Hardhat CLI flag, not through new variables.

### 1.3 Databases

| Name | Use |
|---|---|
| `blockos_dev` | development and demo |
| `blockos_test` | automated tests (recreated per test session) |
| `blockos_eval` | evaluation experiments |

### 1.4 Windows data directories (frozen)

```text
C:\ProgramData\BlockOS\            (BLOCKOS_DATA_DIR)
  staging\  quarantine\  spool\  logs\  keys\  reports\  demo-apps\  agent.toml
%USERPROFILE%\Downloads             (watched by the gatekeeper)
%USERPROFILE%\Documents\BlockOS-Watched   (file-event demo folder, DEMO-7)
```

### 1.5 Environment variables (frozen: the complete list)

| Variable | Used by | Example (`.env.example`) | Meaning |
|---|---|---|---|
| `BLOCKOS_RPC_URL` | all | `http://127.0.0.1:8545` | JSON-RPC endpoint |
| `BLOCKOS_DB_URL` | backend, scripts | `postgresql+psycopg://blockos:CHANGE_ME@127.0.0.1:5432/blockos_dev` | database URL |
| `BLOCKOS_API_URL` | agent, CLI (status), backend bind | `http://127.0.0.1:8000` | backend base URL |
| `BLOCKOS_JWT_SECRET` | backend | `CHANGE_ME_generated_by_bootstrap_dev` | JWT HMAC secret (≥ 32 random bytes) |
| `BLOCKOS_DEPLOYMENTS` | all | `deployments/localhost.json` | path to the deployment manifest |
| `BLOCKOS_DATA_DIR` | agent, backend | `C:\ProgramData\BlockOS` | data directory root |
| `BLOCKOS_DEVICE_ID` | agent | `LAB-PC-01` | device identity (overrides `agent.toml`) |
| `BLOCKOS_KEYSTORE_PASS` | agent, backend | `CHANGE_ME` | unlocks the device, relayer and custody keystores |

**No other runtime environment variables exist.**
- Keystore paths are derived from `BLOCKOS_DATA_DIR`: `keys\agent\device.json`, `keys\backend\relayer.json`, `keys\backend\custody.json`.
- The publisher CLI takes `--key <path>` and prompts for the passphrase (or `--passphrase-env NAME` for automation).
- **Test-only exception:** `BLOCKOS_TEST_FAULT` is read **only** when `BLOCKOS_DB_URL` points to `blockos_test`. Otherwise it is ignored and a warning is logged (assumption A-08, [26 §6](26-decision-log-and-change-control.md)).

## 2. Repository layout

```text
/
├─ CLAUDE.md                     # entry point for Claude sessions
├─ .gitignore  .env.example  .python-version  .nvmrc
├─ docs/                         # this specification (+ decisions/, dev-log/, research/)
├─ contracts/                    # Hardhat project
│  ├─ contracts/  BlockOSTypes.sol PublisherRegistry.sol SoftwareRegistry.sol AuditAnchor.sol
│  ├─ test/       *.test.ts
│  ├─ scripts/    deploy.ts
│  └─ hardhat.config.ts  package.json
├─ deployments/localhost.json    # generated (committed only as an example: localhost.example.json)
├─ packages/
│  ├─ abi/                       # exported ABIs (committed snapshot = interface freeze)
│  └─ blockos_core/              # Python library (the ONLY integrity/crypto/verdict implementation)
│     ├─ src/blockos_core/ ids.py enums.py canonical.py hashing.py signing.py agent_auth.py
│     │   chain.py merkle.py chain_reader.py verification.py forensics.py cti.py logging.py errors.py
│     ├─ schemas/  manifest.v1.json  events/<eventType>.v1.json
│     └─ tests/    vectors/*.json  test_*.py
├─ services/
│  ├─ backend/                   # FastAPI app (app/<module>/…), alembic/, openapi.json, tests/
│  └─ agent/                     # blockos-agent + blockos install (src/blockos_agent/…), tests/
├─ tools/publisher_cli/          # blockos-publish (src/blockos_publish/…), tests/
├─ dashboard/                    # React app (src/…, e2e/)
├─ demo/                         # dataset.yaml, dataset.lock.json, artefacts/, novasoft-identity.txt
├─ tests/
│  ├─ fixtures/keys/             # LOCAL-TEST-ONLY-*.json + README.md
│  ├─ integration/  tamper/  failure/
├─ evaluation/                   # baselines/, load/, analysis/, results/<run>/
└─ scripts/                      # see §9
```

**Module boundaries:**
- `blockos_core` has no dependency on backend, agent or CLI code, and no database access.
- The agent and the CLI never import backend code.
- The backend never imports agent code.
- The dashboard talks to the backend only through REST and WebSocket.
- Contracts are accessed from Python only through `blockos_core.chain_reader` (reads) and each component's own transaction sender that uses the ABIs from `packages/abi/`.

## 3. Approved libraries

Adding anything outside this list requires an ADR. Test-only and dev-only helpers may be added with a note in the dev log if they do not affect the runtime.

| Area | Approved |
|---|---|
| Solidity | OpenZeppelin Contracts 5.x |
| Hardhat | hardhat, @nomicfoundation/hardhat-toolbox (ethers v6, chai, mocha, typechain), solidity-coverage, solhint |
| Python core | eth-account, eth-abi, eth-hash[pycryptodome], web3 (7.x), jsonschema |
| Agent | watchdog, pywin32, wmi, psutil, httpx, tomllib (stdlib) |
| CLI | typer, httpx |
| Backend | fastapi, uvicorn, sqlalchemy (2.x), alembic, psycopg[binary] (3.x), pydantic (2.x), pyjwt, argon2-cffi, structlog, jinja2, python-dotenv |
| Dashboard | react 18, react-dom, react-router, @tanstack/react-query, @xyflow/react, dagre, recharts, html-to-image (SCR-06 Export PNG, ADR-002), tailwindcss, openapi-typescript |
| Tests | pytest, pytest-asyncio, pytest-benchmark, vitest, @playwright/test, @testing-library/react |
| Evaluation | pandas, matplotlib, numpy |
| Tooling | ruff, mypy, eslint, prettier, typescript, pyyaml (demo dataset), hatchling |

## 4. Python conventions
- Python ≥ 3.11 syntax; type hints everywhere; `mypy --strict` for `blockos_core`, and `mypy` in normal mode (with `disallow_untyped_defs`) for the other packages.
- `ruff` is used for lint and format (line length 110; rules E, F, I, B, UP, S, RUF).
- Naming: modules and functions in `snake_case`, classes in `PascalCase`, constants in `UPPER_SNAKE`. External JSON uses camelCase field names through pydantic aliases.
- Errors: raise `blockos_core.errors.BlockOSError(code="BLK-…", message, details)`. Never raise bare `Exception` for domain errors.
- **No crypto, canonicalisation, hashing, Merkle or verdict logic outside `blockos_core`.** `scripts/check_interfaces` also greps for forbidden imports: `hashlib.sha256` and `eth_account.messages` outside `blockos_core` are reported, with an allow-list for tests and vector generators.
- Time: always timezone-aware UTC, through `blockos_core.canonical.now()`, which is injectable in tests.

## 5. TypeScript conventions
- `strict: true`, `noUncheckedIndexedAccess: true`.
- ESLint (typescript-eslint recommended plus react-hooks) and Prettier (default settings, 110 columns).
- No business logic in React components: data access goes in `src/api/hooks`, domain mapping in `src/domain`. Components render.
- API types come **only** from the generated `src/api/schema.d.ts`. Hand-written duplicate types are not allowed.
- Naming: components in `PascalCase.tsx`, hooks as `useX.ts`, utilities in `camelCase.ts`.

## 6. Solidity conventions
- solhint recommended rules; NatSpec on every external function; custom errors only; events in the past tense.
- Order within a contract: types, constants, storage, events and errors (or the interface), constructor, external, public, internal, private.
- Tests: one file per contract, table-driven where possible, and every revert asserted with `revertedWithCustomError`.

## 7. File size
The soft target is **about 400 lines per file where practical**. Split files along real responsibilities, never artificially to meet the number.

## 8. Secrets policy

**Never commit:**
- `.env`
- private keys, keystores (except the fixtures below) and mnemonics
- real passwords, database passwords, JWT secrets
- generated secrets outside `tests/fixtures/`

**Allowed:**
- `.env.example`, with placeholder values;
- `tests/fixtures/keys/LOCAL-TEST-ONLY-*.json` (encrypted, with the documented demo passphrase), valid only on chain 31337;
- Hardhat's public default mnemonic, used implicitly by `npx hardhat node` and never copied into repository files.

**Enforcement:**
- `.gitignore` covers `.env`, `*.keystore.json` outside the fixtures, `C:\ProgramData` copies, `deployments/localhost.json`, `logs/`, `evaluation/results/*/raw-large/`, `node_modules/`, `.venv/`, `coverage/` and `playwright-report/`.
- `scripts/check_secrets` runs in `verify_all` and before every commit.

**Keystores:** development publisher and agent keys use encrypted JSON keystores (`eth-account`, scrypt).

## 9. Scripts (PowerShell wrappers `.ps1`; complex logic in Python)

| Script | Purpose | From |
|---|---|---|
| `bootstrap_dev` | **One command** to a clean runnable environment: dependencies, `.env` generation, data directory with ACLs, databases, migrations, start Hardhat, deploy, backend keys, CUSTODY-LOG enrolment, indexer catch-up | M0 (grows each milestone) |
| `reset_dev` | Drop and recreate the databases, restart and redeploy the chain, clear the spool, staging and quarantine; **no manual SQL** | M0 |
| `seed_demo [--stage N]` | Build the Demo Master Dataset up to stage N through real transactions | M2 |
| `reset_demo` | `reset_dev` + `seed_demo --stage 1` (NFR TARGET < 2 min) | M2 |
| `certify_demo [--demos …] [--dry]` | Run the demos unattended and assert the expected results (TEST-DEMO-*) | M2 |
| `check_env` | Versions, ports, env vars, directories, DB reachability, audit-policy report (read-only) | M0 |
| `verify_all [-IncludeWindowsAdmin]` | The full verification command set (§10) | M0 |
| `check_secrets` | Secret scan | M0 |
| `check_interfaces` | ABI, OpenAPI and event-schema drift; forbidden-import scan | M1 |
| `export_openapi.py` | Write `services/backend/openapi.json` | M2 |
| `build_demo_artefacts` | Deterministic demo installers + lock | M2 |
| `demo_drop.ps1`, `demo_attacker.py`, `demo_generate_events.py`, `demo_tamper.py` | Demo helpers ([11](11-demo-script.md)) | M3–M5 |
| `chain_ctl.ps1`, `rpc_proxy.py` | State-preserving chain pause for failure tests | M3 |
| `reindex` | Rebuild the read models from `deployBlock` | M2 |
| `fund_accounts` | Development gas top-up (chain 31337 only) | M2 |
| `install_agent_task.ps1` | Register the agent in Task Scheduler (elevated) | M5 |
| `run_eval.ps1`, `eval_env.py` | Evaluation runs | M7 |
| `vectors/gen_crypto.{py,ts}`, `vectors/merkle_ref.ts` | Independent vector generators | M1–M2 |

## 10. Verification command set (`scripts/verify_all`)

```text
# Python
ruff check .
ruff format --check .
mypy packages/blockos_core/src --strict
mypy services/backend/app services/agent/src tools/publisher_cli/src
pytest -q                       # all Python suites incl. TEST-CORE/AGENT/CLI/DB/INT/API/TAMPER/FAIL
# Contracts
cd contracts; npx hardhat test; npx hardhat coverage; npx solhint "contracts/**/*.sol"
# Frontend
cd dashboard; npm run lint; npm run typecheck; npm test; npx playwright test
# Database
alembic -c services/backend/alembic.ini upgrade head
# Consistency
scripts/check_interfaces
scripts/check_secrets
# Demo (milestone gates)
scripts/certify_demo --demos <implemented>
```

`verify_all` prints a summary table (check, result, duration). Its exit code is non-zero if **any** check fails, and **skipped checks are listed with their reasons**.

## 11. Pre-commit (per logical unit)
1. Run the affected tests.
2. Run lint and type checks on the touched packages.
3. Run `scripts/check_secrets`.
4. Run `scripts/check_interfaces`.

Commits use the imperative mood and reference task IDs, for example `T-M1-04: implement registerRelease signature enforcement`.
