# 02 — Architecture

Related: [03 Contracts](03-smart-contracts.md) · [04 Data model](04-data-model.md) · [05 Verification](05-verification-flows.md) · [06 Agent](06-endpoint-agent.md) · [08 API](08-backend-api.md) · [10 Security](10-security-rbac.md)

---

## 1. Architectural principles

| # | Principle | Consequence |
|---|---|---|
| P1 | **Database for operations, blockchain for trust.** | PostgreSQL stores everything that is searched, filtered or displayed. The chain stores only small trust facts. |
| P2 | **Verdicts come from chain state, never from the cache.** | `blockos_core.verification` reads contracts through RPC. Indexer read models are for display only. |
| P3 | **The contract enforces, not merely records.** | Signature (`ecrecover`), role, status transitions, sequence and linkage rules are all checked on chain. |
| P4 | **Separation of signing authority.** | Publishers sign with their own keys (CLI). Agents anchor with their device keys. The relayer (SECURITY_ADMIN_ROLE) performs only security-admin actions. The backend cannot forge audit anchors or publisher releases. |
| P5 | **One implementation of integrity logic.** | `blockos_core` is the only code that canonicalises, hashes, chains, builds Merkle trees and evaluates verdicts. The agent and backend import it. |
| P6 | **Fail closed on trust, fail soft on operations.** | If the chain is down, installs are held (PENDING_CHAIN). If the backend or DB is down, the agent keeps gatekeeping and spooling. |
| P7 | **Honest scope.** | User-mode gatekeeper, a single-node chain, development key custody. Every limitation is stated in [01 §9](01-overview.md). |

## 2. Core trust model: Observed State vs Blockchain Trust State

```mermaid
flowchart LR
    subgraph OBS["Observed State (endpoint)"]
        F[Artefact bytes] --> H[fileHash = SHA-256]
        M[Release manifest<br/>softwareId, releaseSequence,<br/>version, previousReleaseKey,<br/>signer, signature]
        I[Installed releaseSequence<br/>for softwareId]
        D[Device context<br/>deviceId, epoch]
    end
    subgraph BTS["Blockchain Trust State (RPC read)"]
        P[Publisher + PublisherStatus]
        K[Signing key + KeyStatus]
        R[Release + ReleaseStatus<br/>fileHash, signer, signature]
        PV[Provenance chain<br/>previousReleaseKey]
    end
    OBS --> E{{"blockos_core.verification.evaluate()"}}
    BTS --> E
    E --> V["Verdict (VerificationCode)<br/>+ 3 trust dimensions"]
```

The verification engine is a **pure function**:

```text
evaluate(observed: ObservedState, chain: ChainSnapshot) -> VerificationResult
```

- `ChainSnapshot` is read from the contracts **at a single block number**, which is recorded in the result.
- The same inputs always produce the same result. The check order is defined in [05 §3](05-verification-flows.md).

## 3. System architecture

```mermaid
flowchart TB
    subgraph PUBHOST["Publisher workstation"]
        CLI["blockos-publish CLI<br/>(publisher keystore)"]
    end

    subgraph ENDPOINT["Windows endpoint (LAB-PC-01 / LAB-PC-02)"]
        subgraph AGENT["blockos-agent (Python)"]
            COL["Collectors<br/>Watchdog · pywin32 · WMI · Registry"]
            NORM["Normaliser"]
            GATE["Gatekeeper<br/>stage · verify · hold · quarantine"]
            AUD["Audit engine<br/>hash chain · spool"]
            ANC["Anchorer<br/>Merkle · anchorAuditBatch"]
            HB["Heartbeat"]
            UP["Uploader (outbox)"]
        end
        INST["blockos install &lt;file&gt;"]
        SPOOL[("SQLite spool<br/>agent.db")]
        CORE1["blockos_core"]
    end

    subgraph SERVER["BlockOS server (dev laptop / VM)"]
        API["FastAPI backend :8000"]
        IDX["Indexer"]
        REL["Relayer<br/>SECURITY_ADMIN_ROLE key"]
        RULES["Alert rules engine"]
        FOR["Forensics service"]
        WS["WebSocket hub"]
        CORE2["blockos_core"]
        PG[("PostgreSQL :5432")]
        UI["React dashboard :5173"]
    end

    subgraph CHAIN["Hardhat node :8545 (chainId 31337)"]
        PR["PublisherRegistry"]
        SR["SoftwareRegistry"]
        AA["AuditAnchor"]
    end

    CLI -- "registerSoftware / registerRelease / reSignRelease<br/>(publisher key)" --> SR
    COL --> NORM --> AUD --> SPOOL
    GATE -- "evaluate() — direct RPC read" --> CHAIN
    INST --> GATE
    INST -- "recordInstallation (device key)" --> AA
    ANC -- "anchorAuditBatch (device key)" --> AA
    AUD --> ANC
    UP -- "events · batches · verification results" --> API
    HB --> API
    GATE --- CORE1
    AUD --- CORE1
    ANC --- CORE1

    API --> PG
    IDX -- "eth_getLogs" --> CHAIN
    IDX --> PG
    REL -- "registerPublisher · addKey · revokeKey ·<br/>suspend/reinstate/revokePublisher ·<br/>approveRelease · revokeRelease ·<br/>enrollDevice · unenrollDevice" --> CHAIN
    API --> REL
    API --> RULES --> PG
    RULES --> WS
    FOR -- "anchors read directly" --> AA
    FOR --- CORE2
    API --- CORE2
    UI -- "REST /api/v1 + WS /ws" --> API
    UI -. "Explorer via backend proxy" .-> API
```

### 3.1 Component responsibilities

| Component | Responsibility | Writes chain? | Reads chain? | Owns data |
|---|---|---|---|---|
| `PublisherRegistry` | Publishers, keys, lifecycle, `PUBLISHER_ROLE` | — | — | on-chain publisher/key state |
| `SoftwareRegistry` | Software, releases, on-chain signature check, approval, revocation, `verifySoftware` | — | reads PublisherRegistry | on-chain software/release state |
| `AuditAnchor` | Device binding, epochs, batch anchors, installation records | — | — | on-chain device/batch/install state |
| `blockos_core` | Canonical JSON, SHA-256, EIP-191 digest, signature recovery, hash chain, Merkle, proofs, `evaluate()`, CTI formula | via callers | via `ChainReader` | none (library) |
| `blockos-publish` | keygen, register software, hash, sign, release, resign, status | yes (publisher key) | yes | publisher keystore |
| `blockos-agent` | Collectors, normaliser, gatekeeper, audit chain, spool, anchoring, heartbeat, upload | yes (device key) | yes | SQLite spool, device keystore, staging/quarantine |
| `blockos install` | Re-verify and launch a TRUSTED installer; record the installation | yes (device key) | yes | — |
| Backend API | Auth/RBAC, REST, ingest, alerts, investigations, reports, explorer proxy | via Relayer only | yes | PostgreSQL |
| Relayer | Submits SECURITY_ADMIN_ROLE transactions on behalf of authorised app roles | yes (relayer key) | yes | relayer keystore |
| Indexer | Copies contract events into read models; idempotent on `(txHash, logIndex)` | no | yes (`eth_getLogs`) | `chain_events`, read models |
| Alert rules engine | Derives alerts from events, verdicts, heartbeats and forensic runs | no | no | `alerts` |
| Forensics service | Runs verification over a window; builds reports | anchors CUSTODY-LOG batches (custody key, [07 §9](07-audit-forensics.md)) | yes | `forensic_runs`, `investigations`, `reports` |
| Dashboard | Visualisations and workflows | no (all writes through the API) | through the API | none |

## 4. Deployment architecture

```mermaid
flowchart LR
    subgraph HOST["Development laptop (Windows 11)"]
        direction TB
        HH["Hardhat node<br/>127.0.0.1:8545"]
        BE["Backend (uvicorn)<br/>127.0.0.1:8000"]
        DB[("PostgreSQL 16 native<br/>127.0.0.1:5432")]
        FE["Vite dev server<br/>127.0.0.1:5173<br/>proxy /api,/ws → :8000"]
        AG1["blockos-agent<br/>deviceId LAB-PC-01<br/>C:\ProgramData\BlockOS"]
        PUBC["blockos-publish<br/>(NovaSoft keystores)"]
    end
    subgraph VM["Optional Hyper-V / VirtualBox VM"]
        AG2["blockos-agent<br/>deviceId LAB-PC-02"]
    end
    AG2 -- "RPC :8545 / API :8000 over host-only network" --> HOST
```

| Profile | Where the parts run | Use |
|---|---|---|
| **Single-host** (default) | Everything on the laptop. LAB-PC-02 runs as a second agent instance with its own `BLOCKOS_DATA_DIR` and watch directory ([06 §9](06-endpoint-agent.md)). | Development, CI, demo fallback |
| **Two-host** | LAB-PC-02 in a VM that reaches the host over a host-only network. `BLOCKOS_RPC_URL` and `BLOCKOS_API_URL` point to the host IP. | Presentation demo |
| **Docker** (optional) | Docker Desktop may run PostgreSQL if the native install fails ([22](22-risk-register.md), RISK-008). Hardhat runs natively through `npx hardhat node`. | Fallback only |

**The Besu extension is future work only.** A 3-validator Besu QBFT network (Security, IT and Audit validators) would replace the Hardhat node. Contracts and clients would be unchanged apart from `BLOCKOS_RPC_URL`, the chain ID and funded accounts. **It is not implemented in v1.**

## 5. Data placement: ON-CHAIN vs POSTGRESQL vs LOCAL AGENT

| Data | On chain | PostgreSQL | Local agent | Authority for trust |
|---|---|---|---|---|
| Publisher identity, status, cert fingerprint | ✔ | read model | — | **chain** |
| Signing keys, status, revocation reason, replacement | ✔ | read model | — | **chain** |
| Software identity and owner | ✔ | read model | — | **chain** |
| Release metadata (sequence, version, fileHash, previousReleaseKey, signer, signature, status, timestamps) | ✔ | read model | manifest | **chain** |
| Signer history (re-signs) | ✔ | read model | — | **chain** |
| Installer binaries | ✗ | ✗ | staging / quarantine | n/a |
| Device ↔ agent address binding, epoch | ✔ | `devices` | keystore | **chain** |
| Audit batch anchors (Merkle root, seq range, lastChainHash, previousBatchRoot) | ✔ | `audit_batches` (copy) | spool `batches` | **chain** |
| Individual audit events | ✗ | `audit_events` | spool `events` (retained ≥ 30 days) | chain anchors verify them |
| Installation outcomes | ✔ (`recordInstallation`) | `installations` | spool `installations` | **chain** |
| Verification results (every verdict) | ✗ | `verification_results` | spool `staged_files` | recomputable from chain |
| Heartbeats, device health | ✗ | `devices`, `heartbeats` | — | n/a (operational) |
| Alerts, investigations, findings, reports | ✗ | ✔ | — | n/a (operational) |
| CUSTODY-LOG chain (human actions) | anchors ✔ | `custody_log` | — | **chain** anchors |
| Users, password hashes, roles | ✗ | ✔ | — | n/a |
| Raw contract events | source | `chain_events` | — | **chain** |
| Keys (private) | ✗ | ✗ | encrypted keystores in `keys\` | n/a |

## 6. Key interactions (summary)

| Interaction | Protocol | Auth |
|---|---|---|
| CLI → chain | JSON-RPC `eth_sendRawTransaction` | publisher key signs the tx |
| Agent → chain (reads) | JSON-RPC `eth_call` at a pinned block | none (public reads) |
| Agent → chain (anchor / install) | JSON-RPC `eth_sendRawTransaction` | device key signs the tx; the contract checks the device binding |
| Agent → backend | HTTPS/HTTP REST `/api/v1/agent/*`, `/api/v1/ingest/*` | request signature with the device key (`X-BlockOS-Device`, `X-BlockOS-Timestamp`, `X-BlockOS-Signature`), [08 §3](08-backend-api.md) |
| Dashboard → backend | REST + WebSocket | JWT bearer token |
| Backend → chain | JSON-RPC | relayer key (writes); none (reads) |
| Indexer → chain | `eth_getLogs` in 500-block ranges, polled every 2 s | none |

## 7. Technology baseline (frozen)

| Layer | Technology |
|---|---|
| Contracts | Solidity 0.8.x (exact version pinned at M0, target 0.8.28), OpenZeppelin Contracts 5.x (`AccessControl`, `ECDSA`, `MessageHashUtils`), Hardhat 2.x + hardhat-toolbox (ethers v6, chai, mocha), solidity-coverage, solhint |
| Core library | Python 3.11+, `eth-account`, `eth-hash[pycryptodome]`, `eth-abi`, `web3` 7.x (ChainReader), stdlib `hashlib`, `json`, `unicodedata` |
| Agent | Python 3.11+, `watchdog`, `pywin32`, `wmi`, `psutil`, `sqlite3` (stdlib), `httpx`, `blockos_core` |
| Publisher CLI | Python 3.11+, `typer`, `blockos_core`, `web3` |
| Backend | FastAPI, Uvicorn, SQLAlchemy 2.x, Alembic, psycopg 3, pydantic v2, `web3` 7.x, PyJWT, `argon2-cffi`, `structlog`, `jinja2` (reports) |
| Database | PostgreSQL 16 (native install) |
| Dashboard | React 18, Vite, TypeScript (strict), React Router, TanStack Query, `@xyflow/react` (React Flow), Recharts, Tailwind CSS, `openapi-typescript` |
| Testing | pytest, pytest-asyncio, httpx, Hardhat tests (mocha/chai), Vitest, Playwright |
| Tooling | ruff, mypy, ESLint, Prettier, solhint, PowerShell + Python scripts |

Adding a framework or library that is not on this list requires an ADR ([26](26-decision-log-and-change-control.md)). Small transitive or dev-only utilities may be added if they are recorded in [14](14-repo-and-tooling.md).

## 8. Scope statement

> The prototype uses a single-node EVM network (Hardhat, chain ID 31337) to validate application-level blockchain functionality: contract-enforced rules, append-only history and independent anchoring. Distributed Byzantine fault tolerance is outside the prototype scope. A multi-validator Besu QBFT deployment with Security, IT and Audit validators is proposed as a future extension and is not implemented in v1.
