# 06 — Endpoint Agent (`blockos-agent`)

The agent is a Python 3.11+ program that runs on each Windows 10/11 endpoint. It has five jobs:
1. collect security-relevant events;
2. normalise them and hash-chain them into the local spool;
3. seal and **anchor** batches with **its own device key**;
4. run the **gatekeeper** for downloaded installers;
5. send heartbeats and upload evidence to the backend.

It imports `blockos_core` for all hashing, canonicalisation, Merkle and verdict logic ([02 P5](02-architecture.md)).

Related: [05](05-verification-flows.md) · [07](07-audit-forensics.md) · [16](16-event-and-alert-catalogue.md) · [17](17-failure-and-recovery.md)

---

## 1. Honest scope statement

- BlockOS is **not** kernel-level prevention. There are **no** kernel drivers, minifilters, AppLocker, WDAC or Defender integration.
- The gatekeeper protects installs made **through `blockos install`**.
- If a user runs an installer directly, BlockOS **does not prevent it**. It **detects it afterwards** through PROCESS_STARTED, registry polling and unknown-hash checks, and raises **UNVERIFIED_EXECUTION** (ALR-11) and/or **UNKNOWN_SOFTWARE_INSTALLED** (ALR-12).
- The agent can detect that it was stopped (on the backend side: heartbeat, sequence gaps, batch continuity). It **cannot reconstruct events that were never captured**.

## 2. Internal architecture

```mermaid
flowchart LR
    subgraph Collectors
        W[WatchdogCollector]
        S[SecurityLogCollector]
        Y[SystemLogCollector]
        U[UsbCollector]
        P[ProcessCollector]
        R[RegistryInventoryCollector]
    end
    G[Gatekeeper] -->|INSTALLER_DETECTED, VERIFICATION_RESULT,<br/>INSTALL_EXECUTED| N
    Collectors --> N[Normaliser<br/>event envelope]
    N --> Q[(in-memory queue<br/>max 10 000)]
    Q --> A[AuditWriter<br/>single thread:<br/>seq + prevHash + chain hash<br/>one SQLite txn]
    A --> DB[(spool agent.db)]
    DB --> B[BatchSealer<br/>100 events / 5 min / seal-now]
    B --> AN[Anchorer<br/>anchorAuditBatch]
    DB --> O[Outbox uploader]
    H[Heartbeat 30 s] --> API[(Backend)]
    O --> API
    AN --> CH[(AuditAnchor)]
    G --> CH
```

**Threading model.** Each collector runs in its own thread and pushes to a thread-safe queue. Exactly **one** `AuditWriter` thread assigns `seq` numbers, which guarantees ordering. The sealer, anchorer, uploader and heartbeat are scheduled tasks on a single scheduler thread.

**Backpressure.** If the queue reaches 10 000 items, file events are dropped **after** they are counted. A `COLLECTOR_OVERFLOW` counter is added to the next heartbeat, and ALR-24 is raised on the backend. Security-log, service and BlockOS events are never dropped: they block until there is room.

## 3. Commands

| Command | Purpose | Privilege |
|---|---|---|
| `blockos-agent enroll [--device-id ID]` | Generate the device keypair (encrypted keystore at `keys\agent\device.json`) and submit an enrolment request. Prints the deviceId, address and fingerprint, then polls until APPROVED or REJECTED. | Standard user (the file ACL on `C:\ProgramData\BlockOS` requires admin for the first-time setup) |
| `blockos-agent run` | Start all components in the foreground. | **Administrator** recommended (see §4) |
| `blockos-agent status [--reverify] [--restage <stagingId>] [--retry-anchor <batchId>] [--export-spool --from-seq a --to-seq b] [--json]` | Show health, the collector matrix, batch states and staged files. Optional operator actions: re-verify, re-stage ([05 §4](05-verification-flows.md)), retry a FAILED_ANCHOR batch ([17](17-failure-and-recovery.md) FAIL-06), export the spool for forensics ([07 §6.6](07-audit-forensics.md)) | Standard user (`--retry-anchor` and `--export-spool` need Administrator) |
| `blockos-agent seal-now` | Operator-initiated seal of the open batch. Used in demos and tests (FR-090). | Administrator |
| `blockos install <stagingId \| path>` | Re-verify, then launch a TRUSTED installer, and record the installation. | The user who installs |

Before `run`, the process refuses to start if:
- the device is not enrolled on chain (`BLK-AGENT-008`);
- the keystore cannot be unlocked with `BLOCKOS_KEYSTORE_PASS` (`BLK-AGENT-009`);
- the chain ID does not match (`BLK-CHAIN-003`).

An unreachable chain or backend does **not** stop the agent (P6).

Registration at logon is done with Windows Task Scheduler (`scripts/install_agent_task.ps1`, "run with highest privileges"). A full Windows Service is future work.

## 4. Collectors and required privileges

| Collector | Event types | Source / API | Privilege | Behaviour without privilege |
|---|---|---|---|---|
| WatchdogCollector | FILE_CREATED, FILE_MODIFIED, FILE_DELETED | `watchdog` observers on `watch_paths` | Read access to the paths | Paths it cannot read are reported as `DEGRADED` |
| SecurityLogCollector | USER_LOGON (4624), ADMIN_LOGON (4672), AUDIT_POLICY_CHANGED (4719) | `win32evtlog` pull subscription on the `Security` channel, bookmark persisted | **Administrator** (or membership of *Event Log Readers*) | `DISABLED_NO_PRIVILEGE` |
| SystemLogCollector | SERVICE_INSTALLED (7045) | `win32evtlog` on the `System` channel | Standard user can usually read the System log | `DISABLED_NO_PRIVILEGE` if access is denied |
| UsbCollector | USB_INSERTED | WMI `Win32_VolumeChangeEvent` (EventType = 2) plus `Win32_LogicalDisk.DriveType = 2` | Standard user | — |
| ProcessCollector | PROCESS_STARTED, UNVERIFIED_EXECUTION | WMI `Win32_ProcessStartTrace`; path and cmdline from `psutil.Process(pid)` | **Administrator** | `DISABLED_NO_PRIVILEGE`. Fallback: detection by registry polling only |
| RegistryInventoryCollector | SOFTWARE_INSTALLED, SOFTWARE_REMOVED | Polls every 60 s: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, `HKLM\SOFTWARE\WOW6432Node\…\Uninstall`, `HKCU\…\Uninstall` | Standard user | — |
| Gatekeeper | INSTALLER_DETECTED, VERIFICATION_RESULT, INSTALL_EXECUTED | internal | see §5 | — |
| Lifecycle | AGENT_STARTED, AGENT_STOPPED, SEQUENCE_RESET | internal | — | — |

Notes:
- **4624 filtering.** Only logon types 2 (interactive), 7 (unlock), 10 (RemoteInteractive) and 11 (CachedInteractive) are kept, and machine accounts (`*$`) are excluded, to control volume.
- **Audit policy prerequisite.** Event 4719 only appears when "Audit Policy Change" auditing is enabled. `scripts/check_env` reports the local audit-policy settings (`auditpol /get /category:*`) but **never changes them** (BlockOS does not modify system security settings).
- **Process scope.** PROCESS_STARTED is recorded only for executables or scripts whose resolved path is under `%USERPROFILE%\Downloads`, `%USERPROFILE%\Desktop`, `%TEMP%`, `%LOCALAPPDATA%`, or the BlockOS staging and quarantine folders. It is also recorded when the process is `cmd.exe`, `powershell.exe` or `msiexec.exe` and its command line references such a path. This keeps the volume bounded (RISK-003).
- **UNVERIFIED_EXECUTION** is emitted when a scoped process starts and either:
  - its file (or the script in its command line) has a SHA-256 that matches a QUARANTINED, HELD or PENDING_CHAIN staged file; or
  - it has an installer extension and has **no TRUSTED verification** in the spool, and it was **not** launched by `blockos install` (the launcher registers child PIDs in memory).

  A race where the process exits before its path can be read produces `PROCESS_STARTED` with `path: null` and `pathResolved: false`.
- **Collector status** is reported in every heartbeat as `{"watchdog":"ENABLED","security_log":"DISABLED_NO_PRIVILEGE",...}` (FR-076). The dashboard shows it on SCR-09.

## 5. Gatekeeper

### 5.1 Watch and filter

| Setting | Value |
|---|---|
| Watched directories | `%USERPROFILE%\Downloads` (frozen default). Additional directories can be added in `agent.toml` |
| Installer extensions | `.exe`, `.msi`, `.msix`, `.appx`, `.cmd`, `.bat`, `.ps1` |
| Ignored | `.crdownload`, `.part`, `.tmp`, `.partial`, `~$*`, zero-byte files, files > 2 GB |
| Stability rule | Size and mtime unchanged for 2 s, and the file can be opened for exclusive read |
| Manifest pairing | `<file>.blockos.json` in the same directory. The agent waits up to 5 s after stability for the sidecar |

### 5.2 Safe staging workflow

1. `DETECTED`: create a `staged_files` row with a new `stagingId` (UUIDv4).
2. `STAGING`: **move** (not copy) the file and its manifest to `C:\ProgramData\BlockOS\staging\<stagingId>\`.
   - The staged file is set read-only.
   - A placeholder `<file>.blockos-staged.txt` is left in Downloads. It explains that the file was held for verification and gives the command `blockos-agent status`.
   - If the move fails (for example the file is locked), retry 3 times at 1 s intervals, then emit `BLK-AGENT-007`, leave the file in place and raise ALR-11 if it is later executed.
3. `VERIFYING`: SHA-256 is computed in 1 MiB chunks, then `evaluate()` runs ([05 §3](05-verification-flows.md)) with `installed_sequence` taken from `installed_releases`.
4. The decision matrix ([05 §4](05-verification-flows.md)) is applied:
   - TRUSTED → stays in staging.
   - HELD / PENDING_CHAIN → stays in staging with a re-verify timer (60 s held, 30 s pending-chain).
   - QUARANTINED → moved to `quarantine\<stagingId>\` with `quarantine.json` holding the full result.
5. Each verdict appends a `VERIFICATION_RESULT` audit event and puts a `VERIFICATION` outbox item.

### 5.3 `blockos install`

```text
blockos install <stagingId|path>
  1. resolve staged file (a path outside staging is first staged via §5.2)
  2. require current state ∈ {TRUSTED, INSTALL_FAILED}
  3. re-run evaluate() at a fresh block
  4. installNonce = random 32 bytes
  5. if verdict != TRUSTED:
         recordInstallation(deviceId, releaseKey, verdict, nonce) if releaseKey known
         print user message; exit code 2
  6. launch: .msi → msiexec /i "<path>"; .cmd/.bat → cmd /c "<path>"; .ps1 → powershell -ExecutionPolicy Bypass -File "<path>" (process-scoped); .exe/.msix/.appx → ShellExecute
  7. state INSTALLING; register child PID; wait for exit
  8. recordInstallation(deviceId, releaseKey, TRUSTED, nonce)  (tx failure → outbox retry; install result still recorded locally)
  9. exit 0 → INSTALLED; installed_releases[softwareId] = (releaseKey, seq); INSTALL_EXECUTED event
     exit ≠0 → INSTALL_FAILED; INSTALL_EXECUTED event with exitCode
```

`-ExecutionPolicy Bypass` is scoped to that single process and **does not change system settings**. It is applied only to a file the chain has verified as TRUSTED.

### 5.4 Re-verification

- HELD files: every 60 s, and immediately after the agent observes a relevant block. The agent polls `eth_blockNumber` every 5 s and re-verifies when the number increases while HELD files exist.
- PENDING_CHAIN files: every 30 s.
- Operator: `blockos-agent status --reverify`.

## 6. Normalisation and audit writing

The envelope and payload schemas are in [16](16-event-and-alert-catalogue.md). The canonical serialisation rules are in [07 §2](07-audit-forensics.md). The `AuditWriter` transaction does the following:

```text
BEGIN IMMEDIATE
  seq       = agent_state.last_seq + 1
  prevHash  = agent_state.last_chain_hash            (genesis for seq 1, see 07 §3)
  envelope  = {..., "seq": seq, "prevHash": prevHash}
  canon     = blockos_core.canonical.dumps(envelope)
  eventHash = sha256(canon)
  chainHash = sha256(bytes(prevHash) || canon)
  INSERT events(epoch, seq, …, canon, eventHash, chainHash)
  UPDATE agent_state last_seq, last_chain_hash
  if no open batch: open_batch_first_seq = seq, open_batch_started_at = now
COMMIT
```

If the commit fails, the event is re-queued, `BLK-AGENT-006` is logged, and there is no gap because `seq` was never committed.

## 7. Batching, anchoring and upload

### 7.1 Seal

A seal is triggered by whichever comes first:
- the number of open events reaches **100**;
- **5 minutes** have passed since `open_batch_started_at`;
- `seal-now`.

An open batch with zero events never seals.

Sealing is **one SQLite transaction**:
1. Select events `open_batch_first_seq..last_seq`.
2. Compute the Merkle root (`blockos_core.merkle`).
3. Compute `batchId = keccak256(abi.encode(deviceId, epoch, firstSeq))`.
4. Take `previousBatchRoot` from `agent_state.last_anchored_root`, or zero for the first batch of the epoch.
5. Insert the `batches` row as `SEALED`, then immediately set it to `PENDING_ANCHOR`.
6. Set `events.batch_id`.
7. Clear the open-batch state.

**Linking rule.** `previousBatchRoot` must equal the root of the previous batch **as it will be anchored**. Batches are therefore anchored **strictly in order**, one outstanding transaction at a time. `last_anchored_root` is updated only when a receipt succeeds. For a batch sealed while the previous one is still pending, `previousBatchRoot` is the **root of the previous sealed batch**. Because anchoring is strictly ordered, the two are always the same.

### 7.2 Anchor

```text
for batch in batches where state = PENDING_ANCHOR order by first_seq:
    tx = AuditAnchor.anchorAuditBatch(batchId, deviceId, root, count, firstSeq, lastSeq, lastChainHash, prevRoot)
         signed by device key, nonce from eth_getTransactionCount(pending)
    receipt success → ANCHORED (anchor_tx_hash, anchor_block, anchored_at); agent_state.last_anchored_* updated
    RPC unreachable  → stay PENDING_ANCHOR, next_attempt_at = now + 30 s (no attempt counted)
    revert BatchExists → read getBatch(batchId): same root → ANCHORED (idempotent success);
                         different root → FAILED_ANCHOR + BLK-ANCHOR-002 (CRITICAL, ALR-16)
    revert PreviousRootMismatch / SequenceDiscontinuity → resync: read getDevice(); if chain lastSeq/lastRoot
                         shows this batch's predecessor missing → FAILED_ANCHOR + ALR-16 (continuity broken);
                         if chain is ahead because a previous receipt was lost → mark predecessors ANCHORED, retry
    other revert       → attempts += 1; backoff 10 s, 30 s, 90 s; after 3 → FAILED_ANCHOR (ALR-16)
    stop processing later batches while one is PENDING_ANCHOR/FAILED_ANCHOR (strict order)
```

### 7.3 Upload (outbox)

| Kind | Endpoint | Idempotency key | Content |
|---|---|---|---|
| EVENTS | `POST /api/v1/ingest/events` | `(deviceId, epoch, firstSeq, lastSeq)`; per event `(deviceId, epoch, seq)` | up to 200 events: canonical JSON, eventHash, chainHash |
| BATCH | `POST /api/v1/ingest/batches` | `batchId` | batch metadata, state, anchor tx |
| VERIFICATION | `POST /api/v1/ingest/verification-results` | `resultId` | VerificationResult |
| ENROLMENT | `POST /api/v1/agent/enrollment-requests` | `agentAddress` | enrolment request |

Uploads use a backoff of 2 s, 4 s, 8 s … up to 5 min. The outbox is unlimited on disk, and a warning is logged above 100 000 items. Events are uploaded in `seq` order. The backend rejects out-of-order uploads with `BLK-INGEST-002` and the agent then re-sends from `last_ingested_seq + 1`, which is returned in the error details.

### 7.4 Heartbeat

`POST /api/v1/agent/heartbeat` every **30 s**:

```json
{
  "deviceId": "LAB-PC-01", "epoch": 1,
  "lastSeq": 1042, "lastBatchId": "0x…", "lastAnchoredSeq": 1000,
  "agentVersion": "1.0.0",
  "status": "RUNNING",
  "collectors": {"watchdog":"ENABLED","security_log":"ENABLED","system_log":"ENABLED",
                 "usb":"ENABLED","process":"DISABLED_NO_PRIVILEGE","registry":"ENABLED"},
  "counters": {"queueDepth": 3, "outboxDepth": 0, "overflowDropped": 0, "pendingAnchor": 0},
  "chainReachable": true,
  "sentAt": "2026-10-05T10:15:00.000000Z"
}
```

`status` ∈ {`RUNNING`, `DEGRADED` (any collector disabled or failing), `STOPPING`}. The heartbeat is **not** an audit event: it is operational and last-write-wins ([24 §8](24-claude-execution-protocol.md)). A heartbeat is sent even when the chain is down.

## 8. Enrolment (WF-08)

```mermaid
sequenceDiagram
    autonumber
    actor SysA as System Administrator
    participant AG as blockos-agent enroll
    participant API as Backend
    participant UI as Dashboard SCR-10
    participant REL as Relayer
    participant AA as AuditAnchor
    AG->>AG: generate secp256k1 keypair → keys\agent\device.json (scrypt, BLOCKOS_KEYSTORE_PASS)
    AG->>API: POST /api/v1/agent/enrollment-requests {deviceId, agentAddress, fingerprint, hostname, os, version} + device signature
    API->>API: verify signature recovers agentAddress, store PENDING_ENROLMENT
    AG-->>AG: print deviceId, address, fingerprint, poll status every 5 s
    SysA->>UI: compare fingerprint shown on endpoint and in UI, Approve
    UI->>API: POST /api/v1/devices/enrollment-requests/{id}/approve
    API->>REL: enrollDevice(deviceId, agentAddress)
    REL->>AA: enrollDevice → DeviceEnrolled(epoch)
    REL->>AA: (chain 31337 only) fund agentAddress 1 ETH from #0 faucet
    API-->>AG: status APPROVED, epoch
    AG->>AG: agent_state.epoch, last_seq=0, genesis chain hash, capture baseline inventory
    AG->>AG: first events: AGENT_STARTED (seq 1)
```

The **fingerprint** is the first 16 hex characters of `sha256(uncompressed public key)`, shown in groups of four (`3F2A-9C11-…`). It exists for human comparison.

### 8.1 Re-enrolment and sequence reset (FAIL-12)

If an agent is reinstalled, its spool and key are lost. Using the old key or old sequence would violate continuity. The process is:
1. The SYSTEM_ADMINISTRATOR disables the device (`unenrollDevice`).
2. The new agent runs `enroll`, and it is approved.
3. `enrollDevice` gives it `epoch + 1`, and sequences restart at 1.
4. The first event of the new epoch is **`SEQUENCE_RESET`**, with payload `{previousEpoch, reason: "REENROLLED"}`, followed by AGENT_STARTED.

The backend raises ALR-15 when a device gains a new epoch.

If an agent **without** re-enrolment detects that its local state is missing but its key still exists, it refuses to run (`BLK-AGENT-002`) and asks the administrator to re-enrol it. It never restarts from `seq` 1 in the same epoch, because the contract would reject that with `SequenceDiscontinuity`.

## 9. Configuration (`C:\ProgramData\BlockOS\agent.toml`)

```toml
[agent]
device_id    = "LAB-PC-01"                    # overridden by BLOCKOS_DEVICE_ID
data_dir     = "C:\\ProgramData\\BlockOS"     # overridden by BLOCKOS_DATA_DIR
watch_paths  = ["%USERPROFILE%\\Downloads"]
installer_extensions = [".exe",".msi",".msix",".appx",".cmd",".bat",".ps1"]

[audit]
batch_max_events  = 100      # frozen: 100
batch_max_seconds = 300      # frozen: 300
file_watch_paths  = ["%USERPROFILE%\\Downloads", "%USERPROFILE%\\Documents\\BlockOS-Watched", "C:\\ProgramData\\BlockOS\\demo-apps"]
file_debounce_ms  = 500

[heartbeat]
interval_seconds = 30        # frozen: 30
```

Frozen values may be changed only by an ADR. Tests and evaluation pass explicit overrides through a separate `agent.test.toml` that is never used in the demo.

**Two agents on one host (single-host demo profile).** LAB-PC-02 runs with `BLOCKOS_DATA_DIR=C:\ProgramData\BlockOS-LAB-PC-02`, `BLOCKOS_DEVICE_ID=LAB-PC-02`, and `watch_paths = ["%USERPROFILE%\\Downloads\\LAB-PC-02"]`. Only one of the agents (LAB-PC-01) runs the Security, Process and USB collectors, to avoid duplicate OS events. This is configured in its `agent.toml` with `collectors.disabled = [...]`.

## 10. Data directories

```text
C:\ProgramData\BlockOS\
  agent.toml
  staging\<stagingId>\<file>, <file>.blockos.json
  quarantine\<stagingId>\<file>, quarantine.json
  spool\agent.db (+ -wal, -shm)
  logs\agent.jsonl (rotated 10 MB × 5)
  keys\agent\device.json            (encrypted keystore)
  keys\backend\relayer.json, custody.json   (server host only)
  reports\                           (server host only)
  demo-apps\                         (demo installers write here)
```

Folder ACLs are set by `scripts/bootstrap_dev`:
- `keys\` gives Administrators and SYSTEM full control, and the running user read access.
- Everything else is standard.

## 11. Baseline inventory (FR-064)

At enrolment approval, the RegistryInventoryCollector snapshots every Uninstall entry and marks it `is_baseline = 1`. Those entries are uploaded as a `SOFTWARE_INSTALLED` event with `payload.baseline = true` for each item. The CTI ([09 §4](09-dashboard.md)) and ALR-12 ignore baseline items. Items that appear **after** enrolment are handled as follows:
- **Matched to a BlockOS installation** (DisplayName equals the registered software `name` *and* an INSTALLED record exists for that software within 10 minutes before first seen): `managed`, and the trust category comes from re-evaluation.
- **Otherwise**: `UNKNOWN`, which raises ALR-12.

The demo installers write `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NovaEditor` with `DisplayName = NovaEditor` and `DisplayVersion = <version>` ([11 §2](11-demo-script.md)).
