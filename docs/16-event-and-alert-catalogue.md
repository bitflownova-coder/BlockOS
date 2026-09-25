# 16 — Event and Alert Catalogue

**Event schema version:** `schemaVersion = 1`. The schema is **frozen after M5 exit**. Changes follow the cascade in [26 §4](26-decision-log-and-change-control.md).

An **event** and an **alert** are different things:

- An **event** is an immutable, hash-chained, anchored fact about what happened on an endpoint (or in CUSTODY-LOG).
- An **alert** is a mutable, stateful record the backend derives from events, verdicts, heartbeats or forensic runs. It has a lifecycle (OPEN → ACKNOWLEDGED → RESOLVED / FALSE_POSITIVE) and references its source events.

Derived health conditions are **alerts only**. They never enter the endpoint hash chain: AGENT_OFFLINE (ALR-14), SEQUENCE_GAP (ALR-22), ANCHOR_FAILED (ALR-16), TAMPER_DETECTED (ALR-17), INSTALLED_RELEASE_TRUST_LOST (ALR-10) and similar.

Related: [07 §2](07-audit-forensics.md) (canonicalisation) · [06 §4](06-endpoint-agent.md) (collectors) · [04 §3.6–3.7](04-data-model.md)

---

## 1. Severity scale (events and alerts)

| Severity | Meaning |
|---|---|
| INFO | Normal activity worth recording |
| WARNING | Unusual, or needs attention eventually |
| HIGH | A security-relevant condition needing prompt review |
| CRITICAL | An integrity or trust violation that needs immediate action |

## 2. Event envelope (all events)

```json
{
  "schemaVersion": 1,
  "deviceId": "LAB-PC-01",
  "epoch": 1,
  "seq": 1187,
  "eventType": "FILE_MODIFIED",
  "occurredAt": "2026-10-05T10:44:02.123456Z",
  "source": "watchdog",
  "severity": "INFO",
  "payload": { "…type-specific, every field present (null if unknown)…" },
  "prevHash": "0x…64 hex…"
}
```

| Field | Type | Rule |
|---|---|---|
| `schemaVersion` | int | `1` |
| `deviceId` | string | ASCII id, 1–31 characters |
| `epoch` | int | ≥ 1 |
| `seq` | int | ≥ 1, contiguous per (deviceId, epoch) |
| `eventType` | string | one of §3 |
| `occurredAt` | string | canonical timestamp ([07 §2.1](07-audit-forensics.md)), the time the event happened. For OS events this is `TimeCreated` |
| `source` | string | `watchdog`, `security_log`, `system_log`, `wmi_usb`, `wmi_process`, `registry`, `gatekeeper`, `agent`, `custody` |
| `severity` | string | §1 (the default for the type; may be raised by payload rules) |
| `payload` | object | a per-type schema; **all fields present**, `null` allowed; no floats |
| `prevHash` | string | `hex(h_{seq-1})`, or the genesis for seq 1 |

The JSON Schemas are in `packages/blockos_core/schemas/events/<eventType>.v1.json`. They are validated by the agent before chaining and by the backend at ingest (`BLK-INGEST-003`).

## 3. Event types

Legend:
- **Chain**: enters the endpoint hash chain. Every event in this section does.
- **Alert**: the rule it can trigger (§4).
- **Dash**: where it is shown (SCR-15 timeline for all; others as listed).

### 3.1 Files (source `watchdog`)

| Event | Default severity | Payload fields | Normalisation | Alert | Dash |
|---|---|---|---|---|---|
| FILE_CREATED | INFO | `path`, `isDirectory` (bool), `sizeBytes` (int\|null), `sha256` (null for files > 50 MB or directories) | the path is absolute, normalised with `os.path.normpath`, drive letter upper-case; events are debounced over 500 ms per path | — | SCR-15 |
| FILE_MODIFIED | INFO | `path`, `sizeBytes`, `sha256` | same; consecutive modifications within the debounce window collapse into one | — | SCR-15 |
| FILE_DELETED | WARNING | `path`, `isDirectory` | — | — | SCR-15 |

### 3.2 Logon (source `security_log`, requires admin)

| Event | Severity | Payload | Normalisation | Alert | Dash |
|---|---|---|---|---|---|
| USER_LOGON | INFO | `windowsEventId` (4624), `recordId`, `targetUser`, `targetDomain`, `logonType` (int), `sourceIp` (string\|null), `logonId` | logon types {2, 7, 10, 11} only; machine accounts excluded | — | SCR-15 |
| ADMIN_LOGON | HIGH | `windowsEventId` (4672), `recordId`, `subjectUser`, `subjectDomain`, `logonId`, `privileges` (string list, sorted) | same account filter | ALR-20 (WARNING) | SCR-15, SCR-02 feed |

### 3.3 System (sources `security_log`, `system_log`, `wmi_usb`, `wmi_process`)

| Event | Severity | Payload | Normalisation | Alert | Dash |
|---|---|---|---|---|---|
| AUDIT_POLICY_CHANGED | CRITICAL | `windowsEventId` (4719), `recordId`, `subjectUser`, `categoryId`, `subcategoryGuid`, `auditPolicyChanges` (string) | raw strings kept | ALR-18 (CRITICAL) | SCR-15, SCR-02 |
| SERVICE_INSTALLED | HIGH | `windowsEventId` (7045), `recordId`, `serviceName`, `imagePath`, `serviceType`, `startType`, `accountName` | `imagePath` unquoted and normalised where possible (the raw value is kept in `imagePathRaw`) | ALR-19 (HIGH) | SCR-15, SCR-02 |
| USB_INSERTED | WARNING | `driveLetter`, `volumeName` (\|null), `volumeSerial` (\|null), `fileSystem` (\|null) | the drive letter as `E:` | ALR-21 (WARNING) | SCR-15 |
| PROCESS_STARTED | INFO | `processName`, `pid`, `parentPid`, `path` (\|null), `pathResolved` (bool), `commandLine` (\|null, truncated to 1024 characters), `sha256` (\|null), `user` (\|null) | scoped paths only ([06 §4](06-endpoint-agent.md)) | — (UNVERIFIED_EXECUTION is a separate event) | SCR-15 |

### 3.4 Software (source `registry`)

| Event | Severity | Payload | Normalisation | Alert | Dash |
|---|---|---|---|---|---|
| SOFTWARE_INSTALLED | WARNING (INFO when `baseline=true`) | `softwareKey` (sha256 of the registry path), `registryPath`, `displayName`, `displayVersion`, `publisher`, `installLocation`, `baseline` (bool) | values trimmed; missing values are null | ALR-12 (HIGH) when not baseline and not managed | SCR-15, SCR-09 inventory |
| SOFTWARE_REMOVED | WARNING | `softwareKey`, `registryPath`, `displayName`, `displayVersion` | — | — | SCR-15, SCR-09 |

### 3.5 BlockOS gatekeeper (source `gatekeeper`)

| Event | Severity | Payload | Alert | Dash |
|---|---|---|---|---|
| INSTALLER_DETECTED | INFO | `stagingId`, `originalPath`, `fileName`, `sizeBytes`, `manifestPresent` (bool) | — | SCR-15, SCR-17 |
| VERIFICATION_RESULT | INFO for TRUSTED; WARNING for HELD or unavailable; CRITICAL for HASH_MISMATCH or BAD_SIGNATURE; HIGH for other hard failures | `resultId`, `stagingId`, `fileName`, `fileHash`, `releaseKey` (\|null), `verdict` (a VerificationCode or `VERIFICATION_UNAVAILABLE`), `authenticity`, `publisherStatus`, `keyStatus`, `releaseStatus`, `integrity`, `installedSequence`, `chainBlockNumber` (\|null), `installerState` | the backend raises ALR-01 … ALR-09 from the matching `verification_results` row (not from the event, to avoid duplicates) | SCR-15, SCR-17 |
| INSTALL_EXECUTED | INFO (HIGH if exitCode ≠ 0) | `stagingId`, `releaseKey`, `softwareId`, `releaseSequence`, `version`, `installNonce`, `exitCode`, `installationId` (\|null), `recordTxHash` (\|null) | — | SCR-15, SCR-09 |
| UNVERIFIED_EXECUTION | HIGH | `pid`, `path`, `sha256` (\|null), `commandLine` (\|null), `matchedStagingId` (\|null), `matchedState` (\|null: QUARANTINED, HELD, PENDING_CHAIN), `reason` (`QUARANTINED_HASH`, `HELD_HASH`, `UNVERIFIED_INSTALLER`) | ALR-11 (HIGH) | SCR-15, SCR-02 |

### 3.6 Agent lifecycle (source `agent`)

| Event | Severity | Payload | Alert | Dash |
|---|---|---|---|---|
| AGENT_STARTED | INFO | `agentVersion`, `collectors` (object), `pid`, `elevated` (bool), `previousShutdownClean` (bool) | `previousShutdownClean=false` raises ALR-24 (WARNING, unclean stop) | SCR-15, SCR-09 |
| AGENT_STOPPED | WARNING | `reason` (`OPERATOR`, `SYSTEM_SHUTDOWN`, `ERROR`), `lastSeq` | — (absence is detected by heartbeat) | SCR-15, SCR-09 |
| SEQUENCE_RESET | HIGH | `previousEpoch`, `newEpoch`, `reason` (`REENROLLED`) | ALR-15 (HIGH) | SCR-15, SCR-09 |

### 3.7 Ordering note
`AGENT_STOPPED` is written and anchored before the process exits: shutdown seals the open batch and tries one anchor, bounded to 10 s. If the anchor cannot be sent in time, the batch is anchored on the next start.

### 3.8 CUSTODY-LOG (virtual device `CUSTODY-LOG`, source `custody`)

| Event | Severity | Payload | Dash |
|---|---|---|---|
| CUSTODY_ACTION | INFO | `actorUserId`, `actorUsername`, `actorRole`, `action`, `targetType` (`investigation`, `finding`, `report`, `alert`, `publisher`, `key`, `release`, `device`, `user`, `forensic_run`), `targetId`, `details` (object, integers and strings only), `chainActionId` (\|null), `txHash` (\|null), `correlationId` | SCR-13 custody trail, SCR-15 (device CUSTODY-LOG) |

`action` is one of:
- `INVESTIGATION_CREATED`, `INVESTIGATION_SCOPE_CHANGED`, `FORENSIC_RUN`, `FINDING_RECORDED`, `INVESTIGATION_CONCLUDED`, `REPORT_EXPORTED`, `REPORT_DOWNLOADED`
- `ALERT_ACKNOWLEDGED`, `ALERT_RESOLVED`, `ALERT_FALSE_POSITIVE`
- `CHAIN_ACTION_REQUESTED`, `CHAIN_ACTION_CONFIRMED`, `CHAIN_ACTION_FAILED`
- `ENROLMENT_APPROVED`, `ENROLMENT_REJECTED`
- `USER_CREATED`, `USER_UPDATED`, `LOGIN_SUCCEEDED`, `LOGIN_FAILED`

## 4. Alert model

### 4.1 Alert fields
See [04 §3.7](04-data-model.md): `id`, `rule`, `severity`, `title`, `description`, `deviceId`, `relatedEvents`, `relatedReleaseKey`, `relatedBatchId`, `relatedVerificationId`, `errorCode`, `dedupeKey`, `status`, `occurrenceCount`, `firstSeenAt`, `lastSeenAt`, `acknowledgedBy/At`, `resolvedBy/At`, `resolution`, `correlationId`.

### 4.2 Deduplication
- At most **one active alert** (OPEN or ACKNOWLEDGED) exists per `(rule, dedupeKey)`. This is enforced by a partial unique index.
- A new occurrence of an active alert increments `occurrenceCount`, updates `lastSeenAt` and adds to `relatedEvents` (at most 50 are kept).
- The **dedupe window is encoded in the `dedupeKey`**. Rules that should raise separate alerts over time include a time bucket in their key, for example `{deviceId}|{hour}`. After an alert is RESOLVED or FALSE_POSITIVE, the next occurrence creates a new alert.
- Alerts are generated **after** the source row is committed. The generator is idempotent: re-processing the same source row, identified by `(sourceTable, sourceId)` and recorded in `details.sources`, never increments the count twice.

### 4.3 Rules

| Rule | Name | Trigger (source) | Severity | Title template | dedupeKey | Auto-resolve |
|---|---|---|---|---|---|---|
| ALR-01 | HASH_MISMATCH | `verification_results.verdict = HASH_MISMATCH` | CRITICAL | "Tampered installer: {fileName}" | `{deviceId}|{fileHash}` | no |
| ALR-02 | BAD_SIGNATURE | verdict BAD_SIGNATURE | CRITICAL | "Forged or altered release signature: {fileName}" | `{deviceId}|{fileHash}` | no |
| ALR-03 | UNKNOWN_RELEASE | verdict UNKNOWN_RELEASE | HIGH | "Unregistered software/update: {fileName}" | `{deviceId}|{fileHash}` | no |
| ALR-04 | KEY_REVOKED | verdict KEY_REVOKED | HIGH | "Installer signed by revoked key: {fileName}" | `{deviceId}|{releaseKey}` | no |
| ALR-05 | PUBLISHER_REVOKED | verdict PUBLISHER_REVOKED | HIGH | "Installer from revoked publisher: {fileName}" | `{deviceId}|{releaseKey}` | no |
| ALR-06 | RELEASE_REVOKED | verdict RELEASE_REVOKED | HIGH | "Revoked release blocked: {software} {version}" | `{deviceId}|{releaseKey}` | no |
| ALR-07 | DOWNGRADE | verdict DOWNGRADE | HIGH | "Downgrade attempt blocked: {software} {installed}→{candidate}" | `{deviceId}|{releaseKey}` | no |
| ALR-08 | INSTALLER_HELD | verdict NOT_APPROVED or PUBLISHER_SUSPENDED | WARNING | "Installer held: {fileName} ({verdict})" | `{deviceId}|{stagingId}` | yes, when the same staging item later becomes TRUSTED or QUARANTINED |
| ALR-09 | VERIFICATION_UNAVAILABLE | verdict VERIFICATION_UNAVAILABLE | WARNING | "Trust ledger unreachable from {deviceId}" | `{deviceId}|{hour}` | yes, on the next successful verification from that device |
| ALR-10 | INSTALLED_RELEASE_TRUST_LOST | re-evaluation: an installed release changes from TRUSTED to non-TRUSTED | HIGH | "Installed {software} {version} is no longer trusted ({verdict})" | `{deviceId}|{releaseKey}` | yes, when trust is restored |
| ALR-11 | UNVERIFIED_EXECUTION | event UNVERIFIED_EXECUTION | HIGH | "Unverified installer executed outside BlockOS: {path}" | `{deviceId}|{sha256 or path}` | no |
| ALR-12 | UNKNOWN_SOFTWARE_INSTALLED | SOFTWARE_INSTALLED, not baseline, not managed | HIGH | "Unknown software installed: {displayName} {displayVersion}" | `{deviceId}|{softwareKey}` | no |
| ALR-13 | AGENT_HEARTBEAT_LATE | health → WARNING | WARNING | "Agent heartbeat late: {deviceId}" | `{deviceId}|late` | yes, on ONLINE |
| ALR-14 | AGENT_OFFLINE | health → OFFLINE | HIGH | "Agent offline: {deviceId} (last seen {t})" | `{deviceId}|offline` | **no**: resolved manually after review, because an offline period is a forensic gap |
| ALR-15 | SEQUENCE_RESET | SEQUENCE_RESET event, or a new epoch indexed | HIGH | "Agent re-enrolled / sequence reset: {deviceId} epoch {n}" | `{deviceId}|{epoch}` | no |
| ALR-16 | ANCHOR_FAILED | batch FAILED_ANCHOR (from `/ingest/batches`), or the batch report shows `BLK-ANCHOR-*` | HIGH | "Audit batch anchoring failed: {deviceId} seq {a}–{b}" | `{batchId}` | yes, when the batch becomes ANCHORED |
| ALR-17 | TAMPER_DETECTED | forensic run with any batch TAMPERED or any event TAMPERED, CHAIN_INVALID or MISSING | CRITICAL | "Audit evidence tampering detected: {deviceId} ({n} events)" | `{deviceId}|{epoch}|{firstAnomalySeq}` | no |
| ALR-18 | AUDIT_POLICY_CHANGED | event AUDIT_POLICY_CHANGED | CRITICAL | "Windows audit policy changed on {deviceId}" | `{deviceId}|{recordId}` | no |
| ALR-19 | SERVICE_INSTALLED | event SERVICE_INSTALLED | HIGH | "New service installed: {serviceName}" | `{deviceId}|{serviceName}` | no |
| ALR-20 | ADMIN_LOGON | event ADMIN_LOGON | WARNING | "Privileged logon: {subjectUser}" | `{deviceId}|{subjectUser}|{hour}` | no |
| ALR-21 | USB_INSERTED | event USB_INSERTED | WARNING | "USB storage inserted: {driveLetter}" | `{deviceId}|{volumeSerial or driveLetter}|{hour}` | no |
| ALR-22 | SEQUENCE_GAP | (a) the heartbeat `lastSeq` exceeds the backend's `lastIngestedSeq` and the gap persists for > 10 min while the device is ONLINE (`BLK-AGENT-001`); (b) `BLK-INGEST-002` continuity violation repeated ×3; (c) `BLK-INGEST-008`, a different payload for an existing seq | HIGH for (a)/(b); **CRITICAL** for (c) | "Audit sequence gap/conflict from {deviceId} at seq {seq}" | `{deviceId}|{epoch}|{seq}` | (a)/(b): yes, when ingest catches up; (c): no |
| ALR-23 | CHAIN_UNAVAILABLE | backend RPC unreachable for > 60 s, or the indexer halted (`BLK-CHAIN-008`/`009`) | WARNING (HIGH if the indexer halted) | "Blockchain unreachable / indexer halted" | `chain|{hour}` | yes, on recovery (reachability only) |
| ALR-24 | AGENT_DEGRADED | heartbeat `overflowDropped > 0`, a collector changes to disabled, or an unclean stop | WARNING | "Agent degraded: {deviceId} ({reason})" | `{deviceId}|{reason}` | yes, when the heartbeat is clean for 10 min |

**Auto-resolve** sets `status=RESOLVED`, `resolved_by=NULL` and `resolution="auto: <condition>"`, and writes a CUSTODY_ACTION with the actor `system`.

### 4.4 Rule → event/verdict → test traceability

| Rule | Test | Demo |
|---|---|---|
| ALR-01 | TEST-API-090 | DEMO-3 |
| ALR-02 | TEST-API-090 | DEMO-3 (variant) |
| ALR-03 | TEST-API-090 | DEMO-4 |
| ALR-04 | TEST-API-090 | DEMO-6 |
| ALR-05 | TEST-API-090 | — (certification only) |
| ALR-06 | TEST-API-090 | DEMO-6 |
| ALR-07 | TEST-API-090 | DEMO-5 |
| ALR-08 | TEST-API-090 | DEMO-2, DEMO-6 |
| ALR-09 | TEST-FAIL-003 | — |
| ALR-10 | TEST-INT-020 | DEMO-6 |
| ALR-11 | TEST-AGENT-024 | — (certification) |
| ALR-12 | TEST-AGENT-025, TEST-API-091 | — |
| ALR-13, ALR-14 | TEST-API-073, TEST-FAIL-004 | — |
| ALR-15 | TEST-FAIL-012 | — |
| ALR-16 | TEST-FAIL-006 | — |
| ALR-17 | TEST-TAMPER-001 | DEMO-7 |
| ALR-18 … ALR-21 | TEST-AGENT-021 … 023, TEST-API-091 | — |
| ALR-22 | TEST-API-071 | — |
| ALR-23 | TEST-FAIL-003 | — |
| ALR-24 | TEST-AGENT-026 | — |

TEST-API-091 is the rules-engine sweep. It checks that every rule ALR-01 … ALR-24 creates, deduplicates and (where defined) auto-resolves correctly.
