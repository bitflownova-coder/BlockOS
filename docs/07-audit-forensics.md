# 07 — Audit Integrity and Forensics

This document specifies the **evidence model**:
- canonical serialisation;
- the four evidence layers;
- batching and anchoring;
- forensic verification and tamper localisation;
- the investigation workflow;
- the evidence report;
- the chain of custody.

All algorithms here are implemented **only** in `blockos_core` (`canonical`, `hashing`, `chain`, `merkle`, `forensics`).

Related: [06 §6–7](06-endpoint-agent.md) · [16](16-event-and-alert-catalogue.md) · [04 §3.6, §3.8](04-data-model.md) · [19 §4](19-test-strategy.md)

---

## 1. Evidence layers

```mermaid
flowchart TB
    E["Event (canonical JSON bytes)"] -->|"Layer 1: SHA-256"| EH["eventHash_i"]
    EH -.->|"detects modification of a single event"| X1[ ]
    E -->|"Layer 2: h_i = SHA-256(h_(i-1) ‖ canon_i)"| HC["Per-device hash chain"]
    HC -.->|"detects modification, deletion, insertion, reordering"| X2[ ]
    EH -->|"Layer 3: ordered leaves"| MT["Merkle tree → merkleRoot"]
    MT -.->|"efficient membership proof per event"| X3[ ]
    MT -->|"Layer 4: anchorAuditBatch (device key)"| BC["AuditAnchor: root, seq range,<br/>lastChainHash, previousBatchRoot"]
    BC -.->|"independent checkpoint; linked batches;<br/>survives full DB compromise"| X4[ ]
    style X1 fill:none,stroke:none
    style X2 fill:none,stroke:none
    style X3 fill:none,stroke:none
    style X4 fill:none,stroke:none
```

| Layer | Artefact | Detects | Does not detect alone |
|---|---|---|---|
| 1 Event hash | `eventHash_i = SHA-256(canon_i)` | a change to an event whose stored hash was not recomputed | a consistent rewrite of the event and its hash |
| 2 Hash chain | `h_i = SHA-256(h_{i-1} ‖ canon_i)` | modification, deletion, insertion or reordering inside the chain | a full consistent re-chaining by someone who controls the store |
| 3 Merkle tree | root over ordered `eventHash` leaves | changes to any leaf (with an anchor), and proves one event's membership | anything, without an external anchor |
| 4 Blockchain anchor | on-chain `merkleRoot`, `firstSeq..lastSeq`, `lastChainHash`, `previousBatchRoot` | **any** change to an anchored batch, even when the database is fully compromised; a missing or reordered batch | events never captured; events still in an OPEN batch |

## 2. Canonical serialisation (frozen)

`blockos_core.canonical.dumps(obj) -> bytes` applies these rules:

| Rule | Specification |
|---|---|
| Encoding | UTF-8 bytes of the JSON text |
| Key order | Sorted lexicographically by Unicode code point (`sort_keys=True`), recursively |
| Whitespace | None (`separators=(",", ":")`) |
| Non-ASCII | Emitted as UTF-8 (`ensure_ascii=False`) |
| Strings | NFC-normalised (`unicodedata.normalize("NFC", s)`) before serialisation, applied recursively to keys and values |
| Nulls | Every schema field is present. Missing optional values are an explicit `null`; fields are never omitted |
| Numbers | Integers only in integrity-critical structures. **Floats are rejected** (`BLK-INGEST-003` / `ValueError`), and so is `bool` used as a number. Sizes, durations and PIDs are integers |
| Booleans | `true` / `false` |
| Timestamps | Strings in RFC 3339 UTC with exactly 6 fractional digits and a `Z` suffix: `YYYY-MM-DDTHH:MM:SS.ffffffZ` (§2.1) |
| Hashes and addresses | Lowercase `0x`-hex strings |
| Schema | Fixed envelope plus per-type payload schema ([16](16-event-and-alert-catalogue.md)). Unknown fields are rejected |

Reference behaviour (applied **after** validation and normalisation):

```python
json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

### 2.1 Timestamp normalisation

1. Every timestamp is converted to UTC. A naive `datetime` is rejected: collectors must attach a timezone. Windows event `TimeCreated` values are UTC FILETIME and are converted directly.
2. The value is truncated (not rounded) to microseconds.
3. It is formatted with `dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")`.
4. Parsing accepts only that exact form (regex `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$`).

PostgreSQL `TIMESTAMPTZ` keeps microseconds, so re-formatting the `occurred_at` column reproduces the same string exactly.

Known-answer vectors are in `TEST-CORE-001 … TEST-CORE-005` ([19 §4.2](19-test-strategy.md)). They include key ordering, NFC (`"é"` → `"é"`), non-ASCII, `null`s, integers, float rejection and timestamps.

## 3. Hash chain

- **Genesis** for a device and epoch:
  `h_0 = SHA-256( UTF8("BlockOS/chain/v1/" + deviceId + "/" + str(epoch)) )`
- **Event i** (seq = i): `prevHash_i = hex(h_{i-1})` is included **inside** the envelope. Then:
  - `canon_i = canonical.dumps(envelope_i)`
  - `eventHash_i = SHA-256(canon_i)`
  - `h_i = SHA-256( h_{i-1} (32 raw bytes) ‖ canon_i )`
- `chain_hash` stores `h_i`.
- The device-specific genesis stops events from one device, or one epoch, being spliced into another.

## 4. Merkle tree

| Rule | Specification |
|---|---|
| Leaves | `eventHash_i` for the batch's events, **ordered by seq ascending** |
| Internal node | `SHA-256(0x01 ‖ left ‖ right)` (32-byte raw inputs) |
| Odd count at any level | **Duplicate the last node** of that level |
| Single leaf | root = that leaf |
| Empty | not allowed (batches have ≥ 1 event) |
| Proof | list of `{hash, position: "L" | "R"}` from leaf to root |

The 0x01 prefix on internal nodes gives domain separation: leaves are hashes of JSON text, which starts with `{` (0x7B), so a leaf can never equal an internal node. Duplicating the last node allows the known "duplicate leaf" ambiguity (CVE-2012-2459 class). It is neutralised here because the anchor fixes `eventCount`, `firstSeq` and `lastSeq`, and every leaf contains its own `seq`.

Known-answer roots for 1, 2, 3, 4, 5 and 100 leaves are in `TEST-CORE-007`. Proof round-trip is `TEST-CORE-008`.

## 5. Batching and anchoring

- A batch closes at **100 events**, after **5 minutes**, or on operator `seal-now`, whichever comes first ([06 §7](06-endpoint-agent.md)).
- Batch states: OPEN → SEALED → PENDING_ANCHOR → ANCHORED → VERIFIED / TAMPERED, and FAILED_ANCHOR ([15 §6.6](15-product-requirements.md)).
- Sealing is atomic in the spool. Anchors are sent strictly in order with the device key.
- On-chain continuity is enforced by the contract ([03 §7.3](03-smart-contracts.md)):
  - `firstSeq == lastAnchoredSeq + 1`;
  - `previousBatchRoot == lastRoot`;
  - `batchId` is unique;
  - `msg.sender` is the device agent.
- **Cross-batch link.** The `prevHash` of the first event of batch k+1 must equal the `lastChainHash` of batch k. Forensic verification checks this, and it ties the hash chain to the anchor sequence.

## 6. Forensic verification algorithm

`blockos_core.forensics.verify_window(device_id, epoch, events, anchors, spool_copy=None) -> ForensicReport`

### 6.1 Inputs
- `events`: the rows in the window from the evidence store (PostgreSQL `audit_events`), extended to **whole batches**. Batch boundaries always come from the on-chain anchors, never from database claims.
- `anchors`: on-chain `getBatch` for every batch that overlaps the window. They are found with `batchesOf(deviceId, epoch)` and read at one pinned block.
- `spool_copy` (optional, FR-105): `{seq → eventHash}` exported from the agent spool.

### 6.2 Steps

```text
1. For each seq in [anchor.firstSeq .. anchor.lastSeq] of every overlapping batch:
     if no row → status[seq] = MISSING (BLK-FORENSIC-004)
2. For each present event e (ascending seq):
     a. recompute canon' = canonical.dumps(envelope from stored canonical_json parsed)   # canonical round-trip
     b. column check: canonical.dumps(envelope rebuilt from query columns) == e.canonical_json
     c. hash check:   SHA-256(e.canonical_json) == e.event_hash
     d. spool check (if spool_copy): e.event_hash == spool_copy[seq]
     if b, c or d fails → status[seq] = TAMPERED (BLK-FORENSIC-002)
3. Chain walk (ascending seq), with expected h = genesis or the previous batch's anchored lastChainHash:
     if e is present and not TAMPERED and e.prevHash == hex(h_expected) and SHA-256(h_expected ‖ canon) == e.chain_hash:
          status = VERIFIED; h_expected = e.chain_hash
     else if e is present and not TAMPERED:
          status = CHAIN_INVALID (BLK-FORENSIC-003)
          h_expected = recompute from e (continue walking so later independent breaks are still found)
     after the first MISSING/TAMPERED/CHAIN_INVALID, all later present events that are not
     themselves TAMPERED are CHAIN_INVALID ("downstream continuity broken") until the next
     batch boundary whose anchored lastChainHash re-establishes a trusted checkpoint
4. For each batch:
     computed_root = merkle_root([SHA-256(stored canonical_json) for seq in range])   # MISSING → batch cannot match
     (ADR-001: leaves are recomputed from the evidence bytes; the stored event_hash is only compared in step 2c)
     onchain: root, lastChainHash, previousBatchRoot
     batch VERIFIED iff computed_root == onchain.root
                    and computed last chain hash == onchain.lastChainHash
                    and previousBatchRoot == previous batch's onchain root (linkage_ok)
     else TAMPERED (BLK-FORENSIC-001 root / -005 linkage)
     batch not anchored on chain → NOT_ANCHORED (reported, not failure; BLK-FORENSIC-006)
5. Consistent-rewrite rule: if a batch is TAMPERED but every event in it is individually
   VERIFIED (i.e. the attacker recomputed hashes and chain), mark every event of that batch
   CHAIN_INVALID with reason BLK-FORENSIC-010 "batch-level tamper; event-level localisation
   requires a second evidence copy" — unless a spool copy is available, in which case step 2d
   has already pinpointed the TAMPERED events.
6. overall_status = VERIFIED if all batches VERIFIED and no MISSING/TAMPERED/CHAIN_INVALID,
                    TAMPERED if any TAMPERED/CHAIN_INVALID/MISSING, INCOMPLETE if any NOT_ANCHORED,
                    UNAVAILABLE if chain unreachable (no partial verdict is presented as VERIFIED)
```

### 6.3 Status meanings (as displayed)

| Status | Meaning | UI |
|---|---|---|
| VERIFIED | The event's own hash and its chain link verify, and its batch matches the on-chain anchor | ✓ green |
| TAMPERED | The event's content does not match its own hash (or the spool copy, or its query columns) | ✕ red |
| CHAIN_INVALID | The event may be intact, but continuity is broken at or before it (downstream of an earlier problem, or a batch-level consistent rewrite) | ⚠ amber |
| MISSING | The sequence number is covered by an anchored range, but no event exists | ▢ dashed grey |

### 6.4 Tamper scenarios (and what is localised)

| Attack (DB side) | Layer that catches it | Localised to |
|---|---|---|
| Edit the payload column only | 2b column check | the event (TAMPERED) |
| Edit `canonical_json` without recomputing its hash | 2c | the event |
| Edit the event, recompute `event_hash` but not the chain | chain walk | the event is VERIFIED at layer 1 but CHAIN_INVALID from that point; the batch root differs, so the batch is TAMPERED. The **first CHAIN_INVALID seq** is the modified event |
| Delete an event | step 1 | MISSING at that seq; later events are CHAIN_INVALID |
| Insert a fake event (renumbering later events) | seq range vs anchor, chain walk | the event count changes; CHAIN_INVALID from the insertion point; the batch is TAMPERED |
| Reorder two events | chain walk | CHAIN_INVALID from the first swapped seq |
| **Full consistent rewrite** (recompute every hash and the chain) | step 4 (anchor) | the batch is TAMPERED; events are CHAIN_INVALID (step 5). Event-level localisation needs the spool copy (FR-105) |
| Rewrite the `audit_batches` table as well | ignored | the on-chain anchor is authoritative, and database batch rows are never trusted |

This is the core RQ3 result. The DB-only baseline in E3 misses the full consistent rewrite; BlockOS detects it at batch level.

### 6.5 Merkle membership proof (FR-101)

`GET /api/v1/audit/batches/{batchId}/proof/{seq}` returns `{leaf, proof[], root, onchainRoot, anchorTx, block}`. The leaf and siblings are `SHA-256(canonical_json)` of the stored rows (ADR-001), so an edit to the evidence makes the proof fail against the on-chain root. Anyone can verify it offline with `blockos_core.merkle.verify_proof`. It is included in evidence reports for key events.

### 6.6 Forensic verification sequence

```mermaid
sequenceDiagram
    autonumber
    actor FI as Forensic Investigator
    participant UI as Dashboard SCR-13
    participant API as Backend Forensics
    participant DB as PostgreSQL
    participant CORE as blockos_core.forensics
    participant AA as AuditAnchor (RPC)
    participant AG as Agent spool export (optional)
    FI->>UI: Verify evidence (case CASE-2026-0001)
    UI->>API: POST /api/v1/investigations/{id}/verify {includeSpool}
    API->>AA: eth_blockNumber → B, batchesOf(device, epoch) @B, getBatch × n @B
    API->>DB: SELECT audit_events for batch ranges
    opt includeSpool
        API->>DB: spool copy uploaded earlier via POST /agent/spool-export
    end
    API->>CORE: verify_window(events, anchors, spool)
    CORE-->>API: per-event + per-batch statuses
    API->>DB: INSERT forensic_runs + results, UPDATE audit_batches.state
    API->>API: alert rule ALR-17 if TAMPERED, CUSTODY_ACTION FORENSIC_RUN
    API-->>UI: run summary → Forensic Integrity View
```

**Spool export (FR-105).** `blockos-agent status --export-spool --from-seq a --to-seq b` uploads `{seq, eventHash}` pairs through `POST /api/v1/agent/spool-export`, signed by the device. It covers every batch still retained in the spool (≥ 30 days). The upload is stored in `forensic_runs.summary.spoolExport` for the run that uses it, and is itself recorded as a CUSTODY_ACTION.

## 7. Limitations (evidence)

1. Events that were never captured, for example while the agent was stopped, cannot be reconstructed. Only the **gap** is visible (heartbeat age, `SEQUENCE_GAP`, AGENT_STOPPED missing before AGENT_STARTED).
2. Events in an OPEN or PENDING_ANCHOR batch are protected only by the hash chain (layers 1–2) until they are anchored. The window is at most 5 minutes plus any chain downtime.
3. An attacker with administrator rights on the **endpoint** can tamper with events *before* they are chained, for example by stopping the agent and editing the spool before anchoring. Anchoring limits this window; it cannot remove it. The claim is limited to *post-anchor* tamper evidence.
4. With a single Hardhat node, the node operator could in principle rewrite chain history. Multi-validator operation is future work ([02 §8](02-architecture.md)).

## 8. Investigation workflow (FR-102 … FR-105)

```mermaid
flowchart TD
    A[1 Create case<br/>title, description] --> B[2 Select device]
    B --> C[3 Select time window]
    C --> D[4 Load events and batches]
    D --> E[5 Verify event hashes]
    E --> F[6 Verify hash chain]
    F --> G[7 Verify Merkle roots and proofs]
    G --> H[8 Compare with blockchain anchors]
    H --> I[9 Verify linked batches]
    I --> J[10 Localise abnormalities]
    J --> K[11 Record findings]
    K --> L[12 Conclude case]
    L --> M[13 Export evidence report]
    J -->|re-run with spool copy| E
```

| Step | Case state | API | Custody action recorded |
|---|---|---|---|
| 1–3 | DRAFT | `POST /investigations`, `PATCH /investigations/{id}` | INVESTIGATION_CREATED, INVESTIGATION_SCOPE_CHANGED |
| 4–10 | DRAFT → IN_PROGRESS (on the first run) | `POST /investigations/{id}/verify` (steps 5–10 in one run, shown step by step in the UI) | FORENSIC_RUN (includes the run id, block B and the result summary hash) |
| 11 | IN_PROGRESS | `POST /investigations/{id}/findings` | FINDING_RECORDED |
| 12 | → CONCLUDED | `POST /investigations/{id}/conclude` (summary required) | INVESTIGATION_CONCLUDED |
| 13 | → EXPORTED | `POST /investigations/{id}/export` | REPORT_EXPORTED (includes the report hashes) |

Rules:
- The scope (device, epoch, window) is editable only in DRAFT.
- Findings are immutable once written, and a correction is added as a new finding.
- A CONCLUDED case is read-only except for export.
- A new export produces a new `reports.version`. Earlier versions are kept.

## 9. Chain of custody: the CUSTODY-LOG device

- Human actions that affect trust or evidence are appended to a **hash chain of the virtual device `CUSTODY-LOG`**:
  - investigation actions;
  - alert transitions;
  - relayer actions (publisher, key, release and device lifecycle);
  - user management;
  - report exports.
- It uses the **same envelope, canonicalisation, chain, Merkle and anchoring** as endpoint devices, with the event type `CUSTODY_ACTION` ([16 §3.8](16-event-and-alert-catalogue.md)).
- The backend holds a **dedicated custody key** (`keys\backend\custody.json`), enrolled on chain as device `CUSTODY-LOG` by `scripts/bootstrap_dev` through the relayer. It is **separate from the relayer key**, and it never anchors endpoint batches, so the principle that the backend cannot forge *endpoint* anchors still holds.
- Batching uses the same rules: 100 events, 5 minutes, or an explicit seal before each report export. The report export flow therefore seals and anchors the custody batch that contains the export action.
- The investigator can verify CUSTODY-LOG with the same forensic engine (device selector "CUSTODY-LOG").
- **Limitation.** A compromised backend host holds the custody key, so it could append false custody records going *forward*. It cannot rewrite custody records that are already anchored.

## 10. Evidence report (FR-160)

The report comes in two files. Both are generated from Jinja2 templates in `services/backend/app/reports/templates/`.

**`CASE-YYYY-NNNN-vN.html`** is self-contained: CSS inline, no external requests, printable to PDF with the browser. Its sections:
1. **Case metadata**: case number, title, description, investigator (name, role), device, epoch, time window, created, concluded and exported timestamps, and case status.
2. **Environment**: chain ID, contract addresses, the block number B used for verification, and BlockOS versions.
3. **Verification steps**: for each step 5–10, its inputs (counts, seq ranges, batch ids) and outputs.
4. **Anchors**: per batch — batchId, seq range, on-chain root, computed root, lastChainHash, previousBatchRoot, **anchor tx hash**, **block number**, anchored-at time and status.
5. **Event status table**: seq, time, type, status, reason code and expected/actual hash (truncated). MISSING rows are included.
6. **Merkle proofs** for events referenced by findings.
7. **Findings**: severity, title, body, references, author and time.
8. **Conclusion summary**.
9. **Custody trail**: the CUSTODY_ACTION entries for this case, with their CUSTODY-LOG seq numbers and anchor references.
10. **Integrity footer**: the SHA-256 of the JSON bundle.

The SHA-256 of the HTML itself cannot sit inside the file it covers. It is stored in `reports.html_sha256`, shown in the UI, recorded in the REPORT_EXPORTED custody event, and printed on a separate "report receipt" line in the dashboard.

**`CASE-YYYY-NNNN-vN.json`** is the machine-readable evidence bundle: the same content as the HTML, with full hashes, plus every event's `canonical_json`. It lets a third party re-run `verify_window` independently.

Both files are stored under `<BLOCKOS_DATA_DIR>\reports\` and downloaded through `GET /api/v1/reports/{id}/download?format=html|json`.
