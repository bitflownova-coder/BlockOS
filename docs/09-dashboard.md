# 09 — Dashboard Specification

This document specifies the dashboard: React 18 + Vite + TypeScript (strict), React Router, TanStack Query, `@xyflow/react` (React Flow), Recharts and Tailwind CSS. It is served on `127.0.0.1:5173`, and the Vite proxy forwards `/api` and `/ws` to `127.0.0.1:8000`.

Visualisation is a primary deliverable. The screens below are specified completely, so no design decisions are left for implementation time.

Related: [08](08-backend-api.md) · [10 §3](10-security-rbac.md) · [15 §6](15-product-requirements.md)

---

## 1. Global layout and conventions

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ ▣ BlockOS Security Center        ● Chain ONLINE  #1844 (indexed #1844)   👤 ▾│  ← top bar
├───────────────┬──────────────────────────────────────────────────────────────┤
│ Security Ctr  │                                                              │
│ Trust Graph   │   (screen content)                                           │
│ Publishers    │                                                              │
│ Software      │                                                              │
│ Approvals (3) │                                                              │
│ Devices       │                                                              │
│ Verifications │                                                              │
│ Alerts (2)    │                                                              │
│ Investigations│                                                              │
│ Audit Events  │                                                              │
│ Explorer      │                                                              │
│ Reports       │                                                              │
│ Admin         │                                                              │
└───────────────┴──────────────────────────────────────────────────────────────┘
```

- **Navigation.** A left sidebar lists only the screens the role can access (§3). Counts come from `API-DASH-01`.
- **Chain status pill.** It is driven by the WebSocket `chain` channel, with `API-SYS-03` polled every 10 s as a fallback. It shows ONLINE (green), LAGGING (amber, indexer lag > 5 blocks) or OFFLINE (red).
- **Chain-offline banner.** When the status is OFFLINE, a red banner is pinned under the top bar on **every** screen:
  > "Blockchain unreachable — trust verdicts unavailable (fail closed). Showing cached read models; chain-derived values are marked ⚠ stale."

  While the chain is offline:
  - every chain-writing button is disabled, with the tooltip "Requires blockchain";
  - every **fresh chain read** (dimensions, batch anchor comparisons) shows `⧗ UNAVAILABLE`, never a cached verdict.
- **Business logic.** No business logic lives in components ([14 §6](14-repo-and-tooling.md)). Data access goes through `src/api/*` hooks built on TanStack Query and the generated `schema.d.ts`. Formatting and badge mapping go through `src/domain/*`.
- **Chain-write UX.** Every chain-writing action is confirmed in a modal that states the contract function and its arguments. It sends a new `Idempotency-Key` (UUID) and then tracks the ChainAction: *Queued → Submitted (tx 0x…) → Confirmed (block N, indexed)* or *Failed (BLK code + decoded error)*. The UI shows **Confirmed only when the ChainAction is CONFIRMED** ([08 §5](08-backend-api.md)).
- **Hashes and addresses** are truncated as `0x1234…abcd`, with copy-to-clipboard. Addresses use an EIP-55 checksum. Clicking a tx hash opens the Explorer tx view.
- **Timestamps** are shown in the local time zone, with the UTC ISO string on hover.
- **Responsive design.** The primary target is ≥ 1280×720 (NFR-016). Below 1024 px the sidebar collapses to icons. Below 768 px, tables become stacked cards and graph screens show a "best viewed on desktop" notice. They still render, just with zoom-to-fit.
- **Accessibility.** Status is never communicated by colour alone: every badge has an icon and text. Contrast is WCAG AA. All actions are keyboard reachable.

## 2. Status badge vocabulary

| Group | Value | Colour token | Icon |
|---|---|---|---|
| Verdict | TRUSTED | `green-600` | ✓ |
| Verdict | NOT_APPROVED, PUBLISHER_SUSPENDED | `amber-500` | ⏸ |
| Verdict | UNKNOWN_RELEASE, HASH_MISMATCH, BAD_SIGNATURE, KEY_REVOKED, PUBLISHER_REVOKED, RELEASE_REVOKED, DOWNGRADE | `red-600` | ✕ |
| Verdict | VERIFICATION_UNAVAILABLE | `slate-500` | ⧗ |
| Publisher / Key / Release | ACTIVE, APPROVED | `green-600` | ● |
| Publisher / Release | SUSPENDED, PENDING | `amber-500` | ◐ |
| Publisher / Key / Release | REVOKED | `red-600` | ⊘ (node struck through) |
| Health | ONLINE / WARNING / OFFLINE / UNKNOWN | green / amber / red / slate | ● |
| Batch | OPEN, SEALED | `slate-400` | ○ |
| Batch | PENDING_ANCHOR | `amber-500` | ⧗ |
| Batch | ANCHORED | `blue-600` | ⚓ |
| Batch | VERIFIED | `green-600` | ✓ |
| Batch | TAMPERED, FAILED_ANCHOR | `red-600` | ✕ |
| Event forensic status | VERIFIED ✓ green · TAMPERED ✕ red · CHAIN_INVALID ⚠ amber · MISSING ▢ dashed slate | | |
| Alert severity | INFO slate · WARNING amber · HIGH orange-600 · CRITICAL red-700 (pulsing dot while OPEN) | | |
| Investigation | DRAFT slate · IN_PROGRESS blue · CONCLUDED purple · EXPORTED green | | |
| Installer state | TRUSTED green · HELD amber · PENDING_CHAIN slate · QUARANTINED red · INSTALLED green outline · INSTALL_FAILED red outline | | |

The mapping is implemented once in `src/domain/badges.ts`.

## 3. Sitemap and role visibility

| ID | Screen | Route | SYS | SEC | PUB | FOR |
|---|---|---|---|---|---|---|
| SCR-01 | Login | `/login` | ✓ | ✓ | ✓ | ✓ |
| SCR-02 | Security Center | `/` | ✓ | ✓ | reduced | ✓ |
| SCR-03 | Publishers (list + detail) | `/publishers`, `/publishers/:id` | view | manage | own | view |
| SCR-04 | Software Catalogue | `/software`, `/software/:id` | view | view | own | view |
| SCR-05 | Release Approval Queue | `/approvals` | — | manage | own (read) | — |
| SCR-06 | Software Trust Graph | `/trust-graph` | ✓ | ✓ | own | ✓ |
| SCR-07 | Release Provenance Timeline | `/software/:id/provenance` | ✓ | ✓ | own | ✓ |
| SCR-08 | Release Detail | `/releases/:releaseKey` | view | manage | own | view |
| SCR-09 | Devices and Device Health | `/devices`, `/devices/:id` | manage | view | — | view |
| SCR-10 | Device Enrolment | `/devices/enrolment` | manage | — | — | — |
| SCR-11 | Alerts | `/alerts` | ack | manage | — | view |
| SCR-12 | Investigations | `/investigations` | — | view | — | manage |
| SCR-13 | Investigation Workspace | `/investigations/:id` | — | view | — | manage |
| SCR-14 | Forensic Integrity View | `/forensics/runs/:runId` (also embedded in SCR-13) | view | view | — | ✓ |
| SCR-15 | Audit Event Timeline (Forensic Timeline) | `/audit` | ✓ | ✓ | — | ✓ |
| SCR-16 | Administration (Users) | `/admin/users` | manage | — | — | — |
| SCR-17 | Verifications Log | `/verifications` | ✓ | ✓ | — | ✓ |
| SCR-18 | Block Explorer | `/explorer`, `/explorer/block/:n`, `/explorer/tx/:hash` | ✓ | ✓ | ✓ | ✓ |
| SCR-19 | Reports | `/reports` | — | view | — | ✓ |

Navigating to a screen the role cannot access shows **403 "You do not have access to this page"** and a link back to SCR-02. There is no redirect loop.

## 4. Composite Trust Indicator (CTI)

> **The CTI is a project-defined operational indicator. It summarises selected BlockOS-observable conditions. It is not an objective measurement of overall cybersecurity, and "93" does not mean "93 % secure".** The UI shows the label "Composite Trust Indicator" with an ⓘ tooltip containing this sentence.

### 4.1 Components (initial target weights)

The population is **managed inventory items**: `device_software` rows on ACTIVE, non-virtual devices where `is_baseline = false` and `removed_at IS NULL`.

| Symbol | Component | Weight | Definition | Empty case |
|---|---|---|---|---|
| V | Verified software ratio | **0.35** | `count(trust_category = TRUSTED) / count(items)` | 1.0 if there are no items |
| A | Audit integrity | **0.30** | `verifiedBatches / (verifiedBatches + tamperedBatches + failedAnchorBatches)` over batches **sealed in the last 7 days**, using each batch's latest forensic state. ANCHORED batches not yet verified are excluded | 1.0 if the denominator is 0 |
| C | Absence of unresolved critical alerts | **0.20** | `max(0, 1 − 0.25 × openCritical)`, where `openCritical` counts CRITICAL alerts in OPEN or ACKNOWLEDGED (so ≥ 4 gives 0) | 1.0 |
| U | Absence of unknown or revoked software | **0.15** | `1 − count(trust_category ∈ {UNKNOWN, REVOKED}) / count(items)` | 1.0 if there are no items |

```text
CTI = round_half_up(100 × (0.35·V + 0.30·A + 0.20·C + 0.15·U))      # round_half_up(x) = floor(x + 0.5)
Band: 90–100 "Good" (green) · 70–89 "Attention" (amber) · 0–69 "At risk" (red)
```

- `trust_category = REVOKED` covers KEY_REVOKED, PUBLISHER_REVOKED and RELEASE_REVOKED.
- HELD items (NOT_APPROVED, PUBLISHER_SUSPENDED) lower V but not U.
- Unknown and revoked items lower **both** V and U. This deliberately double-weights the most serious inventory conditions.
- The weights are **initial targets**. Changing them requires an ADR, and the evaluation reports the CTI only as a descriptive indicator.
- `blockos_core.cti.compute()` is the single implementation (TEST-CORE-050).

### 4.2 Worked examples

| # | Situation | V | A | C | U | CTI | Band |
|---|---|---|---|---|---|---|---|
| 1 | 4 managed items, all TRUSTED; 12 batches verified; no critical alerts | 1.00 | 1.00 | 1.00 | 1.00 | **100** | Good |
| 2 | 4 items: 3 TRUSTED, 1 UNKNOWN (installed directly); 12 verified batches; 1 open CRITICAL alert (ALR-01 from an earlier tampered download) | 0.75 | 1.00 | 0.75 | 0.75 | 82.5 → **83** | Attention |
| 3 | DEMO-7 after tamper: items all TRUSTED; 10 verified + 1 TAMPERED batch; ALR-17 CRITICAL open | 1.00 | 0.909 | 0.75 | 1.00 | 92.27 → **92** | Good* |
| 4 | DEMO-6 after KEY-A revocation: 2 items, 1 KEY_REVOKED, 1 TRUSTED; no batches yet; no critical alerts | 0.50 | 1.00 | 1.00 | 0.50 | 75.0 → **75** | Attention |
| 5 | 5 items: 1 TRUSTED, 1 HELD, 3 UNKNOWN; 2 of 4 batches TAMPERED; 4 open CRITICAL | 0.20 | 0.50 | 0.00 | 0.40 | 28.0 → **28** | At risk |

\* Example 3 shows a **known limitation** of any composite indicator: a single tampered batch among many barely moves the number. The Security Center therefore always shows **Audit Integrity as its own red tile** when any batch is TAMPERED, regardless of the CTI. The report discusses this ([12](12-evaluation.md), [21](21-report-and-viva.md)).

---

## 5. Screen specifications

Every screen has four standard states:
- **Loading:** skeleton placeholders, never spinners over stale data.
- **Error:** an inline error card showing the BLK code, the message, the correlationId (copyable) and a Retry button.
- **Empty:** a specific message plus a hint.
- **Chain offline:** described per screen below.

The per-screen sections list only what differs from these defaults.

### SCR-01 Login
- **Purpose:** authenticate users.
- **Roles:** public.
- **Data:** `API-AUTH-01`.
- **Layout:** a centred card with the BlockOS logo, username, password and a "Sign in" button, plus the footer "Prototype — local development environment".
- **Interactions:**
  - Enter submits the form.
  - A failed login shows "Invalid credentials" (BLK-AUTH-003) without revealing which field was wrong.
  - Rate limiting shows "Too many attempts, wait 60 s".
- **Chain offline:** not applicable.

### SCR-02 Security Center

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ SECURITY CENTER                                              updated 10:42:05 │
├───────────────────┬──────────────┬──────────────┬──────────────┬─────────────┤
│ Composite Trust ⓘ │ Verified SW  │ Unknown SW   │ Revoked SW   │ Critical    │
│      ◔ 92         │     14       │      1       │      0       │ alerts  1   │
│   Good            │              │              │              │ (open)      │
├───────────────────┴──────────────┴──────────────┴──────────────┴─────────────┤
│ V 1.00 ▇▇▇▇▇  A 0.91 ▇▇▇▇▁  C 0.75 ▇▇▇▁▁  U 1.00 ▇▇▇▇▇   (component bars)      │
├──────────────────────────────┬───────────────────────────────────────────────┤
│ AUDIT INTEGRITY  ✕ TAMPERED  │ BLOCKCHAIN   ● ONLINE                         │
│ 10 verified · 1 tampered     │ Latest block #1844 · indexed #1844            │
│ 0 pending anchor             │ Contracts 3/3 deployed · chainId 31337        │
│ last run 10:40 (CASE-0001) → │ Relayer balance 9 998.1 ETH                   │
├──────────────────────────────┼───────────────────────────────────────────────┤
│ DEVICE HEALTH                │ HELD INSTALLERS  2                            │
│ ● LAB-PC-01 ONLINE  3 s ago  │ NovaEditor-1.1.0  NOT_APPROVED  LAB-PC-01     │
│ ● LAB-PC-02 WARNING 2 min    │ …                                             │
├──────────────────────────────┴───────────────────────────────────────────────┤
│ RECENT SECURITY EVENTS / ALERTS                                      (live)  │
│ ✓ 10:39 NovaEditor 1.1.0 verified TRUSTED on LAB-PC-01                       │
│ ✕ 10:37 HASH_MISMATCH NovaEditor-1.0.0-setup.cmd  LAB-PC-01   [CRITICAL]     │
│ ⚓ 10:35 Audit batch #12 anchored (LAB-PC-01, seq 1101–1200)  tx 0x9a…        │
│ ⚠ 10:31 UNVERIFIED_EXECUTION  setup.exe  LAB-PC-02            [HIGH]         │
└──────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** an at-a-glance operational trust summary.
- **Roles:** all. PUBLISHER sees only the tiles for its own software (release counts by status) plus Blockchain status.
- **Data:** `API-DASH-01` (polled every 15 s), WS `alerts`, `verifications`, `chain`, `devices`.
- **Components:**
  - `CtiGauge` (Recharts RadialBar) and `CtiComponentBars`;
  - `KpiTile` ×4;
  - `AuditIntegrityCard`, `ChainStatusCard`, `DeviceHealthList`, `HeldInstallersList`;
  - `LiveFeed`, which merges alerts, verifications and batch anchors, capped at 50 items and newest first.
- **Interactions:** each tile links to the filtered list:
  - Verified SW → SCR-04 with filter TRUSTED;
  - Critical alerts → SCR-11 with filter CRITICAL + OPEN;
  - Audit Integrity → SCR-14 for the last run;
  - a feed item → its entity.
- **Empty:** when there are no devices, "No devices enrolled yet — enrol one in Devices → Enrolment" (the link is shown to SYS only).
- **Chain offline:**
  - the Blockchain card turns red "● OFFLINE since 10:41";
  - the CTI is still computed from read models but shows "⚠ stale";
  - Audit Integrity shows its last known state with "⚠ cannot re-verify now".

### SCR-03 Publishers

```text
┌ PUBLISHERS ───────────────────────────────────────────── [+ Register publisher]┐
│ Filter: [All ▾]  Search [        ]                                             │
│ ID       Name                 Status        Keys  Software  Registered         │
│ PUB-001  NovaSoft Demo Ltd    ● ACTIVE       2      1       05 Oct 10:02 tx 0x3f…│
├──────────────────────── detail: PUB-001 ───────────────────────────────────────┤
│ NovaSoft Demo Ltd   ● ACTIVE   cert fp 0x8a91…ef   [Suspend] [Revoke] [+ Key]  │
│ KEYS                                                                           │
│  0xA1b2…9f  KEY-A  ⊘ REVOKED  COMPROMISED  10:21  → replaced by 0xB7c8…12      │
│  0xB7c8…12  KEY-B  ● ACTIVE   added 10:20                                      │
│ HISTORY (chain events)                                                         │
│  10:02  PublisherRegistered  block 5   tx 0x3f…   by 0x7099…(relayer)          │
│  10:20  KeyAdded (KEY-B)     block 51  tx 0x81…                                │
│  10:21  KeyRevoked (KEY-A)   block 52  tx 0x92…                                │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** manage publisher trust (SEC); view it (others).
- **Data:** `API-PUB-01`, `-02`, `-07`, `API-KEY-03`.
- **Actions (SEC only):**
  - **Register** is a modal with publisherId, name, certFingerprint (optional) and initialKey. It validates the formats and calls `API-PUB-03`.
  - **Suspend** / **Reinstate** show a confirm modal and call `API-PUB-04`/`05`.
  - **Revoke** is a danger modal: the user must type the publisherId, and the modal warns "permanent; all keys revoked". It calls `API-PUB-06`.
  - **Add key** (`API-KEY-01`).
  - **Revoke key**: choose a reason and an optional replacement from the ACTIVE keys (`API-KEY-02`).
- **Filters:** status; free-text search on id and name.
- **Detail:** a right-hand panel. The `chainState` from `API-PUB-02` is compared with the read model; on a mismatch it shows "⚠ read model behind chain (indexer lag)".
- **Chain offline:** actions are disabled and the list is served from read models with "⚠ stale".

### SCR-04 Software Catalogue
- **Purpose:** list software products and their current state.
- **Data:** `API-SW-01`, `-02`, `-03`.
- **Layout:** a table with Software ID, Name, Publisher, Releases, Latest approved and Installs. The detail view shows a release table: seq, version, status badge, signer, fileHash, registered and approved times, and buttons for Provenance (SCR-07) and Detail (SCR-08).
- **Filters:** publisher, and "has pending releases".
- **Actions:** none. Software is registered through the CLI; the empty state says so.
- **Empty:** "No software registered. Publishers register software with `blockos-publish register`."

### SCR-05 Release Approval Queue

```text
┌ APPROVALS — pending releases (3) ──────────────────────────────────────────────┐
│ NovaEditor 1.1.0  (SW-001 #2)          registered 10:12  tx 0x55…               │
│  Authenticity ✓ VALID  │ Publisher ● ACTIVE │ Key ● ACTIVE (KEY-A) │ Release ◐ PENDING │
│  fileHash 0x71e6…a8   previous → 1.0.0 (#1, APPROVED)                           │
│  [View detail]                                  [Revoke]  [Approve ✓]           │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** decide on the approval of PENDING releases (DEMO-2, DEMO-5, DEMO-6).
- **Data:** `API-REL-01?status=PENDING&withDimensions=true`, refreshed on WS `chain.indexed`.
- **Components:** `DimensionStrip`, which shows D1, D2 and D3 as four chips. It is reused on SCR-08 and SCR-17.
- **Actions (SEC):**
  - **Approve** (`API-REL-03`). It is disabled with an explanation when the fresh dimensions show publisher ≠ ACTIVE or key ≠ ACTIVE, mirroring the contract's `approveRelease` rules.
  - **Revoke** (`API-REL-04`): choose a reason.
- **PUBLISHER** sees its own pending items read-only, with the message "Awaiting security administrator approval".
- **Empty:** "No releases awaiting approval."
- **Chain offline:** the dimension chips show ⧗ UNAVAILABLE and both actions are disabled.

### SCR-06 Software Trust Graph (hero visualisation)

```text
┌ TRUST GRAPH   Publisher [PUB-001 ▾]  Software [All ▾]  ☑ devices  [Fit] [PNG] ┐
│                                                                                │
│                    ┌──────────────────────┐                                    │
│                    │ NovaSoft Demo Ltd    │                                    │
│                    │ PUB-001  ● ACTIVE    │                                    │
│                    └─────┬──────────┬─────┘                                    │
│              ┌───────────┘          └───────────┐                              │
│      ┌───────▼───────┐                  ┌───────▼───────┐                      │
│      │ KEY-A 0xA1…9f │                  │ KEY-B 0xB7…12 │                      │
│      │ ⊘ REVOKED     │                  │ ● ACTIVE      │                      │
│      └───────┬───────┘                  └───────┬───────┘                      │
│              │ signed (original)                │ signed (re-sign)             │
│              ▼                                  ▼                              │
│      ┌──────────────── NovaEditor (SW-001) ─────────────────┐                  │
│      │  1.0.0 #1 ● APPROVED   1.1.0 #2 ● APPROVED   1.2.0 #3 ⊘ REVOKED │       │
│      └───────┬───────────────────┬──────────────────────────┘                  │
│              ▼                   ▼                                             │
│      ┌─────────────┐     ┌─────────────┐                                       │
│      │ LAB-PC-01   │     │ LAB-PC-02   │                                       │
│      │ ● ONLINE    │     │ ● WARNING   │                                       │
│      └─────────────┘     └─────────────┘                                       │
│ ┌ node detail ───────────────────────────────────────────────────────────────┐ │
│ │ Release 1.1.0 (#2)  releaseKey 0x5c…  status ● APPROVED                      │ │
│ │ signer 0xB7…12 (KEY-B)  signer history: KEY-A → KEY-B                        │ │
│ │ fileHash 0x71e6…  registered block 44 tx 0x55…  approved block 60 tx 0x77…   │ │
│ │ re-signed block 58 tx 0x6a…  verdict now: ✓ TRUSTED (block 61)               │ │
│ └──────────────────────────────────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** make the chain of trust visible: publisher → signing keys → software → releases → installed devices.
- **Data:** `API-DASH-02`, plus `API-REL-02` for the node detail (fresh dimensions).
- **Graph model:**
  - Node types: `publisher`, `key`, `software` (a group node containing its release nodes), `release`, `device`.
  - Edge types: `owns-key` (publisher → key), `signed` (key → release; solid for the current signer, dashed for historical signers), `owns-software`, `previous` (release → release, thin grey), `installed-on` (release → device, from `installations` with TRUSTED).
- **Layout:** a layered top-to-bottom layout computed with `dagre` (a small layout library, recorded in [14](14-repo-and-tooling.md)). The layered order is publisher → key → software/releases → device, and positions are cached per filter.
- **Visual states:** a node's border colour and badge follow §2. REVOKED nodes are struck through at 60 % opacity. A SUSPENDED publisher gets an amber hatched background.
- **Interactions:**
  - Clicking a node opens the detail panel, which shows tx hash, block, signer, hashes, timestamps and status, each linked to the Explorer.
  - Hovering over an edge shows its meaning, for example "signed by KEY-A (historical)".
  - Filters: publisher, software, devices on/off.
  - Buttons: "Fit" and "Export PNG" (React Flow `toPng` utility).
- **Live updates:** refetch on WS `chain.indexed`. Changed nodes pulse for 2 s, which gives a good live-demo effect during DEMO-6.
- **Empty:** "No publishers registered yet."
- **Chain offline:** the graph renders from read models with a "⚠ stale" watermark, and the node detail shows its verdict as ⧗ UNAVAILABLE.

### SCR-07 Release Provenance Timeline

```text
┌ PROVENANCE — NovaEditor (SW-001) ──────────────────────────────────────────────┐
│  #1 1.0.0 ──────────▶ #2 1.1.0 ──────────▶ #3 1.2.0 ─ ─ ─ ▶ (next)             │
│  ● APPROVED           ● APPROVED           ⊘ REVOKED (VULNERABLE)               │
│  │ 10:05 registered   │ 10:12 registered   │ 10:25 registered                   │
│  │ 10:06 approved     │ 10:14 approved     │ 10:26 approved                     │
│  │ signer KEY-A       │ signer KEY-A       │ signer KEY-A                       │
│  │                    │ 10:21 ⚠ KEY-A revoked (COMPROMISED)                     │
│  │                    │ 10:22 ↻ re-signed by KEY-B → PENDING                    │
│  │                    │ 10:23 approved                                          │
│  │                    │                    │ 10:30 ⊘ revoked (VULNERABLE)       │
│  ✓ Blockchain verified: each entry links to tx/block                           │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** visualise release history through `previousReleaseKey`, including approval, revocation, signing-key changes and re-signs.
- **Data:** `API-SW-04`.
- **Components:** `ProvenanceTimeline`, a horizontal lane of release nodes (custom SVG/HTML) with a vertical event list under each node. It is **not** a third-party timeline library.
- **Interactions:**
  - Clicking an event opens the Explorer tx.
  - Clicking a release opens SCR-08.
  - A "Show key lifecycle events" toggle adds `SIGNER_KEY_REVOKED` markers where a revoked key signed that release.
- **Empty:** "No releases yet."
- **Chain offline:** stale watermark.

### SCR-08 Release Detail
- **Purpose:** everything about one release, including its current verdict dimensions.
- **Data:** `API-REL-02`.
- **Layout:**
  - a header with the version, sequence, status and releaseKey;
  - `DimensionStrip` (fresh), showing "✓ TRUSTED at block N", or the verdict that would apply at install time for installedSequence 0;
  - a metadata table: fileHash, previous release, publisher, signer, signature (truncated) and timestamps;
  - the signer history table;
  - installations (device, epoch, code, tx, time);
  - the lifecycle events.
- **Actions (SEC):** Approve and Revoke, with the same rules as SCR-05.
- **Chain offline:** dimensions ⧗ UNAVAILABLE; actions disabled.

### SCR-09 Devices and Device Health

```text
┌ DEVICES ──────────────────────────────────────────────────────── [Enrolment →] ┐
│ Device      Lifecycle  Health      Last heartbeat  Agent  Epoch  Last seq  Batch │
│ LAB-PC-01   ACTIVE     ● ONLINE    3 s ago         1.0.0  1      1204      #12 ✓ │
│ LAB-PC-02   ACTIVE     ● WARNING   2 min ago       1.0.0  1      211       #3 ⚓ │
├──────────────────────── detail: LAB-PC-02 ─────────────────────────────────────┤
│ Collectors: watchdog ● · security_log ⊘ DISABLED_NO_PRIVILEGE · process ⊘ · usb ● │
│ Continuity: last ingested 211 · last anchored (chain) 200 · gaps: none         │
│ Heartbeat (last 1 h)  ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁   ▁▁   (gap 10:31–10:33)              │
│ Epochs: 1 (enrolled 10:03, agent 0x5E…)                                        │
│ Tabs: [Software inventory] [Installations] [Verifications] [Audit batches]    │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** agent health, continuity and inventory (FR-140).
- **Data:** `API-DEV-01`, `-02`, `-07`, `-08`, `-09`, `API-AUDIT-03`, WS `devices`.
- **Components:**
  - `HealthBadge`;
  - `CollectorMatrix`;
  - `ContinuityPanel`, which shows gaps as seq ranges in red and a sequence reset (new epoch) as an amber marker;
  - `HeartbeatSparkline` (Recharts);
  - `InventoryTable` with trust category badges and a "baseline" toggle.
- **Actions (SYS):** **Disable device** is a danger modal where the user must type the deviceId; it calls `API-DEV-06`.
- **Empty:** "No devices."
- **Chain offline:** "last anchored (chain)" shows ⧗; everything else comes from the database.

### SCR-10 Device Enrolment
- **Purpose:** approve or reject agent enrolment (WF-08).
- **Data:** `API-DEV-03` (the WS `devices` channel message `device.enrollment` triggers a refetch).
- **Layout:** a table of pending requests showing deviceId, hostname, OS, agent version, address, fingerprint and requested time. Rejected, approved and expired requests are under a filter.
- **Actions:**
  - **Approve** opens a modal that shows the fingerprint and asks the admin to type the fingerprint *displayed on the endpoint* (the confirm field). It calls `API-DEV-04` and tracks the ChainAction.
  - **Reject** requires a reason.
- **Chain offline:** Approve is disabled; Reject stays enabled because it is database-only.

### SCR-11 Alerts

```text
┌ ALERTS  Status [OPEN+ACK ▾] Severity [All ▾] Device [All ▾] Rule [All ▾]       ┐
│ ● CRITICAL  ALR-01 HASH_MISMATCH  NovaEditor-1.0.0-setup.cmd  LAB-PC-01  ×1 10:37│
│ ● HIGH      ALR-11 UNVERIFIED_EXECUTION  setup.exe  LAB-PC-02            ×2 10:31│
├──────── detail ────────────────────────────────────────────────────────────────┤
│ Expected 0x71e6…a8  got 0x99b2…04 · verification 7c0e… · event LAB-PC-01/1/1187 │
│ [Acknowledge]  [Resolve…]  [False positive…]  [Open investigation →]           │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** alert triage (WF-11).
- **Data:** `API-ALR-01`, `-02`, WS `alerts`.
- **Actions:**
  - SEC and SYS can acknowledge.
  - SEC can resolve (resolution text required) and mark false positive (reason required).
  - FOR can use "Open investigation", which pre-fills SCR-12 with the device and a window of ±30 min around the alert.
- **Components:** `SeverityBadge`, `OccurrenceCount`, and a `RelatedEntityLinks` list of events, verification, release and batch.
- **Empty:** "No alerts match the filters."

### SCR-12 Investigations
- **Purpose:** the list of cases and case creation.
- **Data:** `API-FOR-02`.
- **Layout:** a table with Case #, Title, Device, Window, Status and Created by/at.
- **Actions (FOR):** **New investigation** opens a modal with the title, description, device (dropdown, including CUSTODY-LOG), optional epoch, and window start and end. The window must be ≤ 31 days. The modal calls `API-FOR-01`.
- **Empty:** "No investigations yet."

### SCR-13 Investigation Workspace

```text
┌ CASE-2026-0001  Suspected log tampering on LAB-PC-01   ◐ IN_PROGRESS           ┐
│ Scope: LAB-PC-01 · epoch 1 · 05 Oct 10:30 → 11:00 (locked)                      │
│ ┌ Steps ───────────────────────────┐ ┌ Result summary (run 3f2a…, block 1850) ┐ │
│ │ 1 Create case            ✓       │ │ Batches: 2 · VERIFIED 1 · TAMPERED 1    │ │
│ │ 2 Select device          ✓       │ │ Events: 200 · ✓198 · ✕1 · ⚠1 · ▢0       │ │
│ │ 3 Time window            ✓       │ │ First anomaly: seq 1142 (TAMPERED)      │ │
│ │ 4 Load events/batches    ✓ 200/2 │ │ Evidence source: DB (+ spool: no)       │ │
│ │ 5 Event hashes           ✕ 1     │ │ [Open Forensic Integrity View →]        │ │
│ │ 6 Hash chain             ⚠ break │ └─────────────────────────────────────────┘ │
│ │ 7 Merkle roots/proofs    ✕ 1     │                                             │
│ │ 8 Chain anchors          ✕ 1     │ [Verify evidence ▶] ☐ include agent spool   │
│ │ 9 Linked batches         ✓       │                                             │
│ │ 10 Localise              seq 1142│                                             │
│ │ 11 Findings (1)  [+ Add]         │                                             │
│ │ 12 Conclude      [Conclude…]     │                                             │
│ │ 13 Export        (after conclude)│                                             │
│ └──────────────────────────────────┘                                             │
│ Findings: HIGH "Payload of seq 1142 altered in PostgreSQL" (refs: event 1142)   │
│ Custody trail: 6 actions · last anchored CUSTODY-LOG batch #4 ✓                 │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** carry out the 13-step investigation workflow ([07 §8](07-audit-forensics.md)).
- **Data:** `API-FOR-03`, `-05`, `-06`, `-07`, `-08`, `-09`; WS `investigations`.
- **Components:**
  - `InvestigationStepper`, which shows each step's live status from `run.progress`;
  - `RunSummaryCard`;
  - `FindingsList` and `FindingForm`, whose refs are picked from events and batches in the run;
  - `CustodyTrail`, which lists CUSTODY_ACTION events for this case;
  - `ReportsList`, which shows the version, both SHA-256 values and download links.
- **Rules:**
  - The scope is editable only in DRAFT.
  - "Verify evidence" is available in DRAFT or IN_PROGRESS.
  - "Conclude" needs at least one completed run and a summary.
  - "Export" is available in CONCLUDED or EXPORTED.
  - Everything is read-only after CONCLUDED except Export.
- **Chain offline:** "Verify evidence" is disabled ("anchors cannot be read"). An existing run's results remain viewable.

### SCR-14 Forensic Integrity View

```text
┌ FORENSIC INTEGRITY — run 3f2a… · LAB-PC-01 epoch 1 · block 1850 ───────────────┐
│ Batch #11  seq 1101–1200  ⚓ tx 0x9a… blk 1790   root on-chain 0x4c…  computed 0x4c…  ✓ VERIFIED │
│ Batch #12  seq 1201–1300  ⚓ tx 0xb1… blk 1822   root on-chain 0x7a…  computed 0x91…  ✕ TAMPERED │
│   link ✓ previousBatchRoot = #11 root                                          │
│ Sequence strip (1201 ─────────────────────────────────── 1300)                 │
│ ██████████████████████████████████████✕⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠⚠                  │
│   ✓ VERIFIED   ✕ TAMPERED   ⚠ CHAIN_INVALID   ▢ MISSING                        │
│ Table: seq │ time │ type │ status │ reason │ expected hash │ actual hash │ proof │
│ 1241 │10:44:02│FILE_MODIFIED│✕ TAMPERED│BLK-FORENSIC-002│0x3e…│0x0b…│[proof] │
│ 1242 │10:44:03│USER_LOGON   │⚠ CHAIN_INVALID│BLK-FORENSIC-003│…   │…    │       │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** show integrity per batch and per event, with sequence continuity (FR-100).
- **Data:** `API-FOR-06` (paged), `API-AUDIT-05` for proofs.
- **Components:**
  - `BatchIntegrityRow`, which compares the on-chain root and computed root, and the lastChainHash values, and shows a linkage chip;
  - `SequenceStrip`, a canvas strip with one cell per seq coloured by status (zoomable, and clicking a cell jumps to its table row);
  - `EventStatusTable`;
  - `ProofDialog`, which shows the Merkle path as a small tree with the leaf, siblings and root, and the result "verifies against on-chain root: ✓/✕".
- **Filters:** status, event type.
- **Empty:** "No anchored batches in this window." NOT_ANCHORED batches are listed with a note.
- **Chain offline:** a run in progress ends as UNAVAILABLE; historical runs display normally.

### SCR-15 Audit Event Timeline (Forensic Timeline)

```text
┌ AUDIT EVENTS  Device [LAB-PC-01 ▾] Epoch [1] From [10:00] To [10:15] Types [All]┐
│ 10:02 ─ USER_LOGON         alice (type 2)                           INFO   ⚓ #1 │
│   │                                                                            │
│ 10:05 ─ INSTALLER_DETECTED NovaEditor-1.0.0-setup.cmd               INFO   ⚓ #1 │
│   │                                                                            │
│ 10:06 ─ VERIFICATION_RESULT TRUSTED (block 12)                      INFO   ⚓ #1 │
│   │                                                                            │
│ 10:07 ─ INSTALL_EXECUTED   NovaEditor 1.0.0 exit 0                  INFO   ⚓ #1 │
│   │                                                                            │
│ 10:08 ─ SERVICE_INSTALLED  NovaEditorUpdater                        HIGH   ⧗ open│
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** follow an incident visually in time order.
- **Data:** `API-AUDIT-01`, `-02`.
- **Components:** a `VerticalTimeline` (custom) with a severity dot, a type icon, a payload summary and the batch anchor chip (⚓ #n anchored, ⧗ open or pending). Clicking an item expands it to show the full payload, the hashes and a "verify this event" action, which calls the Merkle proof and shows its result inline.
- **Filters:** device, epoch, time range, types (multi-select), severity. The URL keeps the filters so that views can be shared.
- **Empty:** "No events in range."
- **Chain offline:** anchor chips show their stored state with ⚠. "Verify this event" is disabled.

### SCR-16 Administration (Users)
- **Purpose:** user management (FR-172).
- **Data:** `API-USER-01`, `-02`, `-03`.
- **Layout:** a table of users (username, display name, role, publisher, active, last login) with Create and Edit modals. PUBLISHER requires a publisher selection. The user cannot disable themselves.
- **Chain offline:** not applicable.

### SCR-17 Verifications Log
- **Purpose:** every gatekeeper, API and re-evaluation verdict.
- **Data:** `API-VER-02`, `-03`, WS `verifications`.
- **Layout:** a table with time, device, file, software/version, verdict badge, `DimensionStrip` (compact), installer state and chain block. The detail drawer shows the full `checks[]` list step by step (the "why" view) and the user message.
- **Filters:** device, verdict, source, time.
- **Empty:** "No verifications yet."

### SCR-18 Block Explorer

```text
┌ EXPLORER  [block # / tx hash ______] [Go]                         ● chain 31337 ┐
│  #1844 ◀── #1843 ◀── #1842 ◀── #1841          (linked by parentHash)           │
│ ┌ BLOCK #1844 ────────────────────────────────────────────────────────────────┐ │
│ │ hash 0x73fa…  parent 0x98ae…  time 10:42:52  txs 1 (1 BlockOS)              │ │
│ │ tx 0xb1…  from LAB-PC-01 agent → AuditAnchor.anchorAuditBatch               │ │
│ │   batchId 0x2d… deviceId LAB-PC-01 root 0x7a… seq 1201–1300 prevRoot 0x4c…  │ │
│ │   event BatchAnchored ✓   status ✓ success   gas 91 234                     │ │
│ └──────────────────────────────────────────────────────────────────────────────┘ │
│ Recent BlockOS events: [PublisherRegistered] [ReleaseApproved] [KeyRevoked] …   │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Purpose:** make the blockchain visible. This is a BlockOS-oriented explorer, **not** an Etherscan clone.
- **Data:** `API-EXP-01` … `-04`.
- **Components:**
  - `BlockChainStrip`, which shows the latest 10 blocks as linked boxes with parentHash arrows;
  - `BlockDetail`;
  - `TxDetail`, with the decoded function, args, events, status and gas, and for reverts the decoded custom error with its BLK code;
  - `EventFeed`.
- **Labels:** known addresses are named: "relayer", "admin", "KEY-A (NovaSoft)", "LAB-PC-01 agent". Label data comes from the read models.
- **Search:** a block number or a tx hash.
- **Chain offline:** "Explorer unavailable — blockchain unreachable", plus the last cached `chain_events` list.

### SCR-19 Reports
- **Purpose:** the archive of exported evidence reports.
- **Data:** `API-RPT-01`, `-02`, `-03`.
- **Layout:** a table with case, version, generated by/at, HTML SHA-256, JSON SHA-256 and download buttons. A "Verify file" button lets the user pick a local file; its hash is computed in the browser with the WebCrypto SHA-256 API and compared with the stored hash, giving ✓ or ✕.
- **Empty:** "No reports exported yet."

## 6. Front-end structure (summary)

```text
dashboard/src/
  api/        schema.d.ts (generated), client.ts, hooks/*.ts (TanStack Query per API group), ws.ts
  domain/     badges.ts, format.ts, cti.ts (display only; value comes from API), permissions.ts
  components/ DimensionStrip, StatusBadge, HashText, ChainActionModal, ChainOfflineBanner, …
  screens/    SCR-01 … SCR-19 (one folder each)
  graph/      trust-graph layout (dagre), node renderers
  timeline/   ProvenanceTimeline, VerticalTimeline, SequenceStrip
```

`permissions.ts` mirrors [10 §3](10-security-rbac.md) for hiding UI elements only. **The backend remains the enforcement point.**
