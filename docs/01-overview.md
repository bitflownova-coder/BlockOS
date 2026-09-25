# 01 — Project Overview

**Title:** BlockOS: A Blockchain-Backed Software Trust, Update Verification, System Audit and Digital Forensics Framework

**Thesis:** BlockOS establishes a blockchain-backed chain of trust from publisher → signing key → software → release → update → endpoint installation → subsequent forensic audit evidence.

Related documents: [02 Architecture](02-architecture.md) · [15 Requirements](15-product-requirements.md) · [20 Literature](20-research-and-literature.md) · [12 Evaluation](12-evaluation.md)

---

## 1. Problem statement

A modern Windows endpoint trusts a great many parties: software publishers, update channels, code-signing certificates, administrators and its own event logs. That trust is normally held in **centralised systems that can be modified by whoever controls them**:

| Trust question | Where it usually lives | Weakness when that party is compromised |
|---|---|---|
| Who produced this installer? | Code-signing certificate, vendor website | Stolen keys sign malware, and revocation status may not be checked or kept |
| Is this version legitimate? | Vendor update server | A fake "critical update" can be served, and version history can be rewritten |
| Was this update approved for our machines? | Internal IT ticketing / database | The approval record can be edited after the fact |
| What happened after installation? | Windows Event Log, SIEM database | A privileged attacker can delete, alter or re-order records |
| Was the evidence modified? | Same database that stores the evidence | If the same administrator controls both the data and its reference hash, nothing can be proven |

The underlying problem:

> **When the record of trust and the record of evidence are both held by the same mutable, centrally administered store, a single compromise can falsify both the software and the proof that it was genuine.**

## 2. Motivation

- **Supply-chain and update attacks** show that signed, "official-looking" software is not automatically trustworthy. Trust depends on a key's *current* status and on the approval of a *specific* release.
- **Forensic investigators** need to show that audit records were not altered between collection and analysis (chain of custody).
- **Blockchain gives an append-only, independently verifiable log, and its smart contracts can enforce rules.** It is well suited to holding *small trust facts* (identities, hashes, statuses, Merkle roots). It is poorly suited to bulk data.

## 3. Limitations of existing approaches (to be substantiated in [20](20-research-and-literature.md))

| Approach | Strength | Limitation this project investigates |
|---|---|---|
| Authenticode / PKI code signing | Proves who signed a file | Says nothing about whether *this release* was approved. Revocation checking is often soft-fail. Signing history is not locally verifiable |
| Vendor update frameworks (e.g. TUF-style metadata) | Strong update-metadata security | Trust roots and metadata are operated by the repository owner. There is no endpoint forensic audit |
| Transparency logs (e.g. Certificate Transparency, Sigstore/Rekor) | Public append-only logs | They are run by third-party log operators, focus on issuance and signing events, and do not cover the endpoint lifecycle |
| SIEM / database audit logs | Search and scale | The administrator who controls the database can rewrite both records and reference hashes |
| Hash-chained secure logs (Schneier–Kelsey style) | Tamper evidence | Without an external anchor, a full rewrite by the log holder can go undetected |

*All literature claims are marked **TO VERIFY** in [20](20-research-and-literature.md) until checked against primary sources.*

## 4. Proposed solution

BlockOS adds an **independent blockchain trust layer** next to the operating system. It has three contracts:

1. **PublisherRegistry**: publisher identities, signing keys and their lifecycle (ACTIVE / SUSPENDED / REVOKED; key revocation with reason and replacement).
2. **SoftwareRegistry**: software products and their releases. Each release is identified by `releaseKey`, ordered by `releaseSequence`, linked by `previousReleaseKey`, and approved or revoked by a security administrator. **The contract checks the publisher's secp256k1 signature on chain with `ecrecover` at registration.** The blockchain *enforces* authenticity rather than just storing a result.
3. **AuditAnchor**: device enrolment, Merkle-root anchoring of endpoint audit batches (linked by `previousBatchRoot` and sequence continuity), and installation outcomes.

Around these contracts:
- A **Windows endpoint agent** collects security-relevant events, hash-chains them, batches them into Merkle trees and **anchors each batch with its own device key**. It also runs a **gatekeeper** that verifies downloaded installers against chain state before `blockos install` will launch them.
- A **FastAPI backend with PostgreSQL** provides operational storage, search, alerts, investigations and reports. **PostgreSQL is never the authority for a trust verdict.**
- A **React dashboard** makes trust visible: the Software Trust Graph, Release Provenance Timeline, Forensic Integrity View, Device Health, and a BlockOS-oriented Block Explorer.
- A **publisher CLI** lets publishers sign and submit releases with **their own keys**. Submissions do not go through the backend.

The design principle, used throughout:

> **Database for operational efficiency. Blockchain for trust.**

## 5. Objectives

| ID | Objective | Measured by |
|---|---|---|
| OBJ-1 | Build an on-chain publisher and release registry that enforces signature authenticity | Contract tests; Demos 1–2 |
| OBJ-2 | Verify installers and updates against blockchain trust state across the three trust dimensions | Demos 2–6; E1 |
| OBJ-3 | Support key revocation, release revocation, publisher suspension and re-signing with a strict v1 policy | Demo 6; ATTACK-03/04 tests |
| OBJ-4 | Capture Windows security-relevant events into a per-device hash chain with Merkle-batched blockchain anchoring | Demo 7; E2, E3 |
| OBJ-5 | Provide forensic verification that finds where tampering happened, down to event level where the evidence permits | Demo 7; E3 |
| OBJ-6 | Make trust and evidence visible through dedicated visualisations | Dashboard screens SCR-01…SCR-19 |
| OBJ-7 | Quantify the integrity guarantees gained and the performance overhead introduced | E1–E6 |

## 6. Research questions

| ID | Research question | Experiments / evidence |
|---|---|---|
| **RQ1** | Can a blockchain registry that enforces publisher signatures provide verifiable software and update provenance without storing software binaries on chain? | Demos 1, 2, 5; provenance reconstruction test (TEST-E2E-004); E1 correctness columns |
| **RQ2** | Can blockchain-backed publisher, key and release registries detect tampered, unregistered, downgraded and revoked-trust software and updates at the endpoint before installation? | Demos 3–6; ATTACK-01/02/03/04/12/13 tests; E1 verdict-accuracy matrix |
| **RQ3** | Can per-device hash chaining with Merkle-batched blockchain anchoring detect, and where possible localise, after-the-fact modification, deletion, insertion and reordering of endpoint audit records, including when the operational database is fully compromised? | Demo 7; E3 (including the DB-only reference-rewrite baseline) |
| **RQ4** | What integrity guarantees and performance overhead result from introducing blockchain-backed verification and anchoring compared with a database-only design? | E1, E2, E4, E5, E6 |

RQ4 is **not** framed as "is blockchain faster than PostgreSQL?" A database-only design is expected to be faster. The research outcome is the **overhead paid for independently anchored evidence**.

## 7. Scope

### In scope (v1)
- Simulated publishers (NovaSoft Demo Ltd, ShadowWare as an attacker), simulated software (NovaEditor) and deterministic demo artefacts.
- A single local Hardhat EVM node (chain ID 31337), Solidity 0.8.x, OpenZeppelin `AccessControl`.
- A Windows 10/11 endpoint agent in Python: Watchdog, pywin32 event logs, WMI, registry polling.
- Gatekeeper model: watch → stage → verify → hold / quarantine / allow `blockos install`.
- PostgreSQL operational store, FastAPI backend, React dashboard.
- Forensic investigation workflow with exportable evidence reports.
- Evaluation experiments E1–E6.

### Non-goals (v1)

| Non-goal | Reason |
|---|---|
| Building an operating system | BlockOS is a framework running *on* Windows |
| Antivirus, malware scanning, malware prediction, AI/ML | Unrelated to the trust-chain thesis |
| Kernel drivers, minifilters, AppLocker, WDAC, Defender integration | Kernel-level prevention is out of scope; the gatekeeper is user-mode |
| A production multi-validator blockchain | The single Hardhat node demonstrates application semantics. A 3-validator Besu QBFT network (Security / IT / Audit validators) is a **documented future extension only** |
| Real third-party publishers (Microsoft, Adobe, …) | A controlled environment is needed for a reproducible evaluation |
| HSM / TPM / enterprise key-vault custody | Future work; v1 uses encrypted development keystores |
| Preventing phishing in general | BlockOS only helps identify untrusted software and updates |

## 8. Expected contribution

1. A **single, coherent chain of trust** covering the whole software lifecycle on the endpoint: publisher identity, key lifecycle, release provenance, approval, installation verification and forensic evidence. All of it is anchored in one independently verifiable ledger.
2. **Contract-enforced publisher authenticity**: `registerRelease` rejects anything that is not signed by an ACTIVE key of an ACTIVE publisher.
3. An **explainable verdict model** that separates cryptographic authenticity, current trust and release approval, and demonstrates the difference between a *valid signature* and a *trusted signer*.
4. A **device-signed audit anchoring design** (hash chain + Merkle + linked on-chain batches) in which a compromised backend or database cannot forge anchors.
5. **Visualisations** that make blockchain trust state tangible for administrators and investigators.
6. **Measured trade-offs** (E1–E6) between integrity guarantees and overhead.

Novelty claims are limited to what the literature review in [20](20-research-and-literature.md) supports. Where related systems exist, BlockOS is presented as an *integration and evaluation* contribution.

## 9. Limitations (stated up front)

1. **Not kernel enforcement.** A user who runs an installer directly, bypassing `blockos install`, is not stopped. BlockOS *detects* this afterwards (PROCESS_STARTED, registry polling, UNVERIFIED_EXECUTION) and raises an alert.
2. **It cannot reconstruct events that were never captured.** If the agent is killed, BlockOS detects that the agent disappeared (heartbeat, sequence gaps, batch continuity) but cannot know what happened while it was down.
3. **A single Hardhat node is not Byzantine fault tolerant.** It proves application-level semantics (enforced rules, append-only history, independent anchoring) but provides no consensus-level guarantee against a malicious node operator.
4. **A release that is malicious but correctly approved is trusted.** That is a governance and supply-chain insider problem. BlockOS makes it *attributable* (who signed, who approved, when) but cannot prevent it.
5. **Key custody is development-grade** (encrypted JSON keystores). HSM/TPM custody is future work.
6. **Forensic localisation granularity depends on the attack.** A partial edit is localised to the event. A fully consistent rewrite of the database copy is detected at batch level (anchored Merkle root and chain-hash mismatch). Event-level localisation then needs a second evidence copy, the agent spool ([07 §7](07-audit-forensics.md)).
7. **Bootstrap trust.** The deployer and the security administrator are trusted. A compromised bootstrap administrator is out of scope.
8. **Windows event sources need administrator privileges** (Security log, `Win32_ProcessStartTrace`). If the agent runs without them, those collectors are disabled and reported, never silently faked.

## 10. Claims BlockOS never makes

| Never say | Say instead |
|---|---|
| "Blockchain prevents phishing." | "BlockOS helps identify fraudulent or untrusted software and updates by validating publisher identity, release provenance and software integrity against blockchain trust state." |
| "Blockchain cannot be hacked." | "The ledger provides an append-only, independently verifiable record, so historical manipulation can be detected." |
| "We built an operating system." | "We built an operating-system security and trust framework that runs on Windows." |
| "BlockOS blocks all malicious installs." | "BlockOS gatekeeps installs made through `blockos install` and detects installs that bypass it." |
| "Our Hardhat network is Byzantine fault tolerant." | "The prototype uses a single-node EVM network to validate application-level blockchain functionality; BFT is future work." |
| "The trust score shows the machine is 93% secure." | "The Composite Trust Indicator is a project-defined operational indicator." |
| "The system meets NFR-00x." (before measurement) | "The NFR target is X; measured result is Y (E-n)." |

## 11. Why blockchain rather than only a database?

A database is better at search, speed, queries and volume. BlockOS uses PostgreSQL for all of those things.

The argument for blockchain is **independence of the reference record**:

```text
Database only:
  installer hash in DB = AAA
  attacker replaces installer (hash BBB) AND updates DB row to BBB
  → verification compares BBB with BBB → "valid"            ✗ undetected

With BlockOS:
  PostgreSQL copy = BBB (rewritten)
  Blockchain release record = AAA (append-only, contract-controlled)
  → verification reads the chain directly → BBB ≠ AAA → HASH_MISMATCH   ✓ detected
```

Further reasons:
- **Enforcement, not just storage.** The contract refuses releases whose signature does not recover to an ACTIVE key of an ACTIVE publisher. It refuses audit anchors that break sequence continuity or batch linkage, and anchors not sent by the device's own key.
- **Separation of duties.** Publishers submit with their own keys, security administrators approve, and agents anchor with device keys. No single database administrator holds all of those capabilities.
- **Verifiable history.** Key revocations, approvals and re-signs can never be silently rewritten.
- **Future multi-party operation.** With a multi-validator network (Security, IT and Audit nodes), no single party could rewrite the shared history. v1 demonstrates the application semantics that such a network would secure.
