# 21 — Report Plan and Viva Question Bank

The design documents are the **source material** for the report. Each report chapter lists the documents it draws on. The viva bank is **maintained throughout the project**: new questions and refined answers are added in each milestone's development report.

---

## 1. Report structure (15 chapters)

| # | Chapter | Content | Source documents | Draft by |
|---|---|---|---|---|
| 1 | Introduction | Context, thesis, objectives, RQs, contributions, report outline | 01 | M7 |
| 2 | Background | Hash functions, digital signatures (secp256k1, ECDSA), EIP-191, Merkle trees, blockchains and smart contracts, AccessControl, Windows event logging | 20, 03, 07 | M7 |
| 3 | Literature Review | L1–L13; comparison table; gap statement | 20 | M7 |
| 4 | Problem Definition | Trust problem, threat model summary, assumptions, scope and non-goals | 01, 10, 18 | M7 |
| 5 | Requirements | Modules, FR/NFR (with NFR TARGET labelling), roles, workflows | 15 | M7 |
| 6 | Proposed Architecture | Principles, Observed vs Blockchain Trust State, components, deployment, data placement | 02 | M7 |
| 7 | Blockchain Trust Model | Contracts, signing format, roles, state machines, verification order, revocation policy and alternative | 03, 05, 10 §5.1 | M7 |
| 8 | System Design | Agent, gatekeeper, audit engine, backend, API, indexer, dashboard, visualisations, CTI | 06, 07, 08, 09, 16, 04 | M7 |
| 9 | Implementation | Technology choices, notable implementation details, deviations (ADRs), code metrics | 14, ADRs, dev-log | M8 |
| 10 | Security and Threat Model | STRIDE summary, ATTACK-01…13, out-of-scope, failure behaviour | 10, 17, 18 | M7 |
| 11 | Experimental Methodology | E1–E6 design, environment, baselines, threats to validity | 12 | M7 |
| 12 | Results | Measured tables and charts; NFR targets met or not met (measured values only) | evaluation/results | M8 |
| 13 | Demonstration / Case Study | The DEMO-1…7 story with screenshots and on-chain evidence | 11 | M8 |
| 14 | Limitations and Future Work | Every limitation from 01 §9 / 10 §7 / 07 §7; Besu QBFT; HSM/TPM; kernel enforcement; TLS; time-based revocation | 01, 10, 07, 02 §8 | M8 |
| 15 | Conclusion | Answers to RQ1–RQ4, contributions revisited | all | M8 |

Appendices:
- A: contract interfaces (03);
- B: API catalogue (08);
- C: event catalogue (16);
- D: test catalogue summary and coverage (19);
- E: ADR log (26);
- F: user guide for the demo (11).

**Writing rules:**
- No claim from [01 §10](01-overview.md)'s "never say" list.
- Performance statements use measured values only.
- Every figure comes from a script in `evaluation/analysis/`.
- Only VERIFIED citations are used.

## 2. Viva question bank (initial: 30 questions)

| # | Question | Model answer (concise) | Evidence |
|---|---|---|---|
| V01 | **Why blockchain?** | The system needs a record of trust (identities, keys, releases, approvals, audit roots) that the operator of the main database cannot silently rewrite, and whose rules are *enforced*, not just stored. Contracts give append-only history, rule enforcement (`ecrecover`, role checks, status transitions, sequence and linkage rules) and independently verifiable anchors. | 01 §11, 03 |
| V02 | **Why not just PostgreSQL?** | If the same administrator controls both the data and its reference hash, they can change both consistently and verification passes (E3: the DB-only baseline misses the reference-rewrite attack). PostgreSQL is still used for everything operational, and no verdict relies on it. | 12 E1/E3, ATTACK-10 |
| V03 | **Why not Git or plain hash chaining?** | A hash chain or Git history held by the same party can be rewritten wholesale (recompute every hash, force-push). The value is an *external* anchor that party cannot rewrite, plus enforcement of who may add what. Git gives no role-based enforcement of signers and approvers. | 07 §1, E3 |
| V04 | **Why a single Hardhat node?** | To validate application-level semantics (enforced rules, append-only history, independent anchoring) within FYP scope. It does **not** give Byzantine fault tolerance, and we say so. A 3-validator Besu QBFT network is the documented extension; the contracts and clients would be unchanged. | 02 §8 |
| V05 | **What does consensus add?** | With several independent validators (Security, IT, Audit), no single operator can rewrite or censor history: tolerance of up to *f* faulty of 3*f*+1 validators under QBFT (to be verified in the review). Our prototype does not claim this property. | 20 L13 |
| V06 | **What if the blockchain itself is compromised?** | With one node, the node operator is trusted; that is out of scope and stated. In a multi-validator network, a compromise needs a quorum. Whatever happens, verdicts fail closed when the chain is unavailable, and our anchors make past evidence tampering detectable, not impossible. | 10 §5, 18 §3 |
| V07 | **Why secp256k1?** | It is the EVM's native signature curve, so the contract can verify publisher signatures with `ecrecover` on chain at low cost. That is what lets the chain enforce authenticity. Ed25519 or RSA would need expensive precompiles or off-chain trust. | 03 §5 |
| V08 | **Why SHA-256 for files and events?** | It is a standardised, widely supported hash (FIPS 180-4), matches common tooling (Windows `Get-FileHash`), and is collision resistant for our purposes. Keccak-256 is used where the EVM requires it (IDs, digests). | 07 §2, 20 |
| V09 | **Why EIP-191?** | It prefixes signed data so a release signature cannot be confused with a transaction or other message. Including chainId and the contract address gives domain separation (no cross-deployment replay). It is also supported natively by eth-account and OpenZeppelin. | 03 §5 |
| V10 | **Why Merkle trees?** | One 32-byte root commits to a whole batch. An individual event's membership can be proven with log₂(N) hashes. On-chain cost per batch is constant (E2). | 07 §4, E2 |
| V11 | **Why not put every event on chain?** | Cost and privacy: per-event anchoring multiplies transactions and gas by N (E2) and exposes event metadata. We anchor commitments and keep the data in PostgreSQL and the spool. | E2, E5 |
| V12 | **How is initial publisher trust established?** | Out of band: the publisher sends its public key and certificate fingerprint to the security administrator, who registers it (a SECURITY_ADMIN-only function). That bootstrap is a trust assumption; after it, everything is enforced and recorded. | WF-01, 10 §5 |
| V13 | **What if a publisher's key is stolen?** | Add a replacement key, revoke the stolen key with reason COMPROMISED. Every release it signed becomes KEY_REVOKED. Genuine releases are re-signed and re-approved; rogue ones are revoked. Installed copies raise alerts. | DEMO-6, FAIL-10, ATTACK-03 |
| V14 | **What if the agent is killed?** | Heartbeat WARNING/OFFLINE, an unclean-stop flag, and unmonitored intervals on the timeline. BlockOS proves that monitoring disappeared, but it cannot reconstruct what happened during the gap. | FAIL-04, ATTACK-09 |
| V15 | **Does BlockOS prevent all attacks?** | No. It prevents trusting fake, tampered, downgraded or revoked software **through the gatekeeper**, and it detects post-anchor evidence tampering. It does not prevent direct execution (it detects it), kernel attacks or malicious approved releases, and it is not antivirus. | 18 §3, 01 §9 |
| V16 | **Why is blockchain justified in this project specifically?** | Four jobs no single database administrator should control: publisher trust, release provenance and approval, key lifecycle and revocation, and forensic anchoring. Separation of signing authority (publisher, admin and device keys) is enforced by the contract. | 01 §11, 02 P4 |
| V17 | **What is the difference between cryptographic validity and current trust?** | Validity: the signature mathematically matches the key. Current trust: that key and its publisher are still authorised now. A stolen but still-valid key produces valid signatures; revocation withdraws trust without changing the math. | 05 §2, DEMO-6 |
| V18 | **Why reject a revoked-but-valid signature?** | Because after a compromise nobody can know which signatures the attacker made. The strict policy is the safe default. The alternative (trusting signatures before `revokedAt`) depends on knowing the compromise time; we document it as a trade-off. | 10 §5.1 |
| V19 | **What does single-node Hardhat prove, and what not?** | It proves the contract logic, enforcement, append-only history semantics, the anchoring protocol, verification correctness and costs. It does not prove resistance to a malicious operator, availability under node failure, or realistic network latency. | 02 §8, 12 §4 |
| V20 | **Why does the agent anchor with its own key instead of the backend?** | So that a compromised backend or database cannot fabricate or rewrite endpoint anchors. The contract binds each deviceId to its agent address. | 03 §7, 07 §9 |
| V21 | **What if PostgreSQL is fully compromised?** | Verdicts are unaffected (they read the chain). Evidence tampering is detected against the anchors: event level for partial edits, batch level for consistent rewrites, event level again if the spool copy is available. | ATTACK-10, E3 |
| V22 | **Why `releaseSequence` instead of comparing versions?** | Semantic-version strings are ambiguous (`1.10` vs `1.9`, pre-release tags) and expensive to parse in Solidity. A strictly increasing integer gives unambiguous ordering and downgrade detection; the version string is for display. | 03 §6.4 |
| V23 | **How do you prevent a fake release from being registered?** | `registerRelease` requires the sender to be an ACTIVE key of the software's publisher, and the signature to recover to an ACTIVE key of that publisher. ShadowWare's attempt reverts (DEMO-4). | ATTACK-12 |
| V24 | **Isn't the relayer a single point of trust?** | Yes, for security-admin actions in v1, and we say so. Accountability comes from on-chain records plus anchored custody records naming the user. Per-admin wallets or multi-sig are future work. It cannot forge publisher releases or endpoint anchors. | 10 §1 |
| V25 | **What happens when the chain is down?** | Fail closed: installers are held (PENDING_CHAIN), `blockos install` refuses, nothing is trusted from the cache, anchors queue, and alerts are raised. The trade-off is availability for integrity. | FAIL-03 |
| V26 | **How do you know the forensic tool itself is correct?** | Known-answer vectors cross-checked against an independent implementation, 100+ randomised tamper cases per attack type with controls (E3), and conformance tests between the on-chain and off-chain verdicts. | 19 §4, E3 |
| V27 | **Why Windows and these particular events?** | Windows is the target endpoint. 4624/4672/4719/7045, USB, process creation and installed software cover logon, privilege, audit-policy tampering, persistence (services), removable media and software change, which together support software-trust investigations. | 06 §4, 16 |
| V28 | **What is the CTI and why should we believe "92"?** | You shouldn't read it as "92 % secure". It is a documented operational indicator with explicit weights and worked examples. We show its limitation (one tampered batch barely moves it), which is why audit integrity has its own red tile. | 09 §4 |
| V29 | **How would this scale to many endpoints?** | Anchoring cost per device is one transaction per batch (≤ 100 events or 5 min), so it scales linearly with the number of devices. E6 measures ingest capacity. Production would need a multi-validator network and batching across devices (future work). | E2, E6 |
| V30 | **What would you do differently or next?** | Multi-validator Besu, hardware-backed keys (TPM/HSM), per-admin signing or multi-sig approvals, kernel-assisted enforcement (WDAC policy generation from the registry), TLS, and time-based revocation as an option. | ch. 14 |

**Maintenance.**
- After each milestone, add at least 2 questions that arose from implementation. Examples: difficulties, deviations recorded in ADRs, and surprising results.
- Update the answers to match the actual measured results.
