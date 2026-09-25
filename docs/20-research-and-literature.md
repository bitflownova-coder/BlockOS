# 20 — Research and Literature Plan

**Citation rule.** No citation is invented. Every entry below is marked **TO VERIFY** until its bibliographic details have been checked against the primary source (publisher page, RFC, standard, or official project documentation). Only then is it marked **VERIFIED**, with the date checked. The report may cite only VERIFIED sources.

**Novelty rule.** BlockOS claims novelty only where the completed review supports it. Where related systems already do something, BlockOS is presented as an **integration, design and evaluation** contribution, not as an invention.

Related: [01 §3, §8](01-overview.md) · [21](21-report-and-viva.md)

---

## 1. Review areas and guiding questions

| # | Area | Guiding questions for BlockOS |
|---|---|---|
| L1 | Secure software update frameworks | How do update systems protect metadata, handle key compromise and prevent rollback or freeze attacks? What does BlockOS's release registry add or omit? |
| L2 | Automotive / embedded update security | How are compromise-resilient update designs adapted to fleets of devices? |
| L3 | Software supply-chain integrity | How are build and release steps attested? Where does BlockOS's release provenance sit in that chain? |
| L4 | Transparency logs for signing | How do public append-only logs record signing events? How do log operators and monitors provide accountability? |
| L5 | Certificate Transparency | Merkle-tree logs, signed tree heads, consistency and inclusion proofs; comparison with BlockOS batch anchoring |
| L6 | Code signing and PKI | Authenticode, certificate chains, timestamping; the revocation mechanisms (CRL, OCSP) and their known soft-fail behaviour |
| L7 | Blockchain-based software update / decision systems | Prior work using blockchains or collective authorities for software updates |
| L8 | Secure audit logging | Forward-secure and tamper-evident logging; hash chains; authenticated data structures |
| L9 | Merkle trees and authenticated data structures | Construction, proofs, known pitfalls (for example duplicate-leaf ambiguity) |
| L10 | Blockchain audit logging and forensic chain of custody | Anchoring logs on blockchains; evidence integrity for investigations |
| L11 | Windows event logging and security monitoring | Which Windows events matter; how attackers clear or evade logs |
| L12 | Log management and forensic process standards | NIST guidance on log management and on integrating forensics into incident response |
| L13 | Permissioned blockchains and consensus | What single-node vs multi-validator (e.g. QBFT) deployments do and do not guarantee |

## 2. Source list (all TO VERIFY)

| Key | Source (as currently known — verify every field) | Area | Status |
|---|---|---|---|
| TUF | The Update Framework (TUF): specification and the original paper on surviving key compromise in software update systems (Samuel, Mathewson, Cappos, Dingledine; ACM CCS 2010) | L1 | TO VERIFY |
| UPTANE | Uptane: secure software update framework for automotive systems (Kuppusamy et al.; escar USA 2016) and the Uptane standard | L2 | TO VERIFY |
| INTOTO | in-toto: providing farm-to-table guarantees for bits and bytes (Torres-Arias, Afzali, Kuppusamy, Curtmola, Cappos; USENIX Security 2019) | L3 | TO VERIFY |
| SIGSTORE | Sigstore: software signing for everybody (Newman, Meyers, Torres-Arias; ACM CCS 2022) and the Rekor transparency log documentation | L4 | TO VERIFY |
| CT6962 | RFC 6962 — Certificate Transparency (Laurie, Langley, Kasper; IETF, 2013) | L5 | TO VERIFY |
| CT9162 | RFC 9162 — Certificate Transparency Version 2.0 (IETF, 2021) | L5 | TO VERIFY |
| AUTHENTICODE | Microsoft documentation on Authenticode signing and the Windows authenticode PE signature format | L6 | TO VERIFY |
| X509 | RFC 5280 — Internet X.509 PKI Certificate and CRL Profile | L6 | TO VERIFY |
| OCSP | RFC 6960 — X.509 Internet PKI Online Certificate Status Protocol (OCSP) | L6 | TO VERIFY |
| CHAINIAC | CHAINIAC: proactive software-update transparency via collectively signed skipchains and verified builds (Nikitin et al.; USENIX Security 2017) | L7 | TO VERIFY |
| SK99 | Secure audit logs to support computer forensics (Schneier, Kelsey; ACM TISSEC 1999; earlier USENIX Security 1998 version) | L8 | TO VERIFY |
| CW09 | Efficient data structures for tamper-evident logging (Crosby, Wallach; USENIX Security 2009) | L8, L9 | TO VERIFY |
| MERKLE | Merkle, R. C. — "A digital signature based on a conventional encryption function" (CRYPTO '87) / Merkle-tree origin | L9 | TO VERIFY |
| CVE2012 | CVE-2012-2459 (Bitcoin Merkle-tree duplicate-transaction ambiguity), as a known pitfall | L9 | TO VERIFY |
| BCLOG | Peer-reviewed papers on blockchain-anchored logging / audit trails (to be found: search terms "blockchain audit log integrity", "log anchoring blockchain", "tamper-proof logging blockchain") | L10 | TO FIND + VERIFY |
| BCCOC | Peer-reviewed papers on blockchain for digital-forensic chain of custody (search terms: "blockchain chain of custody digital forensics") | L10 | TO FIND + VERIFY |
| WINLOG | Microsoft documentation for Security auditing events 4624, 4672, 4719 and System event 7045; audit-policy configuration | L11 | TO VERIFY |
| NIST80092 | NIST SP 800-92, Guide to Computer Security Log Management (2006) | L12 | TO VERIFY |
| NIST80086 | NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response (2006) | L12 | TO VERIFY |
| EIP191 | Ethereum Improvement Proposal 191 — Signed Data Standard | background | TO VERIFY |
| EIP55 | EIP-55 — Mixed-case checksum address encoding | background | TO VERIFY |
| SEC2 | SEC 2: Recommended Elliptic Curve Domain Parameters (secp256k1) | background | TO VERIFY |
| FIPS180 | FIPS 180-4 Secure Hash Standard (SHA-256) | background | TO VERIFY |
| QBFT | Hyperledger Besu documentation on QBFT consensus; literature on BFT consensus limits | L13 | TO VERIFY |
| OZ | OpenZeppelin Contracts 5.x documentation (AccessControl, ECDSA, MessageHashUtils) | background | TO VERIFY |

**Process.**
1. For each source, obtain the primary document and record the full reference (authors, title, venue, year, DOI or URL) in `docs/research/bibliography.bib`.
2. Write a 150–300 word summary in `docs/research/notes/<key>.md` covering: problem, approach, guarantees, assumptions, limitations, and relevance to BlockOS.
3. Mark the source VERIFIED with the date.

## 3. Positioning: comparison table (draft — to be completed after the review)

The cells below are *hypotheses to confirm or correct* during the review. They are **not** final claims.

| Dimension | TUF | Sigstore / Rekor | Certificate Transparency | CHAINIAC | Classic secure logging (SK99, CW09) | **BlockOS** |
|---|---|---|---|---|---|---|
| Primary object | Update metadata and targets | Signing events and artefacts | TLS certificates | Software releases and build attestations | Log entries | Publishers, keys, releases, installs and endpoint audit batches |
| Trust root | Root metadata / role keys | CA (Fulcio) + transparency log | CAs + logs + monitors | Collective authority (cothority) | Initial secret / trusted verifier | Contracts on an (in v1 single-node) EVM ledger, plus a bootstrap admin |
| Key compromise handling | Role separation, thresholds, key rotation | Short-lived certificates + log | Revocation outside CT | Collective signing, key evolution | Forward-secure keys (SK99) | On-chain key revocation with reason and replacement; strict invalidation; re-sign + re-approve |
| Release approval step | Delegation of targets roles | Not inherent | n/a | Collective approval | n/a | Explicit security-admin approval on chain |
| Rollback / downgrade protection | Yes (versioned metadata) | Not primary | n/a | Yes (skipchain ordering) | n/a | `releaseSequence` check at endpoint |
| Endpoint installation record | No | No | No | No | n/a | Yes (`recordInstallation`) |
| Post-install forensic audit | No | No | No | No | Yes (log integrity) | Yes (hash chain + Merkle + on-chain anchor + investigation workflow) |
| Where enforcement runs | Client updater | Verifier client | Browser / monitors | Client + cothority | Verifier | Smart contract (registration rules) + endpoint gatekeeper |
| Public vs permissioned | Repository-operated | Public-good service | Public logs | Decentralised cothority | Local | Permissioned (future multi-validator) |

**Gap statement (draft, to be confirmed or reworded after the review):**
> Existing systems secure *parts* of the software lifecycle (update metadata, signing transparency, certificate issuance, log integrity) under different trust roots. BlockOS investigates combining publisher and key lifecycle, release provenance and approval, endpoint installation verification, and post-installation forensic evidence under **one independently verifiable, contract-enforced ledger**, and measures the integrity/overhead trade-off of that integration on a Windows endpoint.

If the review finds prior work doing this combined integration, the contribution is reframed as a replication or adaptation plus evaluation. The report must cite that work.

## 4. Research deliverables

| Deliverable | When | Where |
|---|---|---|
| Bibliography with every core source VERIFIED | end of M3 | `docs/research/bibliography.bib` |
| Per-source notes | continuous, M1–M6 | `docs/research/notes/` |
| Completed comparison table + gap statement | M6 | this file §3 (updated) → report ch. 3 |
| Literature review chapter draft | M7 | report |
