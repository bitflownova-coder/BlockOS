# ADR-001 — Forensic batch root: stored `event_hash` leaves vs leaves recomputed from the evidence bytes

- **Status:** ACCEPTED
- **Date:** 2026-09-25
- **Author:** Claude
- **Related tasks:** T-M5-09 (certify DEMO-7 Part A), T-M5-01 (`forensics.verify_window`), T-M5-06 (API-AUDIT-05)
- **Related documents:** 07 §3 and §6.2, 11 DEMO-7 steps 4–6, 08 API-AUDIT-05, 19 TEST-TAMPER-001, 12 E3

## Problem
The DEMO-7 Part A certification (`certify_demo --demos 7A`, 2026-09-25) runs the exact docs/11 step 4 command,
`demo_tamper --mode modify --match-path demo-042.txt --set-path demo-042-harmless.txt`. It rewrites the evidence
row (payload, `canonical_json`) and leaves `event_hash` as it was. Observed result (36 PASS, 2 FAIL):

| Check | Result |
|---|---|
| Forensic run overall TAMPERED, first anomaly = the seq of demo-042.txt (196), event TAMPERED (step 2c) | PASS |
| ALR-17 raised | PASS |
| Batch TAMPERED, on-chain root ≠ computed root | **FAIL**: both `0x69d1bb2d…` (batch VERIFIED) |
| API-AUDIT-05 proof does not verify against the on-chain root | **FAIL**: the proof over the stored leaf verifies |

## Current specification
- docs/07 §6.2 step 4: `computed_root = merkle_root([stored event_hash for seq in range])`; the batch is VERIFIED iff
  that equals the on-chain root. Step 2c separately flags `SHA-256(canonical_json) != event_hash` as TAMPERED.
- docs/11 DEMO-7 steps 5–6 (same `--mode modify` tamper): "the stepper shows step 5 ✕ …", "the batch: on-chain root
  `0x7a…` versus computed root `0x91…`, **TAMPERED**", and "the Proof dialog shows a sibling path that does **not**
  verify against the on-chain root".
- docs/07 §3 table: the Merkle layer "changes to any leaf (with an anchor)".

## Why implementation is blocked
The two documents cannot both hold for this tamper. Following docs/07 literally (as implemented and as TEST-TAMPER-001's
canonical-only variant asserts), a DBA who edits the content but not `event_hash` is caught at event level only; the
batch verifies and the proof of the (stale) stored leaf is valid. DEMO-7 as written would fail certification forever.
Changing either the algorithm or the demo expectation is a specification change that only the user may make.

## Options
1. **Recompute leaves from the evidence bytes in step 4 and in API-AUDIT-05** (`leaf = SHA-256(canonical_json)` of the
   stored row; the stored `event_hash` is only compared in step 2c).
   - Pros: the batch check trusts nothing stored in PostgreSQL, which matches the trust model (PostgreSQL is
     potentially compromised, docs/10); DEMO-7 then behaves exactly as narrated (batch TAMPERED, roots differ, proof
     fails); the Merkle layer detects "changes to any leaf" of the actual evidence.
   - Cons: edits docs/07 §6.2 step 4 and API-AUDIT-05's `leaf` definition; TEST-TAMPER-001's canonical-only variant
     changes from "batch VERIFIED" to "batch TAMPERED" (the event-level result is unchanged); E3 accuracy unaffected
     (detection was already at event level). Effort: small (one function, one endpoint, tests updated to the new spec).
2. **Keep docs/07; change DEMO-7's narrative and certification** to "event ✕ TAMPERED at the exact seq (content hash
   ≠ recorded hash); batch root matches (the recorded hashes were not altered); the event's current content hash is
   not the leaf the anchor committed to".
   - Pros: no algorithm change. Cons: a weaker story for the headline demo: the anchored root does not flag the
     batch for the most basic tamper, and the proof dialog verifies.
3. **Change the demo command to `--rehash`** (the DBA also recomputes `event_hash`).
   - Cons: the event then shows CHAIN_INVALID (⚠) instead of TAMPERED (✕) at the seq, so docs/11 step 6 still does
     not hold; the demo's "malicious DBA edits a row" premise gets less realistic.
4. **Keep the specification (do nothing):** DEMO-7 Part A stays FAIL at the M5 gate.

## Recommendation
Option 1. It removes the only place where the forensic batch check trusts a database-stored value, which is the
premise of RQ3, and it makes docs/11 DEMO-7 true as written without touching the demo data or command.

## Impact
- Security model: stronger (no stored hash is trusted at batch level). Data model, contracts, events, API shape: none.
- API: API-AUDIT-05 `leaf` semantics (value derived from content instead of the stored column); additive-only rule
  unaffected (same fields).
- Tests: TEST-TAMPER-001 canonical-only variant batch expectation; TEST-API-080 unchanged for clean data.
- Demo: DEMO-7A certifies as written. Evaluation: none (E3 counts event-level detection).
- Schedule: < 1 hour after acceptance.

## Files affected
docs/07 §6.2 step 4 and §6.5, docs/08 API-AUDIT-05, `packages/blockos_core/src/blockos_core/forensics.py`,
`services/backend/app/routes/audit.py` (proof), `services/backend/tests/test_tamper_m5.py`, core forensic tests.

## Decision (filled in by the user)
ACCEPTED — 2026-09-25 — Option 1 (recompute leaves from the evidence bytes in step 4 and API-AUDIT-05).
