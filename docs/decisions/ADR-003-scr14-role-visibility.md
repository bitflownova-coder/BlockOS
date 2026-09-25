# ADR-003 — SCR-14 Forensic Integrity View: which roles may see it

- **Status:** ACCEPTED
- **Date:** 2026-09-26
- **Author:** Claude
- **Related tasks:** T-M6-09 (noted open), M7
- **Related documents:** 09 §3 (sitemap), 10 §3.1 and §3.2 (permission matrix), 08 API-FOR-06

## Problem
The specification contradicted itself about who may view the Forensic Integrity View (SCR-14):
- docs/09 §3 and docs/10 §3.2 list SCR-14 as **view** for SYSTEM_ADMINISTRATOR.
- The screen's only data source is API-FOR-06 `GET /forensic-runs/{runId}`, which docs/08 and docs/10 §3.1 allow for
  FORENSIC_INVESTIGATOR and SECURITY_ADMINISTRATOR only.

The implementation followed the API (the backend is the enforcement point), so a SYSTEM_ADMINISTRATOR who reached the
route saw a 403 error card, and the Security Center's "open →" link to the last run was shown to them regardless.

## Options
1. **Align the screens with the API:** SCR-14 is "—" for SYS in docs/09 §3 and docs/10 §3.2; the UI hides the link.
   Least privilege: system administrators run devices and users, not forensic evidence. No API change.
2. **Widen the API:** allow SYS on API-FOR-06. Changes the behaviour of an operation frozen at the M5 exit and grants
   forensic-evidence access to a role that has no other forensic permission (API-FOR-02/03, SCR-12/13 are "—").

## Decision (by the user)
ACCEPTED — 2026-09-26 — Option 1 ("fix it"; recorded by Claude on the user's instruction).

## Consequences
- docs/09 §3 and docs/10 §3.2: SCR-14 SYS column changed from "view" to "—".
- Dashboard: `can.viewForensicRuns` (FOR, SEC); the Security Center hides the last-run link for other roles.
- API and backend unchanged; TEST-API-130 already asserts 403 for SYS on API-FOR-06.
