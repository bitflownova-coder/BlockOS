# ADR-002 — Trust Graph "Export PNG" needs a library that is not on the approved list

- **Status:** ACCEPTED
- **Date:** 2026-09-25
- **Author:** Claude
- **Related tasks:** T-M6-10 (SCR-06 complete), F-M6-05
- **Related documents:** 09 SCR-06, 14 §3 (approved libraries)

## Problem
docs/09 SCR-06 lists the buttons "Fit" and "Export PNG (React Flow `toPng` utility)". React Flow has no built-in
`toPng`; its documented PNG export uses the third-party package `html-to-image`. docs/14 §3 approves, for the
dashboard: react 18, react-dom, react-router, @tanstack/react-query, @xyflow/react, dagre, recharts, tailwindcss and
openapi-typescript. `html-to-image` is not among them, and docs/24 forbids adding a library without an ADR.

## Current specification
- docs/09 SCR-06: "Buttons: 'Fit' and 'Export PNG' (React Flow `toPng` utility)."
- docs/14 §3: the approved dashboard libraries (above).

## Why implementation is blocked
Implementing Export PNG as specified requires adding `html-to-image` (or an equivalent), which only the user may approve.

## Options
1. **Approve `html-to-image`** (MIT, no dependencies) and add it to docs/14 §3. — Pros: exactly the documented
   React Flow approach; ~20 lines. Cons: one more dependency.
2. **Export SVG instead of PNG** with no new library: serialise React Flow's rendered SVG edges plus node boxes. —
   Pros: no dependency. Cons: deviates from "PNG"; node HTML content is not part of the SVG, so the export is
   incomplete without re-drawing nodes.
3. **Drop Export PNG** from SCR-06 (the report and viva use screenshots). — Pros: nothing to add. Cons: one listed
   button missing.

## Recommendation
Option 1: it is the documented React Flow path, small, and the export is useful for the report figures.

## Impact
Dashboard only (one button, one dependency). No API, contract, data or security impact.

## Files affected
`dashboard/package.json`, `dashboard/src/screens/TrustGraph.tsx`, docs/14 §3.

## Decision (filled in by the user)
ACCEPTED — 2026-09-25 — Option 1: `html-to-image` is approved (docs/14 §3) for the SCR-06 Export PNG button.
