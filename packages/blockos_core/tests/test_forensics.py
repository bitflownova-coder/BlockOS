"""TEST-CORE-040 (verify_window scenario table: VERIFIED, TAMPERED, CHAIN_INVALID, MISSING, NOT_ANCHORED,
linkage failure) and TEST-CORE-041 (consistent-rewrite rule BLK-FORENSIC-010, spool-copy localisation).
Scenarios follow docs/07 section 6.4."""

from __future__ import annotations

import json
from dataclasses import replace

from blockos_core import canonical, hashchain, ids
from blockos_core.forensics import Anchor, StoredEvent, verify_window
from blockos_core.hashing import from_hex, sha256_hex
from blockos_core.merkle import merkle_root

DEVICE, EPOCH, BATCH = "LAB-PC-01", 1, 5


def _chain(n: int, device: str = DEVICE, start: bytes | None = None, first_seq: int = 1,
           paths: dict[int, str] | None = None) -> list[StoredEvent]:  # fmt: skip
    prev = start or hashchain.genesis(device, EPOCH)
    out = []
    for seq in range(first_seq, first_seq + n):
        path = (paths or {}).get(seq, f"C:\\Watched\\demo-{seq:03d}.txt")
        env = hashchain.envelope(device_id=device, epoch=EPOCH, seq=seq, event_type="FILE_CREATED",
                                 occurred_at=f"2026-10-05T10:15:{seq % 60:02d}.000000Z", source="watchdog",
                                 severity="INFO", payload={"path": path, "isDirectory": False, "sizeBytes": seq,
                                                           "sha256": None}, prev_hash=prev)  # fmt: skip
        c = hashchain.chain(env)
        cols = {"event_type": env["eventType"], "occurred_at": env["occurredAt"], "source": env["source"],
                "severity": env["severity"], "payload": env["payload"], "prev_hash": env["prevHash"]}  # fmt: skip
        out.append(StoredEvent(seq, c.canonical_json, c.event_hash, c.chain_hash, cols))
        prev = from_hex(c.chain_hash, 32)
    return out


def _anchors(events: list[StoredEvent]) -> list[Anchor]:
    anchors, prev_root = [], ids.ZERO32
    for i in range(0, len(events), BATCH):
        chunk = events[i : i + BATCH]
        root = merkle_root([e.event_hash for e in chunk])
        anchors.append(Anchor(ids.batch_id(DEVICE, EPOCH, chunk[0].seq), chunk[0].seq, chunk[-1].seq, len(chunk), root,
                              chunk[-1].chain_hash, prev_root))  # fmt: skip
        prev_root = root
    return anchors


def _status(report: object) -> dict[int, str]:
    return {e.seq: e.status for e in report.events}  # type: ignore[attr-defined]


def _edit(e: StoredEvent, new_path: str, *, rehash: bool = False) -> StoredEvent:
    env = json.loads(e.canonical_json)
    env["payload"]["path"] = new_path
    canon = canonical.dumps(env).decode()
    cols = {**(e.columns or {}), "payload": env["payload"]}
    return replace(
        e,
        canonical_json=canon,
        columns=cols,
        event_hash=sha256_hex(canon.encode()) if rehash else e.event_hash,
    )


EVENTS = _chain(10)
ANCHORS = _anchors(EVENTS)


def test_core_040_clean_window_verifies() -> None:
    report = verify_window(DEVICE, EPOCH, EVENTS, ANCHORS)
    assert report.overall_status == "VERIFIED"
    assert set(_status(report).values()) == {"VERIFIED"} and len(report.events) == 10
    assert [b.status for b in report.batches] == ["VERIFIED", "VERIFIED"]
    assert all(b.linkage_ok for b in report.batches) and report.summary["firstAnomalySeq"] is None


def test_core_040_column_copy_and_content_edits_are_tampered() -> None:
    # payload column edited only (the canonical_json and hashes untouched) -> TAMPERED at that seq (2b)
    cols_only = [
        replace(e, columns={**(e.columns or {}), "payload": {"path": "x"}}) if e.seq == 3 else e
        for e in EVENTS
    ]
    r = verify_window(DEVICE, EPOCH, cols_only, ANCHORS)
    assert _status(r)[3] == "TAMPERED" and r.events[2].reason_code == "BLK-FORENSIC-002"
    assert all(s == "CHAIN_INVALID" for q, s in _status(r).items() if 3 < q <= 5)  # downstream in the batch
    assert all(s == "VERIFIED" for q, s in _status(r).items() if q > 5)  # next batch re-anchored
    assert r.overall_status == "TAMPERED"
    # canonical_json edited without recomputing its hash -> TAMPERED (2c)
    r = verify_window(DEVICE, EPOCH, [_edit(e, "harmless.txt") if e.seq == 7 else e for e in EVENTS], ANCHORS)
    assert _status(r)[7] == "TAMPERED" and r.overall_status == "TAMPERED"
    # ADR-001: step 4 recomputes the leaves from the evidence bytes, so the batch holding seq 7 (6-10) no longer
    # matches its anchor (the stale stored hash is not trusted); the earlier batch is untouched
    assert [b.status for b in r.batches] == ["VERIFIED", "TAMPERED"]
    assert (
        r.batches[1].computed_root != r.batches[1].onchain_root
        and r.batches[1].reason_code == "BLK-FORENSIC-001"
    )


def test_core_040_rehashed_event_breaks_the_chain_at_that_seq() -> None:
    # edited and event_hash recomputed, but not the chain: CHAIN_INVALID from the modified event; batch TAMPERED
    r = verify_window(DEVICE, EPOCH, [_edit(e, "harmless.txt", rehash=True) if e.seq == 4 else e for e in EVENTS],
                      ANCHORS)  # fmt: skip
    s = _status(r)
    assert [s[q] for q in range(1, 6)] == ["VERIFIED"] * 3 + ["CHAIN_INVALID"] * 2
    assert r.summary["firstAnomalySeq"] == 4 and r.batches[0].status == "TAMPERED"
    assert r.batches[0].reason_code == "BLK-FORENSIC-001"


def test_core_040_missing_insert_reorder() -> None:
    # delete seq 2 -> MISSING, later CHAIN_INVALID in the batch
    r = verify_window(DEVICE, EPOCH, [e for e in EVENTS if e.seq != 2], ANCHORS)
    assert [_status(r)[q] for q in range(1, 6)] == ["VERIFIED", "MISSING", "CHAIN_INVALID", "CHAIN_INVALID",
                                                    "CHAIN_INVALID"]  # fmt: skip
    assert r.events[1].reason_code == "BLK-FORENSIC-004" and r.batches[0].computed_root is None
    # insert a fake event at seq 3, renumbering the later rows
    fake = _chain(1, first_seq=3, start=from_hex(EVENTS[1].chain_hash, 32), paths={3: "C:\\fake.txt"})[0]
    shifted = [replace(e, seq=e.seq + 1) if e.seq >= 3 else e for e in EVENTS]
    r = verify_window(DEVICE, EPOCH, sorted([*shifted, fake], key=lambda e: e.seq)[:10], ANCHORS)
    assert _status(r)[3] == "VERIFIED"  # the forged event itself links, but ...
    assert [_status(r)[q] for q in (4, 5)] != ["VERIFIED", "VERIFIED"] and r.batches[0].status == "TAMPERED"
    # reorder seq 2 and 3 -> CHAIN_INVALID from the first swapped seq
    swapped = [replace(EVENTS[2], seq=2), replace(EVENTS[1], seq=3)]
    r = verify_window(DEVICE, EPOCH, [EVENTS[0], *swapped, *EVENTS[3:]], ANCHORS)
    assert _status(r)[2] != "VERIFIED" and r.summary["firstAnomalySeq"] == 2


def test_core_040_not_anchored_and_linkage_failure() -> None:
    r = verify_window(DEVICE, EPOCH, EVENTS[:5], ANCHORS[:1], unanchored=[("0x" + "ab" * 32, 6, 10)])
    assert r.overall_status == "INCOMPLETE"
    assert [b.status for b in r.batches] == ["VERIFIED", "NOT_ANCHORED"]
    assert r.batches[1].reason_code == "BLK-FORENSIC-006"
    # second batch claims a different predecessor root -> batch TAMPERED (BLK-FORENSIC-005)
    bad = [ANCHORS[0], replace(ANCHORS[1], previous_batch_root="0x" + "11" * 32)]
    r = verify_window(DEVICE, EPOCH, EVENTS, bad)
    assert r.batches[1].status == "TAMPERED" and not r.batches[1].linkage_ok
    assert r.batches[1].reason_code == "BLK-FORENSIC-005" and r.overall_status == "TAMPERED"
    # a window that starts at the second batch uses the preceding anchor as its checkpoint
    r = verify_window(DEVICE, EPOCH, EVENTS[5:], ANCHORS[1:], preceding=ANCHORS[0])
    assert r.overall_status == "VERIFIED"
    # another device's events never verify under this device's genesis
    r = verify_window(DEVICE, EPOCH, _chain(5, device="LAB-PC-02"), ANCHORS[:1])
    assert r.overall_status == "TAMPERED"


def test_core_041_consistent_rewrite_and_spool_localisation() -> None:
    # the attacker edits seq 3 and recomputes every hash and the whole chain (a full consistent rewrite)
    rewritten = _chain(10, paths={3: "C:\\Watched\\demo-003-harmless.txt"})
    r = verify_window(DEVICE, EPOCH, rewritten, ANCHORS)
    assert [b.status for b in r.batches] == ["TAMPERED", "TAMPERED"] and r.overall_status == "TAMPERED"
    first = [e for e in r.events if e.seq <= 5]
    assert {e.status for e in first} == {"CHAIN_INVALID"} and {e.reason_code for e in first} == {
        "BLK-FORENSIC-010"
    }
    # the database's own view (hashes and chain recomputed) would verify: only the anchor catches it
    assert all(sha256_hex(e.canonical_json.encode()) == e.event_hash for e in rewritten)
    # with the agent's spool copy, step 2d pinpoints the first tampered event
    spool = {e.seq: e.event_hash for e in EVENTS}
    r = verify_window(DEVICE, EPOCH, rewritten, ANCHORS, spool_copy=spool)
    s = _status(r)
    assert s[1] == s[2] == "VERIFIED" and s[3] == "TAMPERED" and r.summary["firstAnomalySeq"] == 3
    assert r.events[2].expected_hash == EVENTS[2].event_hash
