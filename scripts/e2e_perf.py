"""e2e_perf (TEST-PERF-004, TEST-PERF-005): the device side of the dashboard performance measurements.

    python scripts/e2e_perf.py alert         enrol a fresh device, print READY; for every "GO" line on stdin ingest one
                                             UNVERIFIED_EXECUTION event (it raises ALR-11) and print the wall-clock
                                             time just before the upload (ms since the epoch)
    python scripts/e2e_perf.py seed-events N enrol a fresh device and ingest N chained FILE_CREATED events (API-INGEST-01)

Playwright (dashboard/e2e/perf.spec.ts) takes the other end of each measurement in the browser. Both clocks are the
same machine's wall clock. Each run uses its own device, so no other E2E test sees these rows.
"""

from __future__ import annotations

import json
import secrets
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from _demo_steps import API_ROOT, enrol_device  # noqa: E402
from eth_account import Account  # noqa: E402

from evaluation.load.ingest_replay import Replayer, stream  # noqa: E402


def _device(prefix: str) -> tuple[str, Replayer]:
    from blockos_agent.api import AgentApi

    device_id = f"{prefix}-{secrets.token_hex(3).upper()}"
    key = bytes(Account.create().key)
    rows, epoch = enrol_device(device_id, key)
    if any(r[1] != "PASS" for r in rows):
        raise SystemExit(f"e2e_perf: enrolment failed: {rows}")
    return device_id, Replayer(AgentApi(API_ROOT, device_id, key), device_id, epoch)


def alert() -> int:
    from blockos_core import canonical, hashchain
    from blockos_core.hashing import from_hex

    device_id, rep = _device("E2E-PERF-ALR")
    print(json.dumps({"ready": True, "deviceId": device_id}), flush=True)
    for line in sys.stdin:
        if line.strip() != "GO":
            break
        seq = rep.next_seq
        path = f"C:\\Users\\demo\\Downloads\\perf-{device_id}-{seq}.exe"
        env = hashchain.envelope(device_id=device_id, epoch=rep.epoch, seq=seq, event_type="UNVERIFIED_EXECUTION",
                                 occurred_at=canonical.now(), source="wmi_process", severity="HIGH",
                                 payload={"pid": 4000 + seq, "path": path, "commandLine": None,
                                          "sha256": "0x" + secrets.token_hex(32), "reason": "UNVERIFIED_INSTALLER",
                                          "matchedStagingId": None, "matchedState": None},
                                 prev_hash=rep.prev)  # fmt: skip
        chained = hashchain.chain(env)
        body = {"deviceId": device_id, "epoch": rep.epoch, "events": [{"seq": seq, "canonicalJson": chained.canonical_json,
                "eventHash": chained.event_hash, "chainHash": chained.chain_hash}]}  # fmt: skip
        sent_ms = time.time() * 1000
        rep.api.request("POST", "/ingest/events", body)
        rep.prev, rep.next_seq = from_hex(chained.chain_hash, 32), seq + 1
        print(json.dumps({"sentMs": sent_ms, "path": path}), flush=True)
    return 0


def seed_events(count: int) -> int:
    device_id, rep = _device("E2E-PERF-TL")
    rep.extend(stream(rep, count))
    result = rep.replay(600)
    if result.accepted != count or result.errors:
        raise SystemExit(f"e2e_perf: ingested {result.accepted}/{count} with {result.errors} errors")
    print(json.dumps({"deviceId": device_id, "events": count}), flush=True)
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["alert"]:
        sys.exit(alert())
    if sys.argv[1:2] == ["seed-events"]:
        sys.exit(seed_events(int(sys.argv[2])))
    raise SystemExit(__doc__)
