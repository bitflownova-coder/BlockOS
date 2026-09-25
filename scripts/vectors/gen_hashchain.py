"""Hash-chain known-answer vectors (TEST-CORE-006, docs/07 section 3): 5 events, 2 devices, 2 epochs.

This is an INDEPENDENT reference: it uses only the standard library (json + hashlib), never blockos_core, so
the committed vectors check blockos_core.hashchain instead of merely recording its output.
Run with --check to compare against packages/blockos_core/tests/vectors/hashchain.v1.json.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

OUT = (
    Path(__file__).resolve().parents[2]
    / "packages"
    / "blockos_core"
    / "tests"
    / "vectors"
    / "hashchain.v1.json"
)


def canon(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def genesis(device_id: str, epoch: int) -> bytes:
    return hashlib.sha256(f"BlockOS/chain/v1/{device_id}/{epoch}".encode()).digest()


def build() -> dict[str, object]:
    chains = []
    for device_id, epoch, count in (("LAB-PC-01", 1, 5), ("LAB-PC-02", 1, 5), ("LAB-PC-01", 2, 5)):
        h = genesis(device_id, epoch)
        events = []
        for seq in range(1, count + 1):
            env = {
                "schemaVersion": 1,
                "deviceId": device_id,
                "epoch": epoch,
                "seq": seq,
                "eventType": "FILE_CREATED",
                "occurredAt": f"2026-10-05T10:15:0{seq}.123456Z",
                "source": "watchdog",
                "severity": "INFO",
                "payload": {
                    "path": f"C:\\Users\\demo\\Downloads\\f{seq}-é.txt",
                    "isDirectory": False,
                    "sizeBytes": seq * 10,
                    "sha256": None,
                },
                "prevHash": "0x" + h.hex(),
            }
            text = canon(env)
            h = hashlib.sha256(h + text).digest()
            events.append({"envelope": env, "canonicalJson": text.decode("utf-8"),
                           "eventHash": "0x" + hashlib.sha256(text).hexdigest(), "chainHash": "0x" + h.hex()})  # fmt: skip
        chains.append({"deviceId": device_id, "epoch": epoch, "genesis": "0x" + genesis(device_id, epoch).hex(),
                       "events": events})  # fmt: skip
    return {"version": 1, "chains": chains}


def main() -> int:
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") != text:
            print("hashchain vectors differ from the reference generator")
            return 1
        print("hashchain vectors match")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
