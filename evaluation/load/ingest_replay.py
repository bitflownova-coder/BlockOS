"""E6 replayer (docs/12 E6): pre-generated, correctly chained event streams, sent device-signed to
POST /api/v1/ingest/events in chunks of 200. Events are chained with blockos_core.hashchain exactly as the agent's
AuditWriter chains them; the requests are signed with blockos_core.agent_auth through the agent's own client.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from blockos_core import canonical, hashchain
from blockos_core.hashing import from_hex

CHUNK = 200


@dataclass
class ReplayResult:
    device_id: str
    accepted: int = 0
    errors: int = 0
    wall_s: float = 0.0
    ran_dry: bool = False
    latencies_ns: list[int] = field(default_factory=list)


class Replayer:
    def __init__(self, api: Any, device_id: str, epoch: int) -> None:
        self.api = api
        self.device_id = device_id
        self.epoch = epoch
        self.pending: list[dict[str, Any]] = []
        self.next_seq = 1
        self.prev = hashchain.genesis(device_id, epoch)

    @classmethod
    def for_agent(cls, api_url: str, cfg: Any) -> Replayer:
        from blockos_agent.api import AgentApi
        from blockos_agent.identity import load_identity

        identity = load_identity(cfg)
        return cls(AgentApi(api_url, cfg.device_id, identity.key), cfg.device_id, 1)

    def extend(self, events: list[dict[str, Any]]) -> None:
        self.pending += events

    def replay(self, seconds: float) -> ReplayResult:
        result = ReplayResult(self.device_id)
        started = time.perf_counter()
        deadline = started + seconds
        while time.perf_counter() < deadline:
            if not self.pending:
                result.ran_dry = True
                break
            chunk, self.pending = self.pending[:CHUNK], self.pending[CHUNK:]
            body = {"deviceId": self.device_id, "epoch": self.epoch, "events": chunk}
            t0 = time.perf_counter_ns()
            try:
                out = self.api.request("POST", "/ingest/events", body)
                result.accepted += int(out["accepted"])
            except Exception:  # counted: E6 requires zero errors
                result.errors += 1
            result.latencies_ns.append(time.perf_counter_ns() - t0)
        result.wall_s = time.perf_counter() - started
        return result

    @staticmethod
    def replay_all(replayers: list[Replayer], seconds: float) -> list[ReplayResult]:
        results: list[ReplayResult | None] = [None] * len(replayers)
        barrier = threading.Barrier(len(replayers))

        def go(i: int, r: Replayer) -> None:
            barrier.wait()
            results[i] = r.replay(seconds)

        threads = [threading.Thread(target=go, args=(i, r)) for i, r in enumerate(replayers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return [r for r in results if r is not None]


def stream(replayer: Replayer, count: int) -> list[dict[str, Any]]:
    """The next `count` FILE_CREATED events of the device's chain (continuing across runs)."""
    out: list[dict[str, Any]] = []
    for _ in range(count):
        seq = replayer.next_seq
        env = hashchain.envelope(device_id=replayer.device_id, epoch=replayer.epoch, seq=seq, event_type="FILE_CREATED",
                                 occurred_at=canonical.now(), source="watchdog", severity="INFO",
                                 payload={"path": f"C:\\Users\\eval\\Documents\\BlockOS-Watched\\e6-{seq:07d}.txt",
                                          "isDirectory": False, "sizeBytes": seq % 4096, "sha256": None},
                                 prev_hash=replayer.prev)  # fmt: skip
        chained = hashchain.chain(env)
        out.append({"seq": seq, "canonicalJson": chained.canonical_json, "eventHash": chained.event_hash,
                    "chainHash": chained.chain_hash})  # fmt: skip
        replayer.prev = from_hex(chained.chain_hash, 32)
        replayer.next_seq += 1
    return out
