"""Drive the REAL agent pipeline (spool -> AuditWriter -> sealer -> anchorer -> uploader) against the API harness's
fresh chain and backend (TestClient transport). Used by the M5 ingest, audit, forensic and tamper tests."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blockos_agent.api import AgentApi
from blockos_agent.batching import Anchorer, Sealer
from blockos_agent.chain import AgentChain
from blockos_agent.config import AgentConfig, Timings
from blockos_agent.runner import Uploader
from blockos_agent.spool import Spool
from blockos_core.signing import address_of

from .api_support import Api
from .test_api_m3_devices import enrol_device


@dataclass
class Endpoint:
    device_id: str
    key: bytes
    spool: Spool
    sealer: Sealer
    anchorer: Anchorer
    uploader: Uploader
    api: AgentApi

    def file_events(self, n: int, start: int = 0, prefix: str = "demo") -> None:
        for i in range(start, start + n):
            self.spool.append_event("FILE_CREATED", "watchdog", "INFO", {
                "path": f"C:\\Users\\demo\\Documents\\BlockOS-Watched\\{prefix}-{i:03d}.txt", "isDirectory": False,
                "sizeBytes": 10 + i, "sha256": None,
            })  # fmt: skip

    def seal_anchor_upload(self) -> dict[str, Any]:
        batch = self.sealer.seal()
        assert batch is not None
        assert self.anchorer.tick()[-1] == "ANCHORED"
        self.upload()
        return batch

    def upload(self) -> None:
        for _ in range(20):
            self.uploader.events_backoff_until = 0.0
            if self.uploader.flush() == 0:
                break


def endpoint(api: Api, tmp_path: Path, device_id: str = "LAB-PC-01", key: bytes | None = None,
             data_name: str | None = None) -> Endpoint:  # fmt: skip
    """An enrolled agent. `key` reuses an already-approved key (re-enrolment); `data_name` picks the spool folder
    (a new folder models a reinstalled agent whose spool was lost)."""
    key = key or enrol_device(api, device_id)
    cfg = AgentConfig(device_id, tmp_path / (data_name or f"agent-{device_id}"), [tmp_path / "dl"],
                      "http://127.0.0.1:8545", "http://testserver", api.chain.deployments_path, "x",
                      timings=Timings())  # fmt: skip
    cfg.ensure_dirs()
    spool = Spool(cfg.spool_path)
    epoch = int(api.sql("SELECT epoch FROM devices WHERE device_id = :d", d=device_id)[0]["epoch"])
    spool.initialise_epoch(device_id, epoch, address_of(key))
    agent_api = AgentApi("http://testserver", device_id, key, transport=api.client._transport)
    chain = AgentChain(cfg)
    return Endpoint(device_id, key, spool, Sealer(spool), Anchorer(spool, chain, key, device_id),
                    Uploader(spool, agent_api, 300), agent_api)  # fmt: skip
