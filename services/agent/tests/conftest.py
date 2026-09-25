from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from blockos_agent.config import AgentConfig, Timings
from blockos_agent.gatekeeper import Gatekeeper
from blockos_agent.spool import Spool
from blockos_core import canonical

from tests.support.fake_chain import FakeChain

DEVICE = "LAB-TEST-01"
DEVICE_ADDRESS = "0x" + "11" * 20
# LOCAL-TEST-ONLY passphrase for throwaway keystores created inside tmp_path
TEST_PASS = "-".join(("local", "test", "only"))


class ManualClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture()
def cfg(tmp_path: Path) -> AgentConfig:
    c = AgentConfig(
        device_id=DEVICE,
        data_dir=tmp_path / "data",
        watch_paths=[tmp_path / "Downloads"],
        rpc_url="http://127.0.0.1:1",
        api_url="http://127.0.0.1:1",
        deployments=tmp_path / "deployments.json",
        keystore_pass=TEST_PASS,
        timings=Timings(move_retries=1, move_retry_delay_s=0.05),
    )
    c.ensure_dirs()
    c.watch_paths[0].mkdir(parents=True)
    return c


@pytest.fixture()
def spool(cfg: AgentConfig) -> Iterator[Spool]:
    s = Spool(cfg.spool_path)
    s.initialise_epoch(DEVICE, 1, DEVICE_ADDRESS)
    yield s
    s.close()


@pytest.fixture()
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture()
def fake() -> FakeChain:
    return FakeChain()


@pytest.fixture()
def gk(cfg: AgentConfig, spool: Spool, fake: FakeChain, clock: ManualClock) -> Gatekeeper:
    return Gatekeeper(cfg, spool, fake, clock=clock)


def drop(cfg: AgentConfig, name: str, content: bytes, manifest: dict[str, object] | None = None) -> Path:
    """Simulate a download into the watched folder (manifest sidecar written first when given)."""
    path = cfg.watch_paths[0] / name
    if manifest is not None:
        (path.parent / (name + ".blockos.json")).write_bytes(canonical.dumps(manifest))
    path.write_bytes(content)
    return path


def payloads(spool: Spool, event_type: str) -> list[dict[str, object]]:
    out = []
    for row in spool.events(1):
        env = json.loads(row["canonical_json"])
        if env["eventType"] == event_type:
            out.append(env["payload"])
    return out
