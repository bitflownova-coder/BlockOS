"""TEST-FAIL-003 (blockchain RPC down: fail closed, NFR-012) and TEST-FAIL-008 (read model diverges from the
chain: verdicts unaffected, NFR-011). docs/17. The backend and the gatekeeper reach the chain only through the
state-preserving proxy (scripts/rpc_proxy.py), so pausing it removes the chain without losing Hardhat state.

M3 scope note: FAIL-03's "batches stay PENDING_ANCHOR / all batches ANCHORED on recovery" assertions need audit
batches, which are delivered in M5 (F-M5-05); they are added to this test then."""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_agent.config import AgentConfig, Timings
from blockos_agent.gatekeeper import Gatekeeper
from blockos_agent.install import EXIT_REFUSED, Installer
from blockos_agent.spool import Spool
from blockos_core import canonical, ids
from blockos_core.chain_reader import ChainReader, load_deployments
from blockos_core.hashing import sha256_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from blockos_core.verification import ReleaseManifest

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m3_alerts import alerts, ingest, result
from .test_api_m3_devices import enrol_device

sys.path.insert(0, str(REPO_ROOT / "scripts"))
from rpc_proxy import RpcProxy

pytestmark = [pytest.mark.db, pytest.mark.chain]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def proxy() -> Iterator[RpcProxy]:
    p = RpcProxy(listen_port=_free_port()).start()
    yield p
    p.stop()


@pytest.fixture()
def api(tmp_path: Path, proxy: RpcProxy) -> Iterator[Api]:
    yield from make_api(tmp_path, rpc_url=proxy.url)


def _publish(api: Api, suffix: str, approve: bool) -> tuple[str, str, ReleaseManifest]:
    chain = api.chain
    key = chain.new_key()
    publisher, software = f"PUB-F{suffix}", f"SW-F{suffix}"
    chain.admin_tx("PublisherRegistry", "registerPublisher", ids.to_bytes32(publisher), "Fail Co", b"\x00" * 32,
                   address_of(key))  # fmt: skip
    chain.key_tx(
        key, "SoftwareRegistry", "registerSoftware", ids.to_bytes32(software), ids.to_bytes32(publisher), "F"
    )
    content = f"@echo fail test {suffix}\r\n".encode()
    file_hash = sha256_hex(content)
    rk = chain.register_release(key, software, 1, "1.0.0", file_hash, ids.ZERO32)
    if approve:
        chain.admin_tx("SoftwareRegistry", "approveRelease", bytes.fromhex(rk[2:]))
    registry = chain.reader.software_registry
    fields = ReleaseFields(ids.to_bytes32_hex(software), 1, "1.0.0", file_hash, ids.ZERO32)
    manifest = ReleaseManifest(publisher, software, 1, "1.0.0", "f.cmd", file_hash, ids.ZERO32, rk, 31337, registry,
                               address_of(key), sign_digest(key, release_digest(31337, registry, fields)))  # fmt: skip
    api.wait_indexed("SELECT 1 FROM releases WHERE release_key = :k", k=rk)
    return rk, content.decode(), manifest


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _gatekeeper(tmp_path: Path, api: Api, proxy: RpcProxy, device_key: bytes, clock: Clock) -> Gatekeeper:
    cfg = AgentConfig("LAB-PC-01", tmp_path / "agent", [tmp_path / "Downloads"], proxy.url, "http://unused",
                      api.chain.deployments_path, "x", timings=Timings(move_retries=0))  # fmt: skip
    cfg.ensure_dirs()
    cfg.watch_paths[0].mkdir()
    spool = Spool(cfg.spool_path)
    spool.initialise_epoch("LAB-PC-01", 1, address_of(device_key))
    reader = ChainReader(proxy.url, load_deployments(api.chain.deployments_path))
    return Gatekeeper(cfg, spool, reader, clock=clock)


def _drop(gk: Gatekeeper, clock: Clock, name: str, content: str, manifest: ReleaseManifest) -> str:
    path = gk.cfg.watch_paths[0] / name
    (path.parent / (name + ".blockos.json")).write_bytes(canonical.dumps(manifest.to_json()))
    path.write_bytes(content.encode())  # exact bytes: write_text would rewrite CRLF line endings on Windows
    gk.notice(path)
    clock.now += 2.1
    gk.tick()
    return gk.spool.all_staged()[-1].staging_id


def _verify(api: Api, file_hash: str) -> Any:
    return api.client.post(
        "/api/v1/verify", headers=api.headers("SECURITY_ADMINISTRATOR"), json={"fileHash": file_hash}
    )


def test_fail_003_rpc_down_fails_closed_and_recovers(api: Api, proxy: RpcProxy, tmp_path: Path) -> None:
    device_key = enrol_device(api, "LAB-PC-01")
    rk, content, manifest = _publish(api, "A", approve=True)
    pending_rk, _, _ = _publish(api, "B", approve=False)
    clock = Clock()
    gk = _gatekeeper(tmp_path, api, proxy, device_key, clock)
    assert _verify(api, manifest.file_hash).json()["verdict"] == "TRUSTED"  # baseline with the chain up

    proxy.pause()
    # gatekeeper: an APPROVED installer is held PENDING_CHAIN; install refuses; no cached verdict is used
    sid = _drop(gk, clock, "approved.cmd", content, manifest)
    row = gk.spool.staged(sid)
    assert row is not None and (row.state, row.verdict) == ("PENDING_CHAIN", "VERIFICATION_UNAVAILABLE")
    ran: list[Path] = []
    outcome = Installer(gk, None, device_key, runner=lambda p: ran.append(p) or 0).install(sid)
    assert outcome.exit_code == EXIT_REFUSED and ran == []
    # POST /verify: 503 VERIFICATION_UNAVAILABLE
    down = _verify(api, manifest.file_hash)
    assert down.status_code == 503 and down.json()["verdict"] == "VERIFICATION_UNAVAILABLE"
    assert down.json()["code"] in ("BLK-CHAIN-001", "BLK-CHAIN-002")
    # relayer: the approval is accepted as QUEUED and nothing is sent
    queued = api.client.post(f"/api/v1/releases/{pending_rk}/approve", headers=api.write_headers(), json={})
    assert queued.status_code == 202 and queued.json()["status"] == "QUEUED"
    time.sleep(1.0)
    status = api.client.get(
        f"/api/v1/chain-actions/{queued.json()['id']}", headers=api.headers("SECURITY_ADMINISTRATOR")
    )
    assert status.json()["status"] == "QUEUED" and status.json()["txHash"] is None
    # alerts: ALR-09 for the device (from the ingested result), ALR-23 once the backend has been cut off > 60 s
    ingest(
        api,
        device_key,
        result("VERIFICATION_UNAVAILABLE", staging_id=sid, state="PENDING_CHAIN", release_key=rk),
    )
    monitor = api.client.app.state.monitor  # type: ignore[attr-defined]
    monitor.unreachable_after_s = 0.0  # the 60 s threshold, compressed for the test
    monitor.step()
    monitor.step()
    assert alerts(api, rule="ALR-09")[0]["status"] == "OPEN"
    assert alerts(api, rule="ALR-23")[0]["status"] == "OPEN"
    summary = api.client.get("/api/v1/chain/status", headers=api.headers("SECURITY_ADMINISTRATOR")).json()
    assert summary["status"] == "OFFLINE"

    proxy.resume()
    started = time.monotonic()
    clock.now += 30.1  # PENDING_CHAIN re-verification is every 30 s
    gk.tick()
    row = gk.spool.staged(sid)
    assert row is not None and row.state == "TRUSTED"
    assert (
        api.wait_action(queued.json()["id"])["status"] == "CONFIRMED"
    )  # FIFO submit after a fresh simulation
    ingest(api, device_key, result("TRUSTED", staging_id=sid, state="TRUSTED", release_key=rk))
    monitor.step()
    assert alerts(api, rule="ALR-09")[0]["status"] == "RESOLVED"
    assert alerts(api, rule="ALR-23")[0]["status"] == "RESOLVED"
    assert _verify(api, manifest.file_hash).json()["verdict"] == "TRUSTED"
    assert time.monotonic() - started < 45  # recovery within 45 s (docs/17 FAIL-03)
    gk.spool.close()


def test_fail_008_read_model_divergence_never_changes_a_verdict(
    api: Api, proxy: RpcProxy, tmp_path: Path
) -> None:
    device_key = enrol_device(api, "LAB-PC-01")
    rk, content, manifest = _publish(api, "C", approve=False)
    api.sql("UPDATE releases SET status = 'APPROVED' WHERE release_key = :k", k=rk)  # a tampered cache
    assert api.sql("SELECT status FROM releases WHERE release_key = :k", k=rk)[0]["status"] == "APPROVED"
    # /verify reads the chain, not the cache
    assert _verify(api, manifest.file_hash).json()["verdict"] == "NOT_APPROVED"
    # the gatekeeper also reads only the chain
    clock = Clock()
    gk = _gatekeeper(tmp_path, api, proxy, device_key, clock)
    sid = _drop(gk, clock, "diverged.cmd", content, manifest)
    assert gk.spool.staged(sid).verdict == "NOT_APPROVED"  # type: ignore[union-attr]
    # API-REL-02 flags the divergence
    detail = api.client.get(f"/api/v1/releases/{rk}", headers=api.headers("SECURITY_ADMINISTRATOR")).json()
    assert (
        detail["release"]["status"] == "APPROVED"
        and detail["dimensions"]["approval"]["releaseStatus"] == "PENDING"
    )
    assert detail["readModelMatchesChain"] is False
    gk.spool.close()
