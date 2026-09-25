"""TEST-FAIL-015 (indexer halted: contracts redeployed on a restarted node) and TEST-FAIL-016 (relayer insufficient
funds; receipt timeout reconciled later) — docs/17 section 2.

FAIL-015 needs a node that really restarts and loses its state, so it runs its own Hardhat node on a free port; the
shared development node (8545) is never restarted by the test suite.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil
import pytest
from app.main import create_app
from blockos_core import canonical
from blockos_core.signing import address_of
from fastapi.testclient import TestClient
from web3 import Web3

from tests.support.chain import deploy_fresh, node_up

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m2 import register_publisher

pytestmark = [pytest.mark.db, pytest.mark.chain]
SEC = "SECURITY_ADMINISTRATOR"


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


def _wait(predicate: Callable[[], Any], timeout: float, what: str) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.3)
    raise AssertionError(f"timed out waiting for {what}")


class DedicatedNode:
    """A Hardhat node on a free port that the test may restart (FAIL-15: a restart loses all chain state)."""

    def __init__(self, log_dir: Path) -> None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = int(s.getsockname()[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self.log_dir = log_dir
        self.proc: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        npx = shutil.which("npx") or "npx"
        log = (self.log_dir / f"hardhat-{time.monotonic_ns()}.log").open("wb")
        self.proc = subprocess.Popen([npx, "hardhat", "node", "--hostname", "127.0.0.1", "--port", str(self.port)],  # noqa: S603
                                     cwd=REPO_ROOT / "contracts", stdout=log, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)  # fmt: skip
        _wait(lambda: node_up(self.url), 90, f"hardhat node on {self.port}")

    def stop(self) -> None:
        if self.proc is None:
            return
        try:
            parent = psutil.Process(self.proc.pid)
            for child in [*parent.children(recursive=True), parent]:
                child.kill()
        except psutil.NoSuchProcess:
            pass
        self.proc.wait(timeout=30)
        self.proc = None
        _wait(lambda: not node_up(self.url), 30, "node stopped")

    def restart(self) -> None:
        self.stop()
        self.start()


@pytest.fixture()
def node(tmp_path: Path) -> Iterator[DedicatedNode]:
    n = DedicatedNode(tmp_path)
    n.start()
    try:
        yield n
    finally:
        n.stop()


def test_fail_015_restart_and_redeploy_halt_the_indexer(tmp_path: Path, node: DedicatedNode) -> None:
    """Phase 1: the node restarts under a running backend -> BLK-CHAIN-008. Phase 2: the contracts are redeployed and
    the backend restarted on the same database -> it refuses to index with BLK-CHAIN-009 (docs/17 FAIL-15)."""
    gen = make_api(tmp_path, rpc_url=node.url, deploy_rpc=node.url)
    api = next(gen)
    try:
        register_publisher(api)  # the indexer is live on the first deployment
        w3 = Web3(Web3.HTTPProvider(node.url))
        w3.provider.make_request("hardhat_mine", ["0x80"])  # type: ignore[arg-type]
        latest = w3.eth.block_number
        _wait(lambda: api.sql("SELECT 1 FROM indexer_state WHERE last_indexed_block >= :b", b=latest), 30,
              "indexer caught up")  # fmt: skip
        frozen = api.sql("SELECT last_indexed_block, deployments_sha256 FROM indexer_state")[0]
        publishers_before = api.sql("SELECT count(*) AS n FROM publishers")[0]["n"]

        node.restart()  # all chain state is lost under the running backend
        status = _wait(lambda: _halted(api), 30, "indexer halted after the restart")
        assert status["indexerHalted"] == "BLK-CHAIN-008"
        alert = _wait(
            lambda: api.sql("SELECT * FROM alerts WHERE rule = 'ALR-23' AND status = 'OPEN'"), 30, "ALR-23"
        )
        assert (alert[0]["severity"], alert[0]["error_code"]) == ("HIGH", "BLK-CHAIN-008")
    finally:
        gen.close()  # the backend stops

    # redeploy (as contracts/scripts/deploy.ts does: new addresses file with its own deployedAt) and restart
    redeploy_dir = tmp_path / "redeploy"
    redeploy_dir.mkdir()
    redeployed = deploy_fresh(redeploy_dir, extra_security_admin=address_of(api.relayer_key), rpc=node.url)
    doc = json.loads(redeployed.deployments_path.read_text(encoding="utf-8"))
    doc["deployedAt"] = canonical.format_timestamp(datetime.now(UTC))
    api.settings.deployments_path.write_text(json.dumps(doc), encoding="utf-8")
    settings = (
        api.settings
    )  # same database, data directory and relayer key; the file now names the new deployment
    app = create_app(settings, start_workers=True)
    app.state.indexer.poll_interval = 0.2
    with TestClient(app) as client:
        api2 = Api(client, redeployed, api.relayer_key, settings, {})
        status = _wait(lambda: _halted(api2), 30, "indexer refuses the new deployment")
        assert status["indexerHalted"] == "BLK-CHAIN-009"
        ready = client.get("/api/v1/health/ready")
        assert ready.status_code == 503 and ready.json()["deploymentsMatch"] is False
        alert = _wait(
            lambda: api2.sql("SELECT * FROM alerts WHERE rule = 'ALR-23' AND status = 'OPEN'"), 30, "ALR-23"
        )
        assert alert[0]["severity"] == "HIGH"
        # read models are frozen: nothing of the new deployment is indexed, and the stored trust root is unchanged
        redeployed.admin_tx("PublisherRegistry", "registerPublisher", b"\x01" * 32, "Unindexed", b"\x02" * 32,
                            redeployed.admin)  # fmt: skip
        time.sleep(6)  # > one chain-monitor poll: a halt is not auto-resolved on reachability
        assert api2.sql("SELECT last_indexed_block, deployments_sha256 FROM indexer_state")[0] == frozen
        assert api2.sql("SELECT count(*) AS n FROM publishers")[0]["n"] == publishers_before
        assert api2.sql("SELECT status FROM alerts WHERE id = :i", i=alert[0]["id"])[0]["status"] == "OPEN"


def _halted(api: Api) -> Any:
    body = api.client.get("/api/v1/chain/status", headers=api.headers(SEC)).json()
    return body if body.get("indexerHalted") else None


def test_fail_016_relayer_insufficient_funds(tmp_path: Path) -> None:
    gen = make_api(tmp_path)
    api = next(gen)
    try:
        w3 = api.chain.w3
        relayer = Web3.to_checksum_address(address_of(api.relayer_key))
        w3.provider.make_request("hardhat_setBalance", [relayer, "0x0"])  # type: ignore[arg-type]
        resp = api.client.post("/api/v1/publishers", headers=api.write_headers(),
                               json={"publisherId": "PUB-001", "name": "NovaSoft Demo Ltd",
                                     "initialKey": address_of(api.chain.new_key())})  # fmt: skip
        assert resp.status_code == 202, resp.text
        action = api.wait_action(resp.json()["id"])
        assert (action["status"], action["errorCode"]) == ("FAILED", "BLK-CHAIN-007"), action
        alert = api.sql("SELECT * FROM alerts WHERE rule = 'ALR-23' AND error_code = 'BLK-CHAIN-007'")
        assert len(alert) == 1 and alert[0]["severity"] == "HIGH" and alert[0]["status"] == "OPEN"
        assert str(alert[0]["correlation_id"]) == action["correlationId"]
        status = api.client.get("/api/v1/chain/status", headers=api.headers(SEC)).json()
        assert status["relayerBalanceWei"] == "0"
        assert not api.sql(
            "SELECT 1 FROM publishers WHERE publisher_id = 'PUB-001'"
        )  # the action was not applied
        time.sleep(6)  # the chain monitor's reachability auto-resolution (5 s poll) must not clear it
        assert api.sql("SELECT status FROM alerts WHERE id = :i", i=alert[0]["id"])[0]["status"] == "OPEN"
        # recovery (dev: scripts/fund_accounts): the next send succeeds and resolves the alert
        w3.provider.make_request("hardhat_setBalance", [relayer, hex(10**20)])  # type: ignore[arg-type]
        _, confirmed = register_publisher(api)
        assert confirmed["status"] == "CONFIRMED"
        row = api.sql("SELECT status, resolution FROM alerts WHERE id = :i", i=alert[0]["id"])[0]
        assert row["status"] == "RESOLVED" and row["resolution"].startswith("auto: relayer transaction sent")
    finally:
        gen.close()


def test_fail_016_receipt_timeout_is_reconciled(tmp_path: Path) -> None:
    gen = make_api(tmp_path)
    api = next(gen)
    w3 = api.chain.w3
    relayer = api.client.app.state.relayer  # type: ignore[attr-defined]
    relayer.receipt_timeout_s = 1.0
    relayer.reconcile_interval = 0.5
    try:
        initial_key = address_of(api.chain.new_key())  # funded while blocks are still mined
        w3.provider.make_request("evm_setAutomine", [False])  # type: ignore[arg-type]
        resp = api.client.post("/api/v1/publishers", headers=api.write_headers(),
                               json={"publisherId": "PUB-001", "name": "NovaSoft Demo Ltd",
                                     "initialKey": initial_key})  # fmt: skip
        assert resp.status_code == 202, resp.text
        action = api.wait_action(resp.json()["id"])
        assert (action["status"], action["errorCode"]) == ("FAILED", "BLK-CHAIN-006"), action
        w3.provider.make_request("evm_setAutomine", [True])  # type: ignore[arg-type]
        w3.provider.make_request("evm_mine", [])  # type: ignore[arg-type]  # the transaction is mined late

        def corrected() -> Any:
            body = api.client.get(f"/api/v1/chain-actions/{action['id']}", headers=api.headers(SEC)).json()
            return body if body["status"] == "CONFIRMED" else None

        body = _wait(corrected, 30, "reconciliation to CONFIRMED")
        assert (
            body["errorCode"] is None
            and body["blockNumber"]
            and body["errorDetail"]["reconciled"] == "BLK-CHAIN-006"
        )
        assert api.sql(
            "SELECT 1 FROM publishers WHERE publisher_id = 'PUB-001'"
        )  # indexed, as CONFIRMED requires
    finally:
        w3.provider.make_request("evm_setAutomine", [True])  # type: ignore[arg-type]
        gen.close()
