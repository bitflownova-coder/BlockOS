"""API test harness: fresh chain + relayer key, clean blockos_test database, running workers (TEST-API-*)."""

from __future__ import annotations

import json
import os
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import pytest
from app.auth import hash_password, reset_rate_limits
from app.config import Settings
from app.device_auth import reset_replay_cache
from app.main import create_app
from blockos_core.signing import address_of
from dotenv import load_dotenv
from eth_account import Account
from fastapi.testclient import TestClient
from sqlalchemy import text

from tests.support.chain import Chain, deploy_fresh, node_up

REPO_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(REPO_ROOT / ".env", override=False)
BASE_URL = os.environ.get("BLOCKOS_DB_URL", "")
TABLES = ("chain_actions", "verification_results", "release_signers", "releases", "software", "publisher_keys",
          "users", "publishers", "chain_events", "indexer_state", "alerts", "enrollment_requests", "devices",
          "installations", "device_software", "forensic_event_results", "forensic_batch_results", "forensic_runs",
          "investigations", "audit_events", "audit_batches", "heartbeats", "findings", "reports")  # fmt: skip
PASSWORDS = {
    "SYSTEM_ADMINISTRATOR": "Test-SysAdmin-2026",
    "SECURITY_ADMINISTRATOR": "Test-SecAdmin-2026",
    "FORENSIC_INVESTIGATOR": "Test-Investigator-2026",
    "PUBLISHER": "Test-Publisher-2026",
}
USERNAMES = {"SYSTEM_ADMINISTRATOR": "sys", "SECURITY_ADMINISTRATOR": "sec", "FORENSIC_INVESTIGATOR": "inv",
             "PUBLISHER": "pub"}  # fmt: skip


def db_url_for_tests(port: int | None = None) -> str:
    """The test database; `port` routes it through a local TCP proxy (FAIL-01) without exposing credentials."""
    parts = urlsplit(BASE_URL)
    netloc = parts.netloc if port is None else f"{parts.netloc.rsplit('@', 1)[0]}@127.0.0.1:{port}"
    return urlunsplit((parts.scheme, netloc, "/blockos_test", parts.query, parts.fragment))


@dataclass
class Api:
    client: TestClient
    chain: Chain
    relayer_key: bytes
    settings: Settings
    _tokens: dict[str, str]

    def headers(self, role: str, **extra: str) -> dict[str, str]:
        if role not in self._tokens:
            resp = self.client.post("/api/v1/auth/login",
                                    json={"username": USERNAMES[role], "password": PASSWORDS[role]})  # fmt: skip
            assert resp.status_code == 200, resp.text
            self._tokens[role] = resp.json()["accessToken"]
        return {"Authorization": f"Bearer {self._tokens[role]}", **extra}

    def write_headers(self, role: str = "SECURITY_ADMINISTRATOR") -> dict[str, str]:
        return self.headers(role, **{"Idempotency-Key": str(uuid.uuid4())})

    def sql(self, statement: str, **params: Any) -> list[dict[str, Any]]:
        with self.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
            result = conn.execute(text(statement), params)
            return [dict(r._mapping) for r in result] if result.returns_rows else []

    def wait_action(self, action_id: str, timeout: float = 45.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            body = self.client.get(
                f"/api/v1/chain-actions/{action_id}", headers=self.headers("SECURITY_ADMINISTRATOR")
            ).json()
            if body["status"] in ("CONFIRMED", "FAILED"):
                return dict(body)
            time.sleep(0.2)
        raise AssertionError(f"chain action {action_id} did not settle")

    def wait_indexed(self, predicate_sql: str, timeout: float = 30.0, **params: Any) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.sql(predicate_sql, **params):
                return
            time.sleep(0.2)
        raise AssertionError(f"indexer did not produce: {predicate_sql}")

    def add_publisher_user(self, publisher_id: str) -> None:
        self.sql("INSERT INTO users (id, username, display_name, password_hash, role, publisher_id) VALUES"
                 " (:id, 'pub', 'Publisher', :h, 'PUBLISHER', :p) ON CONFLICT (username) DO NOTHING",
                 id=str(uuid.uuid4()), h=hash_password(PASSWORDS["PUBLISHER"]), p=publisher_id)  # fmt: skip


def make_api(
    tmp_path: Path,
    rpc_url: str = "http://127.0.0.1:8545",
    db_url: str | None = None,
    deploy_rpc: str | None = None,
) -> Iterator[Api]:
    """`deploy_rpc` is the node the contracts are deployed on (default: the dev node); `rpc_url` is what the backend
    uses (it may be a proxy in front of it, FAIL-03, or a dedicated node, FAIL-15)."""
    if not BASE_URL or "CHANGE_ME" in BASE_URL:
        pytest.skip("BLOCKOS_DB_URL not configured")
    if not node_up(deploy_rpc or "http://127.0.0.1:8545"):
        pytest.skip("Hardhat node not running")
    relayer_key = bytes(Account.create().key)
    chain = deploy_fresh(tmp_path, extra_security_admin=address_of(relayer_key),
                         rpc=deploy_rpc or "http://127.0.0.1:8545")  # fmt: skip
    keys_dir = tmp_path / "keys" / "backend"
    keys_dir.mkdir(parents=True)
    store = Account.encrypt(relayer_key, "api-test", kdf="scrypt", iterations=2**10)  # low cost: tests only
    (keys_dir / "relayer.json").write_text(json.dumps(store), encoding="utf-8")
    settings = Settings(db_url=db_url or db_url_for_tests(), rpc_url=rpc_url, api_url="http://127.0.0.1:8000",
                        jwt_secret="api-test-secret-api-test-secret-0123", deployments_path=chain.deployments_path,
                        data_dir=tmp_path, keystore_pass="api-test")  # fmt: skip
    app = create_app(settings, start_workers=True)
    app.state.indexer.poll_interval = 0.2
    app.state.relayer.poll_interval = 0.1
    app.state.health.poll_interval = 3600.0  # tests drive their own HealthMonitor with a fake clock
    app.state.custody.poll_interval = 0.3
    with app.state.db.engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {', '.join(TABLES)} CASCADE"))
        for role in ("SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"):
            conn.execute(text("INSERT INTO users (id, username, display_name, password_hash, role) VALUES"
                              " (:id, :u, :d, :h, :r)"), {"id": str(uuid.uuid4()), "u": USERNAMES[role], "d": USERNAMES[role],
                                                         "h": hash_password(PASSWORDS[role]), "r": role})  # fmt: skip
    reset_rate_limits()
    reset_replay_cache()
    with TestClient(app) as client:
        # the backend enrols its CUSTODY-LOG device through the relayer at start (docs/07 section 9); let that
        # settle first so no test sees the relayer's own transactions in its window
        deadline = time.monotonic() + 60
        while app.state.custody.status() != "ACTIVE":
            if time.monotonic() > deadline:
                raise AssertionError("CUSTODY-LOG was not enrolled")
            time.sleep(0.2)
        with app.state.db.engine.connect() as conn:  # and indexed (the device row is ACTIVE)
            while (
                conn.execute(
                    text("SELECT lifecycle_status FROM devices WHERE device_id = 'CUSTODY-LOG'")
                ).scalar()
                != "ACTIVE"
            ):
                if time.monotonic() > deadline:
                    raise AssertionError("CUSTODY-LOG enrolment was not indexed")
                time.sleep(0.2)
                conn.rollback()
        yield Api(client, chain, relayer_key, settings, {})
