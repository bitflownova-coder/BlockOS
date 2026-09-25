"""An isolated BlockOS stack for the experiments that need the whole product (E4, E5, E6): a fresh Hardhat node, a
fresh deployment, the real backend (uvicorn) on a free port against the dedicated `blockos_eval` database, and real
agents enrolled through the real enrolment flow (request -> SYSTEM_ADMINISTRATOR approval -> enrollDevice).

The development environment (8545, 8000, blockos_dev, C:\\ProgramData\\BlockOS) is never touched.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from eth_account import Account
from sqlalchemy import text

from evaluation.harness import REPO_ROOT, Node, engine, eval_db_url, free_port, migrate
from tests.support.chain import Chain, deploy_fresh

EVAL_PASS = (
    "eval-only-passphrase"  # keystores of a throwaway evaluation chain (chain 31337, deleted after the run)
)
SYS_USER, SYS_PASSWORD = "eval-sys", "Eval-SysAdmin-2026"


class EvalStack:
    def __init__(self, work: Path) -> None:
        self.work = work
        self.node = Node(work / "nodes")
        self.api_port = free_port()
        self.api_url = f"http://127.0.0.1:{self.api_port}"
        self.backend_dir = work / "backend-data"
        self.proc: subprocess.Popen[bytes] | None = None
        self.chain: Chain | None = None
        self._token: str | None = None

    # ---------------------------------------------------------------- lifecycle
    def start(self) -> EvalStack:
        from app.auth import hash_password

        self.work.mkdir(parents=True, exist_ok=True)
        self.node.start()
        relayer_key = bytes(Account.create().key)
        self.chain = deploy_fresh(self.work, extra_security_admin=Account.from_key(relayer_key).address,
                                  rpc=self.node.url)  # fmt: skip
        keys = self.backend_dir / "keys" / "backend"
        keys.mkdir(parents=True, exist_ok=True)
        store = Account.encrypt(relayer_key, EVAL_PASS, kdf="scrypt", iterations=2**10)
        (keys / "relayer.json").write_text(json.dumps(store), encoding="utf-8")
        migrate()
        eng = engine()
        with eng.begin() as conn:  # the dedicated evaluation database starts empty for every stack
            tables = [r[0] for r in conn.execute(text(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename <> 'alembic_version'"))]  # fmt: skip
            conn.execute(text(f"TRUNCATE {', '.join(tables)} CASCADE"))
            conn.execute(text("INSERT INTO users (id, username, display_name, password_hash, role) VALUES"
                              " (:i, :u, 'Evaluation', :h, 'SYSTEM_ADMINISTRATOR')"),
                         {"i": str(uuid.uuid4()), "u": SYS_USER, "h": hash_password(SYS_PASSWORD)})  # fmt: skip
        eng.dispose()
        env = {**os.environ, "BLOCKOS_DB_URL": eval_db_url(), "BLOCKOS_RPC_URL": self.node.url,
               "BLOCKOS_API_URL": self.api_url, "BLOCKOS_JWT_SECRET": secrets.token_hex(32),
               "BLOCKOS_DEPLOYMENTS": str(self.chain.deployments_path), "BLOCKOS_DATA_DIR": str(self.backend_dir),
               "BLOCKOS_KEYSTORE_PASS": EVAL_PASS}  # fmt: skip
        log = (self.work / f"backend-{self.api_port}.out").open("wb")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.asgi:app", "--host", "127.0.0.1", "--port", str(self.api_port)],
            cwd=REPO_ROOT / "services" / "backend", env=env, stdout=log, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )  # fmt: skip
        self._wait(lambda: self._get("/health/ready", auth=False).status_code == 200, 90, "backend ready")
        self._wait(
            lambda: self.get("/chain/status").get("custodyDeviceStatus") == "ACTIVE", 90, "custody enrolled"
        )
        return self

    def stop_backend(self) -> None:
        """Stop the backend only (E3 clones blockos_eval as a template, which needs zero open connections)."""
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def stop(self) -> None:
        self.stop_backend()
        self.node.stop()

    def __enter__(self) -> EvalStack:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # ---------------------------------------------------------------- API helpers
    @staticmethod
    def _wait(predicate: Any, timeout: float, what: str) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if predicate():
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"evaluation stack: timed out waiting for {what}")

    def token(self) -> str:
        if self._token is None:
            resp = httpx.post(
                f"{self.api_url}/api/v1/auth/login", json={"username": SYS_USER, "password": SYS_PASSWORD}
            )
            resp.raise_for_status()
            self._token = str(resp.json()["accessToken"])
        return self._token

    def _get(self, path: str, auth: bool = True) -> httpx.Response:
        for attempt in (1, 2):
            headers = {"Authorization": f"Bearer {self.token()}"} if auth else {}
            resp = httpx.get(f"{self.api_url}/api/v1{path}", headers=headers, timeout=10)
            if resp.status_code == 401 and auth and attempt == 1:
                self._token = None  # the 30-min session expired during a long experiment: sign in again
                continue
            return resp
        raise AssertionError("unreachable")

    def get(self, path: str) -> Any:
        resp = self._get(path)
        resp.raise_for_status()
        return resp.json()

    def post(self, path: str, body: Any) -> Any:
        for attempt in (1, 2):
            resp = httpx.post(f"{self.api_url}/api/v1{path}", json=body, timeout=30,
                              headers={"Authorization": f"Bearer {self.token()}", "Idempotency-Key": str(uuid.uuid4())})  # fmt: skip
            if resp.status_code == 401 and attempt == 1:
                self._token = None
                continue
            resp.raise_for_status()
            return resp.json()
        raise AssertionError("unreachable")

    # ---------------------------------------------------------------- agents
    def agent_config(
        self, device_id: str, watch: list[Path] | None = None, audit: list[Path] | None = None
    ) -> Any:
        from blockos_agent.config import AgentConfig, Timings

        assert self.chain is not None
        cfg = AgentConfig(device_id, self.work / f"agent-{device_id}", watch or [], self.node.url, self.api_url,
                          self.chain.deployments_path, EVAL_PASS, timings=Timings(), file_watch_paths=audit or [])  # fmt: skip
        cfg.ensure_dirs()
        return cfg

    def enrol(self, cfg: Any) -> None:
        """The real WF-08 flow: the agent requests, SYSTEM_ADMINISTRATOR approves (enrollDevice via the relayer)."""
        from blockos_agent.enroll import enroll

        status = enroll(cfg, wait=False, out=lambda _line: None)
        if status != "APPROVED":
            pending = [r for r in self.get("/devices/enrollment-requests?status=PENDING_ENROLMENT")["items"]
                       if r["deviceId"] == cfg.device_id]  # fmt: skip
            assert len(pending) == 1, pending
            action = self.post(f"/devices/enrollment-requests/{pending[0]['id']}/approve",
                               {"confirmFingerprint": pending[0]["keyFingerprint"]})  # fmt: skip
            self._wait(lambda: self.get(f"/chain-actions/{action['id']}")["status"] == "CONFIRMED", 90,
                       f"enrollDevice {cfg.device_id}")  # fmt: skip
        assert enroll(cfg, wait=True, poll_s=0.5, timeout_s=60, out=lambda _line: None) == "APPROVED"

    def agent_env(self, cfg: Any) -> dict[str, str]:
        assert self.chain is not None
        return {**os.environ, "BLOCKOS_DATA_DIR": str(cfg.data_dir), "BLOCKOS_DEVICE_ID": cfg.device_id,
                "BLOCKOS_KEYSTORE_PASS": EVAL_PASS, "BLOCKOS_RPC_URL": self.node.url, "BLOCKOS_API_URL": self.api_url,
                "BLOCKOS_DEPLOYMENTS": str(self.chain.deployments_path)}  # fmt: skip
