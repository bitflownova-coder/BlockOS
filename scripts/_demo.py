"""Demo helpers shared by seed_demo and certify_demo (docs/11): API client, fixture keys, CLI invocation."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from _common import REPO_ROOT, load_env

API = "http://127.0.0.1:8000/api/v1"
DATASET = yaml.safe_load((REPO_ROOT / "demo" / "dataset.yaml").read_text(encoding="utf-8"))
LOCK = json.loads((REPO_ROOT / "demo" / "dataset.lock.json").read_text(encoding="utf-8"))
PASS_ENV = "BLOCKOS_DEMO_KEY_PASS"  # noqa: S105 - name of an env var, not a password


class ApiFailure(Exception):
    def __init__(self, status: int, body: dict[str, Any]) -> None:
        super().__init__(f"HTTP {status}: {body.get('code')} {body.get('message')}")
        self.status = status
        self.body = body


def call(method: str, path: str, token: str | None = None, body: Any = None, idempotent: bool = False) -> Any:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if idempotent:
        headers["Idempotency-Key"] = str(uuid.uuid4())
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, headers=headers, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - local dev API
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else None
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8")
        raise ApiFailure(exc.code, json.loads(payload) if payload else {}) from exc


_TOKENS: dict[str, tuple[str, float]] = {}
TOKEN_REUSE_S = 20 * 60  # JWTs live 30 min (docs/08); login is rate limited to 10/min per IP (docs/10)


def login(username: str) -> str:
    """Log in once and reuse the token, as a dashboard session would."""
    cached = _TOKENS.get(username)
    if cached and time.monotonic() - cached[1] < TOKEN_REUSE_S:
        return cached[0]
    user = next(u for u in DATASET["users"] if u["username"] == username)
    token = str(
        call("POST", "/auth/login", body={"username": username, "password": user["password"]})["accessToken"]
    )
    _TOKENS[username] = (token, time.monotonic())
    return token


def forget_tokens() -> None:
    """After reset_dev the database (and so every session) is new."""
    _TOKENS.clear()


def wait_action(token: str, action_id: str, timeout: float = 60.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        action = call("GET", f"/chain-actions/{action_id}", token)
        if action["status"] in ("CONFIRMED", "FAILED"):
            return dict(action)
        time.sleep(0.3)
    raise TimeoutError(f"chain action {action_id} did not settle")


def wait_for(predicate: Any, timeout: float = 30.0, what: str = "condition") -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.3)
    raise TimeoutError(f"timed out waiting for {what}")


def key_path(label: str) -> Path:
    for pub in DATASET["publishers"]:
        for name, path in pub["keys"].items():
            if f"{pub['id']}/{name}" == label:
                return REPO_ROOT / path
    for attacker in DATASET["attackers"]:
        if attacker["name"] == label:
            return REPO_ROOT / attacker["key"]
    for device in DATASET["devices"]:
        if device["id"] == label:
            return REPO_ROOT / device["key"]
    raise KeyError(label)


@dataclass
class Cli:
    deployments: Path
    rpc: str

    def run(self, *args: str) -> tuple[int, dict[str, Any] | None, str]:
        """Invoke blockos-publish in-process (same code path as the console script)."""
        import contextlib
        import io

        from blockos_publish.cli import main

        os.environ[PASS_ENV] = str(DATASET["fixtureKeyPassphrase"])
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--json", *args])
        lines = out.getvalue().strip().splitlines()
        return code, (json.loads(lines[-1]) if lines else None), err.getvalue()

    def chain_args(self) -> list[str]:
        return ["--rpc", self.rpc, "--deployments", str(self.deployments), "--passphrase-env", PASS_ENV]


def cli() -> Cli:
    env = load_env()
    deployments = Path(env.get("BLOCKOS_DEPLOYMENTS", "deployments/localhost.json"))
    if not deployments.is_absolute():
        deployments = REPO_ROOT / deployments
    return Cli(deployments, env.get("BLOCKOS_RPC_URL", "http://127.0.0.1:8545"))


def artefact(version: str) -> Path:
    rel = next(r for r in DATASET["releases"] if r["version"] == version)
    return REPO_ROOT / rel["artefact"]
