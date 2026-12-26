"""Local Hardhat node lifecycle for developer scripts (docs/14 section 9)."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

from _common import CHAIN_ID, REPO_ROOT

CONTRACTS = REPO_ROOT / "contracts"


def rpc_chain_id(url: str = "http://127.0.0.1:8545", timeout: float = 1.0) -> int | None:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode()
    try:
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})  # noqa: S310
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - local dev RPC
            return int(json.loads(resp.read())["result"], 16)
    except (OSError, KeyError, ValueError):
        return None


def pid_file(data_dir: Path) -> Path:
    return data_dir / "logs" / "hardhat-node.pid"


def start_node(data_dir: Path, wait_seconds: float = 60.0) -> str:
    """Start `hardhat node` in the background unless an RPC with chainId 31337 already answers."""
    existing = rpc_chain_id()
    if existing == CHAIN_ID:
        return "already running"
    if existing is not None:
        raise RuntimeError(f"port 8545 answers with chainId {existing}, expected {CHAIN_ID} (BLK-CHAIN-003)")
    log_path = data_dir / "logs" / "hardhat-node.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    npx = shutil.which("npx") or "npx"
    flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS | subprocess.CREATE_NO_WINDOW
    with log_path.open("ab") as log:
        proc = subprocess.Popen(
            [npx, "hardhat", "node", "--hostname", "127.0.0.1", "--port", "8545"],
            cwd=CONTRACTS,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=flags,
        )
    pid_file(data_dir).write_text(str(proc.pid), encoding="utf-8")
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if rpc_chain_id() == CHAIN_ID:
            return f"started (pid {proc.pid})"
        time.sleep(1.0)
    raise RuntimeError(f"hardhat node did not answer within {wait_seconds:.0f}s; see {log_path}")


def stop_node(data_dir: Path) -> str:
    """Stop the node started by start_node (process tree), and any process listening on 8545."""
    import psutil

    stopped: list[int] = []
    candidates: set[int] = set()
    pf = pid_file(data_dir)
    if pf.exists():
        try:
            candidates.add(int(pf.read_text(encoding="utf-8").strip()))
        except ValueError:
            pass
        pf.unlink(missing_ok=True)
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.laddr and conn.laddr.port == 8545 and conn.status == psutil.CONN_LISTEN and conn.pid:
                candidates.add(conn.pid)
    except psutil.AccessDenied:
        pass
    for pid in candidates:
        try:  # a candidate may already be gone: killed above as a child of another candidate
            parent = psutil.Process(pid)
            tree = [*parent.children(recursive=True), parent]
        except psutil.NoSuchProcess:
            continue
        for proc in tree:
            try:
                proc.kill()
                stopped.append(proc.pid)
            except psutil.NoSuchProcess:
                pass
    deadline = time.monotonic() + 15
    while rpc_chain_id(timeout=0.5) is not None and time.monotonic() < deadline:
        time.sleep(0.5)
    return f"stopped {len(stopped)} process(es)" if stopped else "not running"


def deploy_contracts() -> tuple[bool, str]:
    """Run contracts/scripts/deploy.ts against the local node (T-M1-08). Idempotent per chain."""
    from _common import run

    proc = run(
        ["npx", "hardhat", "run", "scripts/deploy.ts", "--network", "localhost"], cwd=CONTRACTS, timeout=600
    )
    output = (proc.stdout + proc.stderr).strip().splitlines()
    detail = next(
        (line for line in reversed(output) if "already deployed" in line or "PublisherRegistry" in line), ""
    )
    return proc.returncode == 0, (detail or (output[-1] if output else ""))[:160]


def export_dev_relayer(env: dict[str, str]) -> tuple[bool, str]:
    """Write the encrypted dev relayer keystore (Hardhat #1) into <data_dir>/keys/backend (chain 31337 only)."""
    from _common import run

    proc = run(
        ["npx", "hardhat", "run", "scripts/export-dev-relayer.ts", "--network", "localhost"],
        cwd=CONTRACTS,
        env={k: env[k] for k in ("BLOCKOS_DATA_DIR", "BLOCKOS_KEYSTORE_PASS") if k in env},
        timeout=300,
    )
    lines = (proc.stdout + proc.stderr).strip().splitlines()
    return proc.returncode == 0, (lines[-1] if lines else "")[:160]
