"""Backend (uvicorn) lifecycle for developer scripts: start detached, wait for /health, stop via pid file."""

from __future__ import annotations

import json
import subprocess
import time
import urllib.request
from pathlib import Path

from _common import REPO_ROOT, VENV_PY

BACKEND_DIR = REPO_ROOT / "services" / "backend"
HEALTH = "http://127.0.0.1:8000/api/v1/health"


def healthy(timeout: float = 1.0) -> bool:
    try:
        with urllib.request.urlopen(HEALTH, timeout=timeout) as resp:
            return bool(json.loads(resp.read()).get("status") == "ok")
    except OSError:
        return False


def pid_file(data_dir: Path) -> Path:
    return data_dir / "logs" / "backend.pid"


def start(data_dir: Path, wait_seconds: float = 60.0) -> str:
    if healthy():
        return "already running"
    log = data_dir / "logs" / "backend-stdout.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS | subprocess.CREATE_NO_WINDOW
    with log.open("ab") as out:
        proc = subprocess.Popen(
            [str(VENV_PY), "-m", "uvicorn", "app.asgi:app", "--host", "127.0.0.1", "--port", "8000"],
            cwd=BACKEND_DIR, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, creationflags=flags,
        )  # fmt: skip
    pid_file(data_dir).write_text(str(proc.pid), encoding="utf-8")
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if healthy():
            return f"started (pid {proc.pid})"
        if proc.poll() is not None:
            raise RuntimeError(f"backend exited with code {proc.returncode}; see {log}")
        time.sleep(0.5)
    raise RuntimeError(f"backend did not become healthy within {wait_seconds:.0f}s; see {log}")


def stop(data_dir: Path) -> str:
    import psutil

    stopped = 0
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
            if conn.laddr and conn.laddr.port == 8000 and conn.status == psutil.CONN_LISTEN and conn.pid:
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
                stopped += 1
            except psutil.NoSuchProcess:
                pass
    deadline = time.monotonic() + 10
    while healthy(0.3) and time.monotonic() < deadline:
        time.sleep(0.3)
    return f"stopped {stopped} process(es)" if stopped else "not running"
