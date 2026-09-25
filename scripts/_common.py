"""Shared helpers for BlockOS developer scripts (docs/14 section 9). Standard library only where possible."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
VENV_PY = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
ENV_FILE = REPO_ROOT / ".env"
ENV_EXAMPLE = REPO_ROOT / ".env.example"
FROZEN_VARS = (
    "BLOCKOS_RPC_URL",
    "BLOCKOS_DB_URL",
    "BLOCKOS_API_URL",
    "BLOCKOS_JWT_SECRET",
    "BLOCKOS_DEPLOYMENTS",
    "BLOCKOS_DATA_DIR",
    "BLOCKOS_DEVICE_ID",
    "BLOCKOS_KEYSTORE_PASS",
)
DATABASES = ("blockos_dev", "blockos_test", "blockos_eval")
DATA_SUBDIRS = ("staging", "quarantine", "spool", "logs", "keys", "reports", "demo-apps")
PORTS = {"dashboard": 5173, "backend": 8000, "postgresql": 5432, "hardhat": 8545}
CHAIN_ID = 31337


def load_env() -> dict[str, str]:
    """Return the frozen variables from the process environment, falling back to the repo .env file."""
    values: dict[str, str] = {}
    if ENV_FILE.exists():
        for raw in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    for name in FROZEN_VARS:
        if os.environ.get(name):
            values[name] = os.environ[name]
    return values


def db_url_for(base_url: str, database: str) -> str:
    """Return the same connection URL pointing at another database name."""
    parts = urlsplit(base_url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment))


def psycopg_dsn(sqlalchemy_url: str) -> str:
    """Convert a SQLAlchemy URL (postgresql+psycopg://) into a libpq URL."""
    return sqlalchemy_url.replace("postgresql+psycopg://", "postgresql://", 1)


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def which(name: str) -> str | None:
    return shutil.which(name)


def run(
    cmd: Sequence[str],
    cwd: Path | None = None,
    check: bool = False,
    env: dict[str, str] | None = None,
    capture: bool = True,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command. On Windows, npm/npx are resolved to their .cmd shims."""
    resolved = list(cmd)
    exe = shutil.which(resolved[0])
    if exe:
        resolved[0] = exe
    merged = {**os.environ, **(env or {})}
    return subprocess.run(
        resolved,
        cwd=cwd,
        check=check,
        env=merged,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
        timeout=timeout,
    )


def is_elevated() -> bool:
    if sys.platform != "win32":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    import ctypes

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


@dataclass
class Report:
    """A PASS / FAIL / WARN / SKIPPED / BLOCKED table printed by every checking script."""

    title: str
    rows: list[tuple[str, str, str]] = field(default_factory=list)

    def add(self, check: str, result: str, detail: str = "") -> None:
        self.rows.append((check, result, detail))

    def print(self) -> None:
        reconfigure = getattr(sys.stdout, "reconfigure", None)
        if reconfigure is not None:  # Windows consoles default to cp1252; spec texts contain e.g. U+2192
            reconfigure(encoding="utf-8", errors="replace")
        width = max([len(r[0]) for r in self.rows] + [5])
        print(f"\n== {self.title} ==")
        for check, result, detail in self.rows:
            print(f"  {check.ljust(width)}  {result:<8} {detail}")
        counts = {
            k: sum(1 for r in self.rows if r[1] == k) for k in ("PASS", "FAIL", "WARN", "SKIPPED", "BLOCKED")
        }
        print("  " + "  ".join(f"{k}={v}" for k, v in counts.items()))
        self._log()

    def _log(self) -> None:
        """docs/25 section 5.1: service "scripts" writes JSON lines to ./logs/scripts.jsonl (one per result row)."""
        try:
            from blockos_core.logging import service_logger
        except ImportError:  # bootstrap_dev's first phase runs before .venv (and blockos_core) exists
            return
        log = service_logger("scripts", REPO_ROOT / "logs")
        for check, result, detail in self.rows:
            log.info(
                "check",
                extra={"report": self.title, "check": check, "result": result, "detail": detail[:300]},
            )

    @property
    def failed(self) -> bool:
        return any(r[1] in ("FAIL", "BLOCKED") for r in self.rows)


def import_psycopg():  # type: ignore[no-untyped-def]
    """Import psycopg after selecting a driver that Windows Application Control allows."""
    from app.pgdriver import prepare_libpq

    prepare_libpq()
    import psycopg

    return psycopg
