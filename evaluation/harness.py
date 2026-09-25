"""Shared evaluation plumbing (docs/12 section 2): run folders, CSV output, statistics, isolated chain nodes and the
dedicated `blockos_eval` database.

Nothing here computes a verdict, a hash chain or a Merkle root: experiments call blockos_core for those (docs/24
golden rules). This module only measures, isolates and records.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import socket
import stat
import subprocess
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlsplit, urlunsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
RESULTS = REPO_ROOT / "evaluation" / "results"
SEED = 20261005  # docs/12 section 2 (fixed RNG seed)
WARMUP = 50
RUNS = 1000
EVAL_DB = "blockos_eval"
T = TypeVar("T")


# ------------------------------------------------------------------ run folder and raw data
@dataclass
class Run:
    """One evaluation run: evaluation/results/<run>/ with env.json, <experiment>/*.csv and DEVIATIONS.md.

    `smoke` shrinks every size (runs, events, durations) so the pytest smoke tests (TEST-PERF-*) exercise the same
    code paths quickly; a smoke run is never a result and is written under a temporary folder."""

    root: Path
    smoke: bool = False
    seed: int = SEED
    notes: list[str] = field(default_factory=list)

    @classmethod
    def create(cls, name: str | None = None, *, smoke: bool = False, base: Path | None = None) -> Run:
        stamp = name or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        root = (base or RESULTS) / stamp
        root.mkdir(parents=True, exist_ok=True)
        return cls(root, smoke)

    def dir(self, experiment: str) -> Path:
        path = self.root / experiment
        path.mkdir(parents=True, exist_ok=True)
        return path

    def size(self, full: int, smoke: int) -> int:
        return smoke if self.smoke else full

    def write_csv(self, experiment: str, name: str, rows: Iterable[dict[str, Any]]) -> Path:
        rows = list(rows)
        path = self.dir(experiment) / f"{name}.csv"
        with path.open("w", newline="", encoding="utf-8") as fh:
            if rows:
                writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
        return path

    def write_json(self, experiment: str, name: str, data: Any) -> Path:
        path = self.dir(experiment) / f"{name}.json"
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        return path

    def deviation(self, experiment: str, text: str) -> None:
        """docs/12 section 2: any departure from the frozen methodology is recorded, never hidden."""
        path = self.root / "DEVIATIONS.md"
        if not path.exists():
            path.write_text("# Deviations from the docs/12 methodology\n\n", encoding="utf-8")
        with path.open("a", encoding="utf-8") as fh:
            fh.write(f"- **{experiment}:** {text}\n")


def rmtree(path: Path) -> None:
    """Remove a work folder, including the agent's read-only staged files (staging is read-only by design)."""

    def force(func: Callable[[str], object], target: str, _exc: object) -> None:
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if path.exists():
        shutil.rmtree(path, onexc=force)


def timed_ns(fn: Callable[[], T]) -> tuple[T, int]:
    started = time.perf_counter_ns()
    value = fn()
    return value, time.perf_counter_ns() - started


# ------------------------------------------------------------------ isolated chain node
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Node:
    """A Hardhat node of its own on a free port (docs/12 section 2: a fresh node per experiment). The development
    node on 8545 is never touched."""

    def __init__(self, log_dir: Path) -> None:
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.log_dir = log_dir
        self.proc: subprocess.Popen[bytes] | None = None

    def up(self) -> bool:
        from web3 import Web3

        try:
            return int(Web3(Web3.HTTPProvider(self.url, request_kwargs={"timeout": 2})).eth.chain_id) == 31337
        except Exception:
            return False

    def start(self) -> Node:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        npx = shutil.which("npx") or "npx"
        log = (self.log_dir / f"hardhat-{self.port}-{time.monotonic_ns()}.log").open("wb")
        self.proc = subprocess.Popen(
            [npx, "hardhat", "node", "--hostname", "127.0.0.1", "--port", str(self.port)],
            cwd=REPO_ROOT / "contracts", stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )  # fmt: skip
        deadline = time.monotonic() + 90
        while not self.up():
            if time.monotonic() > deadline:
                raise RuntimeError(f"hardhat node on {self.port} did not start")
            time.sleep(0.5)
        return self

    def stop(self) -> None:
        import psutil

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

    def restart(self) -> Node:
        self.stop()
        return self.start()


@contextmanager
def fresh_node(log_dir: Path) -> Iterator[Node]:
    node = Node(log_dir).start()
    try:
        yield node
    finally:
        node.stop()


# ------------------------------------------------------------------ the dedicated evaluation database
def eval_db_url(database: str = EVAL_DB) -> str:
    """BLOCKOS_DB_URL with the database swapped (credentials stay in .env, never on a command line or in results)."""
    from dotenv import load_dotenv

    load_dotenv(REPO_ROOT / ".env", override=False)
    base = os.environ.get("BLOCKOS_DB_URL", "")
    if not base or "CHANGE_ME" in base:
        raise RuntimeError("BLOCKOS_DB_URL is not configured (.env)")
    parts = urlsplit(base)
    return urlunsplit((parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment))


def engine(database: str = EVAL_DB) -> Any:
    """A SQLAlchemy engine for an evaluation database, through the backend's Windows-safe driver selection."""
    from app.db import make_engine

    return make_engine(eval_db_url(database))


def migrate(database: str = EVAL_DB) -> None:
    """Bring an evaluation database to the current schema (the same Alembic migrations as the product)."""
    import sys

    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",
                    f"url={eval_db_url(database)}", "upgrade", "head"], cwd=REPO_ROOT, check=True,
                   capture_output=True)  # fmt: skip
