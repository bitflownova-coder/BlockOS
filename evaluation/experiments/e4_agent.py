"""E4 — agent overhead (docs/12 section 3, TEST-PERF-007; NFR-002 CPU < 5 % idle, NFR-003 RSS < 150 MB idle).

The real `blockos-agent run` process on the isolated stack, sampled at 1 Hz with psutil: CPU % raw and normalised by
the logical CPU count, RSS in MB. Conditions: idle (no activity) and load (evaluation/load/agent_load.py), 10 min
each, 3 runs per condition. The collectors enabled are recorded from the agent's heartbeat (API-DEV-02).
"""

from __future__ import annotations

import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import psutil
from blockos_core import ids
from blockos_core.hashing import from_hex, sha256_file
from blockos_core.signing import address_of

from evaluation.harness import Run, rmtree
from evaluation.load.agent_load import AgentLoad
from evaluation.stack import EvalStack

NAME = "E4"
DEVICE = "EVAL-E4"
DURATION_S = 600
RUNS_PER_CONDITION = 3
SETTLE_S = 30


def _approved_installer(stack: EvalStack, path: Path) -> None:
    """An approved release on the isolated chain for the per-minute installer verification."""
    chain = stack.chain
    assert chain is not None
    path.write_bytes(b"MZ" + b"\x00" * 4094)  # a 4 KB stand-in; never executed (the agent only verifies it)
    key = chain.new_key()
    chain.admin_tx("PublisherRegistry", "registerPublisher", ids.to_bytes32("PUB-E4"), "E4", b"\x00" * 32,
                   address_of(key))  # fmt: skip
    chain.key_tx(key, "SoftwareRegistry", "registerSoftware", ids.to_bytes32("SW-E4"), ids.to_bytes32("PUB-E4"),
                 "E4 installer")  # fmt: skip
    rk = chain.register_release(key, "SW-E4", 1, "1.0.0", sha256_file(path), ids.ZERO32)
    chain.admin_tx("SoftwareRegistry", "approveRelease", from_hex(rk, 32))


def _config_file(cfg: Any, drop: Path, audited: Path) -> Path:
    path = cfg.data_dir / "agent.eval.toml"
    esc = lambda p: str(p).replace("\\", "\\\\")  # noqa: E731
    path.write_text(f'[agent]\nwatch_paths = ["{esc(drop)}"]\n\n[audit]\nfile_watch_paths = ["{esc(audited)}"]\n',
                    encoding="utf-8")  # fmt: skip
    return path


def _tree(root: psutil.Process) -> list[psutil.Process]:
    """The agent is the whole process tree: on Windows a venv's python.exe is a launcher that runs the real
    interpreter as its child, so sampling only the launcher would measure almost nothing."""
    try:
        return [root, *root.children(recursive=True)]
    except psutil.NoSuchProcess:
        return []


def sample(root: psutil.Process, seconds: int, condition: str, run_no: int) -> list[dict[str, Any]]:
    cpus = psutil.cpu_count(logical=True) or 1
    procs = {p.pid: p for p in _tree(root)}
    for p in procs.values():
        p.cpu_percent(None)  # prime each counter
    rows: list[dict[str, Any]] = []
    started = time.monotonic()
    for t in range(seconds):
        time.sleep(max(0.0, started + t + 1 - time.monotonic()))
        raw = rss = 0.0
        for p in _tree(root):
            p = procs.setdefault(p.pid, p)
            try:
                raw += p.cpu_percent(None)
                rss += p.memory_info().rss
            except psutil.NoSuchProcess:
                continue
        rows.append({"condition": condition, "run": run_no, "t_s": t + 1, "cpu_raw_pct": raw,
                     "cpu_norm_pct": raw / cpus, "rss_mb": rss / 1024**2, "processes": len(procs)})  # fmt: skip
    return rows


def main(run: Run) -> None:
    duration = run.size(DURATION_S, 5)
    runs = run.size(RUNS_PER_CONDITION, 1)
    settle = run.size(SETTLE_S, 1)
    work = run.root / "_work" / NAME
    stack = EvalStack(work).start()
    agent: subprocess.Popen[bytes] | None = None
    log: Any = None
    rows: list[dict[str, Any]] = []
    loads: list[dict[str, Any]] = []
    try:
        drop, audited, procs = work / "drop", work / "audited", work / "procs"
        for d in (drop, audited, procs):
            d.mkdir(parents=True, exist_ok=True)
        installer = work / "setup-eval.exe"
        _approved_installer(stack, installer)
        cfg = stack.agent_config(DEVICE, [drop], [audited])
        stack.enrol(cfg)
        log = (work / "agent.out").open("wb")
        agent = subprocess.Popen(
            [sys.executable, "-m", "blockos_agent.cli", "--config", str(_config_file(cfg, drop, audited)), "run"],
            env=stack.agent_env(cfg), stdout=log, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )  # fmt: skip
        deadline = time.monotonic() + 60
        while not cfg.lock_path.exists():
            if agent.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"the agent did not start (see {work / 'agent.out'})")
            time.sleep(0.2)
        proc = psutil.Process(agent.pid)
        time.sleep(settle)
        for _ in range(60):  # the first heartbeat carries the collector matrix
            device = stack.get(f"/devices/{DEVICE}")
            if device.get("collectors"):
                break
            time.sleep(1)
        run.write_json(NAME, "collectors", {"collectors": device.get("collectors"), "elevated": _elevated(),
                                            "health": device.get("healthStatus")})  # fmt: skip
        for run_no in range(1, runs + 1):
            rows += sample(proc, duration, "idle", run_no)
            load = AgentLoad(audited, drop, procs, installer).start()
            rows += sample(proc, duration, "load", run_no)
            counts = load.stop()
            loads.append({"run": run_no, "file_events": counts.file_events, "process_starts": counts.process_starts,
                          "installer_drops": counts.installer_drops, "errors": len(counts.errors),
                          "duration_s": duration})  # fmt: skip
            time.sleep(settle)  # let the load drain before the next idle window
    finally:
        if agent is not None and agent.poll() is None:
            agent.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
            try:
                agent.wait(timeout=30)
            except subprocess.TimeoutExpired:
                agent.kill()
        if log is not None:
            log.close()
        stack.stop()
        rmtree(work)
        run.write_csv(
            NAME, "samples", rows
        )  # saved even if a later step fails: an hour of samples is never lost
        run.write_csv(NAME, "load_counts", loads)
    run.deviation(NAME, "process starts run a copy of whoami.exe from a sibling folder of the gatekeeper's drop "
                  "folder: an executable placed in the drop folder is staged (moved) by design, so it cannot be "
                  "started from there. One agent process serves all runs; each load window is followed by a settle "
                  f"period of {settle} s before the next idle window. psutil samples the agent's whole process tree: "
                  "a venv python.exe is a launcher whose child is the real interpreter (the launcher adds a few MB).")  # fmt: skip
    if not _elevated():
        run.deviation(NAME, "the session was not elevated: the Security-log and process (WMI) collectors run "
                      "DISABLED_NO_PRIVILEGE (docs/06), so their cost is not included; see collectors.json.")  # fmt: skip


def _elevated() -> bool:
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False
