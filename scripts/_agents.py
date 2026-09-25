"""Demo endpoint agents (docs/11 section 2.1, docs/06 section 9 single-host profile).

LAB-PC-01 uses the frozen default data directory; LAB-PC-02 uses <data dir>-LAB-PC-02. Their keys are the
LOCAL-TEST-ONLY fixture keystores, stored re-encrypted with the fixture passphrase.

Certification runs the real `blockos-agent run` in the background and drives it the way a user would: files
are dropped into the watched folder and `blockos install` is invoked. It watches a dedicated drop folder given by
an explicit test override (agent.test.toml, docs/06 section 9), never the user's real Downloads folder.
"""

from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from _common import REPO_ROOT, VENV_PY, load_env
from _demo import DATASET, call, key_path, login, wait_action
from blockos_agent.config import AgentConfig, load_config
from blockos_agent.enroll import enroll
from blockos_agent.spool import Spool, StagedFile

Row = tuple[str, str, str]
DEVICES = ("LAB-PC-01", "LAB-PC-02")
AGENT_STATE_DIRS = ("spool", "staging", "quarantine", "keys/agent")


def _ok(cond: bool) -> str:
    return "PASS" if cond else "FAIL"


def base_data_dir() -> Path:
    return Path(load_env().get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))


def data_dir(device: str) -> Path:
    base = base_data_dir()
    return base if device == "LAB-PC-01" else Path(f"{base}-{device}")


def drop_dir(device: str) -> Path:
    return data_dir(device) / "certify-drop"


def agent_env(device: str) -> dict[str, str]:
    env = load_env()
    deployments = Path(env.get("BLOCKOS_DEPLOYMENTS", "deployments/localhost.json"))
    if not deployments.is_absolute():
        deployments = REPO_ROOT / deployments
    return {
        **os.environ,
        "BLOCKOS_DATA_DIR": str(data_dir(device)),
        "BLOCKOS_DEVICE_ID": device,
        "BLOCKOS_KEYSTORE_PASS": str(DATASET["fixtureKeyPassphrase"]),  # LOCAL-TEST-ONLY fixture passphrase
        "BLOCKOS_RPC_URL": env.get("BLOCKOS_RPC_URL", "http://127.0.0.1:8545"),
        "BLOCKOS_API_URL": env.get("BLOCKOS_API_URL", "http://127.0.0.1:8000"),
        "BLOCKOS_DEPLOYMENTS": str(deployments),
    }


def watched_dir(device: str) -> Path:
    """Certification's audit folder (DEMO-7 step 1), in place of Documents\\BlockOS-Watched."""
    return data_dir(device) / "certify-watched"


def test_config(device: str) -> Path:
    """The explicit certification override: the gatekeeper watches only the dedicated drop folder and the watchdog
    collector only the certification audit folder, never the operator's real Downloads or Documents."""
    path = data_dir(device) / "agent.test.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    watched_dir(device).mkdir(parents=True, exist_ok=True)
    folder = str(drop_dir(device)).replace("\\", "\\\\")
    audit = str(watched_dir(device)).replace("\\", "\\\\")
    path.write_text(f'[agent]\nwatch_paths = ["{folder}"]\n\n[audit]\nfile_watch_paths = ["{audit}"]\n',
                    encoding="utf-8")  # fmt: skip
    return path


def config(device: str) -> AgentConfig:
    return load_config(test_config(device), env=agent_env(device))


def wipe(device: str) -> str:
    """A fresh chain invalidates the agent's spool and staging (reset_demo). keys/backend is never touched."""
    root = data_dir(device)
    removed = []
    for sub in AGENT_STATE_DIRS:
        target = root / sub
        if target.exists():
            shutil.rmtree(target, onerror=_force_remove)
            removed.append(sub)
    for name in ("agent.test.toml",):
        (root / name).unlink(missing_ok=True)
    shutil.rmtree(drop_dir(device), ignore_errors=True)
    shutil.rmtree(watched_dir(device), ignore_errors=True)  # DEMO-7 files must be new, not rewrites
    return ", ".join(removed) or "nothing to remove"


def _force_remove(func: Any, path: str, _exc: Any) -> None:
    os.chmod(path, stat.S_IWRITE)  # staged files are read-only by design
    func(path)


def uninstall_novaeditor() -> str:
    """Stage 0: NovaEditor uninstalled (docs/11 section 2.4) - undo what the harmless demo installer wrote."""
    import winreg

    removed = []
    try:
        winreg.DeleteKey(
            winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\NovaEditor"
        )
        removed.append("HKCU Uninstall\\NovaEditor")
    except FileNotFoundError:
        pass
    app_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "BlockOS" / "demo-apps" / "NovaEditor"
    if app_dir.exists():
        shutil.rmtree(app_dir)
        removed.append(str(app_dir))
    return ", ".join(removed) or "not installed"


def enrol(device: str) -> list[Row]:
    """WF-08 with the real agent code: `enroll` (fixture key) -> SYS approves with the fingerprint -> APPROVED."""
    cfg = config(device)
    keystore = key_path(device)
    status = enroll(cfg, import_keystore=keystore, wait=False, out=lambda _line: None)
    rows: list[Row] = []
    if status == "PENDING_ENROLMENT":
        token = login("sysadmin")
        pending = [r for r in call("GET", "/devices/enrollment-requests?status=PENDING_ENROLMENT", token)["items"]
                   if r["deviceId"] == device]  # fmt: skip
        if len(pending) != 1:
            return [(f"{device} enrolment request", "FAIL", f"{len(pending)} pending requests")]
        req = pending[0]
        action = call("POST", f"/devices/enrollment-requests/{req['id']}/approve", token,
                      {"confirmFingerprint": req["keyFingerprint"]}, idempotent=True)  # fmt: skip
        action = wait_action(token, action["id"])
        rows.append((f"{device} enrollDevice CONFIRMED", _ok(action["status"] == "CONFIRMED"),
                     f"tx {action.get('txHash')}"))  # fmt: skip
    final = enroll(cfg, wait=True, poll_s=0.5, timeout_s=30, out=lambda _line: None)
    spool = Spool(cfg.spool_path)
    try:
        epoch = spool.get("epoch")
    finally:
        spool.close()
    rows.append((f"{device} agent enrolled", _ok(final == "APPROVED" and epoch == "1"), f"epoch {epoch}"))
    return rows


class AgentProcess:
    """`blockos-agent run` in the background (its own console group, so Ctrl+Break stops it cleanly)."""

    def __init__(self, device: str) -> None:
        self.device = device
        self.cfg = config(device)
        drop_dir(device).mkdir(parents=True, exist_ok=True)
        log = data_dir(device) / "logs" / "agent-certify.out"
        log.parent.mkdir(parents=True, exist_ok=True)
        self._log = log.open("w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [str(VENV_PY), "-m", "blockos_agent.cli", "--config", str(test_config(device)), "run"],
            env=agent_env(device), stdout=self._log, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )  # fmt: skip
        deadline = time.monotonic() + 30
        while not self.cfg.lock_path.exists():
            if self.proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"agent {device} did not start (see {log})")
            time.sleep(0.2)

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self._log.close()

    def staged(self) -> list[StagedFile]:
        spool = Spool(self.cfg.spool_path)
        try:
            return spool.all_staged()
        finally:
            spool.close()

    def wait_new(self, known: set[str], states: tuple[str, ...], timeout: float = 30.0) -> StagedFile:
        """The next staged file not in `known` that reaches one of `states`."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for row in self.staged():
                if row.staging_id not in known and row.state in states:
                    return row
            time.sleep(0.3)
        raise TimeoutError(f"no new staged file reached {states} on {self.device}")

    def wait_state(self, staging_id: str, states: tuple[str, ...], timeout: float = 70.0) -> StagedFile:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            row = next((r for r in self.staged() if r.staging_id == staging_id), None)
            if row is not None and row.state in states:
                return row
            time.sleep(0.3)
        raise TimeoutError(f"{staging_id} did not reach {states}")

    def cli(self, *args: str) -> tuple[int, str]:
        """`blockos-agent ...` / `blockos install ...` exactly as an operator would run them."""
        proc = subprocess.run(
            [str(VENV_PY), "-c", "import sys; from blockos_agent.cli import agent_main, install_main;"
             " f = install_main if sys.argv[1] == 'install' else agent_main; sys.exit(f(sys.argv[2:]"
             " if sys.argv[1] == 'install' else sys.argv[1:]))", *args],
            env=agent_env(self.device), capture_output=True, text=True, timeout=180, check=False,
        )  # fmt: skip
        return proc.returncode, (proc.stdout + proc.stderr).strip()

    def install(self, target: str) -> tuple[int, str]:
        return self.cli("install", "--config", str(test_config(self.device)), target)


def python() -> str:
    return sys.executable
