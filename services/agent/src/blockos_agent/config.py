"""Agent configuration (docs/06 section 9, docs/14 environment contract).

Sources, lowest to highest precedence: frozen defaults -> <data_dir>/agent.toml -> environment variables ->
an explicit test override file (agent.test.toml, passed with --config; never used by the demo).
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_DATA_DIR = Path(r"C:\ProgramData\BlockOS")
INSTALLER_EXTENSIONS = (".exe", ".msi", ".msix", ".appx", ".cmd", ".bat", ".ps1")
IGNORED_SUFFIXES = (".crdownload", ".part", ".tmp", ".partial")
MAX_INSTALLER_BYTES = 2 * 1024**3
MANIFEST_SUFFIX = ".blockos.json"
PLACEHOLDER_SUFFIX = ".blockos-staged.txt"
AGENT_VERSION = "1.0.0"


@dataclass
class Timings:
    """Gatekeeper timings (docs/06 section 5). Only a test override file may change them."""

    stability_s: float = 2.0
    manifest_wait_s: float = 5.0
    move_retries: int = 3
    move_retry_delay_s: float = 1.0
    reverify_held_s: float = 60.0
    reverify_pending_s: float = 30.0
    block_poll_s: float = 5.0
    tick_s: float = 0.5
    upload_backoff_max_s: float = 300.0


@dataclass
class AgentConfig:
    device_id: str
    data_dir: Path
    watch_paths: list[Path]
    rpc_url: str
    api_url: str
    deployments: Path
    keystore_pass: str | None
    installer_extensions: tuple[str, ...] = INSTALLER_EXTENSIONS
    timings: Timings = field(default_factory=Timings)
    file_watch_paths: list[Path] = field(default_factory=list)  # [audit] (docs/06 section 9)
    disabled_collectors: tuple[str, ...] = ()  # collectors.disabled (single-host two-agent profile)

    @property
    def staging_dir(self) -> Path:
        return self.data_dir / "staging"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def spool_path(self) -> Path:
        return self.data_dir / "spool" / "agent.db"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def keystore_path(self) -> Path:
        return self.data_dir / "keys" / "agent" / "device.json"

    @property
    def lock_path(self) -> Path:
        return self.data_dir / "spool" / "agent.lock"

    def ensure_dirs(self) -> None:
        for path in (self.staging_dir, self.quarantine_dir, self.spool_path.parent, self.logs_dir,
                     self.keystore_path.parent):  # fmt: skip
            path.mkdir(parents=True, exist_ok=True)


def _expand(path: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(path)))


def _apply(cfg: dict[str, Any], data: dict[str, Any]) -> None:
    agent = data.get("agent", {})
    for key in (
        "device_id",
        "data_dir",
        "watch_paths",
        "installer_extensions",
        "rpc_url",
        "api_url",
        "deployments",
    ):
        if key in agent:
            cfg[key] = agent[key]
    if "timings" in data:
        cfg.setdefault("timings", {}).update(data["timings"])
    if "file_watch_paths" in data.get("audit", {}):
        cfg["file_watch_paths"] = data["audit"]["file_watch_paths"]
    if "disabled" in data.get("collectors", {}):
        cfg["disabled_collectors"] = data["collectors"]["disabled"]


def load_config(test_config: Path | None = None, env: dict[str, str] | None = None) -> AgentConfig:
    env = dict(os.environ if env is None else env)
    data_dir = _expand(env.get("BLOCKOS_DATA_DIR", str(DEFAULT_DATA_DIR)))
    cfg: dict[str, Any] = {
        "device_id": env.get("BLOCKOS_DEVICE_ID", ""),
        "data_dir": str(data_dir),
        "watch_paths": [r"%USERPROFILE%\Downloads"],
        "installer_extensions": list(INSTALLER_EXTENSIONS),
        "rpc_url": "http://127.0.0.1:8545",
        "api_url": "http://127.0.0.1:8000",
        "deployments": "deployments/localhost.json",
        "file_watch_paths": [
            r"%USERPROFILE%\Downloads",
            r"%USERPROFILE%\Documents\BlockOS-Watched",
            str(data_dir / "demo-apps"),
        ],  # docs/06 section 9 defaults
    }
    toml_path = data_dir / "agent.toml"
    if toml_path.is_file():
        _apply(cfg, tomllib.loads(toml_path.read_text(encoding="utf-8")))
    for key, var in (("device_id", "BLOCKOS_DEVICE_ID"), ("data_dir", "BLOCKOS_DATA_DIR"), ("rpc_url", "BLOCKOS_RPC_URL"),
                     ("api_url", "BLOCKOS_API_URL"), ("deployments", "BLOCKOS_DEPLOYMENTS")):  # fmt: skip
        if env.get(var):
            cfg[key] = env[var]
    if test_config is not None:
        _apply(cfg, tomllib.loads(test_config.read_text(encoding="utf-8")))
    return AgentConfig(
        device_id=str(cfg["device_id"]),
        data_dir=_expand(str(cfg["data_dir"])),
        watch_paths=[_expand(p) for p in cfg["watch_paths"]],
        rpc_url=str(cfg["rpc_url"]),
        api_url=str(cfg["api_url"]).rstrip("/"),
        deployments=_expand(str(cfg["deployments"])),
        keystore_pass=env.get("BLOCKOS_KEYSTORE_PASS") or None,
        installer_extensions=tuple(str(e).lower() for e in cfg["installer_extensions"]),
        timings=Timings(**cfg.get("timings", {})),
        file_watch_paths=[_expand(p) for p in cfg["file_watch_paths"]],
        disabled_collectors=tuple(cfg.get("disabled_collectors", ())),
    )
