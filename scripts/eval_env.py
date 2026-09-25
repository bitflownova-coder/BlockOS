"""eval_env (docs/12 section 2): record the evaluation environment in evaluation/results/<run>/env.json.

CPU model, cores, RAM, Windows build, power plan, Python, Node, PostgreSQL, Hardhat and Solidity versions, the git
commit (and whether the tree was dirty), and the contract bytecode digest (every experiment deploys these exact
contracts on its own fresh node). No credential or host secret is recorded.
"""

from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))


def _run(cmd: list[str], cwd: Path | None = None) -> str:
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=60, cwd=cwd, check=False
        ).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"


def _cpu_model() -> str:
    try:
        import winreg

        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
        return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
    except OSError:
        return platform.processor()


def _postgres_version() -> str:
    try:
        from sqlalchemy import text

        from evaluation.harness import engine

        eng = engine()
        with eng.connect() as conn:
            return str(conn.execute(text("SHOW server_version")).scalar())
    except Exception as exc:  # recorded, not fatal
        return f"unavailable ({type(exc).__name__})"


def _contracts_digest() -> str:
    from blockos_core.hashing import sha256_hex

    parts = []
    for name in ("PublisherRegistry", "SoftwareRegistry", "AuditAnchor"):
        art = json.loads((REPO_ROOT / "contracts" / "artifacts" / "contracts" / f"{name}.sol" / f"{name}.json")
                         .read_text(encoding="utf-8"))  # fmt: skip
        parts.append(f"{name}:{art['bytecode']}")
    return sha256_hex("\n".join(parts).encode())


def collect() -> dict[str, Any]:
    import psutil

    config = (REPO_ROOT / "contracts" / "hardhat.config.ts").read_text(encoding="utf-8")
    solc = re.search(r'version:\s*"([^"]+)"', config)
    package = json.loads((REPO_ROOT / "contracts" / "package.json").read_text(encoding="utf-8"))
    hardhat = {**package.get("dependencies", {}), **package.get("devDependencies", {})}.get(
        "hardhat", "unknown"
    )
    npx = shutil.which("node") or "node"
    power = _run(["powercfg", "/getactivescheme"])
    status = _run(["git", "status", "--porcelain"], cwd=REPO_ROOT)
    return {
        "recordedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "cpuModel": _cpu_model(),
        "physicalCores": psutil.cpu_count(logical=False),
        "logicalCpus": psutil.cpu_count(logical=True),
        "ramGiB": round(psutil.virtual_memory().total / 1024**3, 1),
        "windows": f"{platform.system()} {platform.release()} build {platform.version()}",
        "powerPlan": power.split("(")[-1].rstrip(")") if "(" in power else power,
        "onAcPower": _ac_power(),
        "python": platform.python_version(),
        "node": _run([npx, "--version"]),
        "postgresql": _postgres_version(),
        "hardhat": hardhat,
        "solidity": solc.group(1) if solc else "unknown",
        "gitCommit": _run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT),
        "gitDirty": bool(status and status != "unavailable"),
        "contractsBytecodeSha256": _contracts_digest(),
        "seed": 20261005,
    }


def _ac_power() -> bool | None:
    import psutil

    battery = psutil.sensors_battery()
    return None if battery is None else bool(battery.power_plugged)


def write_env(path: Path) -> dict[str, Any]:
    env = collect()
    path.write_text(json.dumps(env, indent=2), encoding="utf-8")
    return env


if __name__ == "__main__":
    print(json.dumps(collect(), indent=2))
