"""check_env (T-M0-07, docs/14 section 1): verify the frozen development environment.

Read-only. It never changes system or security settings. The audit policy is only reported.
Exit code 0 when no check FAILs.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

from _common import (
    CHAIN_ID,
    DATA_SUBDIRS,
    DATABASES,
    FROZEN_VARS,
    PORTS,
    REPO_ROOT,
    VENV_PY,
    Report,
    db_url_for,
    import_psycopg,
    is_elevated,
    load_env,
    port_open,
    psycopg_dsn,
    run,
    which,
)


def _version(cmd: list[str]) -> str | None:
    if not which(cmd[0]):
        return None
    proc = run(cmd)
    return (proc.stdout or proc.stderr).strip() if proc.returncode == 0 else None


def check_tools(rep: Report) -> None:
    rep.add("python>=3.11", "PASS" if sys.version_info >= (3, 11) else "FAIL", sys.version.split()[0])
    rep.add(
        ".venv",
        "PASS" if VENV_PY.exists() else "FAIL",
        str(VENV_PY) if VENV_PY.exists() else "run bootstrap_dev",
    )
    node = _version(["node", "--version"])
    major = int(re.findall(r"\d+", node)[0]) if node else 0
    rep.add("node>=20", "PASS" if major >= 20 else "FAIL", node or "not found")
    git = _version(["git", "--version"])
    rep.add("git", "PASS" if git else "FAIL", git or "not found")
    hh = REPO_ROOT / "contracts" / "node_modules" / "hardhat" / "package.json"
    if hh.exists():
        version = json.loads(hh.read_text(encoding="utf-8"))["version"]
        rep.add("hardhat 2.x", "PASS" if version.startswith("2.") else "FAIL", version)
    else:
        rep.add("hardhat 2.x", "FAIL", "contracts/node_modules missing (npm ci)")
    cfg = (REPO_ROOT / "contracts" / "hardhat.config.ts").read_text(encoding="utf-8")
    pinned = re.search(r'version:\s*"(0\.8\.\d+)"', cfg)
    rep.add(
        "solidity pinned", "PASS" if pinned else "FAIL", pinned.group(1) if pinned else "no exact version"
    )
    dash = REPO_ROOT / "dashboard" / "node_modules" / "react" / "package.json"
    rep.add(
        "dashboard deps", "PASS" if dash.exists() else "FAIL", "" if dash.exists() else "npm ci in dashboard"
    )


def check_env_vars(rep: Report, env: dict[str, str]) -> None:
    missing = [v for v in FROZEN_VARS if not env.get(v)]
    rep.add("env vars (8 frozen)", "FAIL" if missing else "PASS", ", ".join(missing) or ".env / environment")
    placeholders = [v for v in FROZEN_VARS if "CHANGE_ME" in env.get(v, "")]
    if placeholders:
        rep.add("env placeholders", "WARN", "still CHANGE_ME: " + ", ".join(placeholders))


def check_ports(rep: Report) -> None:
    for name, port in PORTS.items():
        listening = port_open(port)
        if name == "postgresql":
            rep.add(
                f"port {port} ({name})",
                "PASS" if listening else "FAIL",
                "listening" if listening else "PostgreSQL not listening",
            )
        else:
            rep.add(
                f"port {port} ({name})", "PASS", "in use (expected when running)" if listening else "free"
            )


def check_chain(rep: Report, env: dict[str, str]) -> None:
    url = env.get("BLOCKOS_RPC_URL", "http://127.0.0.1:8545")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode()
    try:
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})  # noqa: S310
        with urllib.request.urlopen(req, timeout=2) as resp:  # noqa: S310 - local dev RPC
            chain_id = int(json.loads(resp.read())["result"], 16)
        rep.add("hardhat chainId", "PASS" if chain_id == CHAIN_ID else "FAIL", str(chain_id))
    except OSError:
        rep.add("hardhat chainId", "WARN", "node not running (bootstrap_dev starts it)")


def check_postgres(rep: Report, env: dict[str, str]) -> None:
    base = env.get("BLOCKOS_DB_URL")
    if not base:
        rep.add("postgresql", "FAIL", "BLOCKOS_DB_URL missing")
        return
    try:
        psycopg = import_psycopg()
    except ImportError:
        rep.add("postgresql", "FAIL", "psycopg not installed in .venv")
        return
    try:
        with psycopg.connect(psycopg_dsn(db_url_for(base, "postgres")), connect_timeout=3) as conn:
            version = int(conn.execute("SHOW server_version_num").fetchone()[0])  # type: ignore[index]
            rep.add("postgresql>=16", "PASS" if version >= 160000 else "FAIL", str(version))
            existing = {r[0] for r in conn.execute("SELECT datname FROM pg_database").fetchall()}
        for db in DATABASES:
            rep.add(
                f"database {db}",
                "PASS" if db in existing else "WARN",
                "exists" if db in existing else "missing (bootstrap_dev creates it)",
            )
    except Exception as exc:
        rep.add("postgresql>=16", "FAIL", f"cannot connect: {str(exc).splitlines()[0][:90]}")


def check_data_dir(rep: Report, env: dict[str, str]) -> None:
    data_dir = Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))
    missing = [d for d in DATA_SUBDIRS if not (data_dir / d).is_dir()]
    rep.add(
        "data directory",
        "FAIL" if missing else "PASS",
        f"{data_dir} missing: {', '.join(missing)}" if missing else str(data_dir),
    )


def report_audit_policy(rep: Report) -> None:
    """Read-only report (docs/06 section 4). BlockOS never changes audit policy."""
    if not is_elevated():
        rep.add(
            "audit policy (report)",
            "WARN",
            "not elevated: cannot read auditpol; Security-log collectors need admin",
        )
        return
    proc = run(["auditpol", "/get", "/subcategory:Logon,Audit Policy Change,Special Logon"])
    detail = " | ".join(line.strip() for line in proc.stdout.splitlines() if "  " in line.strip())[:160]
    rep.add(
        "audit policy (report)",
        "PASS" if proc.returncode == 0 else "WARN",
        detail or proc.stderr.strip()[:120],
    )


def main() -> int:
    env = load_env()
    rep = Report("check_env")
    check_tools(rep)
    check_env_vars(rep, env)
    check_ports(rep)
    check_chain(rep, env)
    check_postgres(rep, env)
    check_data_dir(rep, env)
    report_audit_policy(rep)
    rep.print()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
