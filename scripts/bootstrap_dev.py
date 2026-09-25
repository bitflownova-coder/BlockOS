"""bootstrap_dev (T-M0-08, docs/14 section 9): one command to a clean, runnable development environment.

Idempotent. Each run:
  1. installs Python and Node dependencies,
  2. generates .env from .env.example (random JWT secret and keystore passphrase) if it is missing,
  3. creates C:\\ProgramData\\BlockOS and its subfolders (keys ACL hardened when elevated),
  4. creates the databases blockos_dev / blockos_test / blockos_eval and migrates them,
  5. starts the Hardhat node (chainId 31337).

Steps added by later milestones (per docs/14 section 9): deploy contracts (M1), backend keys and
CUSTODY-LOG enrolment (M2/M6), indexer catch-up (M2).

Prerequisite for native PostgreSQL: a login role with CREATEDB whose credentials are in BLOCKOS_DB_URL, e.g.
  CREATE ROLE blockos LOGIN CREATEDB PASSWORD '<password>';
"""

from __future__ import annotations

import argparse
import getpass
import secrets
import subprocess
import sys
from pathlib import Path

from _chain import deploy_contracts, export_dev_relayer, start_node
from _common import (
    DATA_SUBDIRS,
    DATABASES,
    ENV_EXAMPLE,
    ENV_FILE,
    REPO_ROOT,
    VENV_PY,
    Report,
    db_url_for,
    import_psycopg,
    is_elevated,
    load_env,
    psycopg_dsn,
    run,
)


def ensure_python(rep: Report, skip_install: bool) -> None:
    if not VENV_PY.exists():
        proc = run([sys.executable, "-m", "venv", str(REPO_ROOT / ".venv")])
        if proc.returncode != 0:
            rep.add("python venv", "FAIL", proc.stderr.strip()[:120])
            return
    if skip_install:
        rep.add("python deps", "SKIPPED", "--skip-install")
        return
    proc = run(
        [
            str(VENV_PY),
            "-m",
            "pip",
            "install",
            "--quiet",
            "-r",
            "requirements-dev.txt",
            "-r",
            "requirements-dev.in",
        ],
        cwd=REPO_ROOT,
        timeout=1800,
    )
    rep.add(
        "python deps",
        "PASS" if proc.returncode == 0 else "FAIL",
        "" if proc.returncode == 0 else (proc.stderr or "").strip()[-160:],
    )


def ensure_node(rep: Report, skip_install: bool) -> None:
    for folder in ("contracts", "dashboard"):
        if skip_install and (REPO_ROOT / folder / "node_modules").exists():
            rep.add(f"npm ci {folder}", "SKIPPED", "--skip-install")
            continue
        proc = run(["npm", "ci", "--no-audit", "--no-fund"], cwd=REPO_ROOT / folder, timeout=1800)
        rep.add(
            f"npm ci {folder}",
            "PASS" if proc.returncode == 0 else "FAIL",
            "" if proc.returncode == 0 else (proc.stderr or "").strip()[-160:],
        )


def ensure_env_file(rep: Report) -> None:
    if ENV_FILE.exists():
        rep.add(".env", "PASS", "exists (unchanged)")
        return
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    text = text.replace(
        "BLOCKOS_JWT_SECRET=CHANGE_ME_generated_by_bootstrap_dev",
        f"BLOCKOS_JWT_SECRET={secrets.token_urlsafe(48)}",
    )
    text = text.replace(
        "BLOCKOS_KEYSTORE_PASS=CHANGE_ME", f"BLOCKOS_KEYSTORE_PASS={secrets.token_urlsafe(24)}"
    )
    ENV_FILE.write_text(text, encoding="utf-8")
    rep.add(".env", "WARN", "generated; set the PostgreSQL password in BLOCKOS_DB_URL")


def ensure_data_dir(rep: Report, env: dict[str, str]) -> None:
    data_dir = Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))
    try:
        for sub in DATA_SUBDIRS:
            (data_dir / sub).mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        rep.add("data directory", "FAIL", str(exc)[:120])
        return
    rep.add("data directory", "PASS", str(data_dir))
    keys = data_dir / "keys"
    if is_elevated():
        user = getpass.getuser()
        proc = run(
            [
                "icacls",
                str(keys),
                "/inheritance:r",
                "/grant:r",
                "Administrators:(OI)(CI)F",
                "SYSTEM:(OI)(CI)F",
                f"{user}:(OI)(CI)RX",
            ]
        )
        rep.add(
            "keys ACL", "PASS" if proc.returncode == 0 else "FAIL", "Administrators/SYSTEM full, user read"
        )
    else:
        rep.add(
            "keys ACL",
            "WARN",
            "not elevated: ACL hardening skipped (docs/06 section 10); keystores stay encrypted",
        )


def ensure_databases(rep: Report, env: dict[str, str]) -> None:
    base = env.get("BLOCKOS_DB_URL", "")
    if not base or "CHANGE_ME" in base:
        rep.add("databases", "BLOCKED", "set a real password in BLOCKOS_DB_URL (.env)")
        return
    psycopg = import_psycopg()

    try:
        with psycopg.connect(
            psycopg_dsn(db_url_for(base, "postgres")), autocommit=True, connect_timeout=5
        ) as conn:
            existing = {r[0] for r in conn.execute("SELECT datname FROM pg_database").fetchall()}
            for db in DATABASES:
                if db not in existing:
                    conn.execute(f"CREATE DATABASE \"{db}\" ENCODING 'UTF8' TEMPLATE template0")
    except Exception as exc:
        rep.add("databases", "FAIL", f"BLK-DB-001 {str(exc).splitlines()[0][:110]}")
        return
    rep.add("databases", "PASS", ", ".join(DATABASES))
    for db in DATABASES:
        proc = run(
            [
                str(VENV_PY),
                "-m",
                "alembic",
                "-c",
                "services/backend/alembic.ini",
                "-x",
                f"url={db_url_for(base, db)}",
                "upgrade",
                "head",
            ],
            cwd=REPO_ROOT,
            timeout=300,
        )
        rep.add(
            f"migrate {db}",
            "PASS" if proc.returncode == 0 else "FAIL",
            "head" if proc.returncode == 0 else proc.stderr.strip()[-160:],
        )


def ensure_chain(rep: Report, env: dict[str, str]) -> None:
    data_dir = Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))
    try:
        rep.add("hardhat node", "PASS", start_node(data_dir))
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        rep.add("hardhat node", "FAIL", str(exc)[:160])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--skip-install", action="store_true", help="reuse existing .venv and node_modules")
    parser.add_argument("--python-ready", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    rep = Report("bootstrap_dev")
    if not args.python_ready:
        ensure_python(rep, args.skip_install)
        if rep.failed:
            rep.print()
            return 1
        if Path(sys.executable).resolve() != VENV_PY.resolve():
            # A fresh clone starts under the system interpreter. Continue inside .venv, where psycopg
            # and the backend package are installed.
            rep.print()
            forwarded = ["--python-ready", *(["--skip-install"] if args.skip_install else [])]
            return run([str(VENV_PY), __file__, *forwarded], capture=False).returncode
    ensure_node(rep, args.skip_install)
    ensure_env_file(rep)
    env = load_env()
    ensure_data_dir(rep, env)
    ensure_databases(rep, env)
    ensure_chain(rep, env)
    if any(r[0].startswith(("hardhat node", "start hardhat node")) and r[1] == "PASS" for r in rep.rows):
        ok, detail = deploy_contracts()
        rep.add("deploy contracts", "PASS" if ok else "FAIL", detail)
        ok, detail = export_dev_relayer(env)
        rep.add("dev relayer keystore", "PASS" if ok else "FAIL", detail)
    else:
        rep.add("deploy contracts", "BLOCKED", "hardhat node not running")
    rep.print()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
