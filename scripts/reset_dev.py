"""reset_dev (T-M0-08, docs/14 section 9): return the development environment to a clean state.

Drops and recreates blockos_dev / blockos_test / blockos_eval and migrates them, restarts the
Hardhat node (fresh chain), and clears the runtime folders staging, quarantine and spool under
BLOCKOS_DATA_DIR. It never needs manual SQL (docs/04 section 8). Keys, logs and reports are kept.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from _chain import deploy_contracts, export_dev_relayer, start_node, stop_node
from _common import (
    DATABASES,
    REPO_ROOT,
    VENV_PY,
    Report,
    db_url_for,
    import_psycopg,
    load_env,
    psycopg_dsn,
    run,
)

CLEARED_SUBDIRS = ("staging", "quarantine", "spool")


def reset_databases(rep: Report, base: str) -> None:
    psycopg = import_psycopg()

    try:
        with psycopg.connect(
            psycopg_dsn(db_url_for(base, "postgres")), autocommit=True, connect_timeout=5
        ) as conn:
            for db in DATABASES:
                conn.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                    (db,),
                )
                conn.execute(f'DROP DATABASE IF EXISTS "{db}"')
                conn.execute(f"CREATE DATABASE \"{db}\" ENCODING 'UTF8' TEMPLATE template0")
    except Exception as exc:
        rep.add("recreate databases", "FAIL", f"BLK-DB-001 {str(exc).splitlines()[0][:110]}")
        return
    rep.add("recreate databases", "PASS", ", ".join(DATABASES))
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


def clear_runtime(rep: Report, data_dir: Path) -> None:
    for sub in CLEARED_SUBDIRS:
        folder = data_dir / sub
        if folder.is_dir():
            for child in folder.iterdir():
                if child.is_dir():
                    shutil.rmtree(child)
                else:
                    child.unlink()
        folder.mkdir(parents=True, exist_ok=True)
    rep.add("clear runtime folders", "PASS", ", ".join(CLEARED_SUBDIRS))


def main() -> int:
    env = load_env()
    rep = Report("reset_dev")
    from _backend import stop as stop_backend

    rep.add(
        "stop backend", "PASS", stop_backend(Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS")))
    )
    base = env.get("BLOCKOS_DB_URL", "")
    data_dir = Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))
    if not base or "CHANGE_ME" in base:
        rep.add("recreate databases", "BLOCKED", "BLOCKOS_DB_URL not configured")
    else:
        reset_databases(rep, base)
    rep.add("stop hardhat node", "PASS", stop_node(data_dir))
    try:
        rep.add("start hardhat node", "PASS", start_node(data_dir))
    except RuntimeError as exc:
        rep.add("start hardhat node", "FAIL", str(exc)[:160])
    clear_runtime(rep, data_dir)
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
