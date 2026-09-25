"""PostgreSQL driver preparation for Windows. Must be called before `import psycopg`.

On machines with Smart App Control / WDAC enabled, the unsigned DLL bundled in psycopg[binary]
is blocked ("An Application Control policy has blocked this file"). In that case psycopg falls
back to its pure-Python implementation, which loads the signed libpq.dll shipped with the native
PostgreSQL install. This helper makes that libpq discoverable (dev-log 2026-09-25, RISK-013).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_PG_ROOT = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "PostgreSQL"


def _libpq_dir() -> Path | None:
    if not _PG_ROOT.is_dir():
        return None
    versions = sorted((p for p in _PG_ROOT.iterdir() if (p / "bin" / "libpq.dll").exists()), reverse=True)
    return versions[0] / "bin" if versions else None


def prepare_libpq() -> str:
    """Select a working psycopg implementation. Returns a short description for diagnostics."""
    if sys.platform != "win32" or "psycopg" in sys.modules:
        return "unchanged"
    try:
        import psycopg_binary.pq  # noqa: F401

        return "binary"
    except ImportError:
        pass
    libpq = _libpq_dir()
    if libpq is None:
        return "no libpq found"
    path = os.environ.get("PATH", "")
    if str(libpq).lower() not in path.lower():
        os.environ["PATH"] = f"{libpq}{os.pathsep}{path}"
    os.environ["PSYCOPG_IMPL"] = "python"
    return f"python (libpq from {libpq})"
