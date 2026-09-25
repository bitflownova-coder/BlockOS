"""export_openapi (T-M2-13, docs/08 section 8): write services/backend/openapi.json without running a server.

With --check, compares against the committed file and exits 1 on drift (API contract drift check).
"""

from __future__ import annotations

import json
import secrets
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "services" / "backend" / "openapi.json"


def render() -> str:
    from app.config import Settings
    from app.main import create_app

    settings = Settings(
        db_url="postgresql+psycopg://openapi:unused@127.0.0.1:1/unused",
        rpc_url="http://127.0.0.1:1",
        api_url="http://127.0.0.1:8000",
        jwt_secret=secrets.token_urlsafe(32),  # throwaway: the app is only introspected, never served
        deployments_path=ROOT / "deployments" / "localhost.json",
        data_dir=Path(tempfile.mkdtemp(prefix="blockos-openapi-")),
        keystore_pass=secrets.token_urlsafe(16),
    )
    app = create_app(settings, start_workers=False)
    return json.dumps(app.openapi(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(
                "FAIL: services/backend/openapi.json differs from the application (run scripts/export_openapi.py)"
            )
            return 1
        print("openapi.json matches the application")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
