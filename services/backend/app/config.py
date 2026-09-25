"""Backend configuration. Reads ONLY the frozen environment contract (docs/14 section 1.5)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_VARS = (
    "BLOCKOS_DB_URL",
    "BLOCKOS_RPC_URL",
    "BLOCKOS_API_URL",
    "BLOCKOS_JWT_SECRET",
    "BLOCKOS_DEPLOYMENTS",
    "BLOCKOS_DATA_DIR",
    "BLOCKOS_KEYSTORE_PASS",
)


class ConfigError(RuntimeError):
    """Raised when a required environment variable is missing."""


@dataclass(frozen=True)
class Settings:
    db_url: str
    rpc_url: str
    api_url: str
    jwt_secret: str
    deployments_path: Path
    data_dir: Path
    keystore_pass: str

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"


def load_settings(env_file: Path | None = None) -> Settings:
    """Load settings from the process environment, with the repo-root .env file as a fallback."""
    load_dotenv(env_file or REPO_ROOT / ".env", override=False)
    missing = [name for name in BACKEND_VARS if not os.environ.get(name)]
    if missing:
        raise ConfigError(f"missing environment variables: {', '.join(missing)}")
    deployments = Path(os.environ["BLOCKOS_DEPLOYMENTS"])
    if not deployments.is_absolute():
        deployments = REPO_ROOT / deployments
    return Settings(
        db_url=os.environ["BLOCKOS_DB_URL"],
        rpc_url=os.environ["BLOCKOS_RPC_URL"],
        api_url=os.environ["BLOCKOS_API_URL"],
        jwt_secret=os.environ["BLOCKOS_JWT_SECRET"],
        deployments_path=deployments,
        data_dir=Path(os.environ["BLOCKOS_DATA_DIR"]),
        keystore_pass=os.environ["BLOCKOS_KEYSTORE_PASS"],
    )
