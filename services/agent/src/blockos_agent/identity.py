"""Device key custody (docs/06 section 8, docs/10 section 4): an encrypted keystore at keys\\agent\\device.json."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from blockos_core.errors import BlockOSError
from blockos_core.signing import address_of, create_keystore, key_fingerprint, load_keystore
from eth_account import Account

from .config import AgentConfig


@dataclass(frozen=True)
class DeviceIdentity:
    key: bytes
    address: str
    fingerprint: str


def _identity(key: bytes) -> DeviceIdentity:
    return DeviceIdentity(key, address_of(key), key_fingerprint(key))


def load_identity(cfg: AgentConfig) -> DeviceIdentity:
    if not cfg.keystore_path.is_file():
        raise BlockOSError("BLK-AGENT-008", "no device keystore; run `blockos-agent enroll` first")
    if not cfg.keystore_pass:
        raise BlockOSError("BLK-AGENT-009", "BLOCKOS_KEYSTORE_PASS is not set")
    try:
        return _identity(load_keystore(cfg.keystore_path, cfg.keystore_pass))
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        raise BlockOSError("BLK-AGENT-009", "keystore unlock failed") from exc


def create_identity(cfg: AgentConfig, import_keystore: Path | None = None) -> DeviceIdentity:
    """Generate a device key (or import a LOCAL-TEST-ONLY fixture keystore) and store it encrypted."""
    if not cfg.keystore_pass:
        raise BlockOSError("BLK-AGENT-009", "BLOCKOS_KEYSTORE_PASS is not set")
    if import_keystore is not None:
        key = load_keystore(import_keystore, cfg.keystore_pass)
    else:
        key = bytes(Account.create().key)
    cfg.keystore_path.parent.mkdir(parents=True, exist_ok=True)
    cfg.keystore_path.write_text(json.dumps(create_keystore(key, cfg.keystore_pass)), encoding="utf-8")
    return _identity(key)


def load_or_create_identity(
    cfg: AgentConfig, import_keystore: Path | None = None
) -> tuple[DeviceIdentity, bool]:
    if cfg.keystore_path.is_file():
        return load_identity(cfg), False
    return create_identity(cfg, import_keystore), True
