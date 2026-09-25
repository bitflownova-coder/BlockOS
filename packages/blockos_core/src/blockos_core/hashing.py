"""Hashing and hex helpers (docs/02 P5: the only SHA-256 / Keccak implementation used by BlockOS)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from eth_hash.auto import keccak as _keccak

CHUNK = 1024 * 1024  # 1 MiB (docs/06 section 5.2)
HEX32_RE = re.compile(r"^0x[0-9a-f]{64}$")


def to_hex(data: bytes) -> str:
    """Lowercase 0x-prefixed hex (README glossary: hex encoding)."""
    return "0x" + data.hex()


def from_hex(value: str, length: int | None = None) -> bytes:
    """Parse 0x-prefixed hex. Raises ValueError on malformed input or wrong length."""
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(f"expected 0x-prefixed hex, got {value!r}")
    raw = bytes.fromhex(value[2:])
    if length is not None and len(raw) != length:
        raise ValueError(f"expected {length} bytes, got {len(raw)}")
    return raw


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return to_hex(sha256(data))


def sha256_file(path: Path) -> str:
    """SHA-256 of a file's bytes, read in 1 MiB chunks; returns 0x-hex."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
    return to_hex(digest.digest())


def keccak(data: bytes) -> bytes:
    return bytes(_keccak(data))


def keccak_hex(data: bytes) -> str:
    return to_hex(keccak(data))


def keccak_text(text: str) -> bytes:
    return keccak(text.encode("utf-8"))
