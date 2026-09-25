"""Identifier encoding (README glossary section 3.1).

publisherId / softwareId / deviceId are ASCII strings (1..31 chars, [A-Za-z0-9._-]) stored on chain as
bytes32 right-padded with zeros (ethers encodeBytes32String). Derived keys use abi.encode + keccak256.
"""

from __future__ import annotations

import re

from eth_abi.abi import encode

from .hashing import from_hex, keccak, to_hex

ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,31}$")
ZERO32 = "0x" + "00" * 32


def to_bytes32(text: str) -> bytes:
    if not isinstance(text, str) or not ID_RE.match(text):
        raise ValueError(f"invalid identifier {text!r}: expected 1-31 chars of [A-Za-z0-9._-]")
    return text.encode("ascii").ljust(32, b"\x00")


def to_bytes32_hex(text: str) -> str:
    return to_hex(to_bytes32(text))


def from_bytes32(value: bytes | str) -> str:
    raw = from_hex(value, 32) if isinstance(value, str) else value
    if len(raw) != 32:
        raise ValueError("expected 32 bytes")
    text = raw.rstrip(b"\x00").decode("ascii")
    if not ID_RE.match(text) or b"\x00" in raw[: len(text)]:
        raise ValueError(f"not an encoded BlockOS identifier: {to_hex(raw)}")
    return text


def _id_bytes(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        return value
    return from_hex(value, 32) if value.startswith("0x") else to_bytes32(value)


def release_key(software_id: str | bytes, release_sequence: int) -> str:
    """keccak256(abi.encode(softwareId, releaseSequence))."""
    return to_hex(keccak(encode(["bytes32", "uint32"], [_id_bytes(software_id), release_sequence])))


def batch_id(device_id: str | bytes, epoch: int, first_seq: int) -> str:
    """keccak256(abi.encode(deviceId, epoch, firstSeq))."""
    return to_hex(keccak(encode(["bytes32", "uint32", "uint64"], [_id_bytes(device_id), epoch, first_seq])))


def installation_id(device_id: str | bytes, release_key_hex: str, install_nonce_hex: str) -> str:
    """keccak256(abi.encode(deviceId, releaseKey, installNonce))."""
    return to_hex(
        keccak(
            encode(
                ["bytes32", "bytes32", "bytes32"],
                [_id_bytes(device_id), from_hex(release_key_hex, 32), from_hex(install_nonce_hex, 32)],
            )
        )
    )
