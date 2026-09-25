"""Endpoint hash chain (docs/07 section 3): the ONLY implementation of genesis, eventHash and h_i.

h_0       = SHA-256(UTF8("BlockOS/chain/v1/" + deviceId + "/" + str(epoch)))
canon_i   = canonical.dumps(envelope_i)          (envelope_i carries prevHash = hex(h_{i-1}))
eventHash = SHA-256(canon_i)
h_i       = SHA-256(h_{i-1} (32 raw bytes) || canon_i)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from . import canonical
from .hashing import from_hex, sha256, to_hex

SCHEMA_VERSION = 1
GENESIS_PREFIX = "BlockOS/chain/v1/"
SEVERITIES = ("INFO", "WARNING", "HIGH", "CRITICAL")


def genesis(device_id: str, epoch: int) -> bytes:
    if epoch < 1:
        raise ValueError("epoch must be >= 1")
    return sha256(f"{GENESIS_PREFIX}{device_id}/{epoch}".encode())


def link(previous: bytes, canon: bytes) -> bytes:
    """h_i from h_{i-1} and the canonical bytes of event i."""
    if len(previous) != 32:
        raise ValueError("previous chain hash must be 32 bytes")
    return sha256(previous + canon)


def envelope(
    *,
    device_id: str,
    epoch: int,
    seq: int,
    event_type: str,
    occurred_at: str,
    source: str,
    severity: str,
    payload: dict[str, Any],
    prev_hash: bytes,
) -> dict[str, Any]:
    """The common event envelope (docs/16 section 2)."""
    if seq < 1:
        raise ValueError("seq must be >= 1")
    if severity not in SEVERITIES:
        raise ValueError(f"invalid severity {severity}")
    return {
        "schemaVersion": SCHEMA_VERSION,
        "deviceId": device_id,
        "epoch": epoch,
        "seq": seq,
        "eventType": event_type,
        "occurredAt": canonical.normalize_timestamp(occurred_at),
        "source": source,
        "severity": severity,
        "payload": payload,
        "prevHash": to_hex(prev_hash),
    }


@dataclass(frozen=True)
class ChainedEvent:
    seq: int
    canonical_json: str
    event_hash: str
    chain_hash: str


def chain(env: dict[str, Any]) -> ChainedEvent:
    """Canonicalise an envelope and compute its eventHash and h_i from its own prevHash."""
    canon = canonical.dumps(env)
    return ChainedEvent(
        seq=int(env["seq"]),
        canonical_json=canon.decode("utf-8"),
        event_hash=to_hex(sha256(canon)),
        chain_hash=to_hex(link(from_hex(env["prevHash"], 32), canon)),
    )


def first_break(
    device_id: str, epoch: int, canonical_events: list[str], start: bytes | None = None
) -> int | None:
    """Walk contiguous events from genesis (or `start`); return the index of the first broken link, else None.

    A break is: a prevHash that differs from the running h, a seq out of order, or a foreign device/epoch.
    Full per-event localisation (VERIFIED / TAMPERED / CHAIN_INVALID / MISSING) is forensics (M5).
    """
    running = start if start is not None else genesis(device_id, epoch)
    expected_seq: int | None = None
    for index, text in enumerate(canonical_events):
        env = canonical.loads(text)
        if (
            env.get("deviceId") != device_id
            or env.get("epoch") != epoch
            or env.get("prevHash") != to_hex(running)
            or (expected_seq is not None and env.get("seq") != expected_seq)
        ):
            return index
        running = link(running, text.encode("utf-8"))
        expected_seq = int(env["seq"]) + 1
    return None
