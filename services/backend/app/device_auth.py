"""Device request authentication (docs/08 section 3). Signing/recovery lives in blockos_core.agent_auth.

Checks, in order: timestamp within +-120 s (BLK-INGEST-006); signature not replayed within 10 min
(BLK-INGEST-006); recovered address == devices.agent_address (BLK-INGEST-005) and the device ACTIVE
(BLK-INGEST-004). Enrolment endpoints instead compare against the address in the body or path.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from blockos_core import canonical
from blockos_core.agent_auth import (
    HEADER_DEVICE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    MAX_SKEW_SECONDS,
    recover_request_signer,
)
from blockos_core.errors import BlockOSError
from fastapi import Request
from sqlalchemy.engine import Connection

from .db import one

REPLAY_WINDOW_S = 600
_seen: dict[str, float] = {}
_lock = threading.Lock()


@dataclass(frozen=True)
class SignedRequest:
    device_id: str
    address: str  # recovered, checksummed
    body: bytes


def _check_replay(signature: str) -> None:
    now = time.monotonic()
    with _lock:
        for sig, seen in list(_seen.items()):
            if now - seen > REPLAY_WINDOW_S:
                del _seen[sig]
        if signature in _seen:
            raise BlockOSError("BLK-INGEST-006", "replayed device signature")
        _seen[signature] = now


def reset_replay_cache() -> None:
    with _lock:
        _seen.clear()


async def signed_request(request: Request) -> SignedRequest:
    """FastAPI dependency: verify skew and replay, recover the signer over the exact body bytes."""
    device = request.headers.get(HEADER_DEVICE, "")
    timestamp = request.headers.get(HEADER_TIMESTAMP, "")
    signature = request.headers.get(HEADER_SIGNATURE, "")
    if not (device and timestamp and signature):
        raise BlockOSError("BLK-INGEST-005", "missing device signature headers")
    try:
        sent = canonical.parse_timestamp(timestamp)
    except ValueError as exc:
        raise BlockOSError("BLK-INGEST-006", "invalid device timestamp") from exc
    if abs((datetime.now(UTC) - sent).total_seconds()) > MAX_SKEW_SECONDS:
        raise BlockOSError("BLK-INGEST-006", "device timestamp outside the +-120 s window")
    body = await request.body()
    try:
        address = recover_request_signer(request.method, request.url.path, timestamp, body, signature)
    except ValueError as exc:
        raise BlockOSError("BLK-INGEST-005", "device signature invalid") from exc
    _check_replay(signature.lower())
    return SignedRequest(device, address, body)


def require_active_device(conn: Connection, signed: SignedRequest) -> dict[str, Any]:
    """The recovered key must be the device's enrolled agent key, and the device ACTIVE."""
    row = one(conn, "SELECT * FROM devices WHERE device_id = :d", d=signed.device_id)
    if row is None:
        raise BlockOSError("BLK-INGEST-004", "unknown device")
    if (row["agent_address"] or "").lower() != signed.address.lower():
        raise BlockOSError("BLK-INGEST-005", "signature does not match the device's agent key")
    if row["lifecycle_status"] != "ACTIVE":
        raise BlockOSError("BLK-INGEST-004", "device is not active")
    return row
