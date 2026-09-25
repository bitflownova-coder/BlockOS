"""`blockos-agent enroll` (docs/06 section 8, WF-08): device key, signed enrolment request, poll until decided."""

from __future__ import annotations

import platform
import socket
import time
from collections.abc import Callable
from pathlib import Path

from blockos_core.errors import BlockOSError

from .api import AgentApi, BackendUnreachable
from .config import AGENT_VERSION, AgentConfig
from .identity import load_or_create_identity
from .spool import Spool


def enroll(
    cfg: AgentConfig,
    *,
    import_keystore: Path | None = None,
    wait: bool = True,
    poll_s: float = 5.0,
    timeout_s: float | None = None,
    api: AgentApi | None = None,
    out: Callable[[str], None] = print,
) -> str:
    """Returns the final request status (APPROVED, or PENDING_ENROLMENT when not waiting)."""
    if not cfg.device_id:
        raise BlockOSError("BLK-AGENT-008", "no device id: pass --device-id or set BLOCKOS_DEVICE_ID")
    cfg.ensure_dirs()
    identity, created = load_or_create_identity(cfg, import_keystore)
    spool = Spool(cfg.spool_path)
    try:
        spool.set(device_id=cfg.device_id, agent_address=identity.address)
        client = api or AgentApi(cfg.api_url, cfg.device_id, identity.key)
        body = {
            "deviceId": cfg.device_id, "agentAddress": identity.address, "keyFingerprint": identity.fingerprint,
            "hostname": socket.gethostname(), "osVersion": platform.platform(), "agentVersion": AGENT_VERSION,
        }  # fmt: skip
        response = client.request("POST", "/agent/enrollment-requests", body)
        out(f"device      {cfg.device_id}")
        out(f"address     {identity.address}{' (new key)' if created else ''}")
        out(f"fingerprint {identity.fingerprint}")
        out(f"request     {response['requestId']} {response['status']}")
        out("Compare the fingerprint with the one shown on the dashboard (SCR-10) before approving.")
        spool.set(enrolment_status=str(response["status"]))
        if not wait:
            return str(response["status"])
        deadline = None if timeout_s is None else time.monotonic() + timeout_s
        while True:
            try:
                status = client.request("GET", f"/agent/enrollment-requests/{identity.address}")
            except BackendUnreachable:
                status = None
            if status is not None:
                if status["status"] == "APPROVED":
                    spool.initialise_epoch(cfg.device_id, int(status["epoch"]), identity.address)
                    out(f"APPROVED    epoch {status['epoch']}")
                    return "APPROVED"
                if status["status"] in ("REJECTED", "EXPIRED"):
                    spool.set(enrolment_status=str(status["status"]))
                    raise BlockOSError("BLK-AGENT-011", f"enrolment {status['status'].lower()}", dict(status))
            if deadline is not None and time.monotonic() > deadline:
                return "PENDING_ENROLMENT"
            time.sleep(poll_s)
    finally:
        spool.close()
