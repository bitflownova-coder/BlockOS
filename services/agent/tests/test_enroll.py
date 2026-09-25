"""TEST-AGENT-001: `enroll` creates an encrypted keystore, sends a device-signed request, polls until decided."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from blockos_agent.api import AgentApi
from blockos_agent.config import AgentConfig
from blockos_agent.enroll import enroll
from blockos_agent.identity import load_identity
from blockos_agent.spool import Spool
from blockos_core import hashchain
from blockos_core.agent_auth import recover_request_signer
from blockos_core.errors import BlockOSError
from blockos_core.hashing import to_hex

FINGERPRINT = re.compile(r"^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$")


class FakeBackend:
    def __init__(self, decisions: list[str]) -> None:
        self.decisions = decisions
        self.requests: list[dict[str, Any]] = []
        self.polls = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = request.content
        signer = recover_request_signer(request.method, request.url.path, request.headers["X-BlockOS-Timestamp"],
                                        body, request.headers["X-BlockOS-Signature"])  # fmt: skip
        if request.method == "POST":
            data = json.loads(body)
            self.requests.append(
                {"body": data, "signer": signer, "device": request.headers["X-BlockOS-Device"]}
            )
            if signer != data["agentAddress"]:
                return httpx.Response(401, json={"code": "BLK-INGEST-005", "message": "bad signature"})
            return httpx.Response(201, json={"requestId": "req-1", "status": "PENDING_ENROLMENT"})
        self.polls += 1
        status = self.decisions[min(self.polls - 1, len(self.decisions) - 1)]
        return httpx.Response(200, json={"status": status, "epoch": 1 if status == "APPROVED" else None,
                                         "deviceId": "LAB-TEST-01"})  # fmt: skip


def _api(cfg: AgentConfig, backend: FakeBackend) -> AgentApi:
    identity = load_identity(cfg)
    return AgentApi(
        "http://backend.test", cfg.device_id, identity.key, transport=httpx.MockTransport(backend.handler)
    )


def _enroll(cfg: AgentConfig, backend: FakeBackend, lines: list[str]) -> str:
    # create the key first so the fake transport can be bound to it, exactly as enroll() would
    from blockos_agent.identity import create_identity

    create_identity(cfg)
    return enroll(cfg, api=_api(cfg, backend), poll_s=0.01, timeout_s=5, out=lines.append)


def test_agent_001_enroll_signed_request_keystore_fingerprint_polling(cfg: AgentConfig) -> None:
    backend = FakeBackend(["PENDING_ENROLMENT", "PENDING_ENROLMENT", "APPROVED"])
    lines: list[str] = []
    assert _enroll(cfg, backend, lines) == "APPROVED"

    keystore = json.loads(cfg.keystore_path.read_text(encoding="utf-8"))
    assert (
        keystore["crypto"]["kdf"] == "scrypt" and "ciphertext" in keystore["crypto"]
    )  # encrypted, not a raw key
    identity = load_identity(cfg)
    sent = backend.requests[0]
    assert sent["signer"] == identity.address == sent["body"]["agentAddress"]
    assert sent["device"] == cfg.device_id and sent["body"]["deviceId"] == cfg.device_id
    assert (
        FINGERPRINT.match(sent["body"]["keyFingerprint"])
        and sent["body"]["keyFingerprint"] == identity.fingerprint
    )
    assert {"hostname", "osVersion", "agentVersion"} <= set(sent["body"])
    assert backend.polls == 3  # polled until the decision
    assert any(identity.fingerprint in line for line in lines)

    spool = Spool(cfg.spool_path)
    try:
        assert spool.enrolled and spool.get("epoch") == "1" and spool.get("last_seq") == "0"
        assert spool.get("last_chain_hash") == to_hex(hashchain.genesis(cfg.device_id, 1))
    finally:
        spool.close()


def test_agent_001_rejection_and_missing_passphrase(cfg: AgentConfig, tmp_path: Path) -> None:
    backend = FakeBackend(["REJECTED"])
    with pytest.raises(BlockOSError) as err:
        _enroll(cfg, backend, [])
    assert err.value.code == "BLK-AGENT-011"

    cfg.keystore_pass = None
    with pytest.raises(BlockOSError) as err:
        load_identity(cfg)
    assert err.value.code == "BLK-AGENT-009"
    cfg.keystore_pass = "wrong-" + "pass"
    with pytest.raises(BlockOSError) as err:
        load_identity(cfg)
    assert err.value.code == "BLK-AGENT-009"
