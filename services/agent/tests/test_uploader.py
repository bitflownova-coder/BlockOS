"""Outbox upload (docs/06 section 7.3): VERIFICATION items reach API-INGEST-03 in order, with backoff on failure."""

from __future__ import annotations

import json

import httpx
from blockos_agent.api import AgentApi
from blockos_agent.runner import Uploader
from blockos_agent.spool import Spool
from blockos_core.agent_auth import recover_request_signer
from blockos_core.signing import address_of

KEY = b"\x07" * 32


def test_outbox_upload_order_backoff_and_signature(spool: Spool) -> None:
    for i in range(3):
        spool.enqueue("VERIFICATION", f"result-{i}", {"resultId": f"result-{i}", "n": i})
    seen: list[str] = []
    fail = {"on": True}

    def handler(request: httpx.Request) -> httpx.Response:
        signer = recover_request_signer(request.method, request.url.path, request.headers["X-BlockOS-Timestamp"],
                                        request.content, request.headers["X-BlockOS-Signature"])  # fmt: skip
        assert signer == address_of(KEY) and request.url.path == "/api/v1/ingest/verification-results"
        if fail["on"]:
            raise httpx.ConnectError("backend down")
        seen.append(json.loads(request.content)["resultId"])
        return httpx.Response(200, json={"resultId": seen[-1], "duplicate": False})

    api = AgentApi("http://backend.test", "LAB-TEST-01", KEY, transport=httpx.MockTransport(handler))
    uploader = Uploader(spool, api, max_backoff_s=300)
    assert uploader.flush() == 0  # backend down: nothing sent, the first item is rescheduled...
    row = spool.db.execute("SELECT attempts, next_attempt_at FROM outbox ORDER BY id LIMIT 1").fetchone()
    assert row["attempts"] == 1
    assert len(spool.due_outbox("9999-01-01T00:00:00.000000Z")) == 3  # ...and nothing is lost
    assert [r["idempotency_key"] for r in spool.due_outbox(row["next_attempt_at"])] == [
        "result-0", "result-1", "result-2"
    ]  # fmt: skip
    fail["on"] = False
    spool.db.execute("UPDATE outbox SET next_attempt_at = '2000-01-01T00:00:00.000000Z'")
    assert uploader.flush() == 3
    assert seen == ["result-0", "result-1", "result-2"] and spool.outbox_depth() == 0
