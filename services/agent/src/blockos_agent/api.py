"""Device-signed backend client (docs/08 section 3). Signing lives in blockos_core.agent_auth."""

from __future__ import annotations

import json
from typing import Any

import httpx
from blockos_core import canonical
from blockos_core.agent_auth import sign_request
from blockos_core.errors import BlockOSError

API_PREFIX = "/api/v1"


class BackendError(BlockOSError):
    def __init__(self, status: int, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(code, message, details or {})
        self.status = status


class BackendUnreachable(Exception):
    """Transport failure: the outbox retries with backoff (docs/06 section 7.3); the agent keeps running (P6)."""


class AgentApi:
    def __init__(
        self, api_url: str, device_id: str, key: bytes, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.device_id = device_id
        self.key = key
        self.client = httpx.Client(base_url=api_url, timeout=10.0, transport=transport)

    def request(self, method: str, path: str, body: Any = None, correlation_id: str | None = None) -> Any:
        full = API_PREFIX + path
        raw = b"" if body is None else json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ts = canonical.now()
        headers = {
            "X-BlockOS-Device": self.device_id,
            "X-BlockOS-Timestamp": ts,
            "X-BlockOS-Signature": sign_request(self.key, method, full, ts, raw),
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if correlation_id is not None:  # docs/25 section 5.2 (not part of the signed material)
            headers["X-Correlation-Id"] = correlation_id
        try:
            resp = self.client.request(method, full, content=raw or None, headers=headers)
        except httpx.TransportError as exc:
            raise BackendUnreachable(str(exc)) from exc
        if resp.status_code >= 400:
            try:
                err = resp.json()
            except ValueError:
                err = {}
            if not isinstance(err, dict) or not str(err.get("code", "")).startswith("BLK-"):
                raise BackendUnreachable(
                    f"HTTP {resp.status_code} without a BlockOS error body"
                )  # treat as transient
            raise BackendError(resp.status_code, str(err["code"]), str(err.get("message", "")),
                               err.get("details") or {})  # fmt: skip
        return resp.json() if resp.content else None
