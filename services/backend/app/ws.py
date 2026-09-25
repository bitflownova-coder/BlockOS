"""WebSocket hub /ws (docs/08 section 7). Workers publish from threads; delivery is role-filtered."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from fastapi import WebSocket, WebSocketDisconnect

from .auth import decode_token, load_user

log = logging.getLogger("backend")

CHANNEL_ROLES: dict[str, set[str] | None] = {
    "alerts": {"SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"},
    "verifications": {"SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"},
    "devices": {"SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR"},
    "chain": None,  # any authenticated user
    "chain-actions": None,  # requester, SEC, SYS (filtered per message)
    "investigations": {"FORENSIC_INVESTIGATOR", "SECURITY_ADMINISTRATOR"},
}


@dataclass
class Client:
    ws: WebSocket
    user_id: str
    role: str
    channels: set[str] = field(default_factory=set)


class Hub:
    def __init__(self) -> None:
        self.clients: list[Client] = []
        self.loop: asyncio.AbstractEventLoop | None = None

    def publish(self, channel: str, type_: str, data: Any, owner_user_id: str | None = None) -> None:
        """Thread-safe publish; a no-op when no event loop is running (e.g. unit tests)."""
        message = {"channel": channel, "type": type_, "data": data, "sentAt": canonical.now(),
                   "correlationId": data.get("correlationId") if isinstance(data, dict) else None}  # fmt: skip
        if self.loop is None or self.loop.is_closed():
            return
        self.loop.call_soon_threadsafe(
            lambda: asyncio.ensure_future(self._deliver(channel, message, owner_user_id))
        )

    async def _deliver(self, channel: str, message: dict[str, Any], owner: str | None) -> None:
        text = json.dumps(message, ensure_ascii=False, default=str)
        for client in list(self.clients):
            if channel not in client.channels:
                continue
            if channel == "chain-actions" and owner and client.user_id != owner and client.role not in (
                "SECURITY_ADMINISTRATOR", "SYSTEM_ADMINISTRATOR"
            ):  # fmt: skip
                continue
            try:
                await client.ws.send_text(text)
            except Exception:
                self.clients.remove(client)

    async def serve(self, ws: WebSocket) -> None:
        self.loop = asyncio.get_running_loop()
        app = ws.app
        try:
            claims = decode_token(ws.query_params.get("token", ""), app.state.settings.jwt_secret)
            with app.state.db.engine.connect() as conn:
                user = load_user(conn, str(claims["sub"]))
        except BlockOSError as exc:
            await ws.close(code=4401, reason=exc.code)
            return
        await ws.accept()
        client = Client(ws, user.id, user.role)
        self.clients.append(client)
        try:
            while True:
                msg = json.loads(await ws.receive_text())
                action = msg.get("action")
                if action == "subscribe":
                    for ch in msg.get("channels", []):
                        allowed = CHANNEL_ROLES.get(ch, set())
                        if allowed is None or user.role in (allowed or set()):
                            client.channels.add(ch)
                    await ws.send_text(
                        json.dumps({"type": "subscribed", "channels": sorted(client.channels)})
                    )
                elif action == "unsubscribe":
                    client.channels -= set(msg.get("channels", []))
                elif action == "ping":
                    await ws.send_text(json.dumps({"type": "pong"}))
        except (WebSocketDisconnect, json.JSONDecodeError):
            pass
        finally:
            if client in self.clients:
                self.clients.remove(client)
