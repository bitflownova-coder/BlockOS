"""BlockOS error type (docs/25). Every domain error carries a BLK-<AREA>-NNN code."""

from __future__ import annotations

import re
from typing import Any

BLK_CODE_RE = re.compile(r"^BLK-(CHAIN|VERIFY|AGENT|ANCHOR|INGEST|AUTH|DB|CLI|FORENSIC)-\d{3}$")


class BlockOSError(Exception):
    """Domain error with a catalogue code (docs/25 section 2)."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        if not BLK_CODE_RE.match(code):
            raise ValueError(f"invalid BLK code: {code!r}")
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.details: dict[str, Any] = details or {}

    def to_body(self, correlation_id: str) -> dict[str, Any]:
        """API error body (docs/25 section 1)."""
        return {
            "code": self.code,
            "message": self.message,
            "correlationId": correlation_id,
            "details": self.details,
        }
