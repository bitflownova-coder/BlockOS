"""Shared API helpers: pagination, timestamp/JSON conversion, request context."""

from __future__ import annotations

import base64
from datetime import datetime
from typing import Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from fastapi import Request
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

MAX_LIMIT = 200


class ApiModel(BaseModel):
    """camelCase JSON, snake_case Python (docs/14 section 4)."""

    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid")


def ts(value: datetime | None) -> str | None:
    return canonical.format_timestamp(value) if value is not None else None


def page(limit: int, cursor: str | None) -> tuple[int, int]:
    if limit < 1 or limit > MAX_LIMIT:
        raise BlockOSError("BLK-DB-007", f"limit must be 1..{MAX_LIMIT}")
    offset = 0
    if cursor:
        try:
            offset = int(base64.urlsafe_b64decode(cursor.encode()).decode())
        except (ValueError, UnicodeDecodeError) as exc:
            raise BlockOSError("BLK-DB-007", "invalid cursor") from exc
    return limit, offset


def next_cursor(items: list[Any], limit: int, offset: int) -> str | None:
    if len(items) < limit:
        return None
    return base64.urlsafe_b64encode(str(offset + limit).encode()).decode()


def correlation_id(request: Request) -> str:
    return str(getattr(request.state, "correlation_id", ""))


def idempotency_key(request: Request) -> str:
    key = request.headers.get("Idempotency-Key", "")
    if not 1 <= len(key) <= 128:
        raise BlockOSError(
            "BLK-DB-007", "Idempotency-Key header (1-128 chars) is required for chain-writing endpoints"
        )
    return key
