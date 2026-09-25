"""API-PUB-01/02/03/07 (docs/08 section 4.2). Lifecycle endpoints (suspend/reinstate/revoke, keys) arrive in M4."""

from __future__ import annotations

from typing import Annotated, Any

from blockos_core import ids
from blockos_core.enums import PublisherStatus
from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Request
from pydantic import Field

from ..auth import CurrentUser, User, require_roles, scope_publisher
from ..common import ApiModel, correlation_id, idempotency_key, next_cursor, page, ts
from ..db import one, rows
from ..schemas import ERROR_RESPONSES, ChainActionOut, ChainEventOut, Page, PublisherDetailOut, PublisherOut

router = APIRouter(prefix="/api/v1", tags=["publishers"])
SecAdmin = Annotated[User, Depends(require_roles("SECURITY_ADMINISTRATOR"))]


class PublisherCreate(ApiModel):
    publisher_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,31}$")
    name: str = Field(min_length=1, max_length=64)
    cert_fingerprint: str | None = Field(default=None, pattern=r"^0x[0-9a-f]{64}$")
    initial_key: str = Field(pattern=r"^0x[0-9a-fA-F]{40}$")


def chain_event_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "txHash": r["tx_hash"],
        "logIndex": r["log_index"],
        "blockNumber": r["block_number"],
        "blockTimestamp": ts(r["block_timestamp"]),
        "contract": r["contract"],
        "eventName": r["event_name"],
        "args": r["args"],
        "actor": r["actor"],
    }


def key_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "keyAddress": r["key_address"],
        "publisherId": r["publisher_id"],
        "status": r["status"],
        "addedAt": ts(r["added_at"]),
        "revokedAt": ts(r["revoked_at"]),
        "revocationReason": r["revocation_reason"],
        "replacementAddress": r["replacement_address"],
        "addedTxHash": r["added_tx_hash"],
        "revokedTxHash": r["revoked_tx_hash"],
    }


def publisher_json(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "publisherId": r["publisher_id"],
        "name": r["name"],
        "certFingerprint": r["cert_fingerprint"],
        "status": r["status"],
        "keyCount": r.get("key_count"),
        "softwareCount": r.get("software_count"),
        "registeredAt": ts(r["registered_at"]),
        "statusChangedAt": ts(r["status_changed_at"]),
        "registeredTxHash": r["registered_tx_hash"],
        "registeredBlock": r["registered_block"],
    }


LIST_SQL = """
SELECT p.*, (SELECT count(*) FROM publisher_keys k WHERE k.publisher_id = p.publisher_id) AS key_count,
       (SELECT count(*) FROM software s WHERE s.publisher_id = p.publisher_id) AS software_count
FROM publishers p WHERE (CAST(:status AS text) IS NULL OR p.status = :status)
  AND (CAST(:scope AS text) IS NULL OR p.publisher_id = :scope)
ORDER BY p.registered_block, p.publisher_id LIMIT :limit OFFSET :offset
"""


@router.get(
    "/publishers",
    operation_id="apiPub01ListPublishers",
    response_model=Page[PublisherOut],
    responses=ERROR_RESPONSES,
)
def list_publishers(user: CurrentUser, request: Request, status: str | None = None, limit: int = 50,
                    cursor: str | None = None) -> dict[str, Any]:  # fmt: skip
    lim, off = page(limit, cursor)
    scope = user.publisher_id if user.role == "PUBLISHER" else None
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, LIST_SQL, status=status, scope=scope, limit=lim, offset=off)
    return {"items": [publisher_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}


@router.get(
    "/publishers/{publisher_id}",
    operation_id="apiPub02GetPublisher",
    response_model=PublisherDetailOut,
    responses=ERROR_RESPONSES,
)
def get_publisher(publisher_id: str, user: CurrentUser, request: Request) -> dict[str, Any]:
    scope_publisher(user, publisher_id)
    with request.app.state.db.engine.connect() as conn:
        row = one(conn, "SELECT * FROM publishers WHERE publisher_id = :p", p=publisher_id)
        if row is None:
            raise BlockOSError("BLK-DB-004", "publisher not found")
        keys = rows(conn, "SELECT * FROM publisher_keys WHERE publisher_id = :p ORDER BY added_at, key_address",
                    p=publisher_id)  # fmt: skip
        software = rows(conn, "SELECT software_id, name, registered_at FROM software WHERE publisher_id = :p"
                              " ORDER BY software_id", p=publisher_id)  # fmt: skip
    chain_state: dict[str, Any] | None = None
    try:  # fresh chain read for comparison with the read model (docs/08 API-PUB-02)
        reader = request.app.state.chain.reader()
        block = reader.block_number()
        raw = reader.call("PublisherRegistry", "getPublisher", ids.to_bytes32(publisher_id), block=block)
        chain_state = {"status": PublisherStatus(raw[4]).name if raw[0] else None, "block": block}
        chain_state["matchesReadModel"] = chain_state["status"] == row["status"]
    except BlockOSError:
        chain_state = None
    return {
        "publisher": publisher_json(row),
        "keys": [key_json(k) for k in keys],
        "software": [
            {"softwareId": s["software_id"], "name": s["name"], "registeredAt": ts(s["registered_at"])}
            for s in software
        ],
        "chainState": chain_state,
    }


@router.post(
    "/publishers",
    status_code=202,
    operation_id="apiPub03RegisterPublisher",
    response_model=ChainActionOut,
    responses=ERROR_RESPONSES,
)
def register_publisher(body: PublisherCreate, user: SecAdmin, request: Request) -> dict[str, Any]:
    params = {"publisherId": body.publisher_id, "name": body.name,
              "certFingerprint": body.cert_fingerprint or ids.ZERO32, "initialKey": body.initial_key.lower()}  # fmt: skip
    return dict(request.app.state.relayer.enqueue("registerPublisher", params, idempotency_key(request), user.id,
                                                   correlation_id(request)))  # fmt: skip


@router.get(
    "/publishers/{publisher_id}/history",
    operation_id="apiPub07PublisherHistory",
    response_model=Page[ChainEventOut],
    responses=ERROR_RESPONSES,
)
def publisher_history(publisher_id: str, user: CurrentUser, request: Request, limit: int = 50,
                      cursor: str | None = None) -> dict[str, Any]:  # fmt: skip
    scope_publisher(user, publisher_id)
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM chain_events WHERE publisher_id = :p ORDER BY block_number, log_index"
                           " LIMIT :l OFFSET :o", p=publisher_id, l=lim, o=off)  # fmt: skip
    return {"items": [chain_event_json(r) for r in items], "nextCursor": next_cursor(items, lim, off)}
