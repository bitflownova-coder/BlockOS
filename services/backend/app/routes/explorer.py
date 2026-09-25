"""Block Explorer: API-EXP-01...04 (docs/08 section 4.10, SCR-18).

Blocks and transactions are read from the chain (eth_getBlockByNumber / eth_getTransaction); calls, events and
custom errors are decoded with the frozen ABIs in packages/abi. A reverted transaction's error is recovered by
replaying its call at the parent block and decoded with blockos_core.errors.decode_revert (name, args, BLK code).
API-EXP-04 lists the indexed chain_events. An unreachable chain is 503 BLK-CHAIN-001.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from blockos_core.errors import BlockOSError, decode_revert, revert_data
from fastapi import APIRouter, Request
from web3.logs import DISCARD

from ..auth import CurrentUser
from ..common import next_cursor, page, ts
from ..db import rows
from ..schemas import ERROR_RESPONSES

router = APIRouter(prefix="/api/v1", tags=["explorer"])
MAX_BLOCKS = 50


def _hex(value: Any) -> str | None:
    if value is None:
        return None
    return value if isinstance(value, str) else "0x" + bytes(value).hex()


def _jsonable(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) >= 2**53:
        return str(value)  # JSON-safe
    return value


def _contract_of(reader: Any, address: str | None) -> tuple[str, Any] | None:
    if not address:
        return None
    for name, ref in reader.deployments.contracts.items():
        if ref.address.lower() == address.lower():
            return name, reader.contracts[name]
    return None


def _decode_call(reader: Any, to: str | None, data: Any) -> dict[str, Any] | None:
    found = _contract_of(reader, to)
    if found is None or not data:
        return None
    name, contract = found
    try:
        fn, args = contract.decode_function_input(data)
    except ValueError:
        return {"contract": name, "function": None, "args": None}
    return {"contract": name, "function": fn.fn_name, "args": _jsonable(dict(args))}


def _decode_events(reader: Any, receipt: Any) -> list[dict[str, Any]]:
    out = []
    for log in receipt["logs"]:
        found = _contract_of(reader, log["address"])
        if found is None:
            continue
        name, contract = found
        for event in contract.events:
            decoded = event().process_receipt({"logs": [log]}, errors=DISCARD)
            if decoded:
                out.append({"contract": name, "event": decoded[0]["event"], "logIndex": int(log["logIndex"]),
                            "args": _jsonable(dict(decoded[0]["args"]))})  # fmt: skip
                break
    return out


def _decode_error(reader: Any, tx: Any, block: int) -> dict[str, Any] | None:
    """Replay the reverted call at the parent block to recover and decode its custom error."""
    call = {"from": tx["from"], "to": tx["to"], "data": tx["input"], "value": tx.get("value", 0)}
    try:
        reader.w3.eth.call(call, block_identifier=max(block - 1, 0))
    except Exception as exc:
        data = revert_data(exc)
        if data:
            return decode_revert(data, reader.deployments.abi_dir)
        return {"error": None, "code": "BLK-CHAIN-005", "message": str(exc)[:200]}
    return None


def _block_json(block: Any, blockos: set[str]) -> dict[str, Any]:
    txs = block["transactions"]
    return {"number": int(block["number"]), "hash": _hex(block["hash"]), "parentHash": _hex(block["parentHash"]),
            "timestamp": int(block["timestamp"]), "txCount": len(txs),
            "blockosTxCount": sum(1 for t in txs if isinstance(t, Mapping) and (t.get("to") or "").lower() in blockos)}  # fmt: skip


def _blockos_addresses(reader: Any) -> set[str]:
    return {ref.address.lower() for ref in reader.deployments.contracts.values()}


def address_labels(request: Request) -> dict[str, str]:
    """Known addresses named from the read models (docs/09 SCR-18): keys, device agents, relayer, custody."""
    labels: dict[str, str] = {}
    with request.app.state.db.engine.connect() as conn:
        keys = rows(conn, "SELECT k.key_address, k.status, p.name, (SELECT count(*) FROM publisher_keys o WHERE"
                          " o.publisher_id = k.publisher_id AND o.added_at <= k.added_at) AS n FROM publisher_keys k JOIN"
                          " publishers p ON p.publisher_id = k.publisher_id")  # fmt: skip
        for k in keys:
            labels[k["key_address"].lower()] = f"KEY-{chr(64 + int(k['n']))} ({k['name']})"
        for d in rows(conn, "SELECT device_id, agent_address FROM devices WHERE agent_address IS NOT NULL"):
            labels[d["agent_address"].lower()] = f"{d['device_id']} agent"
    relayer = request.app.state.chain.relayer_address()
    if relayer:
        labels[relayer.lower()] = "relayer"
    for name, ref in request.app.state.chain.reader().deployments.contracts.items():
        labels[ref.address.lower()] = name
    return labels


@router.get("/explorer/blocks", operation_id="apiExp01ListBlocks", responses=ERROR_RESPONSES)
def list_blocks(
    user: CurrentUser, request: Request, fromBlock: int | None = None, limit: int = 20
) -> dict[str, Any]:
    if not 1 <= limit <= MAX_BLOCKS:
        raise BlockOSError("BLK-DB-007", f"limit must be 1..{MAX_BLOCKS}")
    reader = request.app.state.chain.reader()
    latest = reader._rpc(lambda: reader.w3.eth.block_number)
    start = latest if fromBlock is None else min(fromBlock, latest)
    blockos = _blockos_addresses(reader)
    items = []
    for n in range(start, max(start - limit, -1), -1):
        block = reader._rpc(lambda n=n: reader.w3.eth.get_block(n, full_transactions=True))
        items.append(_block_json(block, blockos))
    return {"items": items, "latestBlock": latest}


@router.get("/explorer/blocks/{number}", operation_id="apiExp02GetBlock", responses=ERROR_RESPONSES)
def get_block(number: int, user: CurrentUser, request: Request) -> dict[str, Any]:
    reader = request.app.state.chain.reader()
    latest = reader._rpc(lambda: reader.w3.eth.block_number)
    if number < 0 or number > latest:
        raise BlockOSError("BLK-DB-004", f"block {number} does not exist (latest {latest})")
    block = reader._rpc(lambda: reader.w3.eth.get_block(number, full_transactions=True))
    txs = []
    for t in block["transactions"]:
        receipt = reader._rpc(lambda t=t: reader.w3.eth.get_transaction_receipt(t["hash"]))
        call = _decode_call(reader, t.get("to"), t.get("input"))
        txs.append({"hash": _hex(t["hash"]), "from": t["from"], "to": t.get("to"),
                    "contract": call["contract"] if call else None, "function": call["function"] if call else None,
                    "decodedArgs": call["args"] if call else None, "status": int(receipt["status"])})  # fmt: skip
    return {
        "block": _block_json(block, _blockos_addresses(reader)),
        "transactions": txs,
        "labels": address_labels(request),
    }


@router.get("/explorer/tx/{tx_hash}", operation_id="apiExp03GetTransaction", responses=ERROR_RESPONSES)
def get_transaction(tx_hash: str, user: CurrentUser, request: Request) -> dict[str, Any]:
    if not (tx_hash.startswith("0x") and len(tx_hash) == 66):
        raise BlockOSError("BLK-DB-007", "txHash must be 0x + 64 hex characters")
    reader = request.app.state.chain.reader()
    try:
        tx = reader._rpc(lambda: reader.w3.eth.get_transaction(tx_hash))
        receipt = reader._rpc(lambda: reader.w3.eth.get_transaction_receipt(tx_hash))
    except BlockOSError as exc:
        if exc.code in ("BLK-CHAIN-001", "BLK-CHAIN-002"):
            raise
        raise BlockOSError("BLK-DB-004", "transaction not found") from exc
    except Exception as exc:  # web3 TransactionNotFound
        raise BlockOSError("BLK-DB-004", "transaction not found") from exc
    status = int(receipt["status"])
    return {
        "tx": {"hash": tx_hash.lower(), "from": tx["from"], "to": tx.get("to"), "nonce": int(tx["nonce"]),
               "value": str(tx.get("value", 0)), "blockNumber": int(tx["blockNumber"]), "input": _hex(tx["input"])},
        "receipt": {"status": status, "gasUsed": int(receipt["gasUsed"]), "blockNumber": int(receipt["blockNumber"]),
                    "logCount": len(receipt["logs"]), "contractAddress": receipt.get("contractAddress")},
        "decodedCall": _decode_call(reader, tx.get("to"), tx.get("input")),
        "decodedEvents": _decode_events(reader, receipt),
        "decodedError": _decode_error(reader, tx, int(receipt["blockNumber"])) if status == 0 else None,
        "labels": address_labels(request),
    }  # fmt: skip


@router.get("/explorer/events", operation_id="apiExp04ListEvents", responses=ERROR_RESPONSES)
def list_events(user: CurrentUser, request: Request, contract: str | None = None, eventName: str | None = None,
                fromBlock: int | None = None, limit: int = 50, cursor: str | None = None) -> dict[str, Any]:  # fmt: skip
    lim, off = page(limit, cursor)
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM chain_events WHERE (CAST(:c AS text) IS NULL OR contract = :c)"
                           " AND (CAST(:e AS text) IS NULL OR event_name = :e) AND (CAST(:b AS bigint) IS NULL OR"
                           " block_number >= :b) ORDER BY block_number DESC, log_index DESC LIMIT :l OFFSET :o",
                     c=contract, e=eventName, b=fromBlock, l=lim, o=off)  # fmt: skip
    return {"items": [{"txHash": r["tx_hash"], "logIndex": r["log_index"], "blockNumber": r["block_number"],
                       "blockHash": r["block_hash"], "blockTimestamp": ts(r["block_timestamp"]),
                       "contract": r["contract"], "eventName": r["event_name"], "args": r["args"],
                       "publisherId": r["publisher_id"], "softwareId": r["software_id"],
                       "releaseKey": r["release_key"], "deviceId": r["device_id"], "actor": r["actor"]}
                      for r in items], "nextCursor": next_cursor(items, lim, off)}  # fmt: skip
