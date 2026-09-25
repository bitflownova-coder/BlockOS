"""demo_tamper (docs/11 DEMO-7, docs/19 TEST-TAMPER-*): play a malicious DBA against the audit evidence store.

    python scripts/demo_tamper.py --device LAB-PC-01 --mode modify  --match-path demo-042.txt --set-path demo-042-harmless.txt
    python scripts/demo_tamper.py --device LAB-PC-01 --mode modify  --seq 42 [--columns-only | --rehash]
    python scripts/demo_tamper.py --device LAB-PC-01 --mode delete  --seq 42
    python scripts/demo_tamper.py --device LAB-PC-01 --mode insert  --seq 42
    python scripts/demo_tamper.py --device LAB-PC-01 --mode reorder --seq 42
    python scripts/demo_tamper.py --device LAB-PC-01 --mode rewrite --seq 42      (full consistent rewrite)

It calls blockos_allow_tamper() (which exists only in _dev/_demo/_eval databases) to bypass the application-bug
guard trigger — exactly what a DBA with full rights could do anyway. It never touches the chain.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from blockos_core import canonical, hashchain, ids
from blockos_core.hashing import from_hex, sha256, sha256_hex, to_hex
from blockos_core.merkle import merkle_root
from sqlalchemy import text
from sqlalchemy.engine import Connection

MODES = ("modify", "delete", "insert", "reorder", "rewrite")


def _rows(conn: Connection, device: str, epoch: int) -> list[dict[str, Any]]:
    result = conn.execute(text("SELECT * FROM audit_events WHERE device_id = :d AND epoch = :e ORDER BY seq"),
                          {"d": device, "e": epoch})  # fmt: skip
    return [dict(r._mapping) for r in result]


def _store(conn: Connection, device: str, epoch: int, seq: int, env: dict[str, Any], *, rehash: bool,
           chain_hash: str | None = None, old_seq: int | None = None) -> None:  # fmt: skip
    canon = canonical.dumps(env).decode()
    params = {"d": device, "e": epoch, "s": old_seq or seq, "ns": seq, "cj": canon, "p": json.dumps(env["payload"]),
              "t": env["eventType"], "prev": env["prevHash"], "at": canonical.parse_timestamp(env["occurredAt"]),
              "src": env["source"], "sev": env["severity"]}  # fmt: skip
    # a thorough attacker keeps every query column consistent with the canonical copy
    sets = (
        "seq = :ns, canonical_json = :cj, payload = CAST(:p AS jsonb), event_type = :t, prev_hash = :prev,"
        " occurred_at = :at, source = :src, severity = :sev"
    )
    if rehash:
        sets += ", event_hash = :eh"
        params["eh"] = sha256_hex(canon.encode())
    if chain_hash is not None:
        sets += ", chain_hash = :ch"
        params["ch"] = chain_hash
    sql = f"UPDATE audit_events SET {sets} WHERE device_id = :d AND epoch = :e AND seq = :s"  # noqa: S608 - fixed columns
    conn.execute(text(sql), params)


def find_seq(conn: Connection, device: str, epoch: int, match_path: str) -> int:
    for r in _rows(conn, device, epoch):
        if match_path in str(r["payload"].get("path", "")):
            return int(r["seq"])
    raise SystemExit(f"no event of {device} epoch {epoch} has a path containing {match_path!r}")


def tamper(conn: Connection, device: str, epoch: int, mode: str, seq: int, *, set_path: str | None = None,
           columns_only: bool = False, rehash: bool = False) -> str:  # fmt: skip
    """Apply one attack inside the caller's transaction (the caller enables allow_tamper). Returns a summary."""
    rows = {int(r["seq"]): r for r in _rows(conn, device, epoch)}
    if seq not in rows:
        raise SystemExit(f"seq {seq} is not stored")
    env = json.loads(rows[seq]["canonical_json"])
    if mode == "modify":
        new_path = set_path or str(env["payload"].get("path", "")) + ".harmless"
        env["payload"]["path"] = new_path
        if columns_only:  # only the query column is edited (layer 2b catches it)
            conn.execute(text("UPDATE audit_events SET payload = CAST(:p AS jsonb) WHERE device_id = :d AND epoch = :e"
                              " AND seq = :s"), {"p": json.dumps(env["payload"]), "d": device, "e": epoch, "s": seq})  # fmt: skip
            return f"payload column of seq {seq} set to {new_path}"
        _store(conn, device, epoch, seq, env, rehash=rehash)
        return f"seq {seq} path -> {new_path} ({'event hash recomputed' if rehash else 'hash left stale'})"
    if mode == "delete":
        conn.execute(text("DELETE FROM audit_events WHERE device_id = :d AND epoch = :e AND seq = :s"),
                     {"d": device, "e": epoch, "s": seq})  # fmt: skip
        return f"seq {seq} deleted"
    if mode == "reorder":  # swap the contents of seq and seq+1, each kept self-consistent
        nxt = json.loads(rows[seq + 1]["canonical_json"])
        a = {**nxt, "seq": seq, "prevHash": env["prevHash"]}
        b = {**env, "seq": seq + 1, "prevHash": nxt["prevHash"]}
        _store(conn, device, epoch, seq, a, rehash=True)
        _store(conn, device, epoch, seq + 1, b, rehash=True)
        return f"seq {seq} and {seq + 1} swapped"
    if mode == "insert":  # a fake event at seq; later rows renumbered (highest first to keep the key unique)
        for s in sorted((s for s in rows if s >= seq), reverse=True):
            moved = json.loads(rows[s]["canonical_json"])
            moved["seq"] = s + 1
            _store(conn, device, epoch, s + 1, moved, rehash=True, old_seq=s)
        prev = from_hex(rows[seq - 1]["chain_hash"], 32) if seq > 1 else hashchain.genesis(device, epoch)
        fake = {**env, "seq": seq, "prevHash": to_hex(prev),
                "payload": {**env["payload"], "path": "C:\\Users\\demo\\Documents\\BlockOS-Watched\\planted.txt"}}  # fmt: skip
        canon = canonical.dumps(fake)
        conn.execute(text(
            "INSERT INTO audit_events (device_id, epoch, seq, event_type, occurred_at, source, severity, payload,"
            " prev_hash, canonical_json, event_hash, chain_hash) SELECT device_id, epoch, :s, event_type, occurred_at,"
            " source, severity, CAST(:p AS jsonb), :prev, :cj, :eh, :ch FROM audit_events WHERE device_id = :d AND"
            " epoch = :e AND seq = :src"),
            {"s": seq, "p": json.dumps(fake["payload"]), "prev": fake["prevHash"], "cj": canon.decode(),
             "eh": sha256_hex(canon), "ch": to_hex(sha256(prev + canon)), "d": device, "e": epoch, "src": seq + 1})  # fmt: skip
        return f"fake event inserted at seq {seq}; {len([s for s in rows if s >= seq])} rows renumbered"
    if mode == "rewrite":  # a full consistent rewrite: hashes, chain AND the DB batch references
        env["payload"]["path"] = set_path or str(env["payload"].get("path", "")) + ".harmless"
        prev = from_hex(rows[seq - 1]["chain_hash"], 32) if seq > 1 else hashchain.genesis(device, epoch)
        for s in sorted(s for s in rows if s >= seq):
            e = env if s == seq else json.loads(rows[s]["canonical_json"])
            e["prevHash"] = to_hex(prev)
            canon = canonical.dumps(e)
            chain = sha256(prev + canon)
            _store(conn, device, epoch, s, e, rehash=True, chain_hash=to_hex(chain))
            prev = chain
        fixed = rewrite_batch_references(conn, device, epoch)
        return f"seq {seq} rewritten consistently; {fixed} audit_batches rows recomputed"
    raise SystemExit(f"unknown mode {mode}")


def rewrite_batch_references(conn: Connection, device: str, epoch: int) -> int:
    """Recompute the DB batch rows from the (rewritten) events, as a thorough attacker would."""
    batches = [dict(r._mapping) for r in conn.execute(text(
        "SELECT batch_id, first_seq, last_seq FROM audit_batches WHERE device_id = :d AND epoch = :e ORDER BY first_seq"),
        {"d": device, "e": epoch})]  # fmt: skip
    rows = {int(r["seq"]): r for r in _rows(conn, device, epoch)}
    prev_root = ids.ZERO32
    for b in batches:
        chunk = [rows[s] for s in range(b["first_seq"], b["last_seq"] + 1) if s in rows]
        root = merkle_root([r["event_hash"] for r in chunk])
        conn.execute(text("UPDATE audit_batches SET merkle_root = :r, last_chain_hash = :l, previous_batch_root = :p"
                          " WHERE batch_id = :b"), {"r": root, "l": chunk[-1]["chain_hash"],
                                                    "p": None if prev_root == ids.ZERO32 else prev_root,
                                                    "b": b["batch_id"]})  # fmt: skip
        prev_root = root
    return len(batches)


def main() -> int:
    from _common import load_env
    from app.db import make_engine

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--device", required=True)
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--seq", type=int)
    parser.add_argument("--match-path")
    parser.add_argument("--set-path")
    parser.add_argument("--columns-only", action="store_true")
    parser.add_argument("--rehash", action="store_true")
    args = parser.parse_args()
    engine = make_engine(load_env()["BLOCKOS_DB_URL"])
    with engine.begin() as conn:
        conn.execute(
            text("SELECT blockos_allow_tamper()")
        )  # fails outside _dev/_demo/_eval databases by design
        seq = args.seq or (
            find_seq(conn, args.device, args.epoch, args.match_path) if args.match_path else None
        )
        if seq is None:
            raise SystemExit("give --seq or --match-path")
        print(tamper(conn, args.device, args.epoch, args.mode, seq, set_path=args.set_path,
                     columns_only=args.columns_only, rehash=args.rehash))  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
