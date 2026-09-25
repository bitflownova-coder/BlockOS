"""TEST-API-070 (ingest events: validation, idempotent duplicates, ordering), TEST-API-071 (continuity violation
BLK-INGEST-002, conflicting duplicate BLK-INGEST-008 + ALR-22, unsigned or forged device), TEST-API-080 (Merkle
proof endpoint against the on-chain root)."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_agent.api import BackendError
from blockos_core import canonical
from blockos_core.hashing import sha256_hex
from blockos_core.merkle import ProofStep, verify_proof
from eth_account import Account

from .agent_flow import Endpoint, endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m3_devices import device_call

pytestmark = [pytest.mark.db, pytest.mark.chain]


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def spool_events(ep: Endpoint) -> list[dict[str, Any]]:
    return [{"seq": r["seq"], "canonicalJson": r["canonical_json"], "eventHash": r["event_hash"],
             "chainHash": r["chain_hash"]} for r in ep.spool.events(1)]  # fmt: skip


def post(ep: Endpoint, events: list[dict[str, Any]]) -> Any:
    return ep.api.request("POST", "/ingest/events", {"deviceId": ep.device_id, "epoch": 1, "events": events})


def code_of(fn: Any) -> tuple[int, str, dict[str, Any]]:
    with pytest.raises(BackendError) as err:
        fn()
    return err.value.status, err.value.code, err.value.details


def test_api_070_ingest_validation_duplicates_ordering(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    ep.file_events(7)
    ev = spool_events(ep)
    assert post(ep, ev[:3]) == {"accepted": 3, "duplicates": 0, "lastIngestedSeq": 3}
    assert post(ep, ev[:3]) == {
        "accepted": 0,
        "duplicates": 3,
        "lastIngestedSeq": 3,
    }  # byte-identical: idempotent
    assert post(ep, ev[2:5]) == {"accepted": 2, "duplicates": 1, "lastIngestedSeq": 5}  # overlap is fine
    status, code, details = code_of(lambda: post(ep, [ev[6]]))  # seq 7 while the backend holds 5: a gap
    assert (status, code, details["lastIngestedSeq"]) == (409, "BLK-INGEST-002", 5)
    status, code, details = code_of(lambda: post(ep, [ev[5], ev[5]]))  # not contiguous
    assert (status, code) == (409, "BLK-INGEST-002")
    bad_hash = dict(ev[5], eventHash="0x" + "00" * 32)
    assert code_of(lambda: post(ep, [bad_hash]))[:2] == (422, "BLK-INGEST-003")
    env = json.loads(ev[5]["canonicalJson"])
    env["payload"]["sizeBytes"] = 1.5  # floats are never canonical
    bad_schema = dict(ev[5], canonicalJson=json.dumps(env, sort_keys=True, separators=(",", ":")))
    assert code_of(lambda: post(ep, [bad_schema]))[:2] == (422, "BLK-INGEST-003")
    not_canonical = dict(ev[5], canonicalJson=json.dumps(json.loads(ev[5]["canonicalJson"]), indent=1))
    assert code_of(lambda: post(ep, [not_canonical]))[:2] == (422, "BLK-INGEST-003")
    too_many = [ev[0]] * 201
    assert code_of(lambda: post(ep, too_many))[1] in ("BLK-INGEST-010", "BLK-INGEST-002")
    assert post(ep, ev[5:6])["lastIngestedSeq"] == 6
    stored = api.sql("SELECT seq, event_type, source, severity, payload FROM audit_events WHERE device_id ="
                     " 'LAB-PC-01' ORDER BY seq")  # fmt: skip
    assert [s["seq"] for s in stored] == [1, 2, 3, 4, 5, 6] and stored[0]["event_type"] == "FILE_CREATED"
    assert stored[0]["payload"]["path"].endswith("demo-000.txt")  # query columns derived from canonical_json
    assert (
        api.sql("SELECT last_ingested_seq FROM devices WHERE device_id = 'LAB-PC-01'")[0]["last_ingested_seq"]
        == 6
    )


def test_api_071_continuity_conflict_and_forged_device(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    ep.file_events(3)
    ev = spool_events(ep)
    post(ep, ev[:1])
    # chain continuity: seq 2 re-chained from a wrong predecessor
    env = json.loads(ev[1]["canonicalJson"])
    env["prevHash"] = "0x" + "12" * 32
    canon = canonical.dumps(env)
    broken = dict(ev[1], canonicalJson=canon.decode(), eventHash=sha256_hex(canon))
    status, code, details = code_of(lambda: post(ep, [broken]))
    assert (status, code, details["lastIngestedSeq"]) == (409, "BLK-INGEST-002", 1)
    # a different payload for an already-ingested seq -> BLK-INGEST-008 + ALR-22 CRITICAL
    env = json.loads(ev[0]["canonicalJson"])
    env["payload"]["path"] = "C:\\other.txt"
    canon = canonical.dumps(env)
    conflict = dict(ev[0], canonicalJson=canon.decode(), eventHash=sha256_hex(canon))
    assert code_of(lambda: post(ep, [conflict]))[:2] == (409, "BLK-INGEST-008")
    alert = api.sql("SELECT * FROM alerts WHERE rule = 'ALR-22'")[0]
    assert alert["severity"] == "CRITICAL" and alert["dedupe_key"] == "LAB-PC-01|1|1"
    # a forged device key and an unsigned request are rejected
    forged = device_call(api, bytes(Account.create().key), "LAB-PC-01", "POST", "/ingest/events",
                         {"deviceId": "LAB-PC-01", "epoch": 1, "events": ev[1:2]})  # fmt: skip
    assert (forged.status_code, forged.json()["code"]) == (401, "BLK-INGEST-005")
    unsigned = api.client.post(
        "/api/v1/ingest/events", json={"deviceId": "LAB-PC-01", "epoch": 1, "events": ev[1:2]}
    )
    assert unsigned.status_code == 401
    # nothing else was stored for the device (CUSTODY-LOG keeps its own chain)
    assert [r["seq"] for r in api.sql("SELECT seq FROM audit_events WHERE device_id = 'LAB-PC-01'")] == [1]


def test_api_080_merkle_proof_against_the_onchain_root(api: Api, tmp_path: Path) -> None:
    ep = endpoint(api, tmp_path)
    ep.file_events(7)
    batch = ep.seal_anchor_upload()
    api.wait_indexed(
        "SELECT 1 FROM audit_batches WHERE batch_id = :b AND chain_confirmed", b=batch["batch_id"]
    )
    row = api.sql("SELECT state, merkle_root FROM audit_batches WHERE batch_id = :b", b=batch["batch_id"])[0]
    assert row["state"] == "ANCHORED" and row["merkle_root"] == batch["merkle_root"]
    assert (
        api.sql("SELECT count(*) AS n FROM audit_events WHERE batch_id = :b", b=batch["batch_id"])[0]["n"]
        == 7
    )
    detail = api.client.get(
        f"/api/v1/audit/batches/{batch['batch_id']}", headers=api.headers("FORENSIC_INVESTIGATOR")
    )
    assert detail.json()["match"] is True and detail.json()["onchain"]["merkleRoot"] == batch["merkle_root"]
    proof = api.client.get(f"/api/v1/audit/batches/{batch['batch_id']}/proof/5",
                           headers=api.headers("FORENSIC_INVESTIGATOR")).json()  # fmt: skip
    assert proof["valid"] is True and proof["onchainRoot"] == batch["merkle_root"]
    steps = [ProofStep(p["hash"], p["position"]) for p in proof["proof"]]
    assert verify_proof(proof["leaf"], steps, proof["onchainRoot"])  # anyone can check it offline
    # a malicious DBA (who can bypass any trigger) edits the evidence itself: the leaf is recomputed from the stored
    # bytes (ADR-001), so the proof no longer verifies on chain.
    # blockos_allow_tamper() exists only in _dev/_demo/_eval databases, so this test sets the session flag itself.
    from sqlalchemy import text

    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(text("SELECT set_config('blockos.allow_tamper', 'on', true)"))
        conn.execute(text("UPDATE audit_events SET canonical_json = replace(canonical_json, 'demo-', 'safe-')"
                          " WHERE seq = 5"))  # fmt: skip
    bad = api.client.get(f"/api/v1/audit/batches/{batch['batch_id']}/proof/5",
                         headers=api.headers("FORENSIC_INVESTIGATOR")).json()  # fmt: skip
    assert bad["valid"] is False and bad["computedRoot"] != bad["onchainRoot"]
    # editing only the stored hash no longer affects the proof (the evidence bytes are intact); forensic step 2c
    # reports that row as TAMPERED instead (TEST-TAMPER-001)
    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(text("SELECT set_config('blockos.allow_tamper', 'on', true)"))
        conn.execute(text("UPDATE audit_events SET canonical_json = replace(canonical_json, 'safe-', 'demo-'),"
                          " event_hash = :h WHERE seq = 5"), {"h": "0x" + "77" * 32})  # fmt: skip
    hash_only = api.client.get(f"/api/v1/audit/batches/{batch['batch_id']}/proof/5",
                               headers=api.headers("FORENSIC_INVESTIGATOR")).json()  # fmt: skip
    assert hash_only["valid"] is True
    assert api.client.get(f"/api/v1/audit/batches/{batch['batch_id']}/proof/5",
                          headers=api.headers("SYSTEM_ADMINISTRATOR")).status_code == 403  # fmt: skip
