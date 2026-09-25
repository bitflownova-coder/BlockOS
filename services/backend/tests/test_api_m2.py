"""M2 API tests: TEST-API-001, 002, 003, 010, 011, 013, 030, 040, 041, 042, 050 and TEST-INT-021 (projections)."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import jwt
import pytest
from blockos_core import ids
from blockos_core.hashing import sha256_hex
from blockos_core.signing import address_of
from sqlalchemy import text

from tests.support.chain import Chain

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

pytestmark = [pytest.mark.db, pytest.mark.chain]


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def register_publisher(api: Api, publisher_id: str = "PUB-001") -> tuple[bytes, dict[str, Any]]:
    key = api.chain.new_key()
    resp = api.client.post("/api/v1/publishers", headers=api.write_headers(),
                           json={"publisherId": publisher_id, "name": "NovaSoft Demo Ltd",
                                 "initialKey": address_of(key)})  # fmt: skip
    assert resp.status_code == 202, resp.text
    return key, api.wait_action(resp.json()["id"])


def publish_release(api: Api, key: bytes, seq: int = 1, software: str = "SW-001") -> tuple[str, str]:
    chain: Chain = api.chain
    if seq == 1:
        chain.key_tx(key, "SoftwareRegistry", "registerSoftware", ids.to_bytes32(software), ids.to_bytes32("PUB-001"),
                     "NovaEditor")  # fmt: skip
    file_hash = sha256_hex(f"{software}-{seq}".encode())
    prev = ids.ZERO32 if seq == 1 else ids.release_key(software, seq - 1)
    rk = chain.register_release(key, software, seq, f"1.{seq - 1}.0", file_hash, prev)
    api.wait_indexed("SELECT 1 FROM releases WHERE release_key = :k", k=rk)
    return rk, file_hash


# ------------------------------------------------------------------ auth / RBAC / users
def test_api_001_login_jwt_logout_rate_limit(api: Api) -> None:
    resp = api.client.post("/api/v1/auth/login", json={"username": "sec", "password": "Test-SecAdmin-2026"})
    assert resp.status_code == 200
    body = resp.json()
    claims = jwt.decode(body["accessToken"], api.settings.jwt_secret, algorithms=["HS256"])
    assert (
        claims["role"] == "SECURITY_ADMINISTRATOR" and claims["exp"] - claims["iat"] == 1800 and claims["jti"]
    )
    assert body["user"]["username"] == "sec" and body["expiresAt"].endswith("Z")
    auth = {"Authorization": f"Bearer {body['accessToken']}"}
    assert api.client.get("/api/v1/auth/me", headers=auth).json()["role"] == "SECURITY_ADMINISTRATOR"
    bad = api.client.post("/api/v1/auth/login", json={"username": "sec", "password": "wrong-password-x"})
    assert bad.status_code == 401 and bad.json()["code"] == "BLK-AUTH-003"
    assert api.client.post("/api/v1/auth/logout", headers=auth).status_code == 204
    revoked = api.client.get("/api/v1/auth/me", headers=auth)
    assert revoked.status_code == 401 and revoked.json()["code"] == "BLK-AUTH-004"
    expired = jwt.encode(
        {"sub": claims["sub"], "jti": "x", "exp": int(time.time()) - 5}, api.settings.jwt_secret
    )
    resp = api.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert resp.status_code == 401 and resp.json()["code"] == "BLK-AUTH-004"
    codes = [api.client.post("/api/v1/auth/login", json={"username": "x", "password": "y"}).status_code
             for _ in range(12)]  # fmt: skip
    assert codes[-1] == 429


def test_api_002_rbac_401_vs_403(api: Api) -> None:
    resp = api.client.get("/api/v1/users")
    assert resp.status_code == 401 and resp.json()["code"] == "BLK-AUTH-001"
    resp = api.client.get("/api/v1/users", headers=api.headers("SECURITY_ADMINISTRATOR"))
    assert resp.status_code == 403 and resp.json()["code"] == "BLK-AUTH-002"
    resp = api.client.post("/api/v1/publishers", headers=api.write_headers("FORENSIC_INVESTIGATOR"),
                           json={"publisherId": "PUB-X", "name": "x", "initialKey": "0x" + "11" * 20})  # fmt: skip
    assert resp.status_code == 403
    resp = api.client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-token"})
    assert resp.status_code == 401 and resp.json()["code"] == "BLK-AUTH-001" and resp.json()["correlationId"]


def test_api_003_user_management(api: Api) -> None:
    h = api.headers("SYSTEM_ADMINISTRATOR")
    created = api.client.post("/api/v1/users", headers=h, json={"username": "alice", "displayName": "Alice",
                              "password": "Alice-Password-1", "role": "FORENSIC_INVESTIGATOR"})  # fmt: skip
    assert created.status_code == 201, created.text
    uid = created.json()["id"]
    dup = api.client.post("/api/v1/users", headers=h, json={"username": "ALICE", "displayName": "A",
                          "password": "Alice-Password-1", "role": "FORENSIC_INVESTIGATOR"})  # fmt: skip
    assert dup.status_code == 409
    short = api.client.post("/api/v1/users", headers=h, json={"username": "bob", "displayName": "B",
                            "password": "short", "role": "FORENSIC_INVESTIGATOR"})  # fmt: skip
    assert short.status_code == 422 and short.json()["code"] == "BLK-DB-007"
    nolink = api.client.post("/api/v1/users", headers=h, json={"username": "p1", "displayName": "P",
                             "password": "Publisher-Pass-1", "role": "PUBLISHER"})  # fmt: skip
    assert nolink.status_code == 422
    missing_pub = api.client.post("/api/v1/users", headers=h, json={"username": "p2", "displayName": "P",
                                  "password": "Publisher-Pass-1", "role": "PUBLISHER", "publisherId": "PUB-404"})  # fmt: skip
    assert missing_pub.status_code == 404
    disabled = api.client.patch(f"/api/v1/users/{uid}", headers=h, json={"isActive": False})
    assert disabled.status_code == 200 and disabled.json()["isActive"] is False
    login = api.client.post("/api/v1/auth/login", json={"username": "alice", "password": "Alice-Password-1"})
    assert login.status_code == 403 and login.json()["code"] == "BLK-AUTH-005"
    me = api.client.get("/api/v1/auth/me", headers=h).json()
    self_disable = api.client.patch(f"/api/v1/users/{me['id']}", headers=h, json={"isActive": False})
    assert self_disable.status_code == 409 and self_disable.json()["code"] == "BLK-AUTH-008"
    listed = api.client.get("/api/v1/users", headers=h).json()["items"]
    assert {u["username"] for u in listed} >= {"alice", "sys", "sec", "inv"}


# ------------------------------------------------------------------ publishers
def test_api_010_register_publisher_confirmed_only_after_four_conditions(api: Api) -> None:
    key, action = register_publisher(api)
    assert action["status"] == "CONFIRMED", action
    # (1) receipt succeeded and (2) event present: a confirmed action has a tx hash and block
    assert action["txHash"].startswith("0x") and action["blockNumber"] > 0
    # (3) getter state at/after that block
    record = api.chain.contracts["PublisherRegistry"].functions.getPublisher(ids.to_bytes32("PUB-001")).call()
    assert record[0] and record[2] == "NovaSoft Demo Ltd"
    # (4) indexer has processed the block, and the read model reflects it
    assert action["indexedBlock"] >= action["blockNumber"]
    row = api.sql("SELECT * FROM publishers WHERE publisher_id = 'PUB-001'")[0]
    assert row["status"] == "ACTIVE" and row["registered_block"] == action["blockNumber"]
    keys = api.sql("SELECT * FROM publisher_keys WHERE publisher_id = 'PUB-001'")
    assert [k["key_address"] for k in keys] == [address_of(key).lower()]
    # idempotency: the same Idempotency-Key returns the same action
    hdrs = api.write_headers()
    body = {"publisherId": "PUB-002", "name": "Two", "initialKey": address_of(api.chain.new_key())}
    first = api.client.post("/api/v1/publishers", headers=hdrs, json=body).json()
    again = api.client.post("/api/v1/publishers", headers=hdrs, json=body).json()
    assert first["id"] == again["id"]
    missing = api.client.post("/api/v1/publishers", headers=api.headers("SECURITY_ADMINISTRATOR"), json=body)
    assert missing.status_code == 422 and missing.json()["code"] == "BLK-DB-007"  # Idempotency-Key required


def test_api_011_duplicate_publisher_rejected_in_simulation_no_tx(api: Api) -> None:
    register_publisher(api)
    relayer = address_of(api.relayer_key)
    nonce_before = api.chain.w3.eth.get_transaction_count(relayer)
    resp = api.client.post("/api/v1/publishers", headers=api.write_headers(),
                           json={"publisherId": "PUB-001", "name": "Again",
                                 "initialKey": address_of(api.chain.new_key())})  # fmt: skip
    assert resp.status_code == 409
    body = resp.json()
    assert body["code"] == "BLK-CHAIN-101" and body["details"]["error"] == "PublisherExists"
    assert body["details"]["chainAction"]["status"] == "FAILED"
    time.sleep(0.5)
    assert api.chain.w3.eth.get_transaction_count(relayer) == nonce_before  # nothing was sent


def test_api_013_publisher_list_detail_history_and_scoping(api: Api) -> None:
    key, _ = register_publisher(api)
    h = api.headers("FORENSIC_INVESTIGATOR")
    items = api.client.get("/api/v1/publishers", headers=h).json()["items"]
    assert [(p["publisherId"], p["status"], p["keyCount"]) for p in items] == [("PUB-001", "ACTIVE", 1)]
    detail = api.client.get("/api/v1/publishers/PUB-001", headers=h).json()
    assert detail["chainState"]["status"] == "ACTIVE" and detail["chainState"]["matchesReadModel"] is True
    assert detail["keys"][0]["keyAddress"] == address_of(key).lower()
    history = api.client.get("/api/v1/publishers/PUB-001/history", headers=h).json()["items"]
    assert [e["eventName"] for e in history] == ["PublisherRegistered", "KeyAdded"]
    assert api.client.get("/api/v1/publishers/PUB-404", headers=h).status_code == 404
    api.add_publisher_user("PUB-001")
    register_publisher(api, "PUB-002")
    ph = api.headers("PUBLISHER")
    assert [p["publisherId"] for p in api.client.get("/api/v1/publishers", headers=ph).json()["items"]] == [
        "PUB-001"
    ]
    assert api.client.get("/api/v1/publishers/PUB-002", headers=ph).status_code == 404  # out of scope: 404


# ------------------------------------------------------------------ software / releases
def test_api_030_software_list_and_detail(api: Api) -> None:
    key, _ = register_publisher(api)
    rk, _ = publish_release(api, key)
    h = api.headers("SYSTEM_ADMINISTRATOR")
    items = api.client.get("/api/v1/software", headers=h).json()["items"]
    assert (
        items[0]["softwareId"] == "SW-001"
        and items[0]["releaseCount"] == 1
        and items[0]["latestApproved"] is None
    )
    detail = api.client.get("/api/v1/software/SW-001", headers=h).json()
    assert detail["lastSequence"] == 1 and detail["lastReleaseKey"] == rk
    rels = api.client.get("/api/v1/software/SW-001/releases", headers=h).json()["items"]
    assert rels[0]["status"] == "PENDING" and rels[0]["signer"] == address_of(key).lower()


def test_api_040_approve_release_completion_criteria(api: Api) -> None:
    key, _ = register_publisher(api)
    rk, _ = publish_release(api, key)
    resp = api.client.post(f"/api/v1/releases/{rk}/approve", headers=api.write_headers(), json={})
    assert resp.status_code == 202
    action = api.wait_action(resp.json()["id"])
    assert action["status"] == "CONFIRMED" and action["indexedBlock"] >= action["blockNumber"]
    on_chain = api.chain.contracts["SoftwareRegistry"].functions.getRelease(bytes.fromhex(rk[2:])).call()
    assert on_chain[10] == 1  # APPROVED
    detail = api.client.get(f"/api/v1/releases/{rk}", headers=api.headers("SECURITY_ADMINISTRATOR")).json()
    assert detail["release"]["status"] == "APPROVED"
    assert detail["release"]["approvedBy"] == address_of(api.relayer_key).lower()
    assert (
        detail["dimensions"]["approval"]["releaseStatus"] == "APPROVED"
        and detail["dimensions"]["verdict"] == "TRUSTED"
    )
    again = api.client.post(f"/api/v1/releases/{rk}/approve", headers=api.write_headers(), json={})
    assert again.status_code == 409 and again.json()["code"] == "BLK-CHAIN-130"


def test_api_041_revoke_release(api: Api) -> None:
    key, _ = register_publisher(api)
    rk, _ = publish_release(api, key)
    bad = api.client.post(
        f"/api/v1/releases/{rk}/revoke", headers=api.write_headers(), json={"reason": "LOST"}
    )
    assert bad.status_code == 422
    resp = api.client.post(
        f"/api/v1/releases/{rk}/revoke", headers=api.write_headers(), json={"reason": "VULNERABLE"}
    )
    action = api.wait_action(resp.json()["id"])
    assert action["status"] == "CONFIRMED"
    row = api.sql("SELECT status, revoke_reason FROM releases WHERE release_key = :k", k=rk)[0]
    assert (row["status"], row["revoke_reason"]) == ("REVOKED", "VULNERABLE")
    forbidden = api.client.post(f"/api/v1/releases/{rk}/revoke", headers=api.write_headers("SYSTEM_ADMINISTRATOR"),
                                json={"reason": "OTHER"})  # fmt: skip
    assert forbidden.status_code == 403


def test_api_042_approval_queue_with_fresh_dimensions(api: Api, tmp_path: Path) -> None:
    key, _ = register_publisher(api)
    rk, _ = publish_release(api, key)
    queue = api.client.get("/api/v1/releases?status=PENDING&withDimensions=true",
                           headers=api.headers("SECURITY_ADMINISTRATOR"))  # fmt: skip
    item = queue.json()["items"][0]
    assert item["releaseKey"] == rk
    dims = item["dimensions"]
    assert dims["authenticity"] == "VALID" and dims["currentTrust"]["publisherStatus"] == "ACTIVE"
    assert dims["currentTrust"]["keyStatus"] == "ACTIVE" and dims["approval"]["releaseStatus"] == "PENDING"
    assert dims["verdict"] == "NOT_APPROVED" and "X-BlockOS-Chain" not in queue.headers
    # chain down: dimensions null + header, never cached values
    api.client.app.state.chain.settings = api.settings.__class__(
        **{**api.settings.__dict__, "rpc_url": "http://127.0.0.1:9"}
    )  # type: ignore[attr-defined]
    api.client.app.state.chain.reset()  # type: ignore[attr-defined]
    down = api.client.get("/api/v1/releases?status=PENDING&withDimensions=true",
                          headers=api.headers("SECURITY_ADMINISTRATOR"))  # fmt: skip
    assert down.headers["X-BlockOS-Chain"] == "UNAVAILABLE" and down.json()["items"][0]["dimensions"] is None


def test_api_050_verify_reads_chain_and_fails_closed(api: Api) -> None:
    key, _ = register_publisher(api)
    rk, file_hash = publish_release(api, key)
    h = api.headers("FORENSIC_INVESTIGATOR")
    pending = api.client.post("/api/v1/verify", headers=h, json={"fileHash": file_hash}).json()
    assert pending["verdict"] == "NOT_APPROVED" and pending["releaseKey"] == rk
    # tamper with the read model: /verify must ignore it (NFR-011)
    api.sql("ALTER TABLE releases DISABLE TRIGGER USER")
    api.sql("UPDATE releases SET status = 'APPROVED' WHERE release_key = :k", k=rk)
    api.sql("ALTER TABLE releases ENABLE TRIGGER USER")
    still = api.client.post("/api/v1/verify", headers=h, json={"fileHash": file_hash}).json()
    assert still["verdict"] == "NOT_APPROVED"
    unknown = api.client.post("/api/v1/verify", headers=h, json={"fileHash": sha256_hex(b"nope")}).json()
    assert unknown["verdict"] == "UNKNOWN_RELEASE"
    stored = api.client.get("/api/v1/verifications", headers=h).json()["items"]
    assert {v["verdict"] for v in stored} == {"NOT_APPROVED", "UNKNOWN_RELEASE"}
    one_result = api.client.get(f"/api/v1/verifications/{stored[0]['resultId']}", headers=h).json()
    assert one_result["checks"]
    api.client.app.state.chain.settings = api.settings.__class__(
        **{**api.settings.__dict__, "rpc_url": "http://127.0.0.1:9"}
    )  # type: ignore[attr-defined]
    api.client.app.state.chain.reset()  # type: ignore[attr-defined]
    down = api.client.post("/api/v1/verify", headers=h, json={"fileHash": file_hash})
    assert down.status_code == 503
    assert down.json()["code"] == "BLK-CHAIN-001" and down.json()["verdict"] == "VERIFICATION_UNAVAILABLE"


def test_int_021_indexer_projections_idempotent_and_reindex_reproduces(api: Api) -> None:
    key, _ = register_publisher(api)
    rk, _ = publish_release(api, key)
    api.wait_action(
        api.client.post(f"/api/v1/releases/{rk}/approve", headers=api.write_headers(), json={}).json()["id"]
    )
    tables = ("publishers", "publisher_keys", "software", "releases", "release_signers")

    def snapshot() -> dict[str, list[dict[str, Any]]]:
        return {t: api.sql(f"SELECT * FROM {t} ORDER BY 1, 2") for t in tables}  # noqa: S608

    before = snapshot()
    indexer = api.client.app.state.indexer  # type: ignore[attr-defined]
    # re-processing the same events never double-applies (chain_events primary key gates projections)
    state = api.sql("SELECT last_indexed_block FROM indexer_state")[0]
    rewind = int(state["last_indexed_block"]) - 3
    rewind_hash = "0x" + bytes(api.chain.w3.eth.get_block(rewind)["hash"]).hex()
    events_before = api.sql("SELECT count(*) AS n FROM chain_events")[0]["n"]
    api.sql(
        "UPDATE indexer_state SET last_indexed_block = :b, last_indexed_block_hash = :h",
        b=rewind,
        h=rewind_hash,
    )
    api.wait_indexed("SELECT 1 FROM indexer_state WHERE last_indexed_block > :b", b=rewind + 2)
    assert indexer.halted is None  # the range really was re-processed
    assert api.sql("SELECT count(*) AS n FROM chain_events")[0]["n"] == events_before
    assert snapshot() == before
    # full reindex from deployBlock reproduces the read models exactly
    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(text("ALTER TABLE chain_events DISABLE TRIGGER USER"))
        conn.execute(text(f"TRUNCATE chain_events, indexer_state, {', '.join(reversed(tables))} CASCADE"))
        conn.execute(text("ALTER TABLE chain_events ENABLE TRIGGER USER"))
    api.wait_indexed("SELECT 1 FROM releases WHERE status = 'APPROVED'")
    time.sleep(0.5)
    assert snapshot() == before
    assert indexer.halted is None
