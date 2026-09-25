"""M4 publisher and key lifecycle: TEST-API-012 (suspend / reinstate), TEST-API-014 (revoke publisher with a
confirm field), TEST-API-020 (add key), TEST-API-021 (revoke key: reasons, replacement), plus API-KEY-03."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from eth_account import Account

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m2 import publish_release, register_publisher

pytestmark = [pytest.mark.db, pytest.mark.chain]


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def post(api: Api, path: str, body: Any = None) -> Any:
    return api.client.post(
        f"/api/v1{path}", headers=api.write_headers(), json=body if body is not None else {}
    )


def settle(api: Api, resp: Any) -> dict[str, Any]:
    assert resp.status_code == 202, resp.text
    return api.wait_action(resp.json()["id"])


def chain_publisher(api: Api, pid: str) -> Any:
    return api.chain.contracts["PublisherRegistry"].functions.getPublisher(ids.to_bytes32(pid)).call()


def chain_key(api: Api, key: str) -> Any:
    return api.chain.contracts["PublisherRegistry"].functions.getKey(key).call()


def detail(api: Api, pid: str) -> dict[str, Any]:
    return dict(
        api.client.get(f"/api/v1/publishers/{pid}", headers=api.headers("SECURITY_ADMINISTRATOR")).json()
    )


def test_api_012_suspend_and_reinstate(api: Api) -> None:
    register_publisher(api)
    action = settle(api, post(api, "/publishers/PUB-001/suspend", {"note": "investigating"}))
    assert action["status"] == "CONFIRMED" and action["action"] == "suspendPublisher"
    assert chain_publisher(api, "PUB-001")[4] == 1  # getter: SUSPENDED
    d = detail(api, "PUB-001")
    assert d["publisher"]["status"] == "SUSPENDED" and d["chainState"]["matchesReadModel"] is True
    again = post(api, "/publishers/PUB-001/suspend")  # not ACTIVE -> decoded revert, nothing queued
    assert (again.status_code, again.json()["code"]) == (409, "BLK-CHAIN-103")
    assert settle(api, post(api, "/publishers/PUB-001/reinstate"))["status"] == "CONFIRMED"
    assert (
        chain_publisher(api, "PUB-001")[4] == 0 and detail(api, "PUB-001")["publisher"]["status"] == "ACTIVE"
    )
    history = [e["eventName"] for e in api.client.get("/api/v1/publishers/PUB-001/history",
                                                      headers=api.headers("SECURITY_ADMINISTRATOR")).json()["items"]]  # fmt: skip
    assert history[-2:] == ["PublisherSuspended", "PublisherReinstated"]
    assert post(api, "/publishers/PUB-404/suspend").status_code == 404
    denied = api.client.post(
        "/api/v1/publishers/PUB-001/suspend", headers=api.write_headers("SYSTEM_ADMINISTRATOR")
    )
    assert denied.status_code == 403


def test_api_014_revoke_publisher_requires_confirmation(api: Api) -> None:
    key, _ = register_publisher(api)
    extra = bytes(Account.create().key)
    settle(api, post(api, "/publishers/PUB-001/keys", {"keyAddress": Account.from_key(extra).address}))
    wrong = post(api, "/publishers/PUB-001/revoke", {"confirmPublisherId": "PUB-002", "note": "fraud"})
    assert (wrong.status_code, wrong.json()["code"]) == (422, "BLK-DB-007")
    missing_note = post(api, "/publishers/PUB-001/revoke", {"confirmPublisherId": "PUB-001"})
    assert missing_note.status_code == 422
    action = settle(
        api, post(api, "/publishers/PUB-001/revoke", {"confirmPublisherId": "PUB-001", "note": "fraud"})
    )
    assert action["status"] == "CONFIRMED"
    assert chain_publisher(api, "PUB-001")[4] == 2
    d = detail(api, "PUB-001")
    assert d["publisher"]["status"] == "REVOKED"
    assert {k["status"] for k in d["keys"]} == {"REVOKED"} and len(d["keys"]) == 2  # every key revoked
    assert {k["revocationReason"] for k in d["keys"]} == {"PUBLISHER_REVOKED"}
    terminal = post(api, "/publishers/PUB-001/reinstate")  # REVOKED is terminal
    assert (terminal.status_code, terminal.json()["code"]) == (409, "BLK-CHAIN-103")
    _ = key


def test_api_020_add_key(api: Api) -> None:
    register_publisher(api)
    new = Account.create().address
    action = settle(api, post(api, "/publishers/PUB-001/keys", {"keyAddress": new}))
    assert action["status"] == "CONFIRMED" and action["action"] == "addKey"
    onchain = chain_key(api, new)
    assert onchain[0] and onchain[3] == 0 and "0x" + onchain[2].hex() == ids.to_bytes32_hex("PUB-001")
    keys = {k["keyAddress"]: k["status"] for k in detail(api, "PUB-001")["keys"]}
    assert keys[new.lower()] == "ACTIVE" and len(keys) == 2
    dup = post(api, "/publishers/PUB-001/keys", {"keyAddress": new})
    assert (dup.status_code, dup.json()["code"]) == (409, "BLK-CHAIN-104")
    bad = post(api, "/publishers/PUB-001/keys", {"keyAddress": "0x1234"})
    assert bad.status_code == 422


def test_api_021_revoke_key_reasons_replacement_and_signed_releases(api: Api) -> None:
    key_a, _ = register_publisher(api)
    addr_a = Account.from_key(key_a).address
    rk, _file_hash = publish_release(api, key_a)
    key_b = Account.create().address
    settle(api, post(api, "/publishers/PUB-001/keys", {"keyAddress": key_b}))
    bad_reason = post(api, f"/publishers/PUB-001/keys/{addr_a}/revoke", {"reason": "VULNERABLE"})
    assert bad_reason.status_code == 422  # a release reason, not a key reason
    action = settle(api, post(api, f"/publishers/PUB-001/keys/{addr_a}/revoke",
                              {"reason": "COMPROMISED", "replacementAddress": key_b}))  # fmt: skip
    assert action["status"] == "CONFIRMED" and action["action"] == "revokeKey"
    onchain = chain_key(api, addr_a)
    assert onchain[3] == 1 and onchain[6] == 1 and onchain[7] == key_b  # REVOKED, COMPROMISED, replacement
    keys = {k["keyAddress"]: k for k in detail(api, "PUB-001")["keys"]}
    revoked = keys[addr_a.lower()]
    assert (revoked["status"], revoked["revocationReason"], revoked["replacementAddress"]) == (
        "REVOKED", "COMPROMISED", key_b.lower(),
    )  # fmt: skip
    again = post(api, f"/publishers/PUB-001/keys/{addr_a}/revoke", {"reason": "LOST"})
    assert (again.status_code, again.json()["code"]) == (409, "BLK-CHAIN-106")
    # API-KEY-03: the releases a key signed (FAIL-10 review list)
    key_detail = api.client.get(f"/api/v1/keys/{addr_a}", headers=api.headers("FORENSIC_INVESTIGATOR")).json()
    assert key_detail["key"]["status"] == "REVOKED" and key_detail["releasesSigned"] == [rk]
    assert (
        api.client.get(f"/api/v1/keys/{key_b}", headers=api.headers("FORENSIC_INVESTIGATOR")).json()[
            "releasesSigned"
        ]
        == []
    )
    # the release's verdict now reflects the strict revocation policy
    verdict = api.client.post("/api/v1/verify", headers=api.headers("SECURITY_ADMINISTRATOR"),
                              json={"fileHash": _file_hash}).json()  # fmt: skip
    assert verdict["verdict"] == "NOT_APPROVED"  # PENDING wins (step 2) over KEY_REVOKED (step 4)
    assert verdict["dimensions"]["currentTrust"]["keyStatus"] == "REVOKED"
