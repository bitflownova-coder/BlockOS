"""TEST-FAIL-009 (publisher loses its key) and TEST-FAIL-010 (signing key compromised), docs/17.

Verdicts are read through POST /verify (chain only). FAIL-10's rogue release is modelled as one that was approved
before the compromise was discovered: only an APPROVED release can verify as KEY_REVOKED, because a PENDING one
stops at step 2 (NOT_APPROVED) in the frozen check order."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.hashing import sha256_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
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


def settle(api: Api, path: str, body: Any = None) -> None:
    resp = api.client.post(f"/api/v1{path}", headers=api.write_headers(), json=body or {})
    assert resp.status_code == 202, resp.text
    assert api.wait_action(resp.json()["id"])["status"] == "CONFIRMED"


def verdict(api: Api, file_hash: str) -> dict[str, Any]:
    resp = api.client.post(
        "/api/v1/verify", headers=api.headers("SECURITY_ADMINISTRATOR"), json={"fileHash": file_hash}
    )
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def resign(api: Api, key: bytes, software: str, seq: int, version: str, file_hash: str, prev: str) -> None:
    fields = ReleaseFields(ids.to_bytes32_hex(software), seq, version, file_hash, prev)
    sig = sign_digest(key, release_digest(31337, api.chain.reader.software_registry, fields))
    rk = ids.release_key(software, seq)
    api.chain.key_tx(key, "SoftwareRegistry", "reSignRelease", bytes.fromhex(rk[2:]), bytes.fromhex(sig[2:]))


def rotate(api: Api, old: bytes, reason: str) -> bytes:
    """addKey(new) then revokeKey(old, reason, new): the docs/17 FAIL-09/10 order."""
    new = bytes(Account.create().key)
    api.chain.fund(address_of(new))
    settle(api, "/publishers/PUB-001/keys", {"keyAddress": address_of(new)})
    settle(api, f"/publishers/PUB-001/keys/{address_of(old)}/revoke",
           {"reason": reason, "replacementAddress": address_of(new)})  # fmt: skip
    return new


def test_fail_009_publisher_loses_its_key(api: Api) -> None:
    lost, _ = register_publisher(api)
    rk, file_hash = publish_release(api, lost)
    settle(api, f"/releases/{rk}/approve")
    assert verdict(api, file_hash)["verdict"] == "TRUSTED"
    new = rotate(api, lost, "LOST")
    first = verdict(api, file_hash)
    assert (
        first["verdict"] == "KEY_REVOKED" and first["dimensions"]["authenticity"] == "VALID"
    )  # strict policy
    key = api.client.get(
        f"/api/v1/keys/{address_of(lost)}", headers=api.headers("SECURITY_ADMINISTRATOR")
    ).json()
    assert (key["key"]["revocationReason"], key["key"]["replacementAddress"]) == (
        "LOST",
        address_of(new).lower(),
    )
    resign(api, new, "SW-001", 1, "1.0.0", file_hash, ids.ZERO32)
    api.wait_indexed("SELECT 1 FROM releases WHERE release_key = :k AND status = 'PENDING'", k=rk)
    assert verdict(api, file_hash)["verdict"] == "NOT_APPROVED"  # re-signed -> PENDING again
    settle(api, f"/releases/{rk}/approve")
    final = verdict(api, file_hash)
    assert final["verdict"] == "TRUSTED" and final["dimensions"]["currentTrust"]["signer"] == address_of(new)


def test_fail_010_signing_key_compromised_with_rogue_release(api: Api) -> None:
    key_a, _ = register_publisher(api)
    genuine_rk, genuine_hash = publish_release(api, key_a)  # #1, genuine
    settle(api, f"/releases/{genuine_rk}/approve")
    # the attacker, holding KEY-A, registers a rogue #2 that gets approved before the compromise is known
    rogue_hash = sha256_hex(b"rogue build signed with the stolen KEY-A")
    rogue_rk = api.chain.register_release(key_a, "SW-001", 2, "6.6.6", rogue_hash, genuine_rk)
    api.wait_indexed("SELECT 1 FROM releases WHERE release_key = :k", k=rogue_rk)
    settle(api, f"/releases/{rogue_rk}/approve")
    key_b = rotate(api, key_a, "COMPROMISED")
    assert verdict(api, rogue_hash)["verdict"] == "KEY_REVOKED"
    assert verdict(api, genuine_hash)["verdict"] == "KEY_REVOKED"
    # review list (SCR-03 COMPROMISED guidance): every release KEY-A signed
    signed = api.client.get(
        f"/api/v1/keys/{address_of(key_a)}", headers=api.headers("SECURITY_ADMINISTRATOR")
    ).json()
    assert signed["releasesSigned"] == [genuine_rk, rogue_rk]
    # the rogue release is revoked (not re-signed); the genuine one is re-signed and re-approved
    settle(api, f"/releases/{rogue_rk}/revoke", {"reason": "COMPROMISED"})
    assert verdict(api, rogue_hash)["verdict"] == "RELEASE_REVOKED"
    resign(api, key_b, "SW-001", 1, "1.0.0", genuine_hash, ids.ZERO32)
    api.wait_indexed("SELECT 1 FROM releases WHERE release_key = :k AND status = 'PENDING'", k=genuine_rk)
    assert verdict(api, genuine_hash)["verdict"] == "NOT_APPROVED"
    settle(api, f"/releases/{genuine_rk}/approve")
    assert verdict(api, genuine_hash)["verdict"] == "TRUSTED"
    assert verdict(api, rogue_hash)["verdict"] == "RELEASE_REVOKED"  # REVOKED is terminal
