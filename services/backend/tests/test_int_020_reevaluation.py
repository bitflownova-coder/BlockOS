"""TEST-INT-020: re-evaluation on KeyRevoked / ReleaseRevoked / PublisherSuspended -> trust_category + ALR-10
+ auto-resolve on restore (docs/05 section 6). One REEVALUATION result per change, never per run."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.enums import VerificationCode
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from eth_account import Account

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m2 import publish_release, register_publisher
from .test_api_m3_devices import enrol_device

pytestmark = [pytest.mark.db, pytest.mark.chain]


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    for a in make_api(tmp_path):
        a.client.app.state.reevaluator.poll_interval = 0.2  # type: ignore[attr-defined]
        yield a


def settle(api: Api, path: str, body: Any = None) -> None:
    resp = api.client.post(f"/api/v1{path}", headers=api.write_headers(), json=body or {})
    assert resp.status_code == 202, resp.text
    assert api.wait_action(resp.json()["id"])["status"] == "CONFIRMED"


def wait_row(api: Api, verdict: str, timeout: float = 30.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = api.sql("SELECT * FROM device_software WHERE device_id = 'LAB-PC-01'")
        if found and found[0]["current_verdict"] == verdict:
            return found[0]
        time.sleep(0.2)
    current = api.sql("SELECT * FROM device_software")
    raise AssertionError(f"device_software never reached {verdict}: {current}")


def alr10(api: Api) -> list[dict[str, Any]]:
    return api.sql("SELECT * FROM alerts WHERE rule = 'ALR-10' ORDER BY first_seen_at")


def test_int_020_reevaluation_trust_category_alr10_and_restore(api: Api) -> None:
    key_a, _ = register_publisher(api)
    rk, _file_hash = publish_release(api, key_a)
    settle(api, f"/releases/{rk}/approve")
    device_key = enrol_device(api, "LAB-PC-01")
    api.chain.key_tx(device_key, "AuditAnchor", "recordInstallation", ids.to_bytes32("LAB-PC-01"), bytes.fromhex(rk[2:]),
                     int(VerificationCode.TRUSTED), bytes.fromhex("11" * 32))  # fmt: skip
    row = wait_row(api, "TRUSTED")  # projected from the TRUSTED InstallationRecorded
    assert (
        row["managed_release_key"] == rk
        and row["trust_category"] == "TRUSTED"
        and row["is_baseline"] is False
    )
    assert row["display_name"] == "NovaEditor" and row["display_version"] == "1.0.0"

    # KeyRevoked -> KEY_REVOKED: category REVOKED, ALR-10 HIGH
    key_b = bytes(Account.create().key)
    api.chain.fund(address_of(key_b))
    settle(api, "/publishers/PUB-001/keys", {"keyAddress": address_of(key_b)})
    settle(api, f"/publishers/PUB-001/keys/{address_of(key_a)}/revoke",
           {"reason": "COMPROMISED", "replacementAddress": address_of(key_b)})  # fmt: skip
    row = wait_row(api, "KEY_REVOKED")
    assert row["trust_category"] == "REVOKED"
    (alert,) = alr10(api)
    assert (alert["severity"], alert["status"], alert["device_id"]) == ("HIGH", "OPEN", "LAB-PC-01")
    assert alert["title"] == "Installed NovaEditor 1.0.0 is no longer trusted (KEY_REVOKED)"
    assert alert["dedupe_key"] == f"LAB-PC-01|{rk}"

    # re-sign with KEY-B -> NOT_APPROVED (HELD); still the same open ALR-10
    fields = ReleaseFields(ids.to_bytes32_hex("SW-001"), 1, "1.0.0", _file_hash, ids.ZERO32)
    sig = sign_digest(key_b, release_digest(31337, api.chain.reader.software_registry, fields))
    api.chain.key_tx(
        key_b, "SoftwareRegistry", "reSignRelease", bytes.fromhex(rk[2:]), bytes.fromhex(sig[2:])
    )
    row = wait_row(api, "NOT_APPROVED")
    assert row["trust_category"] == "HELD" and len(alr10(api)) == 1
    signers = api.sql("SELECT idx, signer FROM release_signers WHERE release_key = :k ORDER BY idx", k=rk)
    assert [(s["idx"], s["signer"]) for s in signers] == [
        (0, address_of(key_a).lower()),
        (1, address_of(key_b).lower()),
    ]

    # re-approval restores trust -> ALR-10 auto-resolved with the block number
    settle(api, f"/releases/{rk}/approve")
    row = wait_row(api, "TRUSTED")
    (alert,) = alr10(api)
    assert alert["status"] == "RESOLVED" and alert["resolution"].startswith("auto: trust restored at block ")

    # PublisherSuspended -> PUBLISHER_SUSPENDED (a new ALR-10), reinstate -> resolved
    settle(api, "/publishers/PUB-001/suspend")
    row = wait_row(api, "PUBLISHER_SUSPENDED")
    assert row["trust_category"] == "HELD" and [a["status"] for a in alr10(api)] == ["RESOLVED", "OPEN"]
    settle(api, "/publishers/PUB-001/reinstate")
    wait_row(api, "TRUSTED")
    assert [a["status"] for a in alr10(api)] == ["RESOLVED", "RESOLVED"]

    # ReleaseRevoked -> RELEASE_REVOKED (terminal: stays open)
    settle(api, f"/releases/{rk}/revoke", {"reason": "VULNERABLE"})
    row = wait_row(api, "RELEASE_REVOKED")
    assert row["trust_category"] == "REVOKED" and alr10(api)[-1]["status"] == "OPEN"

    # one REEVALUATION result per CHANGE (7 changes), never per run
    reeval = api.client.app.state.reevaluator  # type: ignore[attr-defined]
    assert reeval.run_once() == 0  # a pass without a change writes nothing
    verdicts = [r["verdict"] for r in api.sql("SELECT verdict FROM verification_results WHERE source = 'REEVALUATION'"
                                              " ORDER BY evaluated_at")]  # fmt: skip
    assert verdicts == [
        "KEY_REVOKED",
        "NOT_APPROVED",
        "TRUSTED",
        "PUBLISHER_SUSPENDED",
        "TRUSTED",
        "RELEASE_REVOKED",
    ]
