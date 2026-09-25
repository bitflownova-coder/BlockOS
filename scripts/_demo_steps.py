"""Demo steps (docs/11 section 3), shared by seed_demo (to build a stage) and certify_demo (to assert it).

Each step returns a list of (check, result, detail) rows; certify_demo prints them and fails on any FAIL.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from _demo import API, DATASET, LOCK, ApiFailure, artefact, call, cli, key_path, login, wait_action, wait_for
from blockos_core import canonical, ids
from blockos_core.hashing import sha256_file
from blockos_core.signing import address_of, load_keystore

Row = tuple[str, str, str]
PUB = "PUB-001"
DROP_DIR = Path(__file__).resolve().parents[1] / "demo" / "drop"
STATE: dict[str, Any] = {}
API_ROOT = API.removesuffix("/api/v1")
SW = "SW-001"


def _ok(cond: bool) -> str:
    return "PASS" if cond else "FAIL"


def key_address(label: str) -> str:
    return address_of(load_keystore(key_path(label), str(DATASET["fixtureKeyPassphrase"])))


def ensure_users(db_url: str) -> list[Row]:
    """Stage 0: demo users from demo/dataset.yaml (dev/demo/eval databases only)."""
    from app.auth import hash_password
    from app.pgdriver import prepare_libpq

    prepare_libpq()
    import psycopg

    dsn = db_url.replace("postgresql+psycopg://", "postgresql://", 1)
    created = 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        dbname = conn.execute("SELECT current_database()").fetchone()[0]  # type: ignore[index]
        if not str(dbname).endswith(("_dev", "_demo", "_eval")):
            raise SystemExit(f"refusing to seed demo users into {dbname}")
        has_pub = (
            conn.execute("SELECT 1 FROM publishers WHERE publisher_id = %s", (PUB,)).fetchone() is not None
        )
        for user in DATASET["users"]:
            if user.get("publisherId") and not has_pub:
                continue  # the PUBLISHER user is added once PUB-001 exists (stage 2)
            cur = conn.execute(
                "INSERT INTO users (id, username, display_name, password_hash, role, publisher_id)"
                " VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (username) DO NOTHING",
                (str(uuid.uuid4()), user["username"], user["displayName"], hash_password(user["password"]),
                 user["role"], user.get("publisherId")),
            )  # fmt: skip
            created += cur.rowcount
    return [("demo users", "PASS", f"{created} created (others already present)")]


def fund_fixture_keys(rpc: str) -> list[Row]:
    """Gas for fixture keys from Hardhat #0 (chain 31337 only, docs/03 section 9.1)."""
    from web3 import Web3

    w3 = Web3(Web3.HTTPProvider(rpc))
    if w3.eth.chain_id != 31337:
        raise SystemExit("refusing to fund keys on a chain other than 31337")
    funded = 0
    for label in LOCK["fixtureKeys"]:
        address = Web3.to_checksum_address(LOCK["fixtureKeys"][label])
        if w3.eth.get_balance(address) < Web3.to_wei(1, "ether"):
            tx = w3.eth.send_transaction(
                {"from": w3.eth.accounts[0], "to": address, "value": Web3.to_wei(10, "ether")}
            )
            w3.eth.wait_for_transaction_receipt(tx)
            funded += 1
    return [("fund fixture keys", "PASS", f"{funded} funded")]


# ---------------------------------------------------------------- DEMO-1
def demo1_register_publisher() -> list[Row]:
    rows: list[Row] = []
    token = login("secadmin")
    key_a = key_address("PUB-001/KEY-A")
    rows.append(("KEY-A matches lock", _ok(key_a == LOCK["fixtureKeys"]["PUB-001/KEY-A"]), key_a))
    try:
        action = call("POST", "/publishers", token, {"publisherId": PUB, "name": "NovaSoft Demo Ltd",
                      "certFingerprint": LOCK["certFingerprints"][PUB], "initialKey": key_a}, idempotent=True)  # fmt: skip
        action = wait_action(token, action["id"])
        rows.append(("registerPublisher CONFIRMED (4-part rule)", _ok(action["status"] == "CONFIRMED"),
                     f"tx {action['txHash']} block {action['blockNumber']} indexed {action['indexedBlock']}"))  # fmt: skip
    except ApiFailure as exc:
        rows.append(("registerPublisher", "FAIL", str(exc)))
        return rows
    detail = call("GET", f"/publishers/{PUB}", token)
    rows.append(
        ("read model ACTIVE", _ok(detail["publisher"]["status"] == "ACTIVE"), detail["publisher"]["name"])
    )
    rows.append(("fresh chain read ACTIVE", _ok((detail["chainState"] or {}).get("status") == "ACTIVE"),
                 f"block {(detail['chainState'] or {}).get('block')}"))  # fmt: skip
    rows.append(("KEY-A ACTIVE", _ok([k["status"] for k in detail["keys"]] == ["ACTIVE"]), key_a))
    history = [e["eventName"] for e in call("GET", f"/publishers/{PUB}/history", token)["items"]]
    rows.append(("history PublisherRegistered, KeyAdded", _ok(history == ["PublisherRegistered", "KeyAdded"]),
                 ", ".join(history)))  # fmt: skip
    shadow = cli().run("status", "--key", str(key_path("ShadowWare")), *cli().chain_args())
    rows.append(("ShadowWare not registered", _ok(shadow[0] == 0 and shadow[1] is not None
                 and shadow[1]["keyStatus"] == "NOT_REGISTERED"), "keyStatus NOT_REGISTERED"))  # fmt: skip
    return rows


# ---------------------------------------------------------------- DEMO-2 Part A
def demo2a_register(work_dir: Path | None = None) -> list[Row]:
    """DEMO-2 steps 1-2: register SW-001, sign (manifest -> demo/drop), release #1 PENDING, /verify NOT_APPROVED."""
    rows: list[Row] = []
    c = cli()
    key_a = str(key_path("PUB-001/KEY-A"))
    work = work_dir or DROP_DIR
    work.mkdir(parents=True, exist_ok=True)
    code, data, err = c.run("register", "--software", SW, "--name", "NovaEditor", "--publisher", PUB, "--key", key_a,
                            *c.chain_args())  # fmt: skip
    rows.append(("CLI register SW-001", _ok(code == 0), err.strip()[:120] or (data or {}).get("txHash", "")))
    file = artefact("1.0.0")
    expected_hash = LOCK["artefacts"]["demo/artefacts/NovaEditor-1.0.0-setup.cmd"]
    rows.append(("artefact hash == lock", _ok(sha256_file(file) == expected_hash), expected_hash))
    manifest_path = work / (file.name + ".blockos.json")
    code, _signed, err = c.run("sign", "--software", SW, "--seq", "1", "--version", "1.0.0", "--file", str(file),
                              "--out", str(manifest_path), "--key", key_a, *c.chain_args())  # fmt: skip
    rows.append(("CLI sign (EIP-191) -> manifest", _ok(code == 0), err.strip()[:120] or str(manifest_path)))
    code, released, err = c.run("release", "--manifest", str(manifest_path), "--key", key_a, *c.chain_args())
    release_key = ids.release_key(SW, 1)
    rows.append(("CLI release (ecrecover on chain) PENDING",
                 _ok(code == 0 and released is not None and released["releaseKey"] == release_key),
                 err.strip()[:120] or release_key))  # fmt: skip
    token = login("secadmin")
    wait_for(lambda: any(r["releaseKey"] == release_key for r in call("GET", "/releases?status=PENDING", token)["items"]),
             what="release indexed")  # fmt: skip
    manifest: dict[str, Any] = canonical.loads(manifest_path.read_bytes())
    before = call("POST", "/verify", token, {"fileHash": expected_hash, "manifest": manifest})
    dims = before["dimensions"]
    rows.append(
        ("verify before approval: NOT_APPROVED", _ok(before["verdict"] == "NOT_APPROVED"), before["verdict"])
    )
    rows.append(("dimensions VALID / ACTIVE / ACTIVE / PENDING",
                 _ok((dims["authenticity"], dims["currentTrust"]["publisherStatus"], dims["currentTrust"]["keyStatus"],
                      dims["approval"]["releaseStatus"]) == ("VALID", "ACTIVE", "ACTIVE", "PENDING")),
                 f"{dims['authenticity']} {dims['currentTrust']} {dims['approval']}"))  # fmt: skip
    STATE["manifest"] = manifest
    return rows


def demo2a_approve() -> list[Row]:
    """DEMO-2 step 5: approve #1 (4-part rule), then /verify TRUSTED."""
    rows: list[Row] = []
    token = login("secadmin")
    release_key = ids.release_key(SW, 1)
    expected_hash = LOCK["artefacts"]["demo/artefacts/NovaEditor-1.0.0-setup.cmd"]
    manifest = STATE.get("manifest") or canonical.loads(
        (DROP_DIR / "NovaEditor-1.0.0-setup.cmd.blockos.json").read_bytes()
    )
    action = wait_action(
        token, call("POST", f"/releases/{release_key}/approve", token, {}, idempotent=True)["id"]
    )
    rows.append(("approveRelease CONFIRMED", _ok(action["status"] == "CONFIRMED"), f"tx {action['txHash']}"))
    after = call("POST", "/verify", token, {"fileHash": expected_hash, "manifest": manifest})
    rows.append(("verify after approval: TRUSTED", _ok(after["verdict"] == "TRUSTED"), after["verdict"]))
    return rows


def demo2a_release_and_verify(work_dir: Path | None = None) -> list[Row]:
    """DEMO-2 Part A as certified at the M2 gate: register + approve."""
    return demo2a_register(work_dir) + demo2a_approve()


def enrol_device(device_id: str, key: bytes) -> tuple[list[Row], int]:
    """WF-08 through the real API: device-signed request -> SYS approves with the fingerprint -> enrollDevice
    CONFIRMED (4-part rule) -> the agent's poll returns APPROVED with the epoch. Idempotent per agent address."""
    import platform
    import socket

    from blockos_agent.api import AgentApi
    from blockos_core.signing import key_fingerprint

    agent = AgentApi(API_ROOT, device_id, key)
    address = address_of(key)
    created = agent.request("POST", "/agent/enrollment-requests", {
        "deviceId": device_id, "agentAddress": address, "keyFingerprint": key_fingerprint(key),
        "hostname": socket.gethostname(), "osVersion": platform.platform(), "agentVersion": "1.0.0",
    })  # fmt: skip
    rows: list[Row] = []
    if created["status"] == "PENDING_ENROLMENT":
        sys_token = login("sysadmin")
        action = call("POST", f"/devices/enrollment-requests/{created['requestId']}/approve", sys_token,
                      {"confirmFingerprint": key_fingerprint(key)}, idempotent=True)  # fmt: skip
        action = wait_action(sys_token, action["id"])
        rows.append((f"{device_id} enrollDevice", _ok(action["status"] == "CONFIRMED"),
                     f"{action['status']} tx {action.get('txHash')}"))  # fmt: skip
    status = agent.request("GET", f"/agent/enrollment-requests/{address}")
    rows.append((f"{device_id} enrolment APPROVED", _ok(status["status"] == "APPROVED"),
                 f"epoch {status.get('epoch')}"))  # fmt: skip
    return rows, int(status.get("epoch") or 0)
