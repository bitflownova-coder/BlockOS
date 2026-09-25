"""TEST-API-100 (trust-graph nodes and edges), TEST-API-101 (provenance nodes, edges and events) and TEST-API-110
(explorer: block list, tx decoding, decoded custom errors) against a real chain and the indexer."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.enums import VerificationCode
from blockos_core.signing import address_of
from eth_account import Account
from web3.exceptions import Web3RPCError

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m2 import publish_release, register_publisher
from .test_api_m3_devices import enrol_device
from .test_int_020_reevaluation import settle

pytestmark = [pytest.mark.db, pytest.mark.chain]


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def get(api: Api, path: str, role: str = "SECURITY_ADMINISTRATOR") -> Any:
    resp = api.client.get("/api/v1" + path, headers=api.headers(role))
    assert resp.status_code == 200, resp.text
    return resp.json()


def dataset(api: Api) -> dict[str, Any]:
    """PUB-001 with KEY-A (revoked, replaced by KEY-B); SW-001 releases #1 (approved) and #2 (pending, previous = #1);
    LAB-PC-01 has #1 installed TRUSTED."""
    key_a, _ = register_publisher(api)
    rk1, _ = publish_release(api, key_a)
    settle(api, f"/releases/{rk1}/approve")
    rk2, _ = publish_release(api, key_a, seq=2)
    device_key = enrol_device(api, "LAB-PC-01")
    api.chain.key_tx(device_key, "AuditAnchor", "recordInstallation", ids.to_bytes32("LAB-PC-01"), bytes.fromhex(rk1[2:]),
                     int(VerificationCode.TRUSTED), bytes.fromhex("44" * 32))  # fmt: skip
    key_b = bytes(Account.create().key)
    api.chain.fund(address_of(key_b))
    settle(api, "/publishers/PUB-001/keys", {"keyAddress": address_of(key_b)})
    settle(api, f"/publishers/PUB-001/keys/{address_of(key_a)}/revoke",
           {"reason": "COMPROMISED", "replacementAddress": address_of(key_b)})  # fmt: skip
    api.wait_indexed("SELECT 1 FROM installations WHERE release_key = :k", k=rk1)
    return {"a": address_of(key_a).lower(), "b": address_of(key_b).lower(), "rk1": rk1, "rk2": rk2}


def test_api_100_101_trust_graph_and_provenance(api: Api) -> None:
    d = dataset(api)
    g = get(api, "/trust-graph?includeDevices=true")
    nodes = {n["id"]: n for n in g["nodes"]}
    edges = {(e["source"], e["target"], e["type"]) for e in g["edges"]}
    assert {n["type"] for n in g["nodes"]} == {"publisher", "key", "software", "release", "device"}
    assert (nodes[f"key:{d['a']}"]["status"], nodes[f"key:{d['b']}"]["status"]) == ("REVOKED", "ACTIVE")
    assert (nodes[f"release:{d['rk1']}"]["status"], nodes[f"release:{d['rk2']}"]["status"]) == (
        "APPROVED",
        "PENDING",
    )
    expected = {("publisher:PUB-001", f"key:{d['a']}", "owns-key"), ("publisher:PUB-001", f"key:{d['b']}", "owns-key"),
                ("publisher:PUB-001", "software:SW-001", "owns-software"),
                ("software:SW-001", f"release:{d['rk1']}", "has-release"),
                ("software:SW-001", f"release:{d['rk2']}", "has-release"),
                (f"release:{d['rk1']}", f"release:{d['rk2']}", "previous"),
                (f"key:{d['a']}", f"release:{d['rk1']}", "signed"), (f"key:{d['a']}", f"release:{d['rk2']}", "signed"),
                (f"release:{d['rk1']}", "device:LAB-PC-01", "installed-on")}  # fmt: skip
    assert expected <= edges
    rel = nodes[f"release:{d['rk1']}"]["data"]
    assert rel.get("txHash") or rel.get("registeredTxHash")  # node data carries the tx and block refs
    # a publisher sees only its own scope
    api.add_publisher_user("PUB-001")
    scoped = get(api, "/trust-graph?includeDevices=true", role="PUBLISHER")
    assert {n["id"] for n in scoped["nodes"] if n["type"] == "publisher"} == {"publisher:PUB-001"}

    p = get(api, "/software/SW-001/provenance")
    assert [n["releaseKey"] for n in p["nodes"]][:2] == [d["rk1"], d["rk2"]]
    assert {"from": d["rk1"], "to": d["rk2"]} in [{"from": e["from"], "to": e["to"]} for e in p["edges"]]
    kinds = {(e["releaseKey"], e["type"]) for e in p["events"]}
    assert {(d["rk1"], "REGISTERED"), (d["rk1"], "APPROVED"), (d["rk2"], "REGISTERED")} <= kinds
    assert (d["rk1"], "SIGNER_KEY_REVOKED") in kinds  # the signer key's revocation shows on its releases
    assert all(e["txHash"] and e["block"] for e in p["events"])
    # RQ1: the timeline equals the on-chain release chain
    onchain = api.chain.reader.call("SoftwareRegistry", "releasesOf", ids.to_bytes32("SW-001"))
    assert ["0x" + bytes(k).hex() for k in onchain] == [n["releaseKey"] for n in p["nodes"]]


def test_api_110_explorer_blocks_tx_decoding_and_custom_errors(api: Api) -> None:
    key, _ = register_publisher(api)
    blocks = get(api, "/explorer/blocks?limit=5", role="FORENSIC_INVESTIGATOR")
    assert len(blocks["items"]) == 5 and blocks["items"][0]["number"] == blocks["latestBlock"]
    assert all(b["parentHash"] and b["hash"] for b in blocks["items"])
    assert (
        api.client.get(
            "/api/v1/explorer/blocks?limit=51", headers=api.headers("FORENSIC_INVESTIGATOR")
        ).status_code
        == 422
    )
    # a successful BlockOS tx: registerSoftware decoded (function, args, event)
    receipt = api.chain.key_tx(key, "SoftwareRegistry", "registerSoftware", ids.to_bytes32("SW-009"),
                               ids.to_bytes32("PUB-001"), "Nine")  # fmt: skip
    tx_hash = "0x" + bytes(receipt["transactionHash"]).hex()
    tx = get(api, f"/explorer/tx/{tx_hash}")
    assert tx["receipt"]["status"] == 1 and tx["decodedError"] is None
    assert (tx["decodedCall"]["contract"], tx["decodedCall"]["function"]) == (
        "SoftwareRegistry",
        "registerSoftware",
    )
    assert tx["decodedCall"]["args"]["name"] == "Nine"
    assert [e["event"] for e in tx["decodedEvents"]] == ["SoftwareRegistered"]
    block = get(api, f"/explorer/blocks/{tx['tx']['blockNumber']}")
    assert any(t["hash"] == tx_hash and t["function"] == "registerSoftware" and t["status"] == 1
               for t in block["transactions"])  # fmt: skip
    assert block["block"]["blockosTxCount"] >= 1
    # a reverted tx mined on chain (explicit gas skips estimation): its custom error is decoded with its BLK code
    sender = address_of(key)
    fn = api.chain.contracts["SoftwareRegistry"].functions.registerSoftware(
        ids.to_bytes32("SW-009"), ids.to_bytes32("PUB-001"), "Nine again"
    )
    raw = fn.build_transaction({"from": sender, "gas": 300_000, "chainId": 31337,
                                "nonce": api.chain.w3.eth.get_transaction_count(sender)})  # fmt: skip
    signed = Account.sign_transaction(raw, key)
    try:  # Hardhat automine mines the reverting tx and reports the revert, with the tx hash, as an RPC error
        failed_hash = api.chain.w3.eth.send_raw_transaction(signed.raw_transaction)
    except Web3RPCError as exc:
        failed_hash = exc.rpc_response["error"]["data"]["txHash"]  # type: ignore[index]
    failed = api.chain.w3.eth.wait_for_transaction_receipt(failed_hash)
    assert failed["status"] == 0
    reverted = get(api, f"/explorer/tx/0x{bytes(failed['transactionHash']).hex()}")
    assert reverted["receipt"]["status"] == 0
    assert (reverted["decodedError"]["error"], reverted["decodedError"]["code"]) == (
        "SoftwareExists",
        "BLK-CHAIN-120",
    )
    # indexed events
    api.wait_indexed("SELECT 1 FROM chain_events WHERE tx_hash = :t", t=tx_hash)
    events = get(api, "/explorer/events?contract=SoftwareRegistry&eventName=SoftwareRegistered")
    assert any(e["txHash"] == tx_hash for e in events["items"])
    missing = api.client.get(
        "/api/v1/explorer/tx/0x" + "00" * 32, headers=api.headers("SECURITY_ADMINISTRATOR")
    )
    assert missing.status_code == 404
