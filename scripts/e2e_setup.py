"""e2e_setup (T-M2-15): prepare unique E2E data on the running dev stack and print it as JSON.

Creates demo users if missing, then a fresh publisher (unique id, new funded key) with one software product and a
PENDING release, so Playwright tests never depend on (or disturb) the Demo Master Dataset. M3: also enrols a
fresh device through the real enrolment API and ingests a genuine NOT_APPROVED verification of that release
(evaluate() against the chain, uploaded with the device signature) for SCR-10/11/17 (TEST-E2E-006).
"""

from __future__ import annotations

import json
import secrets
import sys
import uuid
from pathlib import Path

from _backend import start
from _common import load_env
from _demo import call, cli, login, wait_action, wait_for
from _demo_steps import API_ROOT, enrol_device, ensure_users
from blockos_core import ids
from blockos_core.hashing import sha256_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from eth_account import Account
from web3 import Web3


def seed_evidence(device_id: str, device_key: bytes, rpc: str, deployments: str, n: int = 6) -> int:
    """Anchored audit evidence for the E2E device through the real agent pipeline (spool -> seal -> anchor with the
    device key -> upload to the dev backend). Returns the anchored last seq."""
    import tempfile

    from blockos_agent.api import AgentApi
    from blockos_agent.batching import Anchorer, Sealer
    from blockos_agent.chain import AgentChain
    from blockos_agent.config import AgentConfig, Timings
    from blockos_agent.runner import Uploader
    from blockos_agent.spool import Spool

    data = Path(tempfile.mkdtemp(prefix="blockos-e2e-"))
    cfg = AgentConfig(device_id, data, [data / "dl"], rpc, API_ROOT, Path(deployments), "x",
                      timings=Timings())  # fmt: skip
    cfg.ensure_dirs()
    spool = Spool(cfg.spool_path)
    spool.initialise_epoch(device_id, 1, address_of(device_key))
    for i in range(n):
        spool.append_event("FILE_CREATED", "watchdog", "INFO", {
            "path": f"C:\\Users\\demo\\Documents\\BlockOS-Watched\\e2e-{i:03d}.txt", "isDirectory": False,
            "sizeBytes": 10 + i, "sha256": None})  # fmt: skip
    batch = Sealer(spool).seal()
    if batch is None or Anchorer(spool, AgentChain(cfg), device_key, device_id).tick()[-1] != "ANCHORED":
        raise SystemExit("e2e setup: evidence batch was not anchored")
    uploader = Uploader(spool, AgentApi(API_ROOT, device_id, device_key), 300)
    for _ in range(20):
        uploader.events_backoff_until = 0.0
        if uploader.flush() == 0 and spool.outbox_depth() == 0:
            break
    spool.close()
    return int(batch["last_seq"])


def main() -> int:
    env = load_env()
    start(Path(env.get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS")))
    ensure_users(env["BLOCKOS_DB_URL"])
    suffix = secrets.token_hex(3).upper()
    publisher, software = f"PUB-E{suffix}", f"SW-E{suffix}"
    key = bytes(Account.create().key)
    c = cli()
    w3 = Web3(Web3.HTTPProvider(c.rpc))
    w3.eth.wait_for_transaction_receipt(
        w3.eth.send_transaction(
            {"from": w3.eth.accounts[0], "to": address_of(key), "value": Web3.to_wei(5, "ether")}
        )
    )
    token = login("secadmin")
    action = call("POST", "/publishers", token, {"publisherId": publisher, "name": f"E2E Publisher {suffix}",
                                                  "initialKey": address_of(key)}, idempotent=True)  # fmt: skip
    if wait_action(token, action["id"])["status"] != "CONFIRMED":
        raise SystemExit("e2e setup: publisher registration failed")
    from blockos_publish.chainio import ChainIO

    io = ChainIO(c.rpc, c.deployments)
    io.send(
        key,
        "SoftwareRegistry",
        "registerSoftware",
        ids.to_bytes32(software),
        ids.to_bytes32(publisher),
        "E2E App",
    )
    file_hash = sha256_hex(f"e2e-{suffix}".encode())
    fields = ReleaseFields(ids.to_bytes32_hex(software), 1, "1.0.0", file_hash, ids.ZERO32)
    sig = sign_digest(key, release_digest(io.deployments.chain_id, io.reader.software_registry, fields))
    io.send(key, "SoftwareRegistry", "registerRelease", ids.to_bytes32(software), 1, "1.0.0",
            bytes.fromhex(file_hash[2:]), bytes(32), bytes.fromhex(sig[2:]))  # fmt: skip
    release_key = ids.release_key(software, 1)
    wait_for(lambda: any(r["releaseKey"] == release_key for r in call("GET", "/releases?status=PENDING", token)["items"]),
             what="pending release indexed")  # fmt: skip
    device_id = f"E2E-DEV-{suffix}"
    device_key = bytes(Account.create().key)
    rows, _epoch = enrol_device(device_id, device_key)
    if any(r[1] != "PASS" for r in rows):
        raise SystemExit(f"e2e setup: device enrolment failed: {rows}")
    from blockos_agent.api import AgentApi
    from blockos_core.chain_reader import ChainReader, load_deployments
    from blockos_core.verification import ObservedState, evaluate

    result = evaluate(ObservedState(file_hash), ChainReader(c.rpc, load_deployments(c.deployments)))
    if result.verdict != "NOT_APPROVED":
        raise SystemExit(f"e2e setup: expected NOT_APPROVED, got {result.verdict}")
    staging_id = str(uuid.uuid4())
    AgentApi(API_ROOT, device_id, device_key).request("POST", "/ingest/verification-results", {
        **result.to_json(), "deviceId": device_id, "stagingId": staging_id, "fileName": f"e2e-{suffix}.cmd",
        "fileHash": file_hash, "installerState": "HELD",
    })  # fmt: skip
    from blockos_core import canonical

    AgentApi(API_ROOT, device_id, device_key).request("POST", "/agent/heartbeat", {  # SCR-09 (TEST-E2E M5)
        "deviceId": device_id, "epoch": 1, "lastSeq": 0, "lastBatchId": None, "lastAnchoredSeq": 0,
        "agentVersion": "1.0.0", "status": "DEGRADED", "chainReachable": True, "sentAt": canonical.now(),
        "collectors": {"watchdog": "ENABLED", "security_log": "DISABLED_NO_PRIVILEGE", "system_log": "ENABLED",
                       "usb": "ENABLED", "process": "DISABLED_NO_PRIVILEGE", "registry": "ENABLED"},
        "counters": {"queueDepth": 0, "outboxDepth": 0, "overflowDropped": 0, "pendingAnchor": 0},
    })  # fmt: skip
    disposable = f"E2E-DIS-{suffix}"  # disabled by the SCR-09 spec (API-DEV-06); nothing else uses it
    rows, _epoch = enrol_device(disposable, bytes(Account.create().key))
    if any(r[1] != "PASS" for r in rows):
        raise SystemExit(f"e2e setup: disposable device enrolment failed: {rows}")
    evidence_seq = seed_evidence(device_id, device_key, c.rpc, str(c.deployments))
    print(json.dumps({"publisherId": publisher, "softwareId": software, "releaseKey": release_key,
                      "signer": address_of(key), "deviceId": device_id, "resultId": result.result_id,
                      "stagingId": staging_id, "disposableDeviceId": disposable,
                      "evidenceSeq": evidence_seq}))  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
