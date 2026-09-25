"""The presenter's Blockchain page (presentation aid): everything read LIVE from the chain node, never from PostgreSQL,
decoded against the frozen ABIs (packages/abi), plus plain-English descriptions of the contracts, functions, roles and
cryptography. Read-only: this module never sends a transaction.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from _common import REPO_ROOT

RPC = "http://127.0.0.1:8545"
DEPLOYMENTS = REPO_ROOT / "deployments" / "localhost.json"
ABI_DIR = REPO_ROOT / "packages" / "abi"
CONTRACTS = ("PublisherRegistry", "SoftwareRegistry", "AuditAnchor")

# ------------------------------------------------------------------ explanations (docs/03, docs/05, docs/07, docs/10)
CONTRACT_INFO: dict[str, dict[str, Any]] = {
    "PublisherRegistry": {
        "purpose": "Who may publish software. Holds every publisher (company) and its signing keys with their status. "
        "Only a security administrator can register a publisher; a company can never register itself.",
        "functions": {
            "registerPublisher": (
                "SECURITY_ADMIN",
                "Create a publisher (e.g. PUB-001) with its first signing key; grants PUBLISHER_ROLE to that key.",
            ),
            "addKey": ("SECURITY_ADMIN", "Give a publisher an additional (e.g. replacement) signing key."),
            "revokeKey": (
                "SECURITY_ADMIN",
                "Permanently revoke a key with a reason (COMPROMISED, LOST, ...) and its replacement. Every release it signed becomes KEY_REVOKED.",
            ),
            "suspendPublisher": ("SECURITY_ADMIN", "Temporarily stop trusting a publisher (reversible)."),
            "reinstatePublisher": ("SECURITY_ADMIN", "Lift a suspension."),
            "revokePublisher": (
                "SECURITY_ADMIN",
                "Permanently revoke a publisher and all its keys (terminal).",
            ),
            "getPublisher": (
                "anyone (read)",
                "Current publisher record: name, certificate fingerprint, status, timestamps.",
            ),
            "getKey": (
                "anyone (read)",
                "Current key record: owner, status, revocation time, reason, replacement.",
            ),
            "keysOf": ("anyone (read)", "All keys a publisher has ever had (the full history is kept)."),
            "isActiveKeyOf": (
                "anyone (read)",
                "Is this key an ACTIVE key of an ACTIVE publisher? Used when a release is registered.",
            ),
        },
    },
    "SoftwareRegistry": {
        "purpose": "What may be installed. Holds software products and their releases. When a release is registered the "
        "contract recovers the signer from the signature (ecrecover) and refuses it unless the signer is an "
        "active key of an active publisher. Only the file's SHA-256 hash is stored, never the file.",
        "functions": {
            "registerSoftware": (
                "PUBLISHER (own key)",
                "Register a product such as SW-001 NovaEditor under the publisher.",
            ),
            "registerRelease": (
                "PUBLISHER (own key)",
                "Submit a signed release: softwareId, releaseSequence, version, fileHash, previousReleaseKey, signature. Status starts PENDING.",
            ),
            "approveRelease": ("SECURITY_ADMIN", "Approve a PENDING release: it can now verify as TRUSTED."),
            "revokeRelease": (
                "SECURITY_ADMIN",
                "Withdraw one release (e.g. VULNERABLE) without touching the publisher or key.",
            ),
            "reSignRelease": (
                "PUBLISHER (new key)",
                "Re-sign a release after a key compromise; it returns to PENDING until approved again.",
            ),
            "verifySoftware": (
                "anyone (read)",
                "The on-chain verdict for (releaseKey, fileHash, installedSequence): TRUSTED or the first failing reason.",
            ),
            "releaseByFileHash": ("anyone (read)", "Find a release from a file's hash."),
            "releasesOf": ("anyone (read)", "All releases of a product, in order (the provenance chain)."),
            "signerHistory": (
                "anyone (read)",
                "Every key that has signed a release (original and re-signs).",
            ),
            "latestApproved": (
                "anyone (read)",
                "Convenience view: the newest approved release of a product.",
            ),
        },
    },
    "AuditAnchor": {
        "purpose": "What happened on each PC. Enrols devices (each bound to its own key), records installations, and "
        "stores the Merkle root of every audit batch. It refuses gaps, overlaps and broken links, so each "
        "device's anchors form one unbroken chain.",
        "functions": {
            "enrollDevice": (
                "SECURITY_ADMIN (relayer, after a SYS admin approves)",
                "Bind a device id (e.g. LAB-PC-01) to its agent's address; grants AGENT_ROLE.",
            ),
            "unenrollDevice": ("SECURITY_ADMIN", "Disable a device; a re-enrolment starts a new epoch."),
            "anchorAuditBatch": (
                "AGENT (the device's own key)",
                "Anchor one batch: Merkle root, seq range, last chain hash, and the previous batch's root (linkage).",
            ),
            "recordInstallation": (
                "AGENT (the device's own key)",
                "Record that a release was installed on this device, with its verdict.",
            ),
            "getDevice": (
                "anyone (read)",
                "Device record: agent address, status, epoch, last anchored seq and root.",
            ),
            "batchesOf": ("anyone (read)", "All batch ids anchored by a device in an epoch."),
            "getBatch": ("anyone (read)", "One anchored batch: root, seq range, event count, links, time."),
        },
    },
}
ROLE_INFO = [
    [
        "DEFAULT_ADMIN_ROLE",
        "The deployer (Hardhat account #0). Used once at setup to grant SECURITY_ADMIN_ROLE; never at runtime.",
    ],
    [
        "SECURITY_ADMIN_ROLE",
        "The backend relayer. Every security-admin action (register publisher, approve, revoke, enrol) goes through it after the dashboard's role check; each is also written to the anchored CUSTODY-LOG.",
    ],
    [
        "PUBLISHER_ROLE",
        "Each ACTIVE publisher key. Granted and removed automatically with the key's status; nobody grants it by hand.",
    ],
    [
        "AGENT_ROLE",
        "Each enrolled device's own key (and the backend's CUSTODY-LOG key). Only the device itself can anchor its evidence.",
    ],
]
CRYPTO_INFO = [
    [
        "File fingerprint",
        "SHA-256",
        "The installer's fileHash. Only these 32 bytes go on chain, whatever the file size.",
    ],
    [
        "Release id",
        "Keccak-256",
        "releaseKey = keccak256(softwareId, releaseSequence): one id everywhere. batchId is built the same way.",
    ],
    [
        "Publisher signature",
        "ECDSA secp256k1, EIP-191",
        "Signs (softwareId, sequence, version, fileHash, previousReleaseKey, chainId, contract). The contract recovers the signer with ecrecover; the agent re-checks it off chain.",
    ],
    [
        "Transactions",
        "ECDSA secp256k1",
        "Publishers, devices and the relayer each sign their own transactions with their own key.",
    ],
    [
        "Audit hash chain",
        "SHA-256",
        "h_i = SHA-256(h_i-1 || canonical event). Deleting, inserting or reordering an event breaks every later link.",
    ],
    [
        "Merkle tree",
        "SHA-256",
        "One root per batch of events (anchored on chain); a short proof shows any single event belongs to it.",
    ],
    [
        "Canonical JSON",
        "fixed rules",
        "Sorted keys, no spaces, UTC microseconds, integers only: the same event always hashes the same way.",
    ],
    [
        "Device requests",
        "ECDSA over method, path, time, body",
        "The agent signs every API request with its device key; +-120 s window and replay protection. No device passwords.",
    ],
    ["User passwords", "argon2id", "Stored as a slow, salted hash; never the password itself."],
    ["User sessions", "JWT HS256, 30 min", "Carries the role; logout revokes it."],
    [
        "Keys at rest",
        "Keystore v3: scrypt + AES-128-CTR",
        "Every private key (publisher, device, relayer, custody) is an encrypted file with a passphrase.",
    ],
    [
        "In transit",
        "HTTP on localhost",
        "TLS is documented future work (a stated limitation of the prototype).",
    ],
]
FLOW = [
    ["1. Identity", "Security admin registers the publisher and its key (PublisherRegistry)."],
    [
        "2. Release",
        "The publisher signs and registers a release with its own key; the contract checks the signature (SoftwareRegistry).",
    ],
    ["3. Approval", "Security admin approves the release on chain."],
    [
        "4. Endpoint",
        "The agent hashes a downloaded installer and asks the chain: exists? approved? publisher and key active? hash matches? not a downgrade?",
    ],
    [
        "5. Installation",
        "TRUSTED files install through `blockos install`; the installation is recorded on chain with the device key (AuditAnchor).",
    ],
    [
        "6. Evidence",
        "Every audit event joins a hash chain; each batch's Merkle root is anchored on chain with the device key.",
    ],
    [
        "7. Forensics",
        "Later, stored events are re-hashed and compared with the anchored roots: any edit shows up as TAMPERED.",
    ],
]
VERDICT_ORDER = ["release exists", "release not revoked / approved", "publisher active", "key active",
                 "file hash matches", "not older than what is installed"]  # fmt: skip

# field name -> enum used to render it (the struct field names come from the ABI)
ENUMS = {"reason": "RevocationReason", "revokeReason": "RevocationReason", "code": "VerificationCode"}
STATUS_ENUM = {"Publisher": "PublisherStatus", "SigningKey": "KeyStatus", "Release": "ReleaseStatus",
               "Device": "DeviceStatus"}  # fmt: skip


class ChainView:
    def __init__(self) -> None:
        from blockos_core import enums
        from blockos_core.chain_reader import ChainReader, load_deployments

        self.enums = enums
        self.deployments_doc = json.loads(DEPLOYMENTS.read_text(encoding="utf-8"))
        self.reader = ChainReader(RPC, load_deployments(DEPLOYMENTS), abi_dir=ABI_DIR)
        self.w3 = self.reader.w3
        self.c = self.reader.contracts
        self.by_address = {str(ct.address).lower(): name for name, ct in self.c.items()}
        self.events: dict[str, tuple[str, Any]] = {}
        for name, ct in self.c.items():
            for item in ct.abi:
                if item["type"] == "event":
                    topic = self.w3.keccak(
                        text=f"{item['name']}({','.join(_sig(i) for i in item['inputs'])})"
                    ).hex()
                    self.events["0x" + topic.removeprefix("0x")] = (name, getattr(ct.events, item["name"]))

    # ---------------------------------------------------------------- value rendering
    def _enum(self, enum_name: str, value: int) -> str:
        try:
            return getattr(self.enums, enum_name)(int(value)).name
        except (ValueError, AttributeError):
            return str(value)

    def render(self, value: Any, field: str = "", struct: str = "") -> Any:
        if isinstance(value, (bytes, bytearray)):
            raw = bytes(value)
            text = raw.rstrip(b"\x00")
            if len(raw) == 32 and text and all(32 <= b < 127 for b in text) and len(text) < 32:
                return text.decode()  # an ascii id such as PUB-001 / SW-001 / LAB-PC-01
            return "0x" + raw.hex()
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            if field == "status" and struct in STATUS_ENUM:
                return self._enum(STATUS_ENUM[struct], value)
            if field in ENUMS:
                return self._enum(ENUMS[field], value)
            if field.endswith("At") and value > 1_000_000_000:
                return datetime.fromtimestamp(value, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
            return value
        if isinstance(value, (list, tuple)):
            return [self.render(v, field, struct) for v in value]
        return str(value)

    def call_struct(self, contract: str, fn: str, *args: Any) -> dict[str, Any]:
        """A getter's struct result as {fieldName: rendered value}, using the ABI's component names."""
        abi = next(i for i in self.c[contract].abi if i.get("type") == "function" and i["name"] == fn)
        out = abi["outputs"][0]
        struct = (
            str(out.get("internalType", "")).split()[-1].split(".")[-1]
        )  # "struct Publisher" -> Publisher
        result = getattr(self.c[contract].functions, fn)(*args).call()
        return {
            comp["name"]: self.render(v, comp["name"], struct)
            for comp, v in zip(out["components"], result, strict=True)
        }

    # ---------------------------------------------------------------- snapshots
    def summary(self) -> dict[str, Any]:
        latest = self.w3.eth.get_block("latest")
        pr, sr = self.c["PublisherRegistry"].functions, self.c["SoftwareRegistry"].functions
        batches = self._logs("AuditAnchor", "BatchAnchored")
        return {
            "network": "Hardhat (single node, local)", "chainId": int(self.w3.eth.chain_id), "rpc": RPC,
            "latestBlock": int(latest["number"]),
            "latestBlockTime": datetime.fromtimestamp(int(latest["timestamp"]), tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "deployedAt": self.deployments_doc.get("deployedAt"),
            "publishers": int(pr.publisherCount().call()), "software": int(sr.softwareCount().call()),
            "releases": len(self._logs("SoftwareRegistry", "ReleaseRegistered")),
            "devices": len({e["args"]["deviceId"] for e in self._logs("AuditAnchor", "DeviceEnrolled")}),
            "batches": len(batches), "eventsAnchored": sum(int(e["args"]["eventCount"]) for e in batches),
            "installations": len(self._logs("AuditAnchor", "InstallationRecorded")),
        }  # fmt: skip

    def contracts(self) -> list[dict[str, Any]]:
        out = []
        for name, ct in self.c.items():
            info = CONTRACT_INFO[name]
            fns = []
            for item in ct.abi:
                if item["type"] != "function" or item["name"] not in info["functions"]:
                    continue
                who, what = info["functions"][item["name"]]
                fns.append({"name": item["name"], "args": [i["name"] for i in item["inputs"]], "who": who, "what": what,
                            "kind": "read" if item["stateMutability"] in ("view", "pure") else "write"})  # fmt: skip
            ref = self.deployments_doc["contracts"][name]
            out.append({"name": name, "address": ref["address"], "deployBlock": ref["deployBlock"], "purpose": info["purpose"],
                        "functions": fns, "events": [i["name"] for i in ct.abi if i["type"] == "event" and not i["name"].startswith("Role")],
                        "errors": [i["name"] for i in ct.abi if i["type"] == "error"]})  # fmt: skip
        return out

    def registry(self) -> dict[str, Any]:
        pr, sr, aa = (self.c[n].functions for n in CONTRACTS)
        publishers = []
        for i in range(int(pr.publisherCount().call())):
            pid = pr.publisherIdAt(i).call()
            record = self.call_struct("PublisherRegistry", "getPublisher", pid)
            record["keys"] = [
                self.call_struct("PublisherRegistry", "getKey", k) for k in pr.keysOf(pid).call()
            ]
            publishers.append(record)
        software = []
        for i in range(int(sr.softwareCount().call())):
            sid = sr.softwareIdAt(i).call()
            record = self.call_struct("SoftwareRegistry", "getSoftware", sid)
            record["releases"] = [
                {**self.call_struct("SoftwareRegistry", "getRelease", rk),
                 "signerHistory": [str(a) for a in sr.signerHistory(rk).call()]}
                for rk in sr.releasesOf(sid).call()
            ]  # fmt: skip
            software.append(record)
        devices = []
        for dev in dict.fromkeys(e["args"]["deviceId"] for e in self._logs("AuditAnchor", "DeviceEnrolled")):
            record = self.call_struct("AuditAnchor", "getDevice", dev)
            epoch = int(record.get("epoch") or 1)
            record["batches"] = [
                self.call_struct("AuditAnchor", "getBatch", b) for b in aa.batchesOf(dev, epoch).call()
            ][-20:]
            devices.append(record)
        installs = [{k: self.render(v, k) for k, v in e["args"].items()} | {"block": e["blockNumber"]}
                    for e in self._logs("AuditAnchor", "InstallationRecorded")]  # fmt: skip
        roles = self.deployments_doc.get("roles", {})
        return {"publishers": publishers, "software": software, "devices": devices, "installations": installs[-50:],
                "roleHolders": {"DEFAULT_ADMIN_ROLE": roles.get("defaultAdmin"), "SECURITY_ADMIN_ROLE": roles.get("securityAdmin")}}  # fmt: skip

    def blocks(self, count: int = 15) -> list[dict[str, Any]]:
        labels = self._labels()
        latest = int(self.w3.eth.block_number)
        out = []
        for number in range(latest, max(-1, latest - count), -1):
            block = self.w3.eth.get_block(number, full_transactions=True)
            txs = [self._tx(tx, labels) for tx in block["transactions"]]
            out.append({"number": number, "hash": "0x" + bytes(block["hash"]).hex(), "txs": txs,
                        "time": datetime.fromtimestamp(int(block["timestamp"]), tz=UTC).strftime("%H:%M:%S UTC"),
                        "gasUsed": int(block["gasUsed"])})  # fmt: skip
        return out

    # ---------------------------------------------------------------- helpers
    def _logs(self, contract: str, event: str) -> list[Any]:
        start = self.deployments_doc["contracts"][contract]["deployBlock"]
        return list(getattr(self.c[contract].events, event)().get_logs(from_block=start))

    def _labels(self) -> dict[str, str]:
        labels = {addr: name for addr, name in self.by_address.items()}
        roles = self.deployments_doc.get("roles", {})
        if roles.get("defaultAdmin"):
            labels[roles["defaultAdmin"].lower()] = "deployer (DEFAULT_ADMIN)"
        if roles.get("securityAdmin"):
            labels[roles["securityAdmin"].lower()] = "relayer (SECURITY_ADMIN)"
        for e in self._logs("AuditAnchor", "DeviceEnrolled"):
            labels[str(e["args"]["agent"]).lower()] = f"agent {self.render(e['args']['deviceId'])}"
        for e in self._logs("PublisherRegistry", "PublisherRegistered"):
            labels[str(e["args"]["initialKey"]).lower()] = f"{self.render(e['args']['publisherId'])} key"
        for e in self._logs("PublisherRegistry", "KeyAdded"):
            labels.setdefault(str(e["args"]["key"]).lower(), f"{self.render(e['args']['publisherId'])} key")
        return labels

    def _tx(self, tx: Any, labels: dict[str, str]) -> dict[str, Any]:
        from blockos_core.errors import decode_revert, revert_data
        from web3.exceptions import ContractLogicError

        to = str(tx.get("to") or "").lower()
        sender = str(tx["from"]).lower()
        receipt = self.w3.eth.get_transaction_receipt(tx["hash"])
        entry: dict[str, Any] = {
            "hash": "0x" + bytes(tx["hash"]).hex(), "from": tx["from"], "fromLabel": labels.get(sender, ""),
            "to": tx.get("to"), "toLabel": labels.get(to, "contract creation" if not to else ""),
            "status": "success" if receipt["status"] == 1 else "reverted", "gasUsed": int(receipt["gasUsed"]),
            "function": "", "args": {}, "events": [], "error": None,
        }  # fmt: skip
        contract = self.by_address.get(to)
        if contract:
            try:
                fn, args = self.c[contract].decode_function_input(tx["input"])
                entry["function"] = fn.fn_name
                entry["args"] = {k: _short(self.render(v, k)) for k, v in args.items()}
            except ValueError:
                entry["function"] = "(unknown function)"
        elif to and tx["input"] and len(bytes(tx["input"])) >= 4:
            # another deployment of the same contracts (e.g. the test suite's own on this node): decode by ABI
            for name, ct in self.c.items():
                try:
                    fn, args = ct.decode_function_input(tx["input"])
                except ValueError:
                    continue
                entry["function"] = fn.fn_name
                entry["args"] = {k: _short(self.render(v, k)) for k, v in args.items()}
                entry["toLabel"] = entry["toLabel"] or f"{name} (another deployment, e.g. tests)"
                break
        elif int(tx.get("value") or 0):
            entry["function"] = f"transfer {int(tx['value']) / 1e18:g} ETH"
        for log in receipt["logs"]:
            topic = "0x" + bytes(log["topics"][0]).hex() if log["topics"] else ""
            if topic in self.events:
                name, event = self.events[topic]
                try:
                    decoded = event().process_log(log)
                    entry["events"].append({"contract": name, "event": decoded["event"],
                                            "args": {k: _short(self.render(v, k)) for k, v in decoded["args"].items()}})  # fmt: skip
                except Exception:
                    entry["events"].append({"contract": name, "event": "?", "args": {}})
        if entry["status"] == "reverted" and contract:
            try:  # replay the call at the parent block to recover the custom error (as the Explorer does)
                self.w3.eth.call(
                    {"from": tx["from"], "to": tx["to"], "data": tx["input"]}, int(tx["blockNumber"]) - 1
                )
            except ContractLogicError as exc:
                data = revert_data(exc)
                entry["error"] = (
                    decode_revert(data, ABI_DIR) if data else {"error": "reverted", "code": "BLK-CHAIN-005"}
                )
            except Exception:
                entry["error"] = {"error": "reverted", "code": "BLK-CHAIN-005"}
        return entry


def _sig(item: dict[str, Any]) -> str:
    if item["type"].startswith("tuple"):
        return "(" + ",".join(_sig(c) for c in item["components"]) + ")" + item["type"][5:]
    return str(item["type"])


def _short(value: Any) -> Any:
    if isinstance(value, str) and value.startswith("0x") and len(value) > 20:
        return value
    if isinstance(value, list):
        return [_short(v) for v in value]
    return value


def explain() -> dict[str, Any]:
    return {"roles": ROLE_INFO, "crypto": CRYPTO_INFO, "flow": FLOW, "verdictOrder": VERDICT_ORDER}
