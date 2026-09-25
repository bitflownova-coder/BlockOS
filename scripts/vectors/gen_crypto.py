"""gen_crypto.py (T-M2-02, docs/19 section 4.1): Python side of the cross-language crypto vectors.

Uses blockos_core only. Its output must be byte-identical to scripts/vectors/gen_crypto.ts (TypeScript,
ethers v6). Run with --check to compare against packages/blockos_core/tests/vectors/crypto.v1.json
without writing (used by verify_all).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from blockos_core import agent_auth, ids
from blockos_core.hashing import keccak_text, sha256_hex, to_hex
from blockos_core.signing import (
    ReleaseFields,
    address_of,
    ethereum_signed_hash,
    release_digest,
    sign_digest,
)

OUT = (
    Path(__file__).resolve().parents[2] / "packages" / "blockos_core" / "tests" / "vectors" / "crypto.v1.json"
)
CHAIN_ID = 31337
SOFTWARE_REGISTRY = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"
KEY_SEEDS = ["BlockOS LOCAL-TEST-ONLY vector key A", "BlockOS LOCAL-TEST-ONLY vector key B"]
ZERO32 = ids.ZERO32


def build() -> dict[str, object]:
    id_list = [
        {"text": t, "bytes32": ids.to_bytes32_hex(t)}
        for t in ["PUB-001", "SW-001", "LAB-PC-01", "LAB-PC-02", "CUSTODY-LOG"]
    ]
    sw = ids.to_bytes32_hex("SW-001")
    release_keys = [
        {
            "softwareIdText": "SW-001",
            "softwareId": sw,
            "releaseSequence": seq,
            "releaseKey": ids.release_key(sw, seq),
        }
        for seq in (1, 2, 3)
    ]
    dev = ids.to_bytes32_hex("LAB-PC-01")
    batch_ids = [
        {
            "deviceIdText": "LAB-PC-01",
            "deviceId": dev,
            "epoch": epoch,
            "firstSeq": first,
            "batchId": ids.batch_id(dev, epoch, first),
        }
        for epoch, first in ((1, 1), (1, 101), (2, 1))
    ]
    nonce = to_hex(keccak_text("install-nonce-1"))
    installation_ids = [
        {
            "deviceId": dev,
            "releaseKey": release_keys[0]["releaseKey"],
            "installNonce": nonce,
            "installationId": ids.installation_id(dev, str(release_keys[0]["releaseKey"]), nonce),
        }
    ]
    keys = [keccak_text(seed) for seed in KEY_SEEDS]
    cases = [
        (1, "1.0.0", ZERO32),
        (2, "1.1.0", str(release_keys[0]["releaseKey"])),
        (3, "1.2.0-β", str(release_keys[1]["releaseKey"])),
    ]
    digests = []
    for seq, version, prev in cases:
        inputs = {
            "chainId": CHAIN_ID,
            "softwareRegistry": SOFTWARE_REGISTRY,
            "softwareId": sw,
            "releaseSequence": seq,
            "version": version,
            "fileHash": sha256_hex(f"NovaEditor-{version}".encode()),
            "previousReleaseKey": prev,
        }
        fields = ReleaseFields(sw, seq, version, str(inputs["fileHash"]), prev)
        digest = release_digest(CHAIN_ID, SOFTWARE_REGISTRY, fields)
        digests.append(
            {
                "inputs": inputs,
                "digest": to_hex(digest),
                "ethSignedMessageHash": ethereum_signed_hash(digest),
                "signatures": [
                    {"keySeed": seed, "address": address_of(key), "signature": sign_digest(key, digest)}
                    for seed, key in zip(KEY_SEEDS, keys, strict=True)
                ],
            }
        )
    body = '{"deviceId":"LAB-PC-01","status":"RUNNING"}'
    method, path, timestamp = "POST", "/api/v1/agent/heartbeat", "2026-10-05T10:15:00.000000Z"
    message = agent_auth.request_message(method, path, timestamp, body.encode())
    auth = [
        {
            "method": method,
            "path": path,
            "timestamp": timestamp,
            "body": body,
            "bodySha256": sha256_hex(body.encode()),
            "message": to_hex(message),
            "keySeed": KEY_SEEDS[0],
            "address": address_of(keys[0]),
            "signature": agent_auth.sign_request(keys[0], method, path, timestamp, body.encode()),
        }
    ]
    return {
        "schema": "blockos.vectors.crypto.v1",
        "generatedBy": "scripts/vectors/gen_crypto.ts (independent Python generator: scripts/vectors/gen_crypto.py)",
        "keyDerivation": "privateKey = keccak256(utf8(keySeed)); LOCAL-TEST-ONLY",
        "ids": id_list,
        "releaseKey": release_keys,
        "batchId": batch_ids,
        "installationId": installation_ids,
        "releaseDigest": digests,
        "agentAuth": auth,
    }


def render() -> str:
    # Matches JSON.stringify(doc, null, 2) + "\n": 2-space indent, ", " never at line ends, raw UTF-8.
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") != text:
            print("crypto.v1.json differs from the Python generator output")
            return 1
        print("crypto.v1.json matches the Python generator (byte-identical to the TypeScript generator)")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
