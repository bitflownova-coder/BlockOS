"""BlockOS error type (docs/25). Every domain error carries a BLK-<AREA>-NNN code."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

BLK_CODE_RE = re.compile(r"^BLK-(CHAIN|VERIFY|AGENT|ANCHOR|INGEST|AUTH|DB|CLI|FORENSIC)-\d{3}$")


class BlockOSError(Exception):
    """Domain error with a catalogue code (docs/25 section 2)."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        if not BLK_CODE_RE.match(code):
            raise ValueError(f"invalid BLK code: {code!r}")
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.details: dict[str, Any] = details or {}

    def to_body(self, correlation_id: str) -> dict[str, Any]:
        """API error body (docs/25 section 1)."""
        return {
            "code": self.code,
            "message": self.message,
            "correlationId": correlation_id,
            "details": self.details,
        }


# docs/25 section 3: VerificationCode -> BLK (VERIFICATION_UNAVAILABLE is an API/UI status).
VERIFY_CODE_TO_BLK = {
    "TRUSTED": "BLK-VERIFY-000",
    "UNKNOWN_RELEASE": "BLK-VERIFY-001",
    "HASH_MISMATCH": "BLK-VERIFY-002",
    "BAD_SIGNATURE": "BLK-VERIFY-003",
    "KEY_REVOKED": "BLK-VERIFY-004",
    "PUBLISHER_SUSPENDED": "BLK-VERIFY-005",
    "PUBLISHER_REVOKED": "BLK-VERIFY-006",
    "NOT_APPROVED": "BLK-VERIFY-007",
    "RELEASE_REVOKED": "BLK-VERIFY-008",
    "DOWNGRADE": "BLK-VERIFY-009",
    "VERIFICATION_UNAVAILABLE": "BLK-VERIFY-010",
}

# docs/25 section 4: Solidity custom error name -> BLK (checked against docs and ABI by check_interfaces).
SOLIDITY_ERROR_TO_BLK = {
    "InvalidField": "BLK-CHAIN-110",
    "ZeroAddress": "BLK-CHAIN-109",
    "AccessControlUnauthorizedAccount": "BLK-AUTH-006",
    "AccessControlBadConfirmation": "BLK-AUTH-006",
    "PublisherExists": "BLK-CHAIN-101",
    "PublisherNotFound": "BLK-CHAIN-102",
    "InvalidPublisherStatus": "BLK-CHAIN-103",
    "KeyAlreadyRegistered": "BLK-CHAIN-104",
    "KeyNotFound": "BLK-CHAIN-105",
    "KeyNotActive": "BLK-CHAIN-106",
    "InvalidRevocationReason": "BLK-CHAIN-107",
    "InvalidReplacementKey": "BLK-CHAIN-108",
    "TooManyKeys": "BLK-CHAIN-111",
    "SoftwareExists": "BLK-CHAIN-120",
    "SoftwareNotFound": "BLK-CHAIN-121",
    "NotActivePublisherKey": "BLK-CHAIN-122",
    "PublisherNotActive": "BLK-CHAIN-123",
    "SequenceNotIncreasing": "BLK-CHAIN-124",
    "PreviousReleaseMismatch": "BLK-CHAIN-125",
    "FileHashAlreadyRegistered": "BLK-CHAIN-126",
    "InvalidSignature": "BLK-CHAIN-127",
    "SignerNotAuthorized": "BLK-CHAIN-128",
    "ReleaseNotFound": "BLK-CHAIN-129",
    "InvalidReleaseStatus": "BLK-CHAIN-130",
    "SameSigner": "BLK-CHAIN-131",
    "SignerNotActive": "BLK-CHAIN-132",
    "DeviceAlreadyEnrolled": "BLK-ANCHOR-010",
    "DeviceNotFound": "BLK-ANCHOR-011",
    "DeviceNotActive": "BLK-ANCHOR-012",
    "AgentAddressInUse": "BLK-ANCHOR-013",
    "SenderNotDeviceAgent": "BLK-ANCHOR-014",
    "BatchExists": "BLK-ANCHOR-002",
    "InvalidBatchId": "BLK-ANCHOR-015",
    "InvalidBatchRange": "BLK-ANCHOR-005",
    "SequenceDiscontinuity": "BLK-ANCHOR-004",
    "PreviousRootMismatch": "BLK-ANCHOR-003",
    "InstallationAlreadyRecorded": "BLK-ANCHOR-008",
    "InvalidInstallNonce": "BLK-ANCHOR-016",
}

# docs/25 section 2: HTTP status used when a code surfaces through the API (codes without one: 500).
BLK_HTTP_STATUS = {
    "BLK-CHAIN-001": 503,
    "BLK-CHAIN-002": 503,
    "BLK-CHAIN-004": 500,
    "BLK-CHAIN-005": 409,
    "BLK-CHAIN-006": 504,
    "BLK-CHAIN-007": 503,
    "BLK-CHAIN-010": 409,
    "BLK-CHAIN-101": 409,
    "BLK-CHAIN-102": 404,
    "BLK-CHAIN-103": 409,
    "BLK-CHAIN-104": 409,
    "BLK-CHAIN-105": 404,
    "BLK-CHAIN-106": 409,
    "BLK-CHAIN-107": 422,
    "BLK-CHAIN-108": 422,
    "BLK-CHAIN-109": 422,
    "BLK-CHAIN-110": 422,
    "BLK-CHAIN-111": 409,
    "BLK-CHAIN-120": 409,
    "BLK-CHAIN-121": 404,
    "BLK-CHAIN-122": 403,
    "BLK-CHAIN-123": 409,
    "BLK-CHAIN-124": 409,
    "BLK-CHAIN-125": 409,
    "BLK-CHAIN-126": 409,
    "BLK-CHAIN-127": 422,
    "BLK-CHAIN-128": 403,
    "BLK-CHAIN-129": 404,
    "BLK-CHAIN-130": 409,
    "BLK-CHAIN-131": 409,
    "BLK-CHAIN-132": 409,
    "BLK-VERIFY-000": 200,
    "BLK-VERIFY-001": 200,
    "BLK-VERIFY-002": 200,
    "BLK-VERIFY-003": 200,
    "BLK-VERIFY-004": 200,
    "BLK-VERIFY-005": 200,
    "BLK-VERIFY-006": 200,
    "BLK-VERIFY-007": 200,
    "BLK-VERIFY-008": 200,
    "BLK-VERIFY-009": 200,
    "BLK-VERIFY-010": 503,
    "BLK-VERIFY-012": 500,
    "BLK-ANCHOR-001": 409,
    "BLK-ANCHOR-002": 409,
    "BLK-ANCHOR-003": 409,
    "BLK-ANCHOR-004": 409,
    "BLK-ANCHOR-005": 422,
    "BLK-ANCHOR-008": 409,
    "BLK-ANCHOR-010": 409,
    "BLK-ANCHOR-011": 404,
    "BLK-ANCHOR-012": 409,
    "BLK-ANCHOR-013": 409,
    "BLK-ANCHOR-014": 403,
    "BLK-ANCHOR-015": 422,
    "BLK-ANCHOR-016": 422,
    "BLK-INGEST-001": 200,
    "BLK-INGEST-002": 409,
    "BLK-INGEST-003": 422,
    "BLK-INGEST-004": 403,
    "BLK-INGEST-005": 401,
    "BLK-INGEST-006": 401,
    "BLK-INGEST-007": 409,
    "BLK-INGEST-008": 409,
    "BLK-INGEST-009": 409,
    "BLK-INGEST-010": 413,
    "BLK-AUTH-001": 401,
    "BLK-AUTH-002": 403,
    "BLK-AUTH-003": 401,
    "BLK-AUTH-004": 401,
    "BLK-AUTH-005": 403,
    "BLK-AUTH-006": 403,
    "BLK-AUTH-007": 429,
    "BLK-AUTH-008": 409,
    "BLK-DB-001": 503,
    "BLK-DB-002": 409,
    "BLK-DB-003": 500,
    "BLK-DB-004": 404,
    "BLK-DB-005": 500,
    "BLK-DB-006": 409,
    "BLK-DB-007": 422,
    "BLK-FORENSIC-007": 409,
    "BLK-FORENSIC-008": 500,
    "BLK-FORENSIC-009": 503,
    "BLK-FORENSIC-011": 500,
    "BLK-FORENSIC-012": 409,
}


def http_status(code: str) -> int:
    return BLK_HTTP_STATUS.get(code, 500)


def error_selectors(abi_dir: Path) -> dict[str, tuple[str, str]]:
    """4-byte selector (0x-hex) -> (error name, BLK code) for every custom error in the ABI snapshot."""
    import json

    from .hashing import keccak_text

    def canon(param: dict[str, Any]) -> str:
        kind = str(param["type"])
        if kind.startswith("tuple"):
            return "(" + ",".join(canon(c) for c in param["components"]) + ")" + kind[5:]
        return kind

    out: dict[str, tuple[str, str]] = {}
    for path in sorted(abi_dir.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "abi" not in data:
            continue
        for item in data["abi"]:
            if item.get("type") != "error":
                continue
            signature = f"{item['name']}({','.join(canon(p) for p in item['inputs'])})"
            selector = "0x" + keccak_text(signature)[:4].hex()
            out[selector] = (item["name"], SOLIDITY_ERROR_TO_BLK.get(item["name"], "BLK-CHAIN-005"))
    return out


def decode_revert(data: str, abi_dir: Path) -> dict[str, Any]:
    """Decode custom-error revert data into {error, code, args} (docs/25 section 4).

    Unknown selectors map to BLK-CHAIN-005 (generic revert) with the raw data preserved.
    """
    import json

    from eth_abi.abi import decode

    raw = data if isinstance(data, str) else str(data)
    selector = raw[:10].lower()
    for path in sorted(abi_dir.glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or "abi" not in payload:
            continue
        for item in payload["abi"]:
            if item.get("type") != "error":
                continue
            from .hashing import keccak_text

            types = [str(p["type"]) for p in item["inputs"]]
            signature = f"{item['name']}({','.join(types)})"
            if "0x" + keccak_text(signature)[:4].hex() != selector:
                continue
            values = decode(types, bytes.fromhex(raw[10:])) if types else ()
            args = {
                p["name"]: ("0x" + v.hex() if isinstance(v, bytes) else v)
                for p, v in zip(item["inputs"], values, strict=True)
            }
            return {
                "error": item["name"],
                "code": SOLIDITY_ERROR_TO_BLK.get(item["name"], "BLK-CHAIN-005"),
                "args": args,
            }
    return {"error": None, "code": "BLK-CHAIN-005", "args": {"data": raw}}


def revert_data(exc: BaseException) -> str | None:
    """Extract 0x revert data from a web3 ContractLogicError/ContractCustomError (Hardhat nests it in a dict)."""
    data: Any = getattr(exc, "data", None)
    if isinstance(data, dict):
        data = data.get("data")
    if isinstance(data, str) and data.startswith("0x") and len(data) >= 10:
        return data
    return None
