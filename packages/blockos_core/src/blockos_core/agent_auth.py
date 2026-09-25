"""Device request authentication (docs/08 section 3).

message = keccak256(UTF8(METHOD + "\\n" + PATH + "\\n" + TIMESTAMP + "\\n" + sha256(body) as 0x-hex))
signature = EIP-191 personal_sign(message) with the device key.
"""

from __future__ import annotations

from .hashing import keccak_text, sha256_hex
from .signing import recover_digest_signer, sign_digest

HEADER_DEVICE = "X-BlockOS-Device"
HEADER_TIMESTAMP = "X-BlockOS-Timestamp"
HEADER_SIGNATURE = "X-BlockOS-Signature"
MAX_SKEW_SECONDS = 120


def request_message(method: str, path: str, timestamp: str, body: bytes) -> bytes:
    return keccak_text(f"{method.upper()}\n{path}\n{timestamp}\n{sha256_hex(body)}")


def sign_request(private_key: bytes, method: str, path: str, timestamp: str, body: bytes) -> str:
    return sign_digest(private_key, request_message(method, path, timestamp, body))


def recover_request_signer(method: str, path: str, timestamp: str, body: bytes, signature: str) -> str:
    return recover_digest_signer(request_message(method, path, timestamp, body), signature)
