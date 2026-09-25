"""Release signing format (docs/03 section 5): EIP-191 over the BlockOS release digest.

digest = keccak256(abi.encode(keccak256("BlockOS.Release.v1"), chainId, softwareRegistry, softwareId,
                              releaseSequence, keccak256(version), fileHash, previousReleaseKey))
signed message = keccak256("\\x19Ethereum Signed Message:\\n32" || digest)
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from eth_abi.abi import encode
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils.address import to_checksum_address

from .hashing import from_hex, keccak, keccak_text, sha256, to_hex

RELEASE_TYPEHASH = keccak_text("BlockOS.Release.v1")


@dataclass(frozen=True)
class ReleaseFields:
    """The fields covered by a release signature (bytes32 values as 0x-hex)."""

    software_id: str
    release_sequence: int
    version: str
    file_hash: str
    previous_release_key: str


def release_digest(chain_id: int, software_registry: str, fields: ReleaseFields) -> bytes:
    return keccak(
        encode(
            ["bytes32", "uint256", "address", "bytes32", "uint32", "bytes32", "bytes32", "bytes32"],
            [
                RELEASE_TYPEHASH,
                chain_id,
                to_checksum_address(software_registry),
                from_hex(fields.software_id, 32),
                fields.release_sequence,
                keccak_text(fields.version),
                from_hex(fields.file_hash, 32),
                from_hex(fields.previous_release_key, 32),
            ],
        )
    )


def sign_digest(private_key: bytes, digest: bytes) -> str:
    """EIP-191 personal_sign over a 32-byte digest; returns the 65-byte signature as 0x-hex (low-s)."""
    signed = Account.sign_message(encode_defunct(primitive=digest), private_key)
    return to_hex(bytes(signed.signature))


def recover_digest_signer(digest: bytes, signature: str) -> str:
    """Checksummed signer address. Raises ValueError for malformed signatures."""
    try:
        return str(
            Account.recover_message(encode_defunct(primitive=digest), signature=from_hex(signature, 65))
        )
    except Exception as exc:
        raise ValueError(f"invalid signature: {exc}") from exc


def ethereum_signed_hash(digest: bytes) -> str:
    """keccak256("\\x19Ethereum Signed Message:\\n32" || digest), matching MessageHashUtils."""
    return to_hex(keccak(b"\x19Ethereum Signed Message:\n32" + digest))


def key_fingerprint(private_key: bytes) -> str:
    """Human-comparison fingerprint: first 16 hex of sha256(uncompressed public key), grouped by 4 (docs/06 section 8)."""
    public = Account.from_key(private_key)._key_obj.public_key.to_bytes()  # 64 bytes (x || y)
    digest = sha256(b"\x04" + public).hex()[:16].upper()
    return "-".join(digest[i : i + 4] for i in range(0, 16, 4))


def create_keystore(private_key: bytes, passphrase: str) -> dict[str, object]:
    """Encrypted JSON keystore (eth-account, scrypt n=2^18; docs/10 section 4)."""
    return dict(Account.encrypt(private_key, passphrase, kdf="scrypt"))


def load_keystore(path: Path, passphrase: str) -> bytes:
    data = json.loads(path.read_text(encoding="utf-8"))
    return bytes(Account.decrypt(data, passphrase))


def address_of(private_key: bytes) -> str:
    return str(Account.from_key(private_key).address)
