"""TEST-INT-010: off-chain evaluate() == on-chain verifySoftware for every fixture where step 5a passes.

Builds one fresh deployment holding every trust situation the contract can express, then compares the two
implementations of steps 1-4, 5b and 6 at the same block. BAD_SIGNATURE is off-chain only (docs/05 section 3,
note 1), so it is excluded here and covered by TEST-CORE-023.
"""

from __future__ import annotations

from dataclasses import dataclass

from blockos_core import ids
from blockos_core.enums import RevocationReason, VerificationCode
from blockos_core.hashing import from_hex, sha256_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from blockos_core.verification import ObservedState, ReleaseManifest, evaluate

from tests.support.chain import Chain


@dataclass
class Published:
    key: bytes
    publisher: str
    software: str
    releases: dict[int, tuple[str, str, str]]  # seq -> (releaseKey, fileHash, previousReleaseKey)


def _publish(chain: Chain, suffix: str, sequences: int, key: bytes | None = None) -> Published:
    key = key or chain.new_key()
    publisher, software = f"PUB-C{suffix}", f"SW-C{suffix}"
    chain.admin_tx("PublisherRegistry", "registerPublisher", ids.to_bytes32(publisher), f"Conf {suffix}",
                   b"\x00" * 32, address_of(key))  # fmt: skip
    chain.key_tx(key, "SoftwareRegistry", "registerSoftware", ids.to_bytes32(software),
                 ids.to_bytes32(publisher), f"Conformance {suffix}")  # fmt: skip
    releases: dict[int, tuple[str, str, str]] = {}
    prev = ids.ZERO32
    for seq in range(1, sequences + 1):
        file_hash = sha256_hex(f"conformance-{suffix}-{seq}".encode())
        rk = chain.register_release(key, software, seq, f"1.{seq}.0", file_hash, prev)
        releases[seq] = (rk, file_hash, prev)
        prev = rk
    return Published(key, publisher, software, releases)


def _manifest(chain: Chain, pub: Published, seq: int) -> ReleaseManifest:
    rk, file_hash, prev = pub.releases[seq]
    sw = ids.to_bytes32_hex(pub.software)
    registry = chain.reader.software_registry
    sig = sign_digest(
        pub.key, release_digest(31337, registry, ReleaseFields(sw, seq, f"1.{seq}.0", file_hash, prev))
    )
    return ReleaseManifest(pub.publisher, pub.software, seq, f"1.{seq}.0", f"conf-{seq}.cmd", file_hash, prev, rk,
                           31337, registry, address_of(pub.key), sig)  # fmt: skip


def _approve(chain: Chain, release_key: str) -> None:
    chain.admin_tx("SoftwareRegistry", "approveRelease", from_hex(release_key, 32))


def test_int_010_offchain_evaluate_conforms_to_onchain_verify_software(chain: Chain) -> None:
    # A healthy publisher: #1 approved, #2 pending, #3 approved then revoked.
    ok = _publish(chain, "OK", 3)
    _approve(chain, ok.releases[1][0])
    _approve(chain, ok.releases[3][0])
    chain.admin_tx(
        "SoftwareRegistry", "revokeRelease", from_hex(ok.releases[3][0], 32), RevocationReason.VULNERABLE
    )
    # A suspended publisher, a revoked publisher and a publisher whose signing key was revoked.
    susp, gone, keyrev = _publish(chain, "SU", 1), _publish(chain, "RV", 1), _publish(chain, "KR", 1)
    for pub in (susp, gone, keyrev):
        _approve(chain, pub.releases[1][0])
    chain.admin_tx("PublisherRegistry", "suspendPublisher", ids.to_bytes32(susp.publisher))
    chain.admin_tx("PublisherRegistry", "revokePublisher", ids.to_bytes32(gone.publisher))
    replacement = chain.new_key()
    chain.admin_tx("PublisherRegistry", "addKey", ids.to_bytes32(keyrev.publisher), address_of(replacement))
    chain.admin_tx("PublisherRegistry", "revokeKey", address_of(keyrev.key), RevocationReason.COMPROMISED,
                   address_of(replacement))  # fmt: skip

    tampered = sha256_hex(b"conformance tampered bytes")
    fixtures = [
        # (label, observed fileHash, manifest, installedSequence, expected)
        ("trusted", ok.releases[1][1], None, 0, "TRUSTED"),
        ("trusted via manifest", ok.releases[1][1], _manifest(chain, ok, 1), 0, "TRUSTED"),
        ("reinstall", ok.releases[1][1], None, 1, "TRUSTED"),
        ("downgrade", ok.releases[1][1], _manifest(chain, ok, 1), 3, "DOWNGRADE"),
        ("tampered", tampered, _manifest(chain, ok, 1), 0, "HASH_MISMATCH"),
        ("unknown hash", sha256_hex(b"never registered"), None, 0, "UNKNOWN_RELEASE"),
        ("pending", ok.releases[2][1], _manifest(chain, ok, 2), 0, "NOT_APPROVED"),
        ("pending + tampered", tampered, _manifest(chain, ok, 2), 0, "NOT_APPROVED"),
        ("release revoked", ok.releases[3][1], None, 0, "RELEASE_REVOKED"),
        ("publisher suspended", susp.releases[1][1], _manifest(chain, susp, 1), 0, "PUBLISHER_SUSPENDED"),
        ("publisher revoked", gone.releases[1][1], None, 0, "PUBLISHER_REVOKED"),
        ("key revoked", keyrev.releases[1][1], _manifest(chain, keyrev, 1), 0, "KEY_REVOKED"),
        ("key revoked + downgrade", keyrev.releases[1][1], None, 9, "KEY_REVOKED"),
    ]
    registry = chain.contracts["SoftwareRegistry"].functions
    seen: set[str] = set()
    for label, file_hash, manifest, installed, expected in fixtures:
        res = evaluate(ObservedState(file_hash, manifest, installed_sequence=installed), chain.reader)
        assert res.authenticity != "INVALID", f"{label}: 5a must pass for a conformance fixture"
        assert res.chain_block_number is not None
        onchain = registry.verifySoftware(
            from_hex(res.release_key or ids.ZERO32, 32), from_hex(file_hash, 32), installed
        ).call(block_identifier=res.chain_block_number)
        assert res.verdict == expected, f"{label}: evaluate() gave {res.verdict}"
        assert VerificationCode(onchain).name == res.verdict, (
            f"{label}: on-chain {VerificationCode(onchain).name}"
        )
        seen.add(res.verdict)
    # every on-chain code except the off-chain-only BAD_SIGNATURE is exercised
    assert seen == {c.name for c in VerificationCode} - {"BAD_SIGNATURE"}
