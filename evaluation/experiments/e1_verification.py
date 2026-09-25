"""E1 — verification latency and verdict accuracy (docs/12 section 3, TEST-PERF-001/002).

Conditions:
- baseline  : DB-only — blockos_core evaluate() fed by the `db_only_registry` copy in blockos_eval;
- treatment_a: BlockOS off-chain — evaluate() with ChainReader against a fresh Hardhat node (pinned-block snapshot);
- treatment_b: on-chain view — one eth_call to SoftwareRegistry.verifySoftware (for reference).

Latency: artefacts of 1 KB, 1 MB and 50 MB registered as APPROVED releases. Each measured run hashes the file once
(hash time, reported separately) and then performs the lookup under every condition (lookup time).
Accuracy: every VerificationCode fixture x condition x DB state (consistent / compromised), once each.
Gatekeeper: the agent gatekeeper's verify() from a stable staged file to a stored verdict (NFR-001).
"""

from __future__ import annotations

import random
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blockos_core import ids
from blockos_core.enums import RevocationReason, VerificationCode
from blockos_core.hashing import from_hex, sha256_file, sha256_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from blockos_core.verification import ObservedState, ReleaseManifest, evaluate

from evaluation.baselines.db_only_verify import DbOnlySource, compromise, copy_from_chain
from evaluation.harness import RUNS, WARMUP, Run, engine, fresh_node, migrate, rmtree, timed_ns
from tests.support.chain import Chain, deploy_fresh

NAME = "E1"
SIZES = {"1KB": 1024, "1MB": 1024**2, "50MB": 50 * 1024**2}
SMOKE_SIZES = {"1KB": 1024, "1MB": 1024**2}


@dataclass
class Pub:
    key: bytes
    publisher: str
    software: str
    releases: dict[int, tuple[str, str, str]]  # seq -> (releaseKey, fileHash, previousReleaseKey)


def _publish(chain: Chain, suffix: str, hashes: list[str], key: bytes | None = None) -> Pub:
    key = key or chain.new_key()
    publisher, software = f"PUB-E{suffix}", f"SW-E{suffix}"
    chain.admin_tx("PublisherRegistry", "registerPublisher", ids.to_bytes32(publisher), f"E1 {suffix}",
                   b"\x00" * 32, address_of(key))  # fmt: skip
    chain.key_tx(key, "SoftwareRegistry", "registerSoftware", ids.to_bytes32(software), ids.to_bytes32(publisher),
                 f"E1 {suffix}")  # fmt: skip
    releases: dict[int, tuple[str, str, str]] = {}
    prev = ids.ZERO32
    for seq, file_hash in enumerate(hashes, start=1):
        rk = chain.register_release(key, software, seq, f"1.{seq}.0", file_hash, prev)
        releases[seq] = (rk, file_hash, prev)
        prev = rk
    return Pub(key, publisher, software, releases)


def _manifest(chain: Chain, pub: Pub, seq: int, file_hash: str | None = None) -> ReleaseManifest:
    """The publisher's signed manifest; `file_hash` edits the fileHash after signing (docs/05 row 3b)."""
    rk, signed_hash, prev = pub.releases[seq]
    registry = chain.reader.software_registry
    fields = ReleaseFields(ids.to_bytes32_hex(pub.software), seq, f"1.{seq}.0", signed_hash, prev)
    sig = sign_digest(pub.key, release_digest(31337, registry, fields))
    return ReleaseManifest(pub.publisher, pub.software, seq, f"1.{seq}.0", f"e1-{seq}.cmd", file_hash or signed_hash,
                           prev, rk, 31337, registry, address_of(pub.key), sig)  # fmt: skip


def _approve(chain: Chain, rk: str) -> None:
    chain.admin_tx("SoftwareRegistry", "approveRelease", from_hex(rk, 32))


@dataclass
class Fixture:
    label: str
    file_hash: str
    manifest: ReleaseManifest | None
    installed: int
    claimed_rk: str  # what a single verifySoftware call is asked about
    expected: str


def build_fixtures(chain: Chain) -> tuple[list[Fixture], dict[str, Any]]:
    """One deployment holding every trust situation: all ten VerificationCodes (docs/05 section 8 rows)."""
    h = [sha256_hex(f"e1-ok-{i}".encode()) for i in (1, 2, 3)]
    ok = _publish(chain, "OK", h)
    _approve(chain, ok.releases[1][0])
    _approve(chain, ok.releases[3][0])
    chain.admin_tx(
        "SoftwareRegistry", "revokeRelease", from_hex(ok.releases[3][0], 32), RevocationReason.VULNERABLE
    )
    susp, gone, keyrev = (_publish(chain, s, [sha256_hex(f"e1-{s}".encode())]) for s in ("SU", "RV", "KR"))
    for pub in (susp, gone, keyrev):
        _approve(chain, pub.releases[1][0])
    chain.admin_tx("PublisherRegistry", "suspendPublisher", ids.to_bytes32(susp.publisher))
    chain.admin_tx("PublisherRegistry", "revokePublisher", ids.to_bytes32(gone.publisher))
    replacement = chain.new_key()
    chain.admin_tx("PublisherRegistry", "addKey", ids.to_bytes32(keyrev.publisher), address_of(replacement))
    chain.admin_tx("PublisherRegistry", "revokeKey", address_of(keyrev.key), RevocationReason.COMPROMISED,
                   address_of(replacement))  # fmt: skip
    tampered = sha256_hex(b"e1 tampered bytes")
    unknown = sha256_hex(b"e1 never registered")
    rk1 = ok.releases[1][0]
    fixtures = [
        Fixture("1 approved release", ok.releases[1][1], _manifest(chain, ok, 1), 0, rk1, "TRUSTED"),
        Fixture("4 unregistered software", unknown, None, 0, ids.ZERO32, "UNKNOWN_RELEASE"),
        Fixture("3 one byte changed", tampered, _manifest(chain, ok, 1), 0, rk1, "HASH_MISMATCH"),
        Fixture("3b manifest hash edited", tampered, _manifest(chain, ok, 1, tampered), 0, rk1, "BAD_SIGNATURE"),
        Fixture("6 signing key revoked", keyrev.releases[1][1], _manifest(chain, keyrev, 1), 0,
                keyrev.releases[1][0], "KEY_REVOKED"),
        Fixture("6e publisher suspended", susp.releases[1][1], _manifest(chain, susp, 1), 0, susp.releases[1][0],
                "PUBLISHER_SUSPENDED"),
        Fixture("T1 publisher revoked", gone.releases[1][1], _manifest(chain, gone, 1), 0, gone.releases[1][0],
                "PUBLISHER_REVOKED"),
        Fixture("1 release pending", ok.releases[2][1], _manifest(chain, ok, 2), 0, ok.releases[2][0], "NOT_APPROVED"),
        Fixture("6d release revoked", ok.releases[3][1], _manifest(chain, ok, 3), 0, ok.releases[3][0],
                "RELEASE_REVOKED"),
        Fixture("5b downgrade", ok.releases[1][1], _manifest(chain, ok, 1), 3, rk1, "DOWNGRADE"),
    ]  # fmt: skip
    assert {f.expected for f in fixtures} == {c.name for c in VerificationCode}
    all_keys = [rk for pub in (ok, susp, gone, keyrev) for rk, _, _ in pub.releases.values()]
    attack = {"pending_release": ok.releases[2][0], "revoked_key": address_of(keyrev.key),
              "tampered": (rk1, tampered)}  # fmt: skip
    return fixtures, {"release_keys": all_keys, "attack": attack}


def _onchain(chain: Chain, rk: str, file_hash: str, installed: int) -> str:
    code = (
        chain.contracts["SoftwareRegistry"]
        .functions.verifySoftware(from_hex(rk, 32), from_hex(file_hash, 32), installed)
        .call()
    )
    return VerificationCode(code).name


def accuracy(
    run: Run, chain: Chain, fixtures: list[Fixture], release_keys: list[str], attack: dict[str, Any]
) -> list[dict[str, Any]]:
    eng = engine()
    rows: list[dict[str, Any]] = []
    for db_state in ("consistent", "compromised"):
        copy_from_chain(eng, chain.reader, release_keys)
        if db_state == "compromised":
            compromise(eng, **attack)
        baseline = DbOnlySource(eng)
        for f in fixtures:
            observed = ObservedState(f.file_hash, f.manifest, installed_sequence=f.installed)
            verdicts = {
                "baseline": evaluate(observed, baseline).verdict,
                "treatment_a": evaluate(observed, chain.reader).verdict,
                # the on-chain view does not check an off-chain manifest signature (docs/05 section 3 note 1)
                "treatment_b": "n/a" if f.expected == "BAD_SIGNATURE"
                else _onchain(chain, f.claimed_rk, f.file_hash, f.installed),
            }  # fmt: skip
            for condition, verdict in verdicts.items():
                rows.append({"scenario": f.label, "expected": f.expected, "db_state": db_state,
                             "condition": condition, "verdict": verdict,
                             "correct": "n/a" if verdict == "n/a" else str(verdict == f.expected)})  # fmt: skip
    eng.dispose()  # release every pooled connection (E3 clones blockos_eval, which needs zero sessions)
    run.write_csv(NAME, "accuracy", rows)
    return rows


def _artefact(path: Path, size: int, rng: random.Random) -> str:
    """A deterministic artefact of `size` bytes (seeded); returns its SHA-256 via blockos_core."""
    with path.open("wb") as fh:
        remaining = size
        while remaining:
            chunk = min(remaining, 1024**2)
            fh.write(rng.randbytes(chunk))
            remaining -= chunk
    return sha256_file(path)


def latency(run: Run, chain: Chain, work: Path) -> None:
    rng = random.Random(run.seed)
    sizes = SMOKE_SIZES if run.smoke else SIZES
    files = {label: work / f"artefact-{label}.bin" for label in sizes}
    hashes = [_artefact(files[label], size, rng) for label, size in sizes.items()]
    pub = _publish(chain, "LAT", hashes)
    for rk, _, _ in pub.releases.values():
        _approve(chain, rk)
    eng = engine()
    copy_from_chain(eng, chain.reader, [rk for rk, _, _ in pub.releases.values()])
    baseline = DbOnlySource(eng)
    warmup, runs = run.size(WARMUP, 3), run.size(RUNS, 10)
    for (label, path), (rk, file_hash, _) in zip(files.items(), pub.releases.values(), strict=True):
        rows: list[dict[str, Any]] = []
        for i in range(warmup + runs):
            measured_hash, hash_ns = timed_ns(lambda p=path: sha256_file(p))
            assert measured_hash == file_hash
            observed = ObservedState(measured_hash, None)
            base, base_ns = timed_ns(lambda o=observed: evaluate(o, baseline))
            chain_res, chain_ns = timed_ns(lambda o=observed: evaluate(o, chain.reader))
            onchain, onchain_ns = timed_ns(lambda h=measured_hash, k=rk: _onchain(chain, k, h, 0))
            assert base.verdict == chain_res.verdict == onchain == "TRUSTED", (
                base.verdict,
                chain_res.verdict,
            )
            if i < warmup:
                continue  # docs/12 section 2: warm-up runs are discarded
            for condition, lookup_ns in (
                ("baseline", base_ns),
                ("treatment_a", chain_ns),
                ("treatment_b", onchain_ns),
            ):
                rows.append({"run": i - warmup, "size": label, "condition": condition, "hash_ns": hash_ns,
                             "lookup_ns": lookup_ns, "total_ns": hash_ns + lookup_ns})  # fmt: skip
        run.write_csv(NAME, f"latency_{label}", rows)
    eng.dispose()


def gatekeeper(run: Run, chain: Chain, node_url: str, work: Path) -> None:
    """TEST-PERF-001 / NFR-001: stable staged file -> stored verdict, through the real agent gatekeeper."""
    from blockos_agent.chain import AgentChain
    from blockos_agent.config import AgentConfig, Timings
    from blockos_agent.gatekeeper import Gatekeeper
    from blockos_agent.spool import Spool

    rng = random.Random(run.seed + 1)
    sizes = SMOKE_SIZES if run.smoke else SIZES
    sources = {label: work / f"gk-{label}.exe" for label in sizes}
    hashes = [_artefact(sources[label], size, rng) for label, size in sizes.items()]
    pub = _publish(chain, "GK", hashes)
    for rk, _, _ in pub.releases.values():
        _approve(chain, rk)
    cfg = AgentConfig("EVAL-GK", work / "agent", [work / "dl"], node_url, "http://127.0.0.1:1", chain.deployments_path,
                      "x", timings=Timings())  # fmt: skip
    cfg.ensure_dirs()
    (work / "dl").mkdir(exist_ok=True)
    spool = Spool(cfg.spool_path)
    spool.initialise_epoch("EVAL-GK", 1, address_of(chain.new_key()))
    gate = Gatekeeper(cfg, spool, AgentChain(cfg).reader)
    warmup, runs = run.size(WARMUP, 3), run.size(RUNS, 10)
    try:
        for label, source in sources.items():
            rows: list[dict[str, Any]] = []
            for i in range(warmup + runs):
                drop = work / "dl" / f"setup-{label}-{i}.exe"
                shutil.copyfile(source, drop)
                staging_id = gate.stage(drop, None)
                assert staging_id is not None
                result, ns = timed_ns(lambda s=staging_id: gate.verify(s))
                assert result.verdict == "TRUSTED", result.verdict
                stored = spool.staged(staging_id)
                assert stored is not None and stored.verdict == "TRUSTED"  # the verdict is stored
                shutil.rmtree(cfg.staging_dir / staging_id, ignore_errors=True)
                if i >= warmup:
                    rows.append({"run": i - warmup, "size": label, "verdict_ns": ns})
            run.write_csv(NAME, f"gatekeeper_{label}", rows)
    finally:
        spool.close()


def main(run: Run) -> None:
    migrate()
    work = run.root / "_work" / NAME
    work.mkdir(parents=True, exist_ok=True)
    try:
        with fresh_node(run.root / "_work" / "nodes") as node:
            chain = deploy_fresh(work, rpc=node.url)
            fixtures, meta = build_fixtures(chain)
            accuracy(run, chain, fixtures, meta["release_keys"], meta["attack"])
            latency(run, chain, work)
            gatekeeper(run, chain, node.url, work)
    finally:
        rmtree(work)  # artefacts (up to 50 MB) are regenerated from the seed
