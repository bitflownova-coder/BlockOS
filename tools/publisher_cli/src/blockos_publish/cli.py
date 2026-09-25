"""blockos-publish: publisher CLI (FR-014, FR-020, FR-030; docs/05 section 5.2).

Commands: keygen, status, register, hash, sign, release, resign (F-M4-03).
Exit codes (docs/25 section 2.9): 0 ok, 1 usage, 2 local error, 3 chain revert, 4 chain unavailable.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from blockos_core import canonical, ids
from blockos_core.enums import KeyStatus, PublisherStatus
from blockos_core.errors import BlockOSError
from blockos_core.hashing import sha256_file
from blockos_core.logging import service_logger
from blockos_core.signing import (
    ReleaseFields,
    address_of,
    create_keystore,
    key_fingerprint,
    load_keystore,
    release_digest,
    sign_digest,
)
from blockos_core.verification import ReleaseManifest, parse_manifest
from eth_account import Account

from .chainio import ChainIO, default_deployments, default_rpc

app = typer.Typer(
    add_completion=False, no_args_is_help=True, help="BlockOS publisher CLI (docs/05 section 5.2)"
)
STATE: dict[str, Any] = {"json": False}

RpcOpt = Annotated[str, typer.Option("--rpc", help="JSON-RPC URL (default BLOCKOS_RPC_URL)")]
DeplOpt = Annotated[
    Path, typer.Option("--deployments", help="deployments file (default BLOCKOS_DEPLOYMENTS)")
]
KeyOpt = Annotated[Path, typer.Option("--key", help="encrypted keystore (scrypt)")]
PassOpt = Annotated[
    str | None, typer.Option("--passphrase-env", help="read the passphrase from this env var")
]


@app.callback()
def _root(
    json_output: Annotated[bool, typer.Option("--json", help="machine-readable output")] = False,
) -> None:
    STATE["json"] = json_output


def emit(data: dict[str, Any]) -> None:
    if STATE["json"]:
        typer.echo(json.dumps(data, ensure_ascii=False))
    else:
        for name, value in data.items():
            typer.echo(f"{name}: {value}")


def passphrase(env_name: str | None, confirm: bool = False) -> str:
    if env_name:
        value = os.environ.get(env_name)
        if not value:
            raise BlockOSError("BLK-CLI-002", f"environment variable {env_name} is empty")
        return value
    first = getpass.getpass("Keystore passphrase: ")
    if confirm and getpass.getpass("Repeat passphrase: ") != first:
        raise BlockOSError("BLK-CLI-002", "passphrases do not match")
    return first


def unlock(path: Path, env_name: str | None) -> bytes:
    if not path.is_file():
        raise BlockOSError("BLK-CLI-001", f"keystore not found: {path}")
    try:
        return load_keystore(path, passphrase(env_name))
    except ValueError as exc:
        raise BlockOSError("BLK-CLI-002", "wrong keystore passphrase") from exc


@app.command()
def keygen(
    out: Annotated[Path, typer.Option("--out", help="keystore file to create")],
    passphrase_env: PassOpt = None,
) -> None:
    """Create a secp256k1 signing key in an encrypted keystore (FR-014)."""
    if out.exists():
        raise BlockOSError("BLK-CLI-006", f"refusing to overwrite existing keystore {out}")
    key = bytes(Account.create().key)
    store = create_keystore(key, passphrase(passphrase_env, confirm=True))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(store), encoding="utf-8")
    emit({"address": address_of(key), "fingerprint": key_fingerprint(key), "keystore": str(out)})


@app.command()
def status(
    key: KeyOpt, passphrase_env: PassOpt = None, rpc: RpcOpt = "", deployments: DeplOpt = Path()
) -> None:
    """Show the key's address, fingerprint and on-chain key/publisher status."""
    private = unlock(key, passphrase_env)
    io = _io(rpc, deployments)
    record = io.contract("PublisherRegistry").functions.getKey(address_of(private)).call()
    data: dict[str, Any] = {"address": address_of(private), "fingerprint": key_fingerprint(private)}
    if record[0]:
        pub = io.contract("PublisherRegistry").functions.getPublisher(record[2]).call()
        data.update(
            publisherId=ids.from_bytes32(record[2]),
            keyStatus=KeyStatus(record[3]).name,
            publisherStatus=PublisherStatus(pub[4]).name,
        )
    else:
        data.update(publisherId=None, keyStatus="NOT_REGISTERED", publisherStatus=None)
    emit(data)


@app.command()
def register(
    software: Annotated[str, typer.Option("--software", help="softwareId, e.g. SW-001")],
    name: Annotated[str, typer.Option("--name")],
    publisher: Annotated[str, typer.Option("--publisher", help="publisherId, e.g. PUB-001")],
    key: KeyOpt,
    passphrase_env: PassOpt = None,
    rpc: RpcOpt = "",
    deployments: DeplOpt = Path(),
) -> None:
    """Register a software product with the publisher's own key (FR-020)."""
    private = unlock(key, passphrase_env)
    io = _io(rpc, deployments)
    try:
        result = io.send(
            private,
            "SoftwareRegistry",
            "registerSoftware",
            ids.to_bytes32(software),
            ids.to_bytes32(publisher),
            name,
        )
    except BlockOSError as exc:
        if exc.details.get("code") == "BLK-CHAIN-120":  # FAIL-11: say who registered it and when
            raise BlockOSError(exc.code, _software_exists_message(io, software), exc.details) from exc
        raise
    emit(
        {
            "softwareId": software,
            "publisherId": publisher,
            "txHash": result.tx_hash,
            "block": result.block_number,
        }
    )


@app.command("hash")
def hash_cmd(file: Annotated[Path, typer.Argument(help="artefact to hash")]) -> None:
    """Print the artefact's SHA-256 (the on-chain fileHash)."""
    if not file.is_file():
        raise BlockOSError("BLK-CLI-003", f"file not found: {file}")
    emit({"file": str(file), "fileHash": sha256_file(file)})


@app.command()
def sign(
    software: Annotated[str, typer.Option("--software")],
    seq: Annotated[int, typer.Option("--seq", min=1, help="releaseSequence")],
    version: Annotated[str, typer.Option("--version")],
    file: Annotated[Path, typer.Option("--file", help="artefact to sign")],
    key: KeyOpt,
    prev: Annotated[
        str | None, typer.Option("--prev", help="previousReleaseKey (default: read from chain)")
    ] = None,
    out: Annotated[
        Path | None, typer.Option("--out", help="manifest path (default <file>.blockos.json)")
    ] = None,
    passphrase_env: PassOpt = None,
    rpc: RpcOpt = "",
    deployments: DeplOpt = Path(),
) -> None:
    """Sign the release digest (EIP-191) and write the release manifest (FR-030)."""
    if not file.is_file():
        raise BlockOSError("BLK-CLI-003", f"file not found: {file}")
    private = unlock(key, passphrase_env)
    io = _io(rpc, deployments)
    sw = io.contract("SoftwareRegistry").functions.getSoftware(ids.to_bytes32(software)).call()
    if not sw[0]:
        raise BlockOSError("BLK-CLI-005", f"software {software} is not registered", {"code": "BLK-CHAIN-121"})
    previous = prev or "0x" + bytes(sw[6]).hex()
    fields = ReleaseFields(ids.to_bytes32_hex(software), seq, version, sha256_file(file), previous)
    signature = sign_digest(
        private, release_digest(io.deployments.chain_id, io.reader.software_registry, fields)
    )
    manifest = ReleaseManifest(
        publisher_id=ids.from_bytes32(sw[2]),
        software_id=software,
        release_sequence=seq,
        version=version,
        file_name=file.name,
        file_hash=fields.file_hash,
        previous_release_key=previous,
        release_key=ids.release_key(software, seq),
        chain_id=io.deployments.chain_id,
        software_registry=io.reader.software_registry,
        signer=address_of(private),
        signature=signature,
    )
    target = out or file.with_name(file.name + ".blockos.json")
    try:
        parse_manifest(manifest.to_json())  # validate before writing
        target.write_bytes(canonical.dumps(manifest.to_json()))
    except (OSError, ValueError) as exc:
        raise BlockOSError("BLK-CLI-006", f"manifest write failed: {exc}") from exc
    emit({"manifest": str(target), "releaseKey": manifest.release_key, "fileHash": fields.file_hash,
          "previousReleaseKey": previous, "signer": manifest.signer})  # fmt: skip


@app.command()
def release(
    manifest: Annotated[Path, typer.Option("--manifest")],
    key: KeyOpt,
    passphrase_env: PassOpt = None,
    rpc: RpcOpt = "",
    deployments: DeplOpt = Path(),
) -> None:
    """Register the signed release on chain; the contract verifies the signature with ecrecover (FR-031)."""
    try:
        m = parse_manifest(canonical.loads(manifest.read_bytes()))
    except OSError as exc:
        raise BlockOSError("BLK-CLI-003", f"manifest not found: {manifest}") from exc
    except ValueError as exc:
        raise BlockOSError("BLK-CLI-007", str(exc)) from exc
    artefact = manifest.with_name(m.file_name)
    if artefact.is_file() and sha256_file(artefact) != m.file_hash:
        raise BlockOSError("BLK-CLI-007", "artefact next to the manifest does not match manifest fileHash")
    private = unlock(key, passphrase_env)
    io = _io(rpc, deployments)
    try:
        result = io.send(
            private, "SoftwareRegistry", "registerRelease", ids.to_bytes32(m.software_id), m.release_sequence,
            m.version, bytes.fromhex(m.file_hash[2:]), bytes.fromhex(m.previous_release_key[2:]),
            bytes.fromhex(m.signature[2:]),
        )  # fmt: skip
    except BlockOSError as exc:
        if exc.details.get("code") in ("BLK-CHAIN-124", "BLK-CHAIN-125"):  # FAIL-13
            raise BlockOSError(
                exc.code, _sequence_message(io, m.software_id, exc.details), exc.details
            ) from exc
        raise
    emit(
        {
            "releaseKey": m.release_key,
            "status": "PENDING",
            "txHash": result.tx_hash,
            "block": result.block_number,
        }
    )


@app.command()
def resign(
    release_key: Annotated[str, typer.Option("--release", help="releaseKey to re-sign")],
    key: KeyOpt,
    out: Annotated[
        Path | None, typer.Option("--out", help="also write a manifest signed by the new key")
    ] = None,
    file_name: Annotated[str | None, typer.Option("--file-name", help="artefact file name for --out")] = None,
    passphrase_env: PassOpt = None,
    rpc: RpcOpt = "",
    deployments: DeplOpt = Path(),
) -> None:
    """Re-sign an existing release with a new ACTIVE key after key loss or compromise (FR-036, FAIL-09/10).

    The contract appends the signer to the release's signer history and sets the release back to PENDING:
    it must be re-approved by the security administrator."""
    private = unlock(key, passphrase_env)
    io = _io(rpc, deployments)
    rel = io.reader.call("SoftwareRegistry", "getRelease", bytes.fromhex(release_key.removeprefix("0x")))
    if not rel[0]:
        raise BlockOSError("BLK-CLI-005", f"release {release_key} does not exist", {"code": "BLK-CHAIN-129"})
    software_hex, seq, version = "0x" + bytes(rel[2]).hex(), int(rel[3]), str(rel[4])
    file_hash, previous = "0x" + bytes(rel[5]).hex(), "0x" + bytes(rel[6]).hex()
    fields = ReleaseFields(software_hex, seq, version, file_hash, previous)
    signature = sign_digest(
        private, release_digest(io.deployments.chain_id, io.reader.software_registry, fields)
    )
    result = io.send(private, "SoftwareRegistry", "reSignRelease", bytes.fromhex(release_key.removeprefix("0x")),
                     bytes.fromhex(signature[2:]))  # fmt: skip
    history = io.reader.call(
        "SoftwareRegistry", "signerHistory", bytes.fromhex(release_key.removeprefix("0x"))
    )
    data: dict[str, Any] = {"releaseKey": release_key.lower(), "status": "PENDING", "signer": address_of(private),
                            "signerHistory": [str(a) for a in history], "txHash": result.tx_hash,
                            "block": result.block_number}  # fmt: skip
    if out is not None:
        software = ids.from_bytes32(bytes(rel[2]))
        manifest = ReleaseManifest(ids.from_bytes32(bytes(rel[7])), software, seq, version,
                                   file_name or f"{software}-{version}", file_hash, previous, release_key.lower(),
                                   io.deployments.chain_id, io.reader.software_registry, address_of(private),
                                   signature)  # fmt: skip
        out.write_bytes(canonical.dumps(manifest.to_json()))
        data["manifest"] = str(out)
    emit(data)


def _software_exists_message(io: ChainIO, software: str) -> str:
    sw = io.reader.call("SoftwareRegistry", "getSoftware", ids.to_bytes32(software))
    owner = ids.from_bytes32(bytes(sw[2]))
    block = "?"
    try:
        start = io.deployments.contracts["SoftwareRegistry"].deploy_block
        logs = (
            io.contract("SoftwareRegistry")
            .events.SoftwareRegistered()
            .get_logs(from_block=start, argument_filters={"softwareId": ids.to_bytes32(software)})
        )
        block = str(logs[0]["blockNumber"]) if logs else "?"
    except (ValueError, OSError):  # best effort: the decoded error still stands without the block number
        block = "?"
    return f"Software {software} is already registered (by {owner} at block {block})"


def _sequence_message(io: ChainIO, software: str, details: dict[str, Any]) -> str:
    sw = io.reader.call("SoftwareRegistry", "getSoftware", ids.to_bytes32(software))
    last, last_key = int(sw[5]), "0x" + bytes(sw[6]).hex()
    hint = f"Next sequence: {last + 1}; previousReleaseKey: {last_key}"
    if details.get("code") == "BLK-CHAIN-124":
        return f"Release sequence must be > {last} (last registered). {hint}"
    return f"previousReleaseKey must be the last registered release {last_key}. {hint}"


def _io(rpc: str, deployments: Path) -> ChainIO:
    io = ChainIO(
        rpc or default_rpc(), deployments if str(deployments) not in ("", ".") else default_deployments()
    )
    io.check()
    return io


EXIT_CODES = {"BLK-CLI-005": 3, "BLK-CLI-008": 4, "BLK-CHAIN-001": 4, "BLK-CHAIN-002": 4}


def _is(exc: BaseException, name: str) -> bool:
    """Match click exceptions by class name: Typer may vendor its own copy of click."""
    return any(cls.__name__ == name for cls in type(exc).__mro__)


def main(argv: list[str] | None = None) -> int:
    # docs/25 section 5.1: service "publisher-cli", JSON lines in ./logs/ for CLI runs (the console stays human)
    log = service_logger("publisher-cli", Path("logs"))
    command = next((a for a in (sys.argv[1:] if argv is None else argv) if not a.startswith("-")), "")
    try:
        app(args=argv, standalone_mode=False)
        log.info("command completed", extra={"command": command})
        return 0
    except BlockOSError as exc:
        log.error(exc.message, extra={"code": exc.code, "command": command, "details": exc.details})
        chain_code = exc.details.get("code") if exc.code == "BLK-CLI-005" else None
        message = {"code": exc.code, "message": exc.message, "details": exc.details}
        if chain_code:
            message["chainCode"] = chain_code
        typer.echo(json.dumps(message, ensure_ascii=False) if STATE["json"] else f"error {exc.code}"
                   f"{' (' + chain_code + ')' if chain_code else ''}: {exc.message}", err=True)  # fmt: skip
        return EXIT_CODES.get(exc.code, 2)
    except Exception as exc:
        if _is(exc, "Exit"):
            return int(getattr(exc, "exit_code", 0) or 0)
        if _is(exc, "UsageError"):
            typer.echo(f"usage error: {exc}", err=True)
            return 1
        if _is(exc, "Abort"):
            return 1
        raise


def entrypoint() -> None:
    sys.exit(main())
