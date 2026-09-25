"""TEST-CLI-001, 002, 003, 005: blockos-publish against a fresh contract deployment on the live node."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.enums import ReleaseStatus
from blockos_core.hashing import sha256_file
from blockos_core.signing import load_keystore
from blockos_core.verification import load_manifest
from blockos_publish.cli import main

from tests.support.chain import Chain, fresh_chain_or_skip

PASS_ENV = "BLOCKOS_TEST_KEY_PASS"


@pytest.fixture()
def chain(tmp_path: Path) -> Chain:
    return fresh_chain_or_skip(tmp_path)


def run(capsys: Any, *args: str) -> tuple[int, dict[str, Any] | None, str]:
    code = main(["--json", *args])
    out, err = capsys.readouterr()
    data = json.loads(out.strip().splitlines()[-1]) if out.strip() else None
    return code, data, err


def _common(chain: Chain) -> list[str]:
    return ["--rpc", "http://127.0.0.1:8545", "--deployments", str(chain.deployments_path)]


def test_cli_001_keygen(tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv(PASS_ENV, "cli-test-pass")
    store = tmp_path / "key.json"
    code, data, _ = run(capsys, "keygen", "--out", str(store), "--passphrase-env", PASS_ENV)
    assert code == 0 and data is not None
    assert json.loads(store.read_text(encoding="utf-8"))["crypto"]["kdf"] == "scrypt"
    key = load_keystore(store, "cli-test-pass")
    from blockos_core.signing import address_of, key_fingerprint

    assert data["address"] == address_of(key) and data["fingerprint"] == key_fingerprint(key)
    code, _, err = run(capsys, "keygen", "--out", str(store), "--passphrase-env", PASS_ENV)
    assert code == 2 and "BLK-CLI-006" in err  # never overwrites a keystore


def _publisher(chain: Chain, tmp_path: Path, capsys: Any, monkeypatch: Any) -> tuple[Path, str]:
    monkeypatch.setenv(PASS_ENV, "cli-test-pass")
    store = tmp_path / "keyA.json"
    code, data, _ = run(capsys, "keygen", "--out", str(store), "--passphrase-env", PASS_ENV)
    assert code == 0 and data is not None
    chain.fund(data["address"])
    chain.admin_tx("PublisherRegistry", "registerPublisher", ids.to_bytes32("PUB-001"), "NovaSoft Demo Ltd",
                   b"\x00" * 32, data["address"])  # fmt: skip
    return store, data["address"]


def test_cli_002_register_software(chain: Chain, tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    store, _ = _publisher(chain, tmp_path, capsys, monkeypatch)
    code, data, err = run(capsys, "register", "--software", "SW-001", "--name", "NovaEditor", "--publisher", "PUB-001",
                          "--key", str(store), "--passphrase-env", PASS_ENV, *_common(chain))  # fmt: skip
    assert code == 0, err
    assert data is not None and data["txHash"].startswith("0x")
    sw = chain.contracts["SoftwareRegistry"].functions.getSoftware(ids.to_bytes32("SW-001")).call()
    assert sw[0] and sw[3] == "NovaEditor"
    code, _, _ = run(capsys, "status", "--key", str(store), "--passphrase-env", PASS_ENV, *_common(chain))
    assert code == 0


def test_cli_003_hash_sign_release(chain: Chain, tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    store, address = _publisher(chain, tmp_path, capsys, monkeypatch)
    run(capsys, "register", "--software", "SW-001", "--name", "NovaEditor", "--publisher", "PUB-001",
        "--key", str(store), "--passphrase-env", PASS_ENV, *_common(chain))  # fmt: skip
    artefact = tmp_path / "NovaEditor-1.0.0-setup.cmd"
    artefact.write_bytes(b"@echo off\r\necho NovaEditor 1.0.0\r\n")
    code, data, _ = run(capsys, "hash", str(artefact))
    assert code == 0 and data is not None and data["fileHash"] == sha256_file(artefact)
    code, signed, err = run(capsys, "sign", "--software", "SW-001", "--seq", "1", "--version", "1.0.0",
                            "--file", str(artefact), "--key", str(store), "--passphrase-env", PASS_ENV,
                            *_common(chain))  # fmt: skip
    assert code == 0, err
    assert signed is not None
    manifest = load_manifest(Path(signed["manifest"]))
    assert manifest is not None and manifest.signer == address and manifest.previous_release_key == ids.ZERO32
    code, released, err = run(capsys, "release", "--manifest", signed["manifest"], "--key", str(store),
                              "--passphrase-env", PASS_ENV, *_common(chain))  # fmt: skip
    assert code == 0, err
    assert released is not None and released["releaseKey"] == ids.release_key("SW-001", 1)
    rel = (
        chain.contracts["SoftwareRegistry"]
        .functions.getRelease(bytes.fromhex(released["releaseKey"][2:]))
        .call()
    )
    assert rel[0] and ReleaseStatus(rel[10]) == ReleaseStatus.PENDING and rel[8] == address
    # second release links to the first automatically
    v2 = tmp_path / "NovaEditor-1.1.0-setup.cmd"
    v2.write_bytes(b"@echo off\r\necho NovaEditor 1.1.0\r\n")
    code, signed2, _ = run(capsys, "sign", "--software", "SW-001", "--seq", "2", "--version", "1.1.0", "--file",
                           str(v2), "--key", str(store), "--passphrase-env", PASS_ENV, *_common(chain))  # fmt: skip
    assert code == 0 and signed2 is not None and signed2["previousReleaseKey"] == ids.release_key("SW-001", 1)


def test_cli_005_error_decoding_and_exit_codes(
    chain: Chain, tmp_path: Path, capsys: Any, monkeypatch: Any
) -> None:
    store, _ = _publisher(chain, tmp_path, capsys, monkeypatch)
    reg = ["register", "--software", "SW-001", "--name", "NovaEditor", "--publisher", "PUB-001", "--key", str(store),
           "--passphrase-env", PASS_ENV, *_common(chain)]  # fmt: skip
    assert run(capsys, *reg)[0] == 0
    code, _, err = run(capsys, *reg)
    assert code == 3 and "BLK-CHAIN-120" in err and "SoftwareExists" in err
    artefact = tmp_path / "a.cmd"
    artefact.write_bytes(b"x")
    code, signed, _ = run(capsys, "sign", "--software", "SW-001", "--seq", "1", "--version", "1.0.0", "--file",
                          str(artefact), "--key", str(store), "--passphrase-env", PASS_ENV, *_common(chain))  # fmt: skip
    assert code == 0 and signed is not None
    rel = [
        "release",
        "--manifest",
        signed["manifest"],
        "--key",
        str(store),
        "--passphrase-env",
        PASS_ENV,
        *_common(chain),
    ]
    assert run(capsys, *rel)[0] == 0
    code, _, err = run(capsys, *rel)
    assert code == 3 and "BLK-CHAIN-124" in err  # SequenceNotIncreasing
    code, _, err = run(
        capsys, "status", "--key", str(tmp_path / "missing.json"), "--passphrase-env", PASS_ENV
    )
    assert code == 2 and "BLK-CLI-001" in err
    monkeypatch.setenv(PASS_ENV, "wrong")
    code, _, err = run(capsys, "status", "--key", str(store), "--passphrase-env", PASS_ENV)
    assert code == 2 and "BLK-CLI-002" in err
    monkeypatch.setenv(PASS_ENV, "cli-test-pass")
    code, _, err = run(capsys, "status", "--key", str(store), "--passphrase-env", PASS_ENV, "--rpc",
                       "http://127.0.0.1:9", "--deployments", str(chain.deployments_path))  # fmt: skip
    assert code == 4 and "BLK-CLI-008" in err
    assert main(["no-such-command"]) == 1
