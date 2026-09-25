"""TEST-CLI-004 (`resign`), TEST-FAIL-011 (duplicate software registration) and TEST-FAIL-013 (duplicate or
non-increasing release sequence) against a fresh contract deployment on the live node."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from blockos_core import ids
from blockos_core.enums import ReleaseStatus
from blockos_core.verification import load_manifest

from tests.support.chain import Chain, fresh_chain_or_skip

from .test_cli import PASS_ENV, _common, _publisher, run


@pytest.fixture()
def chain(tmp_path: Path) -> Chain:
    return fresh_chain_or_skip(tmp_path)


REG = ["--software", "SW-001", "--name", "NovaEditor", "--publisher", "PUB-001"]


def _release(chain: Chain, tmp_path: Path, capsys: Any, store: Path, seq: int, body: bytes,
             prev: str | None = None) -> tuple[int, dict[str, Any] | None, str]:  # fmt: skip
    artefact = tmp_path / f"NovaEditor-{seq}-{len(body)}.cmd"
    artefact.write_bytes(body)
    extra = ["--prev", prev] if prev else []
    code, signed, err = run(capsys, "sign", "--software", "SW-001", "--seq", str(seq), "--version", f"1.{seq}.0",
                            "--file", str(artefact), "--key", str(store), "--passphrase-env", PASS_ENV, *extra,
                            *_common(chain))  # fmt: skip
    assert code == 0 and signed is not None, err
    return run(capsys, "release", "--manifest", signed["manifest"], "--key", str(store), "--passphrase-env",
               PASS_ENV, *_common(chain))  # fmt: skip


def test_cli_004_resign_new_signature_pending_history(chain: Chain, tmp_path: Path, capsys: Any,
                                                      monkeypatch: Any) -> None:  # fmt: skip
    store_a, address_a = _publisher(chain, tmp_path, capsys, monkeypatch)
    assert (
        run(capsys, "register", *REG, "--key", str(store_a), "--passphrase-env", PASS_ENV, *_common(chain))[0]
        == 0
    )
    code, released, err = _release(chain, tmp_path, capsys, store_a, 1, b"@echo v1\r\n")
    assert code == 0 and released is not None, err
    rk = released["releaseKey"]
    chain.admin_tx("SoftwareRegistry", "approveRelease", bytes.fromhex(rk[2:]))
    store_b = tmp_path / "keyB.json"
    code, key_b, _ = run(capsys, "keygen", "--out", str(store_b), "--passphrase-env", PASS_ENV)
    assert code == 0 and key_b is not None
    chain.fund(key_b["address"])
    # re-signing with a key that is not (yet) an ACTIVE key of the publisher is refused by the contract
    code, _, err = run(capsys, "resign", "--release", rk, "--key", str(store_b), "--passphrase-env", PASS_ENV,
                       *_common(chain))  # fmt: skip
    assert code == 3 and "BLK-CHAIN-" in err
    chain.admin_tx("PublisherRegistry", "addKey", ids.to_bytes32("PUB-001"), key_b["address"])
    out = tmp_path / "resigned.blockos.json"
    code, data, err = run(capsys, "resign", "--release", rk, "--key", str(store_b), "--passphrase-env", PASS_ENV,
                          "--out", str(out), "--file-name", "NovaEditor-1.cmd", *_common(chain))  # fmt: skip
    assert code == 0 and data is not None, err
    assert data["status"] == "PENDING" and data["signer"] == key_b["address"]
    assert data["signerHistory"] == [address_a, key_b["address"]]
    rel = chain.contracts["SoftwareRegistry"].functions.getRelease(bytes.fromhex(rk[2:])).call()
    assert (
        ReleaseStatus(rel[10]) == ReleaseStatus.PENDING and rel[8] == key_b["address"]
    )  # re-approval needed
    manifest = load_manifest(out)
    assert manifest is not None and manifest.signer == key_b["address"] and manifest.release_key == rk
    # re-signing with the same (current) signer again is refused: SameSigner
    code, _, err = run(capsys, "resign", "--release", rk, "--key", str(store_b), "--passphrase-env", PASS_ENV,
                       *_common(chain))  # fmt: skip
    assert code == 3 and "BLK-CHAIN-131" in err


def test_fail_011_duplicate_software_registration(chain: Chain, tmp_path: Path, capsys: Any,
                                                   monkeypatch: Any) -> None:  # fmt: skip
    store, _ = _publisher(chain, tmp_path, capsys, monkeypatch)
    args = ["register", *REG, "--key", str(store), "--passphrase-env", PASS_ENV, *_common(chain)]
    code, first, _ = run(capsys, *args)
    assert code == 0 and first is not None
    before = chain.contracts["SoftwareRegistry"].functions.getSoftware(ids.to_bytes32("SW-001")).call()
    code, _, err = run(capsys, *args)
    body = json.loads(err.strip().splitlines()[-1])
    assert code == 3 and body["chainCode"] == "BLK-CHAIN-120"
    assert body["message"] == f"Software SW-001 is already registered (by PUB-001 at block {first['block']})"
    after = chain.contracts["SoftwareRegistry"].functions.getSoftware(ids.to_bytes32("SW-001")).call()
    assert after == before  # no state change


def test_fail_013_duplicate_or_non_increasing_sequence(chain: Chain, tmp_path: Path, capsys: Any,
                                                       monkeypatch: Any) -> None:  # fmt: skip
    store, _ = _publisher(chain, tmp_path, capsys, monkeypatch)
    run(capsys, "register", *REG, "--key", str(store), "--passphrase-env", PASS_ENV, *_common(chain))
    assert _release(chain, tmp_path, capsys, store, 1, b"@echo 1\r\n")[0] == 0
    assert _release(chain, tmp_path, capsys, store, 2, b"@echo 2\r\n")[0] == 0
    rk2 = ids.release_key("SW-001", 2)
    expected = f"Release sequence must be > 2 (last registered). Next sequence: 3; previousReleaseKey: {rk2}"
    for seq, body in ((2, b"@echo 2 again\r\n"), (1, b"@echo 1 again\r\n")):  # seq 2 twice; seq 1 after 2
        code, _, err = _release(chain, tmp_path, capsys, store, seq, body, prev=rk2)
        payload = json.loads(err.strip().splitlines()[-1])
        assert code == 3 and payload["chainCode"] == "BLK-CHAIN-124" and payload["message"] == expected
    # a stale previousReleaseKey (pointing at #1 instead of #2) -> PreviousReleaseMismatch
    code, _, err = _release(
        chain, tmp_path, capsys, store, 3, b"@echo 3\r\n", prev=ids.release_key("SW-001", 1)
    )
    payload = json.loads(err.strip().splitlines()[-1])
    assert code == 3 and payload["chainCode"] == "BLK-CHAIN-125"
    assert payload["message"].endswith(f"Next sequence: 3; previousReleaseKey: {rk2}")
