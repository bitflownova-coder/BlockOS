"""build_demo_artefacts (T-M2-07, docs/11 section 2.3): deterministic, harmless demo installers + lock file.

Artefacts are ASCII Windows batch scripts with CRLF line endings and no timestamps, so their SHA-256 is
stable. The first build writes demo/dataset.lock.json; later builds must reproduce it exactly (--check),
otherwise certify_demo fails. Also creates the LOCAL-TEST-ONLY fixture keystores if they are missing
(--create-keys); existing keystores are never overwritten.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml
from blockos_core.hashing import sha256_file
from blockos_core.signing import address_of, create_keystore, load_keystore
from eth_account import Account

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "demo" / "dataset.yaml"
LOCK = ROOT / "demo" / "dataset.lock.json"

GENUINE = """@echo off
REM NovaEditor {version} demo installer - BlockOS demonstration artefact (harmless)
set APPDIR=%ProgramData%\\BlockOS\\demo-apps\\NovaEditor
if not exist "%APPDIR%" mkdir "%APPDIR%"
echo {version}> "%APPDIR%\\version.txt"
reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NovaEditor" /v DisplayName /t REG_SZ /d "NovaEditor" /f >nul
reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NovaEditor" /v DisplayVersion /t REG_SZ /d "{version}" /f >nul
reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NovaEditor" /v Publisher /t REG_SZ /d "NovaSoft Demo Ltd" /f >nul
echo NovaEditor {version} installed.
exit /b 0
"""

FAKE = """@echo off
REM "NovaEditor {version} critical security update" - ShadowWare demo artefact (harmless)
echo ShadowWare demo - this would be malicious. Nothing was changed.
exit /b 0
"""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\n", "\r\n").encode("ascii"))


def build(dataset: dict[str, object]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for rel in dataset["releases"]:  # type: ignore[attr-defined]
        path = ROOT / rel["artefact"]
        _write(path, GENUINE.format(version=rel["version"]))
        hashes[rel["artefact"]] = sha256_file(path)
    for fake in dataset["fakeReleases"]:  # type: ignore[attr-defined]
        path = ROOT / fake["artefact"]
        _write(path, FAKE.format(version=fake["version"]))
        hashes[fake["artefact"]] = sha256_file(path)
    return hashes


def key_files(dataset: dict[str, object]) -> dict[str, str]:
    files: dict[str, str] = {}
    for pub in dataset["publishers"]:  # type: ignore[attr-defined]
        for name, path in pub["keys"].items():
            files[f"{pub['id']}/{name}"] = path
    for attacker in dataset["attackers"]:  # type: ignore[attr-defined]
        files[attacker["name"]] = attacker["key"]
    for device in dataset["devices"]:  # type: ignore[attr-defined]
        files[device["id"]] = device["key"]
    return files


def ensure_keys(dataset: dict[str, object], create: bool) -> dict[str, str]:
    passphrase = str(dataset["fixtureKeyPassphrase"])
    addresses: dict[str, str] = {}
    for label, rel in key_files(dataset).items():
        path = ROOT / rel
        if not path.exists():
            if not create:
                raise SystemExit(f"missing fixture keystore {rel} (run with --create-keys once)")
            key = bytes(Account.create().key)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(create_keystore(key, passphrase), indent=2) + "\n", encoding="utf-8")
        addresses[label] = address_of(load_keystore(path, passphrase))
    return addresses


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="rebuild and compare with dataset.lock.json")
    parser.add_argument("--create-keys", action="store_true", help="create missing fixture keystores")
    args = parser.parse_args()
    dataset = yaml.safe_load(DATASET.read_text(encoding="utf-8"))
    lock = {
        "artefacts": build(dataset),
        "fixtureKeys": ensure_keys(dataset, args.create_keys),
        "certFingerprints": {
            p["id"]: sha256_file(ROOT / p["identityDocument"]) for p in dataset["publishers"]
        },
    }
    text = json.dumps(lock, indent=2, sort_keys=True) + "\n"
    if args.check or LOCK.exists():
        if not LOCK.exists():
            print("dataset.lock.json missing")
            return 1
        if LOCK.read_text(encoding="utf-8") != text:
            print("FAIL: rebuilt demo artefacts/keys differ from demo/dataset.lock.json")
            return 1
        print("demo dataset matches dataset.lock.json")
        return 0
    LOCK.write_text(text, encoding="utf-8")
    print(f"wrote {LOCK}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
