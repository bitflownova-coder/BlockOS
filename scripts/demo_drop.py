"""demo_drop (docs/11 DEMO-2...5): deliver a demo artefact + manifest into a watched folder, as a download would.

    python scripts/demo_drop.py genuine-1.0.0 | genuine-1.1.0 | genuine-1.2.0 | tampered-1.0.0 | tampered-1.0.0-edited-manifest
                                | fake-1.2.0  [--to DIR]   (default: %USERPROFILE%\\Downloads)

Manifests come from demo/drop/ (written when the release is signed by seed_demo / certify_demo). The tampered
variant is the genuine file plus one appended line; the edited-manifest variant also rewrites the manifest's
fileHash to match the tampered bytes (docs/11 section 2.3). The manifest is written before the installer so the
gatekeeper pairs them immediately.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from _common import REPO_ROOT
from blockos_core import canonical
from blockos_core.hashing import sha256_hex

DROP = REPO_ROOT / "demo" / "drop"
TAMPER_LINE = b"REM injected-payload-marker\r\n"
VARIANTS = {
    "genuine-1.0.0": ("demo/artefacts/NovaEditor-1.0.0-setup.cmd", "NovaEditor-1.0.0-setup.cmd"),
    "genuine-1.1.0": ("demo/artefacts/NovaEditor-1.1.0-setup.cmd", "NovaEditor-1.1.0-setup.cmd"),
    "tampered-1.0.0": ("demo/artefacts/NovaEditor-1.0.0-setup.cmd", "NovaEditor-1.0.0-setup.cmd"),
    "tampered-1.0.0-edited-manifest": (
        "demo/artefacts/NovaEditor-1.0.0-setup.cmd",
        "NovaEditor-1.0.0-setup.cmd",
    ),
    "genuine-1.2.0": ("demo/artefacts/NovaEditor-1.2.0-setup.cmd", "NovaEditor-1.2.0-setup.cmd"),
    "fake-1.2.0": ("demo/artefacts/fake/NovaEditor-1.2.0-setup.cmd", "NovaEditor-1.2.0-setup.cmd"),
}


def manifest_path(file_name: str, fake: bool = False) -> Path:
    return DROP / (("fake-" if fake else "") + file_name + ".blockos.json")


def drop(variant: str, target_dir: Path) -> Path:
    source, name = VARIANTS[variant]
    content = (REPO_ROOT / source).read_bytes()
    manifest_file = manifest_path(name, fake=variant.startswith("fake"))
    if not manifest_file.is_file():
        raise SystemExit(f"{manifest_file} is missing: sign the release first (seed_demo / certify_demo)")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if variant.startswith("tampered"):
        content += TAMPER_LINE
        if variant.endswith("edited-manifest"):
            manifest["fileHash"] = sha256_hex(
                content
            )  # the attacker edits the claim; the signature no longer fits
    target_dir.mkdir(parents=True, exist_ok=True)
    out = target_dir / name
    (target_dir / (name + ".blockos.json")).write_bytes(canonical.dumps(manifest))
    out.write_bytes(content)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("variant", choices=sorted(VARIANTS))
    parser.add_argument("--to", default=os.path.expandvars(r"%USERPROFILE%\Downloads"))
    args = parser.parse_args()
    print(drop(args.variant, Path(args.to)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
