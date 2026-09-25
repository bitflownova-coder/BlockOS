"""check_secrets (T-M0-09, docs/14 section 8): scan repository files for committed secrets.

Scans every file git would commit (tracked + untracked-not-ignored). Exit 1 on any finding.
Allow-listed: tests/fixtures/keys/LOCAL-TEST-ONLY-*.json and README.md (encrypted demo keystores).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from _common import REPO_ROOT, run

ALLOWED = re.compile(r"^tests/fixtures/keys/(LOCAL-TEST-ONLY-[^/]+\.json|README\.md)$")
PLACEHOLDER = re.compile(r"CHANGE_ME|<password>|example|placeholder|test-secret|\.\.\.|…", re.IGNORECASE)
RULES: list[tuple[str, re.Pattern[str]]] = [
    ("pem-private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    (
        "hex-private-key",
        re.compile(
            r"(?i)(?:private[_ -]?key|privkey|secret[_ -]?key)[\"']?\s*[:=]\s*[\"']?(?:0x)?[0-9a-f]{64}\b"
        ),
    ),
    (
        "mnemonic",
        re.compile(
            r"(?i)\b(?:mnemonic|seed[_ ]phrase)\b[\"']?\s*[:=]\s*[\"']?(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}"
        ),
    ),
    ("keystore-json", re.compile(r"\"ciphertext\"\s*:\s*\"[0-9a-f]{32,}\"")),
    ("jwt-secret-value", re.compile(r"BLOCKOS_JWT_SECRET\s*=\s*(?P<v>\S{16,})")),
    ("keystore-pass-value", re.compile(r"BLOCKOS_KEYSTORE_PASS\s*=\s*(?P<v>\S{8,})")),
    ("db-password-in-url", re.compile(r"postgres(?:ql)?(?:\+psycopg)?://[^:\s/]+:(?P<v>[^@\s]+)@")),
]
SKIP_SUFFIXES = {".png", ".jpg", ".ico", ".woff", ".woff2", ".lock", ".pdf"}


def candidate_files(root: Path) -> list[str]:
    proc = run(["git", "ls-files", "-co", "--exclude-standard"], cwd=root)
    if proc.returncode != 0:
        raise SystemExit(f"git ls-files failed: {proc.stderr.strip()}")
    return [line for line in proc.stdout.splitlines() if line]


def scan_text(rel: str, text: str) -> list[str]:
    findings: list[str] = []
    if rel == ".env" or rel.endswith("/.env"):
        findings.append(f"{rel}: .env file must never be committed")
    for lineno, line in enumerate(text.splitlines(), 1):
        for name, pattern in RULES:
            match = pattern.search(line)
            if not match:
                continue
            value = match.groupdict().get("v")
            if value is not None and (PLACEHOLDER.search(value) or value.startswith("{")):
                continue  # placeholder or f-string template, not a literal secret
            if value is not None and value in {"test", "blockos-demo-only"}:
                continue
            findings.append(f"{rel}:{lineno}: {name}")
    return findings


def scan(root: Path, files: list[str]) -> list[str]:
    findings: list[str] = []
    for rel in files:
        if ALLOWED.match(rel) or Path(rel).suffix.lower() in SKIP_SUFFIXES:
            continue
        path = root / rel
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        findings.extend(scan_text(rel, text))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan for committed secrets")
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    args = parser.parse_args()
    findings = scan(args.root, candidate_files(args.root))
    if findings:
        print("check_secrets: FAIL")
        for finding in findings:
            print("  " + finding)
        return 1
    print("check_secrets: PASS (no secrets found)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
