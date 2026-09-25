"""check_interfaces (T-M1-11; docs/26 section 4, docs/14 section 4).

Checks:
  1. forbidden imports: crypto / canonicalisation primitives used outside blockos_core
  2. ABI drift: packages/abi/*.json (the committed interface snapshot) == freshly compiled artifacts
  3. docs/03 <-> ABI: every function, event and error signature in the docs/03 interface blocks
     exists in the ABI with the same parameter types, and every ABI item is documented
  4. docs/25 section 4 <-> ABI: every Solidity custom error has exactly one BLK mapping and vice versa
Reported as SKIPPED until their milestone: OpenAPI drift (T-M2-13), event-schema drift (F-M5-02).
Exit 1 on any FAIL.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from _common import REPO_ROOT, Report

FORBIDDEN = [
    (re.compile(r"\bhashlib\.sha256\b|from hashlib import sha256"), "hashlib.sha256"),
    (re.compile(r"\beth_account\.messages\b|from eth_account\.messages import"), "eth_account.messages"),
]
SCANNED_ROOTS = ("services", "tools", "scripts", "evaluation", "tests")
ALLOWED_PARTS = ("/tests/", "scripts/vectors/", "scripts/check_interfaces.py")
CONTRACTS = ("PublisherRegistry", "SoftwareRegistry", "AuditAnchor")
ABI_DIR = REPO_ROOT / "packages" / "abi"
ARTIFACTS = REPO_ROOT / "contracts" / "artifacts" / "contracts"
DOC03 = REPO_ROOT / "docs" / "03-smart-contracts.md"
DOC25 = REPO_ROOT / "docs" / "25-error-and-observability.md"
ENUMS = {
    "PublisherStatus",
    "KeyStatus",
    "ReleaseStatus",
    "RevocationReason",
    "DeviceStatus",
    "VerificationCode",
}
ADDRESS_TYPES = {"IPublisherRegistry"}
# Inherited from OpenZeppelin AccessControl / ERC165; documented by reference in docs/03 section 2.
OZ_ITEMS = {
    "grantRole", "revokeRole", "renounceRole", "hasRole", "getRoleAdmin", "supportsInterface",
    "DEFAULT_ADMIN_ROLE", "RoleGranted", "RoleRevoked", "RoleAdminChanged",
    "AccessControlUnauthorizedAccount", "AccessControlBadConfirmation",
}  # fmt: skip


def forbidden_imports(root: Path) -> list[str]:
    findings: list[str] = []
    for top in SCANNED_ROOTS:
        for path in (root / top).rglob("*.py"):
            rel = path.relative_to(root).as_posix()
            if any(part in f"/{rel}" for part in ALLOWED_PARTS) or ".venv" in rel:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for pattern, name in FORBIDDEN:
                for lineno, line in enumerate(text.splitlines(), 1):
                    if pattern.search(line):
                        findings.append(f"{rel}:{lineno} uses {name} outside blockos_core")
    return findings


def _load_abi(path: Path) -> list[dict[str, object]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data["abi"])


def _canon_type(param: dict[str, object]) -> str:
    kind = str(param["type"])
    if kind.startswith("tuple"):
        inner = ",".join(_canon_type(c) for c in param["components"])  # type: ignore[attr-defined]
        return f"({inner}){kind[5:]}"
    return kind


def abi_signatures(abi: list[dict[str, object]]) -> dict[str, set[str]]:
    sigs: dict[str, set[str]] = {"function": set(), "event": set(), "error": set()}
    for item in abi:
        kind = str(item.get("type"))
        if kind in sigs:
            params = ",".join(_canon_type(p) for p in item.get("inputs", []))  # type: ignore[union-attr]
            sigs[kind].add(f"{item['name']}({params})")
    return sigs


def _doc_param_type(raw: str) -> str:
    tokens = [
        t for t in raw.replace("\n", " ").split() if t not in ("calldata", "memory", "indexed", "storage")
    ]
    base = tokens[0] if tokens else ""
    if base in ENUMS:
        return "uint8"
    if base in ADDRESS_TYPES:
        return "address"
    return base


def doc_signatures(text: str) -> dict[str, set[str]]:
    blocks = "\n".join(re.findall(r"```solidity\n(.*?)```", text, flags=re.S))
    sigs: dict[str, set[str]] = {"function": set(), "event": set(), "error": set()}
    for kind in sigs:
        for match in re.finditer(rf"\b{kind}\s+(\w+)\s*\((.*?)\)", blocks, flags=re.S):
            name, params = match.group(1), match.group(2).strip()
            types = [_doc_param_type(p) for p in params.split(",")] if params else []
            sigs[kind].add(f"{name}({','.join(types)})")
    return sigs


def check_abi_drift(rep: Report) -> dict[str, list[dict[str, object]]]:
    abis: dict[str, list[dict[str, object]]] = {}
    drift: list[str] = []
    for name in CONTRACTS:
        snapshot = ABI_DIR / f"{name}.json"
        artifact = ARTIFACTS / f"{name}.sol" / f"{name}.json"
        if not snapshot.exists():
            drift.append(f"{name}: no snapshot in packages/abi (run npm run deploy)")
            continue
        abis[name] = _load_abi(snapshot)
        if not artifact.exists():
            drift.append(f"{name}: not compiled (run npx hardhat compile)")
        elif _load_abi(artifact) != abis[name]:
            drift.append(f"{name}: compiled ABI differs from packages/abi snapshot")
    rep.add("ABI snapshot == compiled", "FAIL" if drift else "PASS", "; ".join(drift)[:200])
    return abis


def check_docs03(rep: Report, abis: dict[str, list[dict[str, object]]]) -> None:
    documented = doc_signatures(DOC03.read_text(encoding="utf-8"))
    implemented: dict[str, set[str]] = {"function": set(), "event": set(), "error": set()}
    for abi in abis.values():
        for kind, sigs in abi_signatures(abi).items():
            implemented[kind] |= {s for s in sigs if s.split("(")[0] not in OZ_ITEMS}
    public_constants = {"SECURITY_ADMIN_ROLE", "PUBLISHER_ROLE", "LOCKED_ROLE", "AGENT_ROLE", "MAX_KEYS_PER_PUBLISHER",
                        "MAX_BATCH_EVENTS", "RELEASE_TYPEHASH", "publishers"}  # fmt: skip
    doc_text = DOC03.read_text(encoding="utf-8")
    problems: list[str] = []
    for kind in implemented:
        for sig in sorted(implemented[kind] - documented[kind]):
            name = sig.split("(")[0]
            if kind == "function" and name in public_constants and re.search(rf"\b{name}\b", doc_text):
                continue  # public constant getters are documented as constants/storage
            problems.append(f"undocumented {kind} {sig}")
        for sig in sorted(documented[kind] - implemented[kind]):
            if (
                kind == "function"
                and sig.startswith(("releaseDigest(", "verifySoftware("))
                and sig in documented[kind]
            ):
                # docs/03 section 5/6.6 also show the implementation bodies; interface signature is checked
                if any(s.startswith(sig.split("(")[0] + "(") for s in implemented[kind]):
                    continue
            problems.append(f"documented but not in ABI: {kind} {sig}")
    rep.add("docs/03 <-> ABI signatures", "FAIL" if problems else "PASS", "; ".join(problems)[:300])


def check_docs25(rep: Report, abis: dict[str, list[dict[str, object]]]) -> None:
    table = (
        DOC25.read_text(encoding="utf-8").split("## 4. Solidity custom error mapping")[1].split("\n## ")[0]
    )
    mapped: dict[str, list[str]] = {}
    for match in re.finditer(r"^\|[^|]+\| `(\w+)` \| (BLK-[A-Z]+-\d{3}) \|", table, flags=re.M):
        mapped.setdefault(match.group(1), []).append(match.group(2))
    errors = {str(i["name"]) for abi in abis.values() for i in abi if i.get("type") == "error"}
    problems = [f"unmapped error {e}" for e in sorted(errors - set(mapped))]
    problems += [f"mapping without ABI error {e}" for e in sorted(set(mapped) - errors)]
    problems += [f"{e} mapped more than once" for e, codes in mapped.items() if len(set(codes)) > 1]
    rep.add("docs/25 error mapping <-> ABI", "FAIL" if problems else "PASS", "; ".join(problems)[:300])


def check_openapi(rep: Report) -> None:
    """TEST-API-141: openapi.json == app, and dashboard/src/api/schema.d.ts == openapi-typescript(openapi.json)."""
    import tempfile

    from _common import VENV_PY, run

    proc = run([str(VENV_PY), str(REPO_ROOT / "scripts" / "export_openapi.py"), "--check"], cwd=REPO_ROOT)
    rep.add("OpenAPI == application", "PASS" if proc.returncode == 0 else "FAIL", proc.stdout.strip()[-160:])
    committed = REPO_ROOT / "dashboard" / "src" / "api" / "schema.d.ts"
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "schema.d.ts"
        gen = run(["npx", "openapi-typescript", "../services/backend/openapi.json", "-o", str(out)],
                  cwd=REPO_ROOT / "dashboard", timeout=300)  # fmt: skip
        same = (
            gen.returncode == 0
            and committed.exists()
            and out.read_text(encoding="utf-8") == committed.read_text(encoding="utf-8")
        )
    rep.add("TS API types == openapi.json", "PASS" if same else "FAIL", "" if same else "run npm run gen:api")


FROZEN_API = sorted((REPO_ROOT / "services" / "backend").glob("openapi.frozen-*.json"))


def additive(old: object, new: object) -> bool:
    """docs/08 section 8: only additive changes to a frozen contract. Everything that existed must still exist
    unchanged; new keys, list items (e.g. optional query parameters) and properties may be added.
    Limitation: a new *required* property is accepted, which is additive for response models (the only kind
    changed so far); a new required request field must be caught in review."""
    if old == new:
        return True
    if isinstance(old, dict) and isinstance(new, dict):
        return all(k in new and additive(v, new[k]) for k, v in old.items())
    if isinstance(old, list) and isinstance(new, list):
        return all(item in new for item in old)
    return False


def check_api_freeze(rep: Report) -> None:
    """docs/26 section 4: operations and components frozen at a milestone exit may only change additively."""
    import json

    current = json.loads((REPO_ROOT / "services" / "backend" / "openapi.json").read_text(encoding="utf-8"))
    problems: list[str] = []
    for snapshot in FROZEN_API:
        frozen = json.loads(snapshot.read_text(encoding="utf-8"))
        for path, ops in frozen["paths"].items():
            for method, op in ops.items():
                if not additive(op, current["paths"].get(path, {}).get(method)):
                    problems.append(f"{snapshot.stem}: {method.upper()} {path}")
        for name, schema in frozen["components"]["schemas"].items():
            if not additive(schema, current["components"]["schemas"].get(name)):
                problems.append(f"{snapshot.stem}: component {name}")
    status = "FAIL" if problems else ("PASS" if FROZEN_API else "SKIPPED")
    rep.add(
        "frozen API contract (additive only)",
        status,
        "; ".join(problems)[:300] or f"{len(FROZEN_API)} snapshot(s)",
    )


def check_event_schemas(rep: Report) -> None:
    """Event schema v1 (frozen at M5 exit) <-> docs/16 section 3: same event types; every payload field named in a
    row's Payload column is in the schema, and every schema field is named somewhere in that row."""
    import json
    import re

    doc = (REPO_ROOT / "docs" / "16-event-and-alert-catalogue.md").read_text(encoding="utf-8")
    section = doc[doc.index("## 3. Event types") : doc.index("## 4. Alert model")]
    rows: dict[str, tuple[set[str], set[str]]] = {}
    for line in section.splitlines():
        m = re.match(r"^\| ([A-Z_]+) \|", line)
        if not m:
            continue
        cells = [
            c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))
        ]  # keep escaped \| in cells
        tick = re.compile(r"`([A-Za-z][A-Za-z0-9]*)`")
        rows[m.group(1)] = (set(tick.findall(cells[2])), set(tick.findall(line)))
    schema_dir = REPO_ROOT / "packages" / "blockos_core" / "schemas" / "events"
    schemas = {
        p.name.removesuffix(".v1.json"): p
        for p in schema_dir.glob("*.v1.json")
        if p.name != "envelope.v1.json"
    }
    problems = []
    if set(schemas) != set(rows):
        problems.append(f"event types differ: docs-only {sorted(set(rows) - set(schemas))}, "
                        f"schema-only {sorted(set(schemas) - set(rows))}")  # fmt: skip
    for name in sorted(set(schemas) & set(rows)):
        schema = json.loads(schemas[name].read_text(encoding="utf-8"))
        props = set(schema["properties"])
        values = {
            str(v)
            for spec in schema["properties"].values()
            for v in [*spec.get("enum", []), spec.get("const")]
        }
        payload_col, whole_row = rows[name]
        payload_col -= values  # backticked enum/const values documented in the row are not field names
        if payload_col - props:
            problems.append(f"{name}: documented but not in schema {sorted(payload_col - props)}")
        if props - whole_row:
            problems.append(f"{name}: in schema but not documented {sorted(props - whole_row)}")
    rep.add("event-schema drift", "FAIL" if problems else "PASS",
            "; ".join(problems)[:300] or f"{len(schemas)} event types")  # fmt: skip


def main() -> int:
    rep = Report("check_interfaces")
    findings = forbidden_imports(REPO_ROOT)
    rep.add("forbidden imports", "FAIL" if findings else "PASS", "; ".join(findings[:5]))
    abis = check_abi_drift(rep)
    if abis:
        check_docs03(rep, abis)
        check_docs25(rep, abis)
    check_openapi(rep)
    check_api_freeze(rep)
    check_event_schemas(rep)
    rep.print()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
