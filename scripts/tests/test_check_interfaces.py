from check_interfaces import abi_signatures, doc_signatures

DOC = """
```solidity
interface IX {
    event Thing(bytes32 indexed id, RevocationReason reason, address actor);
    error Nope(address who);
    function doIt(bytes32 id, string calldata name, IPublisherRegistry reg) external;
    function view1(bytes32 id) external view returns (uint256);
}
```
"""

ABI = [
    {
        "type": "event",
        "name": "Thing",
        "inputs": [{"type": "bytes32"}, {"type": "uint8"}, {"type": "address"}],
    },
    {"type": "error", "name": "Nope", "inputs": [{"type": "address"}]},
    {
        "type": "function",
        "name": "doIt",
        "inputs": [{"type": "bytes32"}, {"type": "string"}, {"type": "address"}],
    },
    {"type": "function", "name": "view1", "inputs": [{"type": "bytes32"}]},
]


def test_doc_and_abi_signatures_match_with_enum_and_interface_mapping() -> None:
    assert doc_signatures(DOC) == abi_signatures(ABI)


def test_parameter_type_drift_is_detected() -> None:
    drifted = [dict(item) for item in ABI]
    drifted[3] = {"type": "function", "name": "view1", "inputs": [{"type": "uint256"}]}
    assert doc_signatures(DOC)["function"] != abi_signatures(drifted)["function"]


def test_tuple_types_are_canonicalised() -> None:
    abi = [
        {
            "type": "function",
            "name": "f",
            "inputs": [{"type": "tuple[]", "components": [{"type": "bool"}, {"type": "bytes32"}]}],
        }
    ]
    assert abi_signatures(abi)["function"] == {"f((bool,bytes32)[])"}


def test_frozen_api_change_is_detected(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import json

    import check_interfaces
    from _common import Report

    current = json.loads(
        (check_interfaces.REPO_ROOT / "services/backend/openapi.json").read_text(encoding="utf-8")
    )
    frozen = json.loads(json.dumps(current))
    snapshot = tmp_path / "openapi.frozen-test.json"
    snapshot.write_text(json.dumps(frozen), encoding="utf-8")
    monkeypatch.setattr(check_interfaces, "FROZEN_API", [snapshot])
    rep = Report("t")
    check_interfaces.check_api_freeze(rep)
    assert not rep.failed
    path = next(iter(frozen["paths"]))
    method = next(iter(frozen["paths"][path]))
    frozen["paths"][path][method]["operationId"] = "renamed"
    snapshot.write_text(json.dumps(frozen), encoding="utf-8")
    rep = Report("t")
    check_interfaces.check_api_freeze(rep)
    assert rep.failed


def test_additive_rule() -> None:
    from check_interfaces import additive

    old = {"properties": {"a": {"type": "string"}}, "required": ["a"], "parameters": [{"name": "x"}]}
    assert additive(old, {**old, "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
                          "required": ["a", "b"], "parameters": [{"name": "x"}, {"name": "y"}]})  # fmt: skip
    assert not additive(old, {**old, "properties": {"a": {"type": "integer"}}})  # type changed
    assert not additive(old, {**old, "properties": {}})  # field removed
    assert not additive(old, {**old, "parameters": []})  # parameter removed
    assert not additive(old, None)  # endpoint removed


def test_event_schema_drift_is_detected(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import json
    import shutil

    import check_interfaces
    from _common import Report

    root = check_interfaces.REPO_ROOT
    (tmp_path / "docs").mkdir()
    shutil.copy(root / "docs" / "16-event-and-alert-catalogue.md", tmp_path / "docs")
    events = tmp_path / "packages" / "blockos_core" / "schemas" / "events"
    shutil.copytree(root / "packages" / "blockos_core" / "schemas" / "events", events)
    monkeypatch.setattr(check_interfaces, "REPO_ROOT", tmp_path)
    rep = Report("t")
    check_interfaces.check_event_schemas(rep)
    assert not rep.failed
    schema = json.loads((events / "USB_INSERTED.v1.json").read_text(encoding="utf-8"))
    del schema["properties"]["volumeSerial"]  # a documented field disappears from the schema
    (events / "USB_INSERTED.v1.json").write_text(json.dumps(schema), encoding="utf-8")
    rep = Report("t")
    check_interfaces.check_event_schemas(rep)
    assert rep.failed
