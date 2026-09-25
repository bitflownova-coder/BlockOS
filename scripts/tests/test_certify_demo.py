from certify_demo import expand, main


def test_expand_selections() -> None:
    assert expand("1,2A") == ["1", "2A"]
    assert expand("2") == ["2A", "2B"]
    assert expand("1-6") == ["1", "2A", "2B", "3", "4", "5", "6"]


def test_unimplemented_demos_are_blocked_not_pass(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("sys.argv", ["certify_demo", "--demos", "1"])
    assert main() == 2
