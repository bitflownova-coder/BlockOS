from certify_demo import expand, main


def test_expand_selections() -> None:
    assert expand("1,2A") == ["1", "2A"]
    assert expand("2") == ["2A", "2B"]
    assert expand("1-6") == ["1", "2A", "2B", "3", "4", "5", "6"]


def test_unimplemented_demos_are_blocked_not_pass(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # an unimplemented demo never triggers reset_demo and is never reported as PASS. Every demo is implemented
    # since M6, so the guard is exercised by withdrawing one from IMPLEMENTED.
    import certify_demo

    monkeypatch.setattr(certify_demo, "IMPLEMENTED", tuple(k for k in certify_demo.IMPLEMENTED if k != "7B"))
    monkeypatch.setattr("sys.argv", ["certify_demo", "--demos", "7B"])
    assert main() == 2


def test_dry_run_lists_without_touching_the_environment(monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    import certify_demo

    monkeypatch.setattr(certify_demo, "IMPLEMENTED", tuple(k for k in certify_demo.IMPLEMENTED if k != "7B"))
    monkeypatch.setattr("sys.argv", ["certify_demo", "--demos", "1,2A,7B", "--dry"])
    assert main() == 0
    out = capsys.readouterr().out
    assert "DEMO-1" in out and "BLOCKED" in out
