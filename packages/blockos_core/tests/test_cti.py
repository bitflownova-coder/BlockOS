"""TEST-CORE-050: the Composite Trust Indicator reproduces the docs/09 section 4.2 worked examples exactly."""

from __future__ import annotations

from decimal import Decimal

import pytest
from blockos_core.cti import band_of, compute


@pytest.mark.parametrize(
    ("items", "verified", "tampered", "failed", "critical", "value", "band", "exact"),
    [
        # 1: 4 managed items, all TRUSTED; 12 batches verified; no critical alerts
        (["TRUSTED"] * 4, 12, 0, 0, 0, 100, "Good", "100"),
        # 2: 3 TRUSTED + 1 UNKNOWN; 12 verified; 1 open CRITICAL -> 82.5 rounds HALF UP to 83
        (["TRUSTED"] * 3 + ["UNKNOWN"], 12, 0, 0, 1, 83, "Attention", "82.5"),
        # 3: DEMO-7 after tamper: all TRUSTED; 10 verified + 1 TAMPERED; ALR-17 CRITICAL open -> 92.27 -> 92
        (["TRUSTED"] * 4, 10, 1, 0, 1, 92, "Good", None),
        # 4: DEMO-6 after KEY-A revocation: 1 REVOKED + 1 TRUSTED; no batches; no critical alerts
        (["REVOKED", "TRUSTED"], 0, 0, 0, 0, 75, "Attention", "75"),
        # 5: 1 TRUSTED, 1 HELD, 3 UNKNOWN; 2 of 4 batches TAMPERED; 4 open CRITICAL
        (["TRUSTED", "HELD", "UNKNOWN", "UNKNOWN", "UNKNOWN"], 2, 2, 0, 4, 28, "At risk", "28"),
    ],
)
def test_core_050_worked_examples(items: list[str], verified: int, tampered: int, failed: int, critical: int,
                                  value: int, band: str, exact: str | None) -> None:  # fmt: skip
    r = compute(items, verified, tampered, failed, critical)
    assert (r.value, r.band) == (value, band)
    if exact is not None:
        assert r.exact == Decimal(exact)


def test_core_050_components_and_rules() -> None:
    r = compute(["TRUSTED", "HELD", "UNKNOWN", "UNKNOWN", "UNKNOWN"], 2, 2, 0, 4)
    assert r.components == {"V": Decimal("0.2"), "A": Decimal("0.5"), "C": Decimal(0), "U": Decimal("0.4")}
    # HELD lowers V but not U; UNKNOWN/REVOKED lower both (deliberate double weighting)
    held = compute(["TRUSTED", "HELD"], 0, 0, 0, 0).components
    assert (held["V"], held["U"]) == (Decimal("0.5"), Decimal(1))
    # empty cases are 1.0; ≥ 4 open critical alerts give C = 0 (never negative); failed anchors lower A
    empty = compute([], 0, 0, 0, 9)
    assert (empty.components["V"], empty.components["A"], empty.components["U"], empty.components["C"]) == (
        1,
        1,
        1,
        0,
    )
    assert compute([], 3, 0, 1, 0).components["A"] == Decimal("0.75")
    assert [band_of(v) for v in (100, 90, 89, 70, 69, 0)] == [
        "Good",
        "Good",
        "Attention",
        "Attention",
        "At risk",
        "At risk",
    ]
    with pytest.raises(ValueError):
        compute([], -1, 0, 0, 0)
    assert compute(["TRUSTED"], 1, 0, 0, 0).to_json()["components"] == {
        "V": "1",
        "A": "1",
        "C": "1",
        "U": "1",
    }
