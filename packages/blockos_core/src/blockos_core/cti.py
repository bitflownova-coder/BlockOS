"""Composite Trust Indicator (docs/09 section 4). The single implementation (TEST-CORE-050).

The CTI is a project-defined operational indicator that summarises selected BlockOS-observable conditions. It is
not an objective measurement of overall cybersecurity: "93" does not mean "93 % secure".

    CTI = round_half_up(100 x (0.35·V + 0.30·A + 0.20·C + 0.15·U))

Decimal arithmetic throughout, so the worked examples round exactly (82.5 → 83, never 82.4999… → 82).
The weights are initial targets; changing them requires an ADR.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

WEIGHTS = {"V": Decimal("0.35"), "A": Decimal("0.30"), "C": Decimal("0.20"), "U": Decimal("0.15")}
NOTICE = ('The CTI is a project-defined operational indicator. It summarises selected BlockOS-observable conditions. '
          'It is not an objective measurement of overall cybersecurity, and "93" does not mean "93 % secure".')  # fmt: skip
ONE = Decimal(1)


@dataclass(frozen=True)
class CtiResult:
    value: int
    band: str  # "Good" | "Attention" | "At risk"
    components: dict[str, Decimal]  # V, A, C, U in [0, 1]
    exact: Decimal  # 100 x weighted sum, before rounding

    def to_json(self) -> dict[str, object]:
        return {"value": self.value, "band": self.band, "exact": _plain(self.exact),
                "components": {k: _plain(v) for k, v in self.components.items()}}  # fmt: skip


def _plain(value: Decimal) -> str:
    """Canonical decimal text: 1.00 -> "1", 0.50 -> "0.5", 100 -> "100" (never exponent notation)."""
    text = format(value.normalize(), "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def band_of(value: int) -> str:
    return "Good" if value >= 90 else "Attention" if value >= 70 else "At risk"


def compute(trust_categories: Sequence[str], verified_batches: int, tampered_batches: int,
            failed_anchor_batches: int, open_critical: int) -> CtiResult:  # fmt: skip
    """
    trust_categories: `trust_category` of each managed inventory item (ACTIVE non-virtual devices, not baseline,
        not removed). REVOKED covers KEY_REVOKED, PUBLISHER_REVOKED and RELEASE_REVOKED.
    *_batches: batches sealed in the last 7 days, by their latest forensic state (ANCHORED-but-unverified excluded).
    open_critical: CRITICAL alerts in OPEN or ACKNOWLEDGED.
    """
    if min(verified_batches, tampered_batches, failed_anchor_batches, open_critical) < 0:
        raise ValueError("counts must be non-negative")
    n = len(trust_categories)
    trusted = sum(1 for c in trust_categories if c == "TRUSTED")
    unknown_or_revoked = sum(1 for c in trust_categories if c in ("UNKNOWN", "REVOKED"))
    v = Decimal(trusted) / Decimal(n) if n else ONE
    denominator = verified_batches + tampered_batches + failed_anchor_batches
    a = Decimal(verified_batches) / Decimal(denominator) if denominator else ONE
    c = max(Decimal(0), ONE - Decimal("0.25") * Decimal(open_critical))
    u = ONE - Decimal(unknown_or_revoked) / Decimal(n) if n else ONE
    components = {"V": v, "A": a, "C": c, "U": u}
    exact = Decimal(100) * sum((WEIGHTS[k] * components[k] for k in WEIGHTS), Decimal(0))
    value = int(exact.quantize(Decimal(1), rounding=ROUND_HALF_UP))
    return CtiResult(value, band_of(value), components, exact)
