"""Response models added in M4: API-KEY-03 (key detail) and API-SW-04 (release provenance)."""

from __future__ import annotations

from typing import Literal

from .schemas import KeyOut, Out, ReleaseOut


class KeyDetailOut(Out):
    key: KeyOut
    releases_signed: list[str]


class ProvenanceEventOut(Out):
    release_key: str
    type: Literal["REGISTERED", "APPROVED", "REVOKED", "RESIGNED", "SIGNER_KEY_REVOKED"]
    tx_hash: str
    block: int
    at: str | None
    actor: str | None
    detail: str | None


class ProvenanceOut(Out):
    nodes: list[ReleaseOut]
    edges: list[dict[str, str]]
    events: list[ProvenanceEventOut]
