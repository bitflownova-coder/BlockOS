"""TEST-CORE-006: hash-chain genesis and chain vectors (5 events, 2 devices, 2 epochs), plus splice detection."""

from __future__ import annotations

from typing import Any

import pytest
from blockos_core import hashchain
from blockos_core.hashing import from_hex, to_hex

from .conftest import load_vector


@pytest.fixture(scope="module")
def vectors() -> Any:
    return load_vector("hashchain.v1.json")


def test_core_006_genesis_and_chain_match_the_independent_reference(vectors: Any) -> None:
    assert len(vectors["chains"]) == 3
    for ch in vectors["chains"]:
        assert to_hex(hashchain.genesis(ch["deviceId"], ch["epoch"])) == ch["genesis"]
        prev = hashchain.genesis(ch["deviceId"], ch["epoch"])
        for ev in ch["events"]:
            src = ev["envelope"]
            env = hashchain.envelope(
                device_id=src["deviceId"], epoch=src["epoch"], seq=src["seq"], event_type=src["eventType"],
                occurred_at=src["occurredAt"], source=src["source"], severity=src["severity"],
                payload=src["payload"], prev_hash=prev,
            )  # fmt: skip
            chained = hashchain.chain(env)
            assert (chained.canonical_json, chained.event_hash, chained.chain_hash) == (
                ev["canonicalJson"], ev["eventHash"], ev["chainHash"],
            )  # fmt: skip
            prev = from_hex(chained.chain_hash, 32)
        texts = [ev["canonicalJson"] for ev in ch["events"]]
        assert hashchain.first_break(ch["deviceId"], ch["epoch"], texts) is None


def test_core_006_genesis_is_device_and_epoch_specific(vectors: Any) -> None:
    genesis_values = {ch["genesis"] for ch in vectors["chains"]}
    assert len(genesis_values) == 3  # two devices, and a second epoch of the same device
    with pytest.raises(ValueError):
        hashchain.genesis("LAB-PC-01", 0)


def test_core_006_breaks_are_localised(vectors: Any) -> None:
    ch = vectors["chains"][0]
    texts = [ev["canonicalJson"] for ev in ch["events"]]
    device, epoch = ch["deviceId"], ch["epoch"]
    # modification: event 3's payload is edited, so event 4's prevHash no longer matches
    edited = list(texts)
    edited[2] = edited[2].replace('"sizeBytes":30', '"sizeBytes":31')
    assert hashchain.first_break(device, epoch, edited) == 3
    # deletion of event 2
    assert hashchain.first_break(device, epoch, texts[:1] + texts[2:]) == 1
    # reordering
    assert hashchain.first_break(device, epoch, [texts[0], texts[2], texts[1], texts[3]]) == 1
    # splice: another device's (or epoch's) events never verify against this genesis
    other_device = [ev["canonicalJson"] for ev in vectors["chains"][1]["events"]]
    other_epoch = [ev["canonicalJson"] for ev in vectors["chains"][2]["events"]]
    assert hashchain.first_break(device, epoch, other_device) == 0
    assert hashchain.first_break(device, epoch, other_epoch) == 0
