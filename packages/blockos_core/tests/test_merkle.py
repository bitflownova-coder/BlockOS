"""TEST-CORE-007 (known-answer roots, independent TS reference) and TEST-CORE-008 (proofs; tampering fails)."""

from __future__ import annotations

from typing import Any

import pytest
from blockos_core.hashing import sha256_hex
from blockos_core.merkle import ProofStep, merkle_proof, merkle_root, root_from_proof, verify_proof


def _leaves(n: int) -> list[str]:
    return [sha256_hex(f"leaf-{i}".encode()) for i in range(n)]  # vector leafDefinition


def test_core_007_known_answer_roots(merkle_vectors: Any) -> None:
    sizes = [t["leafCount"] for t in merkle_vectors["trees"]]
    assert sizes == [1, 2, 3, 4, 5, 100]
    for tree in merkle_vectors["trees"]:
        assert merkle_root(_leaves(tree["leafCount"])) == tree["root"], tree["leafCount"]
    assert merkle_root(_leaves(1)) == _leaves(1)[0]  # single leaf is the root
    with pytest.raises(ValueError):
        merkle_root([])


def test_core_008_proofs_match_reference_and_verify(merkle_vectors: Any) -> None:
    for tree in merkle_vectors["trees"]:
        leaves = _leaves(tree["leafCount"])
        for p in tree["proofs"]:
            ours = [s.to_json() for s in merkle_proof(leaves, p["index"])]
            assert ours == p["proof"] and p["leaf"] == leaves[p["index"]]
        for i in range(tree["leafCount"]):  # every leaf of every tree round-trips
            assert verify_proof(leaves[i], merkle_proof(leaves, i), tree["root"])


def test_core_008_tampered_leaf_or_sibling_fails() -> None:
    leaves = _leaves(5)
    root = merkle_root(leaves)
    proof = merkle_proof(leaves, 3)
    assert verify_proof(leaves[3], proof, root)
    assert not verify_proof(sha256_hex(b"forged"), proof, root)  # tampered leaf
    bad = [ProofStep(sha256_hex(b"x"), proof[0].position), *proof[1:]]
    assert not verify_proof(leaves[3], bad, root)  # tampered sibling
    swapped = [ProofStep(proof[0].hash, "L" if proof[0].position == "R" else "R"), *proof[1:]]
    assert not verify_proof(leaves[3], swapped, root)  # wrong side
    assert not verify_proof(leaves[3], [ProofStep(proof[0].hash, "X")], root)  # malformed -> False
    assert root_from_proof(leaves[0], []) == leaves[0]
