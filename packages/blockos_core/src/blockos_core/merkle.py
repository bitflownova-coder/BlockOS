"""Merkle tree (docs/07 section 4): the ONLY implementation used by the agent, backend and evaluation.

Leaves: eventHash_i ordered by seq ascending. Internal node: SHA-256(0x01 || left || right) over 32-byte raw inputs.
An odd count at any level duplicates the last node; a single leaf is the root; an empty tree is not allowed.
Proof: [{hash, position}] from leaf to root, where position is the side of the sibling ("L" or "R").
"""

from __future__ import annotations

from dataclasses import dataclass

from .hashing import from_hex, sha256, to_hex

NODE_PREFIX = b"\x01"


@dataclass(frozen=True)
class ProofStep:
    hash: str
    position: str  # "L" | "R"

    def to_json(self) -> dict[str, str]:
        return {"hash": self.hash, "position": self.position}


def _levels(leaves: list[bytes]) -> list[list[bytes]]:
    if not leaves:
        raise ValueError("empty Merkle tree is not allowed")
    out = [leaves]
    level = leaves
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(sha256(NODE_PREFIX + left + right))
        out.append(nxt)
        level = nxt
    return out


def _leaf_bytes(leaves: list[str]) -> list[bytes]:
    return [from_hex(leaf, 32) for leaf in leaves]


def merkle_root(leaves: list[str]) -> str:
    """Root of 0x-hex leaves (eventHashes in seq order)."""
    return to_hex(_levels(_leaf_bytes(leaves))[-1][0])


def merkle_proof(leaves: list[str], index: int) -> list[ProofStep]:
    if not 0 <= index < len(leaves):
        raise IndexError(f"leaf index {index} outside 0..{len(leaves) - 1}")
    tree = _levels(_leaf_bytes(leaves))
    steps: list[ProofStep] = []
    idx = index
    for level in tree[:-1]:
        if idx % 2 == 0:
            sibling = level[idx + 1] if idx + 1 < len(level) else level[idx]
            steps.append(ProofStep(to_hex(sibling), "R"))
        else:
            steps.append(ProofStep(to_hex(level[idx - 1]), "L"))
        idx //= 2
    return steps


def root_from_proof(leaf: str, proof: list[ProofStep]) -> str:
    running = from_hex(leaf, 32)
    for step in proof:
        sibling = from_hex(step.hash, 32)
        if step.position == "R":
            running = sha256(NODE_PREFIX + running + sibling)
        elif step.position == "L":
            running = sha256(NODE_PREFIX + sibling + running)
        else:
            raise ValueError(f"invalid proof position {step.position!r}")
    return to_hex(running)


def verify_proof(leaf: str, proof: list[ProofStep], root: str) -> bool:
    """Offline membership check (docs/07 section 6.5); malformed input verifies as False."""
    try:
        return root_from_proof(leaf, proof) == root.lower()
    except ValueError:
        return False
