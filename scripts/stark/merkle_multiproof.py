# SPDX-License-Identifier: MIT
"""Index-driven pair openings for the experimental non-ZK preimage STARK.

Openings can reveal the witness. This does not prove SLH-DSA signatures.
Never use this proof alone for authorization.
"""

from dataclasses import dataclass

from eth_hash.auto import keccak

DEPTHS = (7, 7, 6, 5, 4, 3)
SIZES = (128, 224, 32, 32, 32, 32)


def indices(layer, queries):
    mask = (1 << DEPTHS[layer]) - 1
    bits = 0
    for q in queries:
        bits |= 1 << (q & mask)
    while bits:
        low = bits & -bits
        yield low.bit_length() - 1
        bits ^= low


def _hash(layer, left, right=None):
    if right is None:
        return keccak(bytes([0, layer]) + left)
    return keccak(bytes([1, layer]) + left + right)


class Tree:
    def __init__(self, layer: int, leaves: list[bytes]):
        if len(leaves) != 1 << DEPTHS[layer] or any(len(v) != SIZES[layer] for v in leaves):
            raise ValueError("invalid tree shape")
        self.layer = layer
        self.leaves = leaves
        nodes = [_hash(layer, v) for v in leaves]
        self.levels = []
        while len(nodes) > 1:
            self.levels.append(nodes)
            nodes = [_hash(layer, a, b) for a, b in zip(nodes[::2], nodes[1::2])]
        self.root = nodes[0]

    def open(self, queries):
        active = list(indices(self.layer, queries))
        data = bytearray().join(self.leaves[i] for i in active)
        for nodes in self.levels:
            present = set(active)
            for i in active:
                if i ^ 1 not in present:
                    data.extend(nodes[i ^ 1])
            active = sorted({i >> 1 for i in active})
        return bytes(data)


@dataclass
class Reader:
    proof: bytes
    cursor: int = 0

    def take(self, size):
        end = self.cursor + size
        if end > len(self.proof):
            raise ValueError("truncated proof")
        data = self.proof[self.cursor : end]
        self.cursor = end
        return data

    def authenticate(self, layer, queries, root):
        leaves = {i: self.take(SIZES[layer]) for i in indices(layer, queries)}
        nodes = {i: _hash(layer, v) for i, v in leaves.items()}
        for _ in range(DEPTHS[layer]):
            parents = {}
            for i, value in nodes.items():
                if i >> 1 in parents:
                    continue
                other = nodes.get(i ^ 1)
                if other is None:
                    other = self.take(32)
                left, right = (other, value) if i & 1 else (value, other)
                parents[i >> 1] = _hash(layer, left, right)
            nodes = parents
        if nodes.get(0) != root:
            raise ValueError("Merkle root mismatch")
        return leaves
