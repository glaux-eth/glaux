#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reproducible proof and calldata sizes for an experimental non-ZK preimage STARK.

v0.9.0 uses unbatched paths. v0.10.0 uses actual transcript queries for the
example witness and header. Wide sizes change all six roots and path hashes
only. Gas figures assume nonzero proof bytes and exclude ABI and execution.

Openings can reveal the witness. This does not prove SLH-DSA signatures.
Never use this proof alone for authorization.
"""

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.stark import fri_batch_prover as old
from scripts.stark.deep_fri_prover import EXAMPLE_WITNESS, example, prove
from scripts.stark.deep_fri_verify import HEADER, replay
from scripts.stark.merkle_multiproof import DEPTHS, SIZES, indices


def envelope(count, width=32):
    """Bound each tree separately by maximizing occupied nodes at each depth.

    Two children per active parent, minus occupied children, gives missing hashes.
    After summing, an occupied leaf contributes size-width and each occupied
    intermediate node contributes width. For wide FRI hashes the leaf coefficient
    is negative: one leaf per occupied bottom parent maximizes this bound.
    """
    total = HEADER
    for depth, size in zip(DEPTHS, SIZES):
        leaves = min(count, 1 << depth)
        if size < width:
            leaves = min(count, 1 << (depth - 1))
        interior = sum(min(count, 1 << d) for d in range(1, depth))
        total += width - 32 + width * (2 + interior) + (size - width) * leaves
    return total


def measure(count, bits=0):
    statement = example(count, bits)
    proof = prove(statement, EXAMPLE_WITNESS)
    queries = replay(statement, proof).queries
    lengths = []
    siblings = 0
    for layer, depth in enumerate(DEPTHS):
        active = set(indices(layer, queries))
        lengths.append(len(active))
        for _ in range(depth):
            siblings += sum((q ^ 1) not in active for q in active)
            active = {q >> 1 for q in active}
    expected = HEADER + sum(n * size for n, size in zip(lengths, SIZES)) + 32 * siblings
    assert len(proof) == expected <= envelope(count)
    worst = envelope(count)
    result = dict(
        queries=count,
        grindingBits=bits,
        v090Bytes=old.HEADER + old.OPENING * count,
        v010Bytes=expected,
        uniqueLeaves=lengths,
        siblingHashes=siblings,
        worstBytes=worst,
        maxCalldataGas=16 * worst,
        maxFloorGas=40 * worst,
    )
    for width in (48, 64):
        result[f"wide{8 * width}Bytes"] = expected + (6 + siblings) * (width - 32)
        result[f"wide{8 * width}WorstBytes"] = envelope(count, width)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queries", default="8,16,32,64,128", help="comma-separated counts")
    parser.add_argument("--grinding-bits", type=int, default=0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        results = [measure(int(n), args.grinding_bits) for n in args.queries.split(",")]
    except ValueError as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print("v0.9.0 unbatched vs v0.10.0 DEEP-FRI | proof bytes | wide roots and siblings are hypothetical")
        fields = [key for key in results[0] if key != "uniqueLeaves"]
        print(" ".join(fields))
        for result in results:
            print(" ".join(str(result[k]).rjust(len(k)) for k in fields))


if __name__ == "__main__":
    main()
