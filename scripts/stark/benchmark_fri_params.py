#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reproducible proof size, query heuristics and gas table for TransparentFriBatchVerifier.

Run python3 scripts/stark/benchmark_fri_params.py [--blowups 2,4,8,16]
[--queries 8,16,32,64,128] [--grinding-bits 0,8,16,24] [--json]
[--measured QUERIES:GAS --measured QUERIES:GAS].

Pure integer arithmetic: no proving, no timing, no randomness. The same arguments always
print the same table. Each row maps (blowup, num_queries, grinding_bits) to the columns below.

proof_bytes
    Exact wire length, 176 + num_queries * opening. The contract and the prover implement
    blowup 8 only (deployed_blowup). Other blowups model the same protocol, degree < 32 and
    five folds, on a domain of 32 * blowup points.
conjectured_proximity_bits
    num_queries * log2(blowup), an optimistic heuristic that assumes independent acceptance
    at the code rate for each query. Its applicability requires a separate proximity analysis.
    Crites and Stewart give counterexamples to specific up-to-capacity conjectures for
    Reed-Solomon codes (https://eprint.iacr.org/2025/2046).
total_conjectured_bits
    conjectured_proximity_bits + grinding_bits. This combines the query heuristic with the
    expected work per passing nonce in the independent-hash model.
capped_conjectured_bits
    min(total_conjectured_bits, 64), a reporting cap based on the width of the base field.
    The commit-phase error requires a separate analysis of field size and protocol parameters.
prover_grinding_trials_expected
    2**grinding_bits, the mean trial count in the geometric model for independent hashes with
    unlimited trials. The nonce on the wire is limited to 64 bits.
estimated_verify_gas
    Estimate of the verifyExperimentalProximityProof call frame, excluding transaction calldata
    charges and the caller. The default fits the Foundry Prague and Osaka logs for blowup 8 and zero grinding
    (16:500906 and 32:996420). Other rows extrapolate the analytical operation and memory
    model. The same estimate applies across grinding settings. Branches and sampled indices
    can change observed gas. Pass two --measured QUERIES:GAS values to replace the baseline.
    A fit that gives nonpositive gas for a requested row is rejected.
calldata_gas_max, calldata_floor_gas_max
    16 and 40 gas per packed proof byte, the EIP-2028 price and EIP-7623 floor contribution
    assuming every byte is nonzero. Both columns exclude the ABI envelope and transaction base
    cost. The full transaction compares the floor with the regular charge including execution.

The verifier checks a boundary constraint and FRI proximity only. Compiling the full
FIPS 205 SLH-DSA AIR remains the next milestone, and none of these figures covers it.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, fields
from fractions import Fraction
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.stark import fri_batch_prover as fri

DEGREE_BOUND = 32
DEPLOYED_BLOWUP = fri.N // DEGREE_BOUND
FIELD_BITS = 64
# The multiplicative group of the Goldilocks field has two-adicity 32.
MAX_DOMAIN_LOG2 = 32

BLOWUPS = (2, 4, 8, 16)
QUERIES = (8, 16, 32, 64, 128)
GRINDING_BITS = (0, 8, 16, 24)

# Estimated gas per operation of the verifier, legacy pipeline with the optimizer.
GAS_FIXED = 4_500  # dispatch, statement memory, interpolation, header, five roots, proof of work
GAS_QUERY = 800  # index hash, calldata slice, boundary check, final comparison
GAS_POWER_BIT = 90  # one square-and-multiply step, two exponentiations of about domain_log2 bits
GAS_ROUND = 700  # field reads and range checks, fold, slicing and loop overhead of one round
GAS_LEAF_HASH = 250
GAS_NODE_HASH = 300
# Memory is never freed. Words: 60 before the first query, then per query 3 for the index hash,
# 3 + 4 * 2 for the five leaf hashes and 4 per sibling hash.
MEMORY_BASE_WORDS = 60
MEMORY_QUERY_WORDS = 14
MEMORY_NODE_WORDS = 4


def domain_log2(blowup: int) -> int:
    return (DEGREE_BOUND * blowup).bit_length() - 1


def siblings(blowup: int) -> int:
    """Merkle siblings per query. The pair tree of round r has depth domain_log2 - 1 - r."""
    return sum(domain_log2(blowup) - 1 - r for r in range(fri.ROUNDS))


def proof_bytes(blowup: int, num_queries: int) -> int:
    """Roots, final constant and nonce, then six uint64 pairs and the paths for every query."""
    opening = 16 * (fri.ROUNDS + 1) + 32 * siblings(blowup)
    return fri.HEADER + num_queries * opening


def conjectured_proximity_bits(blowup: int, num_queries: int) -> int:
    return num_queries * (blowup.bit_length() - 1)


def total_conjectured_bits(blowup: int, num_queries: int, grinding_bits: int) -> int:
    return conjectured_proximity_bits(blowup, num_queries) + grinding_bits


def memory_gas(blowup: int, num_queries: int) -> int:
    """EVM memory expansion, 3 w + w^2 / 512, for the estimated high-water mark in words."""
    words = MEMORY_BASE_WORDS + num_queries * (MEMORY_QUERY_WORDS + MEMORY_NODE_WORDS * siblings(blowup))
    return 3 * words + words * words // 512


def per_query_gas(blowup: int) -> int:
    return (
        GAS_QUERY
        + 2 * domain_log2(blowup) * GAS_POWER_BIT
        + fri.ROUNDS * (GAS_ROUND + GAS_LEAF_HASH)
        + siblings(blowup) * GAS_NODE_HASH
    )


@dataclass(frozen=True)
class GasModel:
    """fixed + scale * num_queries * per_query_gas(blowup) + memory_gas(blowup, num_queries)."""

    fixed: Fraction = Fraction(GAS_FIXED)
    scale: Fraction = Fraction(1)

    def estimate(self, blowup: int, num_queries: int) -> int:
        linear = self.fixed + self.scale * num_queries * per_query_gas(blowup)
        gas = round(linear) + memory_gas(blowup, num_queries)
        if gas <= 0:
            raise ValueError(f"gas model predicts nonpositive gas at blowup {blowup}, {num_queries} queries")
        return gas


def calibrate(first: tuple[int, int], second: tuple[int, int]) -> GasModel:
    """Refit to two measured (num_queries, gas) points of the deployed blowup-8 verifier.

    The model then reproduces both points exactly. The memory term and the split of the
    per-query cost between hashing and arithmetic keep their estimated shape, so rows for
    other blowups remain extrapolations.
    """
    (q1, g1), (q2, g2) = first, second
    for queries, gas in (first, second):
        if not fri.MIN_QUERIES <= queries <= fri.MAX_QUERIES:
            raise ValueError(f"measured queries must be {fri.MIN_QUERIES}..{fri.MAX_QUERIES}")
        if gas <= 0:
            raise ValueError("measured gas must be positive")
    if q1 == q2:
        raise ValueError("calibration needs two different query counts")
    e1 = g1 - memory_gas(DEPLOYED_BLOWUP, q1)
    e2 = g2 - memory_gas(DEPLOYED_BLOWUP, q2)
    slope = Fraction(e2 - e1, q2 - q1)
    if slope <= 0:
        raise ValueError("measured gas must grow with the query count beyond memory expansion")
    return GasModel(fixed=e1 - slope * q1, scale=slope / per_query_gas(DEPLOYED_BLOWUP))


DEFAULT_GAS_MODEL = calibrate((16, 500_906), (32, 996_420))


@dataclass(frozen=True)
class Row:
    blowup: int
    num_queries: int
    grinding_bits: int
    deployed_blowup: bool
    proof_bytes: int
    conjectured_proximity_bits: int
    total_conjectured_bits: int
    capped_conjectured_bits: int
    prover_grinding_trials_expected: int
    estimated_verify_gas: int
    calldata_gas_max: int
    calldata_floor_gas_max: int


def row(blowup: int, num_queries: int, grinding_bits: int, model: GasModel = DEFAULT_GAS_MODEL) -> Row:
    if blowup < 2 or blowup & (blowup - 1) or domain_log2(blowup) > MAX_DOMAIN_LOG2:
        raise ValueError("blowup must be a power of two from 2 to 2**27")
    if not fri.MIN_QUERIES <= num_queries <= fri.MAX_QUERIES:
        raise ValueError("num_queries must be 8..128")
    if not 0 <= grinding_bits <= fri.MAX_GRINDING_BITS:
        raise ValueError("grinding_bits must be 0..24")
    size = proof_bytes(blowup, num_queries)
    total = total_conjectured_bits(blowup, num_queries, grinding_bits)
    return Row(
        blowup=blowup,
        num_queries=num_queries,
        grinding_bits=grinding_bits,
        deployed_blowup=blowup == DEPLOYED_BLOWUP,
        proof_bytes=size,
        conjectured_proximity_bits=conjectured_proximity_bits(blowup, num_queries),
        total_conjectured_bits=total,
        capped_conjectured_bits=min(total, FIELD_BITS),
        prover_grinding_trials_expected=1 << grinding_bits,
        estimated_verify_gas=model.estimate(blowup, num_queries),
        calldata_gas_max=16 * size,
        calldata_floor_gas_max=40 * size,
    )


def table(
    blowups: tuple[int, ...] = BLOWUPS,
    queries: tuple[int, ...] = QUERIES,
    grinding_bits: tuple[int, ...] = GRINDING_BITS,
    model: GasModel = DEFAULT_GAS_MODEL,
) -> list[Row]:
    return [row(b, q, g, model) for b in blowups for q in queries for g in grinding_bits]


def render(rows: list[Row]) -> str:
    names = [field.name for field in fields(Row)]
    cells = [names] + [[str(getattr(entry, name)) for name in names] for entry in rows]
    widths = [max(len(line[j]) for line in cells) for j in range(len(names))]
    return "\n".join("  ".join(cell.rjust(width) for cell, width in zip(line, widths)) for line in cells)


def _ints(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split(","))


def _point(text: str) -> tuple[int, int]:
    queries, gas = text.split(":")
    return int(queries), int(gas)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--blowups", type=_ints, default=BLOWUPS, metavar="B,B,...")
    parser.add_argument("--queries", type=_ints, default=QUERIES, metavar="Q,Q,...")
    parser.add_argument("--grinding-bits", type=_ints, default=GRINDING_BITS, metavar="G,G,...")
    parser.add_argument("--json", action="store_true", help="print JSON instead of an aligned table")
    parser.add_argument(
        "--measured",
        type=_point,
        action="append",
        default=[],
        metavar="QUERIES:GAS",
        help="measured proximity proof gas at blowup 8, given exactly twice, to refit the gas model",
    )
    args = parser.parse_args()
    try:
        if len(args.measured) not in (0, 2):
            raise ValueError("pass --measured exactly twice")
        model = calibrate(*args.measured) if args.measured else DEFAULT_GAS_MODEL
        rows = table(args.blowups, args.queries, args.grinding_bits, model)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps([asdict(entry) for entry in rows], indent=2) if args.json else render(rows))


if __name__ == "__main__":
    main()
