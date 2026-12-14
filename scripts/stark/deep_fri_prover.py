#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deterministic experimental non-ZK Poseidon2 preimage STARK.

Openings can reveal the witness. This does not prove SLH-DSA signatures.
Never use this proof alone for authorization. Use --write-vectors to regenerate fixtures.
"""

import argparse
import json
import sys
from math import prod
from pathlib import Path

from eth_hash.auto import keccak

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.stark import poseidon2_goldilocks as poseidon
from scripts.stark.deep_fri_verify import Statement, absorb, challenge, replay, sample, verify
from scripts.stark.goldilocks2 import (
    DOMAIN,
    INV_TWO,
    OMEGA,
    ROWS,
    K,
    N,
    P,
    coset_eval,
    coset_interpolate,
    encode,
    horner,
    intt,
    limb,
    limbs,
)
from scripts.stark.merkle_multiproof import Tree

VECTORS = Path(__file__).resolve().parents[2] / "test/vectors/stark/stark-deep-fri.json"
EXAMPLE_WITNESS = (1, 2, 3, 4)
EXAMPLE_ADDRESS = (0xF112).to_bytes(20, "big")


def commitment(witness):
    return b"".join(limb(c) for c in poseidon.permute((*witness, 0, 0, 0, 0))[:4])


def example(queries=16, bits=0, header=0):
    return Statement(
        keccak(b"glaux.deepfri.example" + bytes([header])), EXAMPLE_ADDRESS, commitment(EXAMPLE_WITNESS), queries, bits
    )


def _quotient(rows, alpha, target):
    """Evaluate the rational expression pointwise on the disjoint base-field coset."""
    result = []
    for i, x in enumerate(DOMAIN):
        row, nxt = rows[i], rows[(i + 8) % N]
        rc = [horner(poly, x) for poly in poseidon.COEFFICIENTS]
        initial = poseidon.external(row)
        full = poseidon.external([pow(v + c, 7, P) for v, c in zip(row, rc[:8])])
        partial = poseidon.internal((pow(row[0] + rc[8], 7, P), *row[1:]))
        groups = (
            ((0,), [*row[4:], *(v - w for v, w in zip(nxt, initial))]),
            (poseidon.FULL_ROWS, [v - w for v, w in zip(nxt, full)]),
            (poseidon.PARTIAL_ROWS, [v - w for v, w in zip(nxt, partial)]),
            ((31,), [v - w for v, w in zip(row[:4], target)]),
        )
        weights = iter(alpha)
        total = K()
        for indices, residuals in groups:
            denominator = prod(x - ROWS[j] for j in indices) % P
            total += sum(next(weights) * v for v in residuals) * pow(denominator, -1, P)
        result.append(total)
    return coset_interpolate(result)


def _split(coefficients):
    if any(v != K() for v in coefficients[210:]):
        raise AssertionError("quotient coefficients 210..255 must vanish")
    return [coefficients[i : i + 32] for i in range(0, 224, 32)]


def _pairs(layer, points):
    half = len(points) // 2
    return Tree(layer, [v + w for v, w in zip(points[:half], points[half:])])


def _deep(x, row, chunks, ood, z, rho, eta):
    values = (*row, *row, *chunks)
    terms = [r * (v - e) for r, v, e in zip(rho, values, ood)]
    return (1 + eta * x) * (sum(terms[:8] + terms[16:]) / (x - z) + sum(terms[8:16]) / (x - OMEGA * z))


def _fold(values, beta, r):
    half = len(values) // 2
    result = []
    for q in range(half):
        a, b = values[q], values[q + half]
        x = pow(DOMAIN[q], 1 << r, P)
        result.append((a + b + beta * (a - b) * pow(x, -1, P)) * INV_TWO)
    return result


def _mine(state, bits):
    for i in range(1 << 64):
        nonce = i.to_bytes(8, "big")
        if not bits or int.from_bytes(absorb(state, 7, nonce), "big") >> (256 - bits) == 0:
            return nonce
    raise RuntimeError("nonce exhausted")


def _commit(statement: Statement, witness):
    s = statement.initial()
    trace = poseidon.trace((*witness, 0, 0, 0, 0))
    columns = [intt(col, OMEGA) for col in zip(*trace)]
    rows = [tuple(v.re for v in row) for row in zip(*(coset_eval(c) for c in columns))]
    trees = [_pairs(0, [b"".join(map(limb, row)) for row in rows])]
    s = absorb(s, 2, trees[0].root)
    alpha = [challenge(s, 16, i) for i in range(32)]
    coefficients = _quotient(rows, alpha, limbs(statement.target_commitment))
    polynomials = _split(coefficients)
    chunks = list(zip(*(coset_eval(c) for c in polynomials)))
    trees.append(_pairs(1, [encode(row) for row in chunks]))
    s = absorb(s, 3, trees[1].root)
    z = challenge(s, 17)
    ood = [horner(c, point) for point in (z, OMEGA * z) for c in columns] + [horner(c, z) for c in polynomials]
    s = absorb(s, 4, encode(ood))
    rho = [challenge(s, 18, i) for i in range(23)]
    eta = challenge(s, 19)
    values = [_deep(x, row, q, ood, z, rho, eta) for x, row, q in zip(DOMAIN, rows, chunks)]
    for r in range(5):
        if r:
            trees.append(_pairs(r + 1, [v.wire() for v in values]))
            s = absorb(s, 5, bytes([r]) + trees[-1].root)
        values = _fold(values, challenge(s, 20, r), r)
    if len(set(values)) != 1:
        raise AssertionError("nonconstant terminal layer")
    final = values[0].wire()
    s = absorb(s, 6, final)
    nonce = _mine(s, statement.grinding_bits)
    return (
        (trees[0].root + trees[1].root + encode(ood) + b"".join(tree.root for tree in trees[2:]) + final + nonce),
        trees,
        sample(absorb(s, 8, nonce), statement.num_queries),
    )


def _open(header, trees, queries):
    return header + b"".join(tree.open(queries) for tree in trees)


def prove(statement: Statement, witness) -> bytes:
    return _open(*_commit(statement, witness))


def _authenticated_negatives():
    """Reopen every tree for the NEW transcript, isolating checks beyond authentication."""
    statement = example()
    header, trees, _ = _commit(statement, EXAMPLE_WITNESS)
    for name, offset, layer in (
        ("OOD identity", 64, None),
        ("DEEP fold", 432, 2),
        ("FRI fold 1", 464, 3),
        ("FRI fold 2", 496, 4),
        ("FRI fold 3", 528, 5),
        ("FRI fold 4", 560, None),
    ):
        changed = bytearray(header)
        layers = trees.copy()
        if layer is None:
            changed[offset + 7] ^= 1
        else:
            # Change both values in every pair, preserving canonical encoding.
            leaves = [encode(K.from_wire(leaf[j : j + 16]) + 1 for j in (0, 16)) for leaf in trees[layer].leaves]
            layers[layer] = Tree(layer, leaves)
            changed[offset : offset + 32] = layers[layer].root
        queries = replay(statement, bytes(changed)).queries
        yield dict(name=name, base=0, proof=hexstr(_open(bytes(changed), layers, queries)))


def hexstr(data):
    return "0x" + data.hex()


def vector(statement, witness):
    proof = prove(statement, witness)
    if not verify(statement, proof):
        raise AssertionError("proof failed verification")
    t = replay(statement, proof)
    return dict(
        publicInputsHash=hexstr(statement.public_inputs_hash),
        verifierAddress=hexstr(statement.verifier_address),
        targetCommitment=hexstr(statement.target_commitment),
        numQueries=statement.num_queries,
        grindingBits=statement.grinding_bits,
        proof=hexstr(proof),
        proofBytes=len(proof),
        roots=list(map(hexstr, t.roots)),
        ood=hexstr(encode(t.ood)),
        finalConst=hexstr(t.final.wire()),
        powNonce=hexstr(proof[576:584]),
        powHash=hexstr(t.pow_hash),
        state=hexstr(t.state),
        queries=t.queries,
        alpha=hexstr(encode(t.alpha)),
        z=hexstr(t.z.wire()),
        rho=hexstr(encode(t.rho)),
        eta=hexstr(t.eta.wire()),
        beta=hexstr(encode(t.beta)),
    )


def vectors():
    valid = [vector(example(q, b, h), EXAMPLE_WITNESS) for q, b, h in ((16, 0, 0), (16, 8, 0), (32, 4, 1), (16, 0, 1))]

    def lanes(row):
        return hexstr(b"".join(map(limb, row)))

    negative = []
    for name, index, start, size, data in (
        ("ood", 0, 64, 16, K().wire()),
        ("nonce", 1, 576, 8, bytes(8)),
        ("noncanonical", 0, 560, 8, P.to_bytes(8, "big")),
        ("trace", 0, 584, 8, bytes(8)),
        ("sibling", 0, 584 + 128 * len(set(valid[0]["queries"])), 32, bytes(32)),
        ("truncated", 0, valid[0]["proofBytes"] - 1, 1, b""),
        ("trailing", 0, valid[0]["proofBytes"], 0, b"\x00"),
    ):
        negative.append(dict(name=name, base=index, offset=start, remove=size, insert=hexstr(data)))
    return dict(
        programId=hexstr(poseidon.PROGRAM_ID),
        constantsDigest=hexstr(poseidon.CONSTANTS_DIGEST),
        monomialTable=hexstr(poseidon.TABLE),
        kat=dict(input=lanes(poseidon.KAT_INPUT), output=lanes(poseidon.KAT_OUTPUT)),
        witness=lanes(EXAMPLE_WITNESS),
        valid=valid,
        negative=negative,
        authenticatedNegative=list(_authenticated_negatives()),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public_hash", nargs="?", help="publicInputsHash (hex)")
    parser.add_argument("--address", help="20-byte verifier address (hex)")
    parser.add_argument("--witness", help="four big-endian uint64 limbs (hex)")
    parser.add_argument("--queries", type=int, default=16)
    parser.add_argument("--grinding-bits", type=int, default=0)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write-vectors", action="store_true")
    mode.add_argument("--json", action="store_true")
    mode.add_argument("--hex", action="store_true")
    args = parser.parse_args()
    if args.write_vectors:
        VECTORS.write_text(json.dumps(vectors(), indent=2) + "\n")
        return
    if not (args.public_hash and args.address and args.witness):
        parser.error("supply public_hash, --address and --witness")

    def parse(data):
        return bytes.fromhex(data.removeprefix("0x"))

    try:
        witness = limbs(parse(args.witness))
        statement = Statement(
            parse(args.public_hash), parse(args.address), commitment(witness), args.queries, args.grinding_bits
        )
        result = vector(statement, witness)
    except ValueError as exc:
        parser.error(str(exc))
    print(result["proof"] if args.hex else json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
