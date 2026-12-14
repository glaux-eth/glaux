#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deterministic Goldilocks FRI vectors for TransparentFriBatchVerifier.

Run python3 scripts/stark/fri_batch_prover.py HASH --address ADDRESS [--queries 16]
[--grinding-bits 0] [--hex]. Inputs are hex bytes32 and address.
Run python3 scripts/stark/fri_batch_prover.py --write-fixtures to regenerate the vectors
embedded in test/modules/TransparentFriBatchVerifier.t.sol.

The proof is public and does not attest to any signature. Compiling the full FIPS 205 SLH-DSA
AIR remains the next milestone. The committed trace T has degree < 36 and specified values at
the fourth roots of unity. The quotient Q has degree < 32 on a 256-point coset, with five folds.

Proof, packed big-endian, 176 + 896 * queries bytes: five 32-byte layer roots, the uint64 final
constant, the uint64 proof-of-work nonce, then one 896-byte opening per query.

Grinding: the nonce is the first one, counting from zero, whose
keccak256(abi.encode(POW_TAG, transcript, nonce)) has grinding_bits leading zero bits. It is
absorbed into the transcript before the query indices are derived. Mining takes an expected
2**grinding_bits hashes with this pure-Python Keccak, so 24 bits is hours of work here.
"""

from __future__ import annotations

import argparse
import itertools
import json
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools.verify_address import keccak256 as keccak

P = 0xFFFFFFFF00000001
N = 256
OFFSET = 7
G = pow(7, (P - 1) // N, P)
ROUNDS = 5
TAG = keccak(b"glaux.fri.boundary.v1")
POW_TAG = keccak(b"glaux.fri.pow.v1")
MIN_QUERIES = 8
MAX_QUERIES = 128
MAX_GRINDING_BITS = 24
POW_OFFSET = 168
HEADER = 176
OPENING = 896

# Statement and helper contracts of the vectors embedded in the Foundry test.
FOUNDRY_TEST = Path(__file__).resolve().parents[2] / "test/modules/TransparentFriBatchVerifier.t.sol"
FIXTURE_PUBLIC = bytes.fromhex("d4888a486fd9c7dfadf87de5d05b96cb22988fb0f7abaf67c2a286a3dcf9f660")
FIXTURE_ADDRESS = (0xF112).to_bytes(20, "big")
FIXTURE_NAMES = ("FriVector16", "FriVector16Grind8", "FriVector32A", "FriVector32B")
_FIXTURE = (
    r"(contract %s \{\s*function data\(\) external pure returns \(bytes memory\) \{\s*"
    r'return hex")([0-9a-f]*)(";)'
)


def ntt(coefficients: list[int], root: int) -> list[int]:
    """Radix-2 transform in natural evaluation order for a power-of-two input."""
    n = len(coefficients)
    if n == 1:
        return coefficients[:]
    even = ntt(coefficients[::2], root * root % P)
    odd = ntt(coefficients[1::2], root * root % P)
    products = [pow(root, j, P) * value % P for j, value in enumerate(odd)]
    return [(e + sign * o) % P for sign in (1, -1) for e, o in zip(even, products)]


def _coset(coefficients: list[int]) -> list[int]:
    scaled = [c * pow(OFFSET, j, P) % P for j, c in enumerate(coefficients)]
    return ntt(scaled + [0] * (N - len(scaled)), G)


def _tree(leaves: list[bytes]) -> list[list[bytes]]:
    levels = [[keccak(b"\x00" + leaf) for leaf in leaves]]
    while len(levels[-1]) > 1:
        nodes = levels[-1]
        levels.append([keccak(b"\x01" + a + b) for a, b in zip(nodes[::2], nodes[1::2])])
    return levels


def _field(value: int) -> bytes:
    return value.to_bytes(8, "big")


def _number(data: bytes) -> int:
    return int.from_bytes(data, "big")


def _valid(public: bytes, address: bytes, queries: int, grinding_bits: int) -> bool:
    return (
        len(public) == 32
        and len(address) == 20
        and MIN_QUERIES <= queries <= MAX_QUERIES
        and 0 <= grinding_bits <= MAX_GRINDING_BITS
    )


def pow_hash(state: bytes, nonce: int) -> bytes:
    """keccak256(abi.encode(POW_TAG, state, uint64(nonce)))."""
    return keccak(POW_TAG + state + nonce.to_bytes(32, "big"))


def pow_valid(state: bytes, nonce: int, grinding_bits: int) -> bool:
    """True when the proof-of-work hash has grinding_bits leading zero bits. Always true at zero."""
    return _number(pow_hash(state, nonce)) >> (256 - grinding_bits) == 0


def grind(state: bytes, grinding_bits: int) -> int:
    """First valid nonce counting from zero. Expected 2**grinding_bits trials."""
    return next(nonce for nonce in itertools.count() if pow_valid(state, nonce, grinding_bits))


def prove(public: bytes, address: bytes, queries: int = 16, grinding_bits: int = 0) -> bytes:
    if not _valid(public, address, queries, grinding_bits):
        raise ValueError("expected bytes32, address, 8..128 queries and 0..24 grinding bits")
    state = keccak(TAG + address + public + bytes([queries, grinding_bits]))
    # Any polynomial of degree < 32 works. Derive a reproducible nontrivial example.
    # Tag 0x06 is used by the prover alone. The verifier never recomputes it.
    coeffs = [_number(keccak(b"\x06" + state + bytes([j]))) % P for j in range(32)]
    limbs = [_number(public[j : j + 8]) % P for j in range(0, 32, 8)]
    boundary = [v * pow(4, -1, P) % P for v in ntt(limbs, pow(G, -64, P))]
    trace = boundary + [0] * 32
    for j, c in enumerate(coeffs):
        trace[j] = (trace[j] - c) % P
        trace[j + 4] = (trace[j + 4] + c) % P
    t = _coset(trace)
    values = _coset(coeffs)
    layers = []
    proof = bytearray()
    for r in range(ROUNDS):
        half = len(values) // 2
        leaves = []
        for j in range(half):
            leaf = _field(values[j]) + _field(values[j + half])
            if r == 0:
                leaf += _field(t[j]) + _field(t[j + half])
            leaves.append(leaf)
        tree = _tree(leaves)
        layers.append((leaves, tree))
        root = tree[-1][0]
        proof.extend(root)
        state = keccak(b"\x02" + state + root)
        alpha = _number(state) % P
        # The folded polynomial lives on the squared coset.
        folded = []
        for j in range(half):
            x = pow(OFFSET * pow(G, j, P), 1 << r, P)
            a, b = values[j], values[j + half]
            even = (a + b) * pow(2, -1, P)
            odd = (a - b) * pow(2 * x, -1, P)
            folded.append((even + alpha * odd) % P)
        values = folded
    assert len(set(values)) == 1
    proof.extend(_field(values[0]))
    state = keccak(b"\x03" + state + _field(values[0]))
    # Grind on the transcript that already binds every commitment, then absorb the nonce.
    nonce = _field(grind(state, grinding_bits))
    proof.extend(nonce)
    seed = keccak(b"\x05" + state + nonce)
    for j in range(queries):
        q = keccak(b"\x04" + seed + bytes([j]))[-1] % (N // 2)
        for leaves, tree in layers:
            index = q % len(leaves)
            proof.extend(leaves[index])
            for nodes in tree[:-1]:
                proof.extend(nodes[index ^ 1])
                index //= 2
    return bytes(proof)


def _interpolant(public: bytes, x: int) -> int:
    """Lagrange evaluation on the fourth roots using Z'(w) = 4 w^3."""
    result = 0
    for j in range(4):
        w = pow(G, 64 * j, P)
        limb = _number(public[8 * j : 8 * j + 8])
        result += limb * w * pow(4 * (x - w), -1, P)
    return result * (pow(x, 4, P) - 1) % P


def verify(public: bytes, address: bytes, proof: bytes, queries: int = 16, grinding_bits: int = 0) -> bool:
    """Check openings without constructing any polynomial, tree or prover transcript."""
    if not _valid(public, address, queries, grinding_bits) or len(proof) != HEADER + OPENING * queries:
        return False
    roots = [proof[j : j + 32] for j in range(0, 160, 32)]
    constant = _number(proof[160:168])
    if constant >= P:
        return False
    transcript = keccak(TAG + address + public + bytes([queries, grinding_bits]))
    challenges = []
    for root in roots:
        transcript = keccak(b"\x02" + transcript + root)
        challenges.append(_number(transcript) % P)
    transcript = keccak(b"\x03" + transcript + proof[160:168])
    # Written out here rather than shared with the prover. The nonce is a uint64 in a 32-byte word.
    nonce = proof[POW_OFFSET:HEADER]
    work = keccak(POW_TAG + transcript + bytes(24) + nonce)
    if _number(work) >> (256 - grinding_bits):
        return False
    seed = keccak(b"\x05" + transcript + nonce)
    pos = HEADER
    for query in range(queries):
        index = _number(keccak(b"\x04" + seed + bytes([query]))) & 127
        expected = None
        for r, root in enumerate(roots):
            half = 128 >> r
            slot = index % half
            width = 32 if r == 0 else 16
            leaf = proof[pos : pos + width]
            pos += width
            fields = [_number(leaf[k : k + 8]) for k in range(0, width, 8)]
            if max(fields) >= P:
                return False
            node = keccak(b"\x00" + leaf)
            for bit in range(7 - r):
                sibling = proof[pos : pos + 32]
                pos += 32
                pair = sibling + node if (slot >> bit) & 1 else node + sibling
                node = keccak(b"\x01" + pair)
            if node != root:
                return False
            x = pow(OFFSET, 2**r, P) * pow(G, slot << r, P) % P
            if r == 0:
                for point, q, t in zip((x, -x), fields[:2], fields[2:]):
                    if (t - _interpolant(public, point) - (point**4 - 1) * q) % P:
                        return False
            elif fields[index // half] != expected:
                return False
            a, b = fields[:2]
            alpha = challenges[r]
            expected = ((x + alpha) * a + (x - alpha) * b) * pow(2 * x, -1, P) % P
            index = slot
        if expected != constant:
            return False
    return pos == len(proof)


def foundry_fixtures() -> dict[str, str]:
    """Hex bodies of the Foundry fixture contracts, keyed by contract name.

    FriVector16 is 16 queries without grinding and FriVector16Grind8 is 16 queries with 8 bits.
    The 32-query proof without grinding is split in half so each helper stays deployable.
    """
    wide = prove(FIXTURE_PUBLIC, FIXTURE_ADDRESS, 32)
    half = len(wide) // 2
    return {
        "FriVector16": prove(FIXTURE_PUBLIC, FIXTURE_ADDRESS, 16).hex(),
        "FriVector16Grind8": prove(FIXTURE_PUBLIC, FIXTURE_ADDRESS, 16, 8).hex(),
        "FriVector32A": wide[:half].hex(),
        "FriVector32B": wide[half:].hex(),
    }


def embedded_fixtures(source: str) -> dict[str, str]:
    """Hex bodies currently embedded in the Foundry test source."""
    found = {}
    for name in FIXTURE_NAMES:
        matches = re.findall(_FIXTURE % name, source)
        if len(matches) != 1:
            raise ValueError(f"expected exactly one {name} fixture contract")
        found[name] = matches[0][1]
    return found


def write_foundry_fixtures(path: Path = FOUNDRY_TEST) -> None:
    """Replace the hex body of every fixture contract in the Foundry test with a fresh proof."""
    source = path.read_text()
    embedded_fixtures(source)
    for name, encoded in foundry_fixtures().items():
        source = re.sub(_FIXTURE % name, lambda match, body=encoded: match[1] + body + match[3], source)
    path.write_text(source)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public_inputs_hash", nargs="?")
    parser.add_argument("--address", help="verifier contract address")
    parser.add_argument("--queries", type=int, default=16)
    parser.add_argument("--grinding-bits", type=int, default=0)
    parser.add_argument("--hex", action="store_true", help="print only the proof")
    parser.add_argument(
        "--write-fixtures",
        nargs="?",
        const=str(FOUNDRY_TEST),
        metavar="PATH",
        help="rewrite the fixture contracts of the Foundry test and exit",
    )
    args = parser.parse_args()
    try:
        if args.write_fixtures:
            target = Path(args.write_fixtures)
            write_foundry_fixtures(target)
            print(f"wrote {', '.join(FIXTURE_NAMES)} to {target.name}")
            return
        if args.public_inputs_hash is None or args.address is None:
            raise ValueError("public_inputs_hash and --address are required")
        public = bytes.fromhex(args.public_inputs_hash.removeprefix("0x"))
        address = bytes.fromhex(args.address.removeprefix("0x"))
        proof = prove(public, address, args.queries, args.grinding_bits)
    except ValueError as exc:
        parser.error(str(exc))
    vector = {
        "publicInputsHash": "0x" + public.hex(),
        "verifier": "0x" + address.hex(),
        "queries": args.queries,
        "grindingBits": args.grinding_bits,
        "powNonce": _number(proof[POW_OFFSET:HEADER]),
        "proof": "0x" + proof.hex(),
    }
    print(vector["proof"] if args.hex else json.dumps(vector, indent=2))


if __name__ == "__main__":
    main()
