# SPDX-License-Identifier: MIT
"""Independent division-free verifier of an experimental non-ZK Poseidon2 preimage STARK.

Openings can reveal the witness. This does not prove SLH-DSA signatures.
Never use this proof alone for authorization.
"""

from dataclasses import dataclass
from math import prod

from eth_hash.auto import keccak

from .goldilocks2 import INV_OFFSET, INV_TWO, OFFSET, OMEGA, ROWS, G, K, N, P, decode, horner, limbs
from .merkle_multiproof import Reader
from .poseidon2_goldilocks import COEFFICIENTS, FULL_ROWS, PARTIAL_ROWS, PROGRAM_ID, external, internal

HEADER = 584


@dataclass(frozen=True)
class Statement:
    public_inputs_hash: bytes
    verifier_address: bytes
    target_commitment: bytes
    num_queries: int = 16
    grinding_bits: int = 0

    def initial(self):
        for data, size in ((self.public_inputs_hash, 32), (self.verifier_address, 20), (self.target_commitment, 32)):
            if not isinstance(data, bytes) or len(data) != size:
                raise ValueError("invalid statement width")
        limbs(self.target_commitment)
        if type(self.num_queries) is not int or not 8 <= self.num_queries <= 128:
            raise ValueError("numQueries must be 8..128")
        if type(self.grinding_bits) is not int or not 0 <= self.grinding_bits <= 24:
            raise ValueError("grindingBits must be 0..24")
        return keccak(
            PROGRAM_ID
            + self.verifier_address
            + self.public_inputs_hash
            + self.target_commitment
            + bytes([self.num_queries, self.grinding_bits])
        )


def absorb(state, tag, message):
    return keccak(bytes([tag]) + state + message)


def challenge(state, tag, i=0):
    re, im = (int.from_bytes(absorb(state, tag, bytes([i, j])), "big") for j in (0, 1))
    return K(re % P, 1 + im % (P - 1) if tag in (17, 19) else im % P)


def sample(state, count):
    return tuple(absorb(state, 9, bytes([j]))[-1] & 127 for j in range(count))


@dataclass(frozen=True)
class Transcript:
    roots: tuple[bytes, ...]
    ood: tuple[K, ...]
    final: K
    alpha: tuple[K, ...]
    z: K
    rho: tuple[K, ...]
    eta: K
    beta: tuple[K, ...]
    pow_hash: bytes
    state: bytes
    queries: tuple[int, ...]


def replay(statement: Statement, proof: bytes) -> Transcript:
    """Parse the fixed header and enforce canonical limbs and grinding."""
    s = statement.initial()
    if not isinstance(proof, bytes) or len(proof) < HEADER:
        raise ValueError("short header")
    roots = (proof[:32], proof[32:64], *(proof[i : i + 32] for i in range(432, 560, 32)))
    s = absorb(s, 2, roots[0])
    alpha = tuple(challenge(s, 16, i) for i in range(32))
    s = absorb(s, 3, roots[1])
    z = challenge(s, 17)
    ood = decode(proof[64:432])
    s = absorb(s, 4, proof[64:432])
    rho = tuple(challenge(s, 18, i) for i in range(23))
    eta = challenge(s, 19)
    beta = [challenge(s, 20)]
    for r, root in enumerate(roots[2:], 1):
        s = absorb(s, 5, bytes([r]) + root)
        beta.append(challenge(s, 20, r))
    final = K.from_wire(proof[560:576])
    s = absorb(s, 6, final.wire())
    nonce = proof[576:584]
    pow_hash = absorb(s, 7, nonce)
    if int.from_bytes(pow_hash, "big") >> (256 - statement.grinding_bits):
        raise ValueError("invalid grinding nonce")
    s = absorb(s, 8, nonce)
    return Transcript(roots, ood, final, alpha, z, rho, eta, tuple(beta), pow_hash, s, sample(s, statement.num_queries))


def check_ood(t: Transcript, target):
    z = t.z
    row, nxt = t.ood[:8], t.ood[8:16]
    constants = [horner(poly, z) for poly in COEFFICIENTS]
    full = external([(v + c) ** 7 for v, c in zip(row, constants[:8])])
    partial = internal(((row[0] + constants[8]) ** 7, *row[1:]))
    d0, d31 = z - 1, z - ROWS[31]
    df, dp = (prod(z - ROWS[i] for i in group) for group in (FULL_ROWS, PARTIAL_ROWS))

    def dot(start, values):
        return sum(t.alpha[start + i] * v for i, v in enumerate(values))

    def difference(expected):
        return [v - w for v, w in zip(nxt, expected)]

    rhs = (
        (dot(0, row[4:]) + dot(4, difference(external(row)))) * d31 * df * dp
        + dot(12, difference(full)) * d0 * d31 * dp
        + dot(20, difference(partial)) * d0 * d31 * df
        + dot(28, [row[i] - c for i, c in enumerate(target)]) * d0 * df * dp
    )
    if d0 * d31 * df * dp * horner(t.ood[16:], z**32) != rhs:
        raise ValueError("OOD identity")


def _fraction(t, x, row, chunks):
    total = K()
    shifted = K()
    for i, v in enumerate((*row, *row, *chunks)):
        term = t.rho[i] * (v - t.ood[i])
        if 8 <= i < 16:
            shifted += term
        else:
            total += term
    a, b = x - t.z, x - t.z * OMEGA
    return (1 + t.eta * x) * (b * total + a * shifted), a * b


def check_proof(statement: Statement, proof: bytes):
    t = replay(statement, proof)
    check_ood(t, limbs(statement.target_commitment))
    reader = Reader(proof, HEADER)
    trees = [reader.authenticate(layer, t.queries, root) for layer, root in enumerate(t.roots)]
    if reader.cursor != len(proof):
        raise ValueError("trailing bytes")
    fri = [{i: decode(data) for i, data in tree.items()} for tree in trees[2:]]

    def next_value(r, q):
        if r == 4:
            return t.final
        half = 64 >> r
        return fri[r][q & (half - 1)][q // half]

    for q, data in trees[0].items():
        row = limbs(data)
        chunks = decode(trees[1][q])
        x = OFFSET * pow(G, q, P) % P
        a, b = _fraction(t, x, row[:8], chunks[:7])
        c, d = _fraction(t, -x, row[8:], chunks[7:])
        if next_value(0, q) * (2 * x) * b * d != (x + t.beta[0]) * a * d + (x - t.beta[0]) * c * b:
            raise ValueError("DEEP fold")
    for r, layer in enumerate(fri, 1):
        for q, (a, b) in layer.items():
            inv_x = pow(INV_OFFSET * pow(G, N - q, P) % P, 1 << r, P)
            if (a + b + t.beta[r] * (a - b) * inv_x) * INV_TWO != next_value(r, q):
                raise ValueError(f"FRI fold {r}")


def verify(statement: Statement, proof: bytes) -> bool:
    try:
        check_proof(statement, proof)
        return True
    except ValueError:
        return False
