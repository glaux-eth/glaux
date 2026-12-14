# SPDX-License-Identifier: MIT
"""Cross-language and authenticated rejection tests for the experimental non-ZK preimage STARK.

Openings can reveal the witness. This does not prove SLH-DSA signatures.
Never use this proof alone for authorization.
"""

import json
import subprocess
import sys
import unittest
from dataclasses import replace
from unittest.mock import patch

from scripts.stark import benchmark_deep_fri as bench
from scripts.stark import deep_fri_prover as prover
from scripts.stark import deep_fri_verify as verifier
from scripts.stark import poseidon2_goldilocks as poseidon
from scripts.stark.goldilocks2 import (
    DOMAIN,
    INV_OFFSET,
    INV_TWO,
    OMEGA,
    ROWS,
    G,
    K,
    N,
    P,
    coset_eval,
    coset_interpolate,
    horner,
    intt,
    limb,
    limbs,
    ntt,
)
from scripts.stark.merkle_multiproof import DEPTHS, SIZES, Reader, Tree

W = prover.EXAMPLE_WITNESS
FIXTURES = json.loads(prover.VECTORS.read_text())


def raw(text):
    return bytes.fromhex(text[2:])


def run_cli(module, *args):
    return subprocess.check_output([sys.executable, module.__file__, *args], text=True).strip()


class Arithmetic(unittest.TestCase):
    def test_field(self):
        self.assertEqual(pow(7, (P - 1) // 2, P), P - 1)
        self.assertEqual(K(0, 1) ** 2, K(7))
        self.assertEqual(K(2, 3) * K(5, 7), K(157, 29))
        self.assertEqual(K(2, 3) ** P, K(2, -3))
        self.assertEqual(K(3, 5) - K(6, 7), K(P - 3, P - 2))
        for x in (K(7), K(0, 1), K(P - 1, 2), K(123, 456)):
            self.assertEqual(x * x.inverse(), K(1))
            self.assertEqual(x**-1, K(1) / x)
        with self.assertRaises(ZeroDivisionError):
            K().inverse()

    def test_codecs(self):
        v = K(0x0123456789ABCDEF, 0xFEDCBA9876543210)
        self.assertEqual(v.wire().hex(), "0123456789abcdeffedcba9876543210")
        self.assertEqual(v.packed(), 0xFEDCBA98765432100123456789ABCDEF)
        self.assertEqual(K.from_wire(v.wire()), v)
        self.assertEqual(K.from_packed(v.packed()), v)
        for word in (-1, P, P << 64, 1 << 128):
            with self.assertRaises(ValueError):
                K.from_packed(word)
        for data in (b"", bytes(15), bytes(17), P.to_bytes(8, "big") + bytes(8), bytes(8) + P.to_bytes(8, "big")):
            with self.assertRaises(ValueError):
                K.from_wire(data)

    def test_domains_and_transforms(self):
        self.assertEqual(G, pow(7, (P - 1) // N, P))
        self.assertEqual((7 * INV_OFFSET % P, 2 * INV_TWO % P), (1, 1))
        self.assertEqual(pow(G, 128, P), P - 1)
        self.assertEqual(len(set(DOMAIN)), 256)
        self.assertFalse(set(DOMAIN) & set(ROWS))
        c = [K(i**3, 3 * i + 1) for i in range(32)]
        self.assertEqual(ntt(c, OMEGA), [horner(c, x) for x in ROWS])
        self.assertEqual(intt(ntt(c, OMEGA), OMEGA), c)
        values = coset_eval(c)
        self.assertEqual(values, [horner(c, x) for x in DOMAIN])
        self.assertEqual(coset_interpolate(values), c + [K()] * 224)

    def test_plonky3_kat_and_constants(self):
        self.assertTrue(poseidon.check_kat())
        self.assertEqual(poseidon.KAT_INPUT, tuple(range(8)))
        self.assertEqual(len(poseidon.TABLE), 688)
        self.assertEqual(
            poseidon.CONSTANTS_DIGEST.hex(), "034e21c85030895970f9aa68741b1bc498b99d39096b3675ef4d2a1fd1a1c6e6"
        )
        self.assertEqual(limbs(poseidon.TABLE), sum(poseidon.COEFFICIENTS, ()))
        self.assertEqual(list(map(len, poseidon.COEFFICIENTS)), [8] * 8 + [22])
        for i, x in enumerate(ROWS):
            rc = tuple(horner(c, x) for c in poseidon.COEFFICIENTS)
            self.assertEqual(tuple(horner(c, K(x)) for c in poseidon.COEFFICIENTS), tuple(map(K, rc)))
            if i in poseidon.FULL_ROWS:
                self.assertEqual(rc[:8], poseidon.FULL[poseidon.FULL_ROWS.index(i)])
            elif i in poseidon.PARTIAL_ROWS:
                self.assertEqual(rc[8], poseidon.PARTIAL[i - 5])
            else:
                self.assertIn(i, (0, 31))


class Protocol(unittest.TestCase):
    def authenticate(self, statement, proof):
        t = verifier.replay(statement, proof)
        reader = Reader(proof, verifier.HEADER)
        for layer, root in enumerate(t.roots):
            reader.authenticate(layer, t.queries, root)
        self.assertEqual(reader.cursor, len(proof))

    def test_vectors_fresh_and_valid(self):
        self.assertEqual(json.dumps(prover.vectors(), indent=2) + "\n", prover.VECTORS.read_text())
        for v in FIXTURES["valid"]:
            s = verifier.Statement(
                raw(v["publicInputsHash"]),
                raw(v["verifierAddress"]),
                raw(v["targetCommitment"]),
                v["numQueries"],
                v["grindingBits"],
            )
            proof = raw(v["proof"])
            with patch.object(K, "inverse", side_effect=AssertionError("verifier inversion")):
                verifier.check_proof(s, proof)
            t = verifier.replay(s, proof)
            self.assertTrue(t.z.im and t.eta.im)
            self.assertEqual(len(t.ood), 23)
            self.assertEqual(len(t.beta), 5)
            self.assertEqual(int.from_bytes(t.pow_hash, "big") >> (256 - s.grinding_bits), 0)

    def test_distinct_headers_and_parameters(self):
        for count, bits in ((8, 0), (17, 3), (128, 1)):
            a, b = (prover.example(count, bits, i) for i in (0, 1))
            self.assertEqual(a.target_commitment, b.target_commitment)
            p, q = prover.prove(a, W), prover.prove(b, W)
            self.assertEqual(p[:32], q[:32])
            self.assertNotEqual(p[32:64], q[32:64])
            self.assertTrue(verifier.verify(a, p) and verifier.verify(b, q))
            self.assertFalse(verifier.verify(a, q) or verifier.verify(b, p))
        witness = (P - 1, 0, 9, 333)
        s = replace(a, target_commitment=prover.commitment(witness))
        self.assertTrue(verifier.verify(s, prover.prove(s, witness)))

    def test_public_binding(self):
        s = prover.example()
        proof = raw(FIXTURES["valid"][0]["proof"])
        for field, values in dict(
            verifier_address=[bytes(19), bytes(20)],
            public_inputs_hash=[bytes(31), bytes(32)],
            target_commitment=[bytes(32), bytes(31), P.to_bytes(8, "big") + bytes(24)],
            num_queries=[7, 8, 129, 16.0],
            grinding_bits=[-1, 1, 25, False],
        ).items():
            for value in values:
                self.assertFalse(verifier.verify(replace(s, **{field: value}), proof))

    def test_degree_bound(self):
        for i in range(210, 256):
            c = [K()] * 256
            c[i] = K(0, 1)
            with self.assertRaises(AssertionError):
                prover._split(c)

    def test_authenticated_invalid_traces(self):
        # Change only one transition and propagate it forward. Pin the new output
        # so a second residual at the final boundary cannot mask a missing check.
        for fault in ("zero lanes", "initial", "full", "partial", "target"):
            with self.subTest(fault=fault):
                trace = poseidon.trace((*W, 0, 0, 0, 0))
                row = {"zero lanes": 0, "initial": 1, "full": 3, "partial": 12, "target": 31}[fault]
                lane = 6 if row == 0 else 0
                state = list(trace[row])
                state[lane] = (state[lane] + 1) % P
                trace[row] = tuple(state)
                for i in range(row, 31):
                    v = trace[i]
                    if i == 0:
                        trace[i + 1] = poseidon.external(v)
                    elif i in poseidon.FULL_ROWS:
                        rc = poseidon.FULL[poseidon.FULL_ROWS.index(i)]
                        trace[i + 1] = poseidon.external([pow(x + c, 7, P) for x, c in zip(v, rc)])
                    else:
                        trace[i + 1] = poseidon.internal((pow(v[0] + poseidon.PARTIAL[i - 5], 7, P), *v[1:]))
                s = replace(prover.example(), target_commitment=b"".join(map(limb, trace[-1][:4])))
                if fault == "target":
                    trace = poseidon.trace((*W, 0, 0, 0, 0))
                with patch.object(poseidon, "trace", return_value=trace):
                    with self.assertRaisesRegex(AssertionError, "quotient"):
                        prover.prove(s, W)
                    # A dishonest prover can truncate a high-degree quotient and
                    # still produce valid Merkle paths and a low-degree DEEP word.
                    split = prover._split
                    with patch.object(prover, "_split", lambda c: split(c[:210] + [K()] * 46)):
                        proof = prover.prove(s, W)
                self.authenticate(s, proof)
                with self.assertRaisesRegex(ValueError, "OOD identity"):
                    verifier.check_proof(s, proof)

    def test_authenticated_invalid_equations(self):
        for case in FIXTURES["authenticatedNegative"]:
            proof = raw(case["proof"])
            self.authenticate(prover.example(), proof)
            with self.assertRaisesRegex(ValueError, case["name"]):
                verifier.check_proof(prover.example(), proof)

    def test_malformed_and_grinding(self):
        for case in FIXTURES["negative"]:
            v = FIXTURES["valid"][case["base"]]
            s = prover.example(v["numQueries"], v["grindingBits"])
            proof = raw(v["proof"])
            i = case["offset"]
            bad = proof[:i] + raw(case["insert"]) + proof[i + case["remove"] :]
            self.assertFalse(verifier.verify(s, bad), case["name"])
            if case["name"] == "nonce":
                with self.assertRaisesRegex(ValueError, "nonce"):
                    verifier.replay(s, bad)
        proof = raw(FIXTURES["valid"][0]["proof"])
        s = prover.example()
        self.assertFalse(verifier.verify(s, proof[:584] + proof[712:840] + proof[584:712] + proof[840:]))
        for offset in (64, 72, 192, 320, 424, 560, 568, 584):
            self.assertFalse(verifier.verify(s, proof[:offset] + P.to_bytes(8, "big") + proof[offset + 8 :]))
        for end in (0, 583, 584, 600, len(proof) - 1):
            self.assertFalse(verifier.verify(s, proof[:end]))

    def test_multiproof_shapes(self):
        for layer, (depth, size) in enumerate(zip(DEPTHS, SIZES)):
            leaves = [bytes([i]) * size for i in range(1 << depth)]
            tree = Tree(layer, leaves)
            for queries in ([127] * 8, [0, 1, 1, 2, 63, 64, 127, 7], list(reversed(range(128)))):
                data = tree.open(queries)
                reader = Reader(data)
                result = reader.authenticate(layer, queries, tree.root)
                self.assertEqual(list(result), sorted({q % (1 << depth) for q in queries}))
                self.assertEqual(reader.cursor, len(data))
                if len(result) == 1 << depth:
                    self.assertEqual(data, b"".join(leaves))
                if len(result) == 1:
                    self.assertEqual(len(data), size + 32 * depth)
                    with self.assertRaises(ValueError):
                        Reader(
                            data[:size] + data[size + 32 : size + 64] + data[size : size + 32] + data[size + 64 :]
                        ).authenticate(layer, queries, tree.root)

    def test_cli(self):
        s = prover.example()
        args = [s.public_inputs_hash.hex(), "--address", s.verifier_address.hex(), "--witness", FIXTURES["witness"]]
        self.assertEqual(json.loads(run_cli(prover, *args, "--json")), FIXTURES["valid"][0])
        self.assertEqual(run_cli(prover, *args, "--hex"), FIXTURES["valid"][0]["proof"])


class Sizing(unittest.TestCase):
    def test_benchmark(self):
        table = run_cli(bench, "--queries", "16")
        self.assertIn("v0.9.0", table)
        self.assertIn("v0.10.0", table)
        results = json.loads(run_cli(bench, "--queries", "8,16,32,64,128", "--json"))
        self.assertEqual(results[1]["v010Bytes"], FIXTURES["valid"][0]["proofBytes"])
        for row in results:
            n = row["queries"]
            self.assertEqual(row["v090Bytes"], 176 + 896 * n)
            self.assertLessEqual(row["v010Bytes"], row["worstBytes"])
            self.assertEqual(row["maxFloorGas"], 40 * row["worstBytes"])
            self.assertEqual(row["maxCalldataGas"], 16 * row["worstBytes"])
            for width in (384, 512):
                size = row[f"wide{width}Bytes"]
                self.assertEqual(size, row["v010Bytes"] + (6 + row["siblingHashes"]) * (width // 8 - 32))
                self.assertLessEqual(size, row[f"wide{width}WorstBytes"])
        self.assertEqual(bench.envelope(128), 584 + sum((1 << d) * size for d, size in zip(DEPTHS, SIZES)))


if __name__ == "__main__":
    unittest.main()
