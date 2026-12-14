# SPDX-License-Identifier: MIT
"""Cross-check the embedded Foundry vectors and independently authenticate the prover output."""

import contextlib
import dataclasses
import io
import itertools
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.stark import benchmark_fri_params as bench
from scripts.stark import fri_batch_prover as fri

PUBLIC = bytes.fromhex("d4888a486fd9c7dfadf87de5d05b96cb22988fb0f7abaf67c2a286a3dcf9f660")
ADDRESS = (0xF112).to_bytes(20, "big")
REGENERATE = "regenerate with python3 scripts/stark/fri_batch_prover.py --write-fixtures"


def _pow_state(proof: bytes, queries: int = 16, bits: int = 0) -> bytes:
    """Transcript state the nonce is ground against, recomputed from the wire format alone."""
    state = fri.keccak(fri.TAG + ADDRESS + PUBLIC + bytes([queries, bits]))
    for j in range(0, 160, 32):
        state = fri.keccak(b"\x02" + state + proof[j : j + 32])
    return fri.keccak(b"\x03" + state + proof[160:168])


def _first_query(proof: bytes, queries: int = 16, bits: int = 0) -> int:
    seed = fri.keccak(b"\x05" + _pow_state(proof, queries, bits) + proof[168:176])
    return fri.keccak(b"\x04" + seed + b"\x00")[-1] & 127


def _with_nonce(proof: bytes, nonce: int) -> bytes:
    return proof[:168] + nonce.to_bytes(8, "big") + proof[176:]


class FriBatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = fri.prove(PUBLIC, ADDRESS)
        cls.ground = {bits: fri.prove(PUBLIC, ADDRESS, 16, bits) for bits in (8, 12)}

    def test_domain_and_transform(self):
        self.assertEqual(pow(fri.G, 128, fri.P), fri.P - 1)
        self.assertNotEqual(pow(fri.OFFSET, 256, fri.P), 1)
        coeffs = [j**3 + 9 for j in range(256)]
        for j, value in enumerate(fri.ntt(coeffs, fri.G)):
            x = pow(fri.G, j, fri.P)
            acc = 0
            for c in reversed(coeffs):
                acc = (acc * x + c) % fri.P
            self.assertEqual(value, acc)

    def test_wire_format(self):
        self.assertEqual((fri.POW_OFFSET, fri.HEADER, fri.OPENING), (168, 176, 896))
        self.assertEqual(len(self.proof), 176 + 896 * 16)
        self.assertEqual((PUBLIC, ADDRESS), (fri.FIXTURE_PUBLIC, fri.FIXTURE_ADDRESS))

    def test_foundry_vectors(self):
        embedded = fri.embedded_fixtures(fri.FOUNDRY_TEST.read_text())
        self.assertEqual(embedded, fri.foundry_fixtures(), REGENERATE)
        cases = [
            (16, 0, embedded["FriVector16"]),
            (16, 8, embedded["FriVector16Grind8"]),
            (32, 0, embedded["FriVector32A"] + embedded["FriVector32B"]),
        ]
        for queries, bits, encoded in cases:
            self.assertTrue(fri.verify(PUBLIC, ADDRESS, bytes.fromhex(encoded), queries, bits))

    def test_write_foundry_fixtures(self):
        bodies = {name: f"{index:02x}" * (index + 1) for index, name in enumerate(fri.FIXTURE_NAMES)}
        template = (
            "contract %s {\n    function data() external pure returns (bytes memory) {\n"
            '        return hex"%s";\n    }\n}\n'
        )
        with tempfile.TemporaryDirectory() as folder, patch.object(fri, "foundry_fixtures", lambda: bodies):
            path = Path(folder) / "Vectors.t.sol"
            # Empty placeholders and stale bodies are both replaced, and nothing else changes.
            for stale in ("", "ff"):
                path.write_text("// head\n" + "\n".join(template % (name, stale) for name in fri.FIXTURE_NAMES))
                fri.write_foundry_fixtures(path)
                expected = "// head\n" + "\n".join(template % item for item in bodies.items())
                self.assertEqual(path.read_text(), expected)
                self.assertEqual(fri.embedded_fixtures(path.read_text()), bodies)
            # A missing helper contract is an error and leaves the file untouched.
            partial = template % (fri.FIXTURE_NAMES[0], "")
            path.write_text(partial)
            with self.assertRaises(ValueError):
                fri.write_foundry_fixtures(path)
            self.assertEqual(path.read_text(), partial)

    def test_reduced_limbs(self):
        # The exact hash also enters the transcript, including bits lost when reducing limbs.
        alias = fri.P.to_bytes(8, "big") * 4
        proof = fri.prove(alias, ADDRESS, 8)
        self.assertTrue(fri.verify(alias, ADDRESS, proof, 8))
        self.assertFalse(fri.verify(bytes(32), ADDRESS, proof, 8))

    def test_public_input_and_address(self):
        self.assertFalse(fri.verify(PUBLIC[:-1] + bytes([PUBLIC[-1] ^ 1]), ADDRESS, self.proof))
        self.assertFalse(fri.verify(PUBLIC, bytes(20), self.proof))

    def test_framing(self):
        for proof in (b"", self.proof[:-1], self.proof + b"\0"):
            self.assertFalse(fri.verify(PUBLIC, ADDRESS, proof))
        for queries in (7, 129):
            with self.assertRaises(ValueError):
                fri.prove(PUBLIC, ADDRESS, queries)
        with self.assertRaises(ValueError):
            fri.prove(PUBLIC[:-1], ADDRESS)

    def test_grinding_bits(self):
        for bits, proof in ((0, self.proof), (8, self.ground[8]), (12, self.ground[12])):
            self.assertEqual(len(proof), len(self.proof))
            self.assertTrue(fri.verify(PUBLIC, ADDRESS, proof, 16, bits))
            state = _pow_state(proof, 16, bits)
            nonce = fri._number(proof[168:176])
            # keccak256(abi.encode(POW_TAG, state, nonce)) with the uint64 in a 32-byte word.
            work = fri._number(fri.keccak(fri.POW_TAG + state + bytes(24) + proof[168:176]))
            self.assertEqual(work >> (256 - bits), 0)
            # The prover emits the first valid nonce of the independently recomputed transcript.
            self.assertEqual(fri.grind(state, bits), nonce)
        self.assertEqual(self.proof[168:176], bytes(8))

    def test_grinding_bits_bound_in_transcript(self):
        # Zero bits skip the work check, so only the transcript header rejects the 8-bit proof.
        self.assertFalse(fri.verify(PUBLIC, ADDRESS, self.ground[8], 16, 0))
        self.assertFalse(fri.verify(PUBLIC, ADDRESS, self.proof, 16, 8))
        self.assertFalse(fri.verify(PUBLIC, ADDRESS, self.ground[8], 16, 12))
        self.assertFalse(fri.verify(PUBLIC, ADDRESS, self.ground[12], 16, 8))

    def test_wrong_pow_nonce(self):
        proof = self.ground[8]
        state = _pow_state(proof, 16, 8)
        mined = fri._number(proof[168:176])
        invalid = next(n for n in itertools.count() if not fri.pow_valid(state, n, 8))
        # A different nonce with enough work is rejected too: absorbing it moves the query set.
        substitute = next(n for n in itertools.count(mined + 1) if fri.pow_valid(state, n, 8))
        for nonce in (invalid, substitute, 2**64 - 1):
            self.assertNotEqual(nonce, mined)
            self.assertFalse(fri.verify(PUBLIC, ADDRESS, _with_nonce(proof, nonce), 16, 8))
        # Without grinding every nonce passes the work check and absorption alone rejects it.
        self.assertFalse(fri.verify(PUBLIC, ADDRESS, _with_nonce(self.proof, 1)))

    def test_grinding_range(self):
        self.assertTrue(fri._valid(PUBLIC, ADDRESS, 16, fri.MAX_GRINDING_BITS))
        self.assertEqual(fri.MAX_GRINDING_BITS, 24)
        for bits in (-1, 25, 256):
            with self.assertRaises(ValueError):
                fri.prove(PUBLIC, ADDRESS, 16, bits)
            self.assertFalse(fri.verify(PUBLIC, ADDRESS, self.proof, 16, bits))
        # In range, but this proof carries no 24-bit work and binds zero bits.
        self.assertFalse(fri.verify(PUBLIC, ADDRESS, self.proof, 16, 24))

    def test_noncanonical(self):
        # The final constant and the first opening. The nonce at 168 is not a field element.
        for pos in (160, 176, 184, 192, 200, 432):
            proof = self.proof[:pos] + fri.P.to_bytes(8, "big") + self.proof[pos + 8 :]
            self.assertFalse(fri.verify(PUBLIC, ADDRESS, proof))

    def test_wrong_constant(self):
        # Search a constant that preserves the first query so the verifier reaches the last fold.
        query = _first_query(self.proof)
        for value in itertools.count():
            proof = self.proof[:160] + value.to_bytes(8, "big") + self.proof[168:]
            if proof != self.proof and _first_query(proof) == query:
                break
        self.assertFalse(fri.verify(PUBLIC, ADDRESS, proof))

    def test_merkle_sibling(self):
        for pos in (208, len(self.proof) - 1):
            proof = bytearray(self.proof)
            proof[pos] ^= 1
            self.assertFalse(fri.verify(PUBLIC, ADDRESS, bytes(proof)))

    def test_authenticated_wrong_trace_and_fold(self):
        # Recommit an inconsistent table BEFORE sampling queries. Its Merkle paths are genuine.
        tree = fri._tree
        for size, offset in ((128, 16), (64, 0)):
            def changed(leaves):
                if len(leaves) == size:
                    for i, leaf in enumerate(leaves):
                        data = bytearray(leaf)
                        data[offset + 7] ^= 1
                        data[offset + 15] ^= 1
                        leaves[i] = bytes(data)
                return tree(leaves)

            with patch.object(fri, "_tree", changed):
                proof = fri.prove(PUBLIC, ADDRESS)
            self.assertFalse(fri.verify(PUBLIC, ADDRESS, proof))


class BenchmarkTest(unittest.TestCase):
    def test_deployed_parameters_match_prover(self):
        self.assertEqual(bench.DEPLOYED_BLOWUP, 8)
        self.assertEqual((bench.domain_log2(8), bench.siblings(8)), (8, 25))
        for queries in (8, 16, 32, 128):
            self.assertEqual(bench.proof_bytes(8, queries), fri.HEADER + fri.OPENING * queries)
        self.assertEqual(bench.proof_bytes(8, 8), len(fri.prove(PUBLIC, ADDRESS, 8)))

    def test_proof_bytes_other_blowups(self):
        # 64 points: 5 + 4 + 3 + 2 + 1 siblings. 512 points: 8 + 7 + 6 + 5 + 4.
        self.assertEqual(bench.proof_bytes(2, 8), 176 + 8 * (96 + 32 * 15))
        self.assertEqual(bench.proof_bytes(16, 8), 176 + 8 * (96 + 32 * 30))

    def test_soundness_columns(self):
        expected = {
            (8, 16, 0): (48, 48, 48, 1),
            (8, 16, 16): (48, 64, 64, 1 << 16),
            (8, 32, 0): (96, 96, 64, 1),
            (8, 32, 24): (96, 120, 64, 1 << 24),
            (2, 128, 0): (128, 128, 64, 1),
            (16, 8, 8): (32, 40, 40, 256),
        }
        for parameters, columns in expected.items():
            entry = bench.row(*parameters)
            found = (
                entry.conjectured_proximity_bits,
                entry.total_conjectured_bits,
                entry.capped_conjectured_bits,
                entry.prover_grinding_trials_expected,
            )
            self.assertEqual(found, columns)

    def test_gas_model(self):
        base = bench.row(8, 16, 0)
        self.assertEqual(bench.memory_gas(8, 16), 3 * 1884 + 1884 * 1884 // 512)
        self.assertEqual(base.estimated_verify_gas, 500_906)
        self.assertEqual(bench.row(8, 32, 0).estimated_verify_gas, 996_420)
        self.assertEqual((base.calldata_gas_max, base.calldata_floor_gas_max), (16 * 14512, 40 * 14512))
        # Grinding changes neither the proof size nor the verifier's work.
        ground = bench.row(8, 16, 24)
        self.assertEqual(ground.estimated_verify_gas, base.estimated_verify_gas)
        self.assertEqual(ground.proof_bytes, base.proof_bytes)
        by_queries = [bench.row(8, queries, 0).estimated_verify_gas for queries in bench.QUERIES]
        by_blowup = [bench.row(blowup, 16, 0).estimated_verify_gas for blowup in bench.BLOWUPS]
        for series in (by_queries, by_blowup):
            self.assertEqual(series, sorted(set(series)))

    def test_calibration(self):
        model = bench.calibrate((16, 300_000), (32, 620_000))
        self.assertEqual(model.estimate(8, 16), 300_000)
        self.assertEqual(model.estimate(8, 32), 620_000)
        self.assertEqual(model, bench.calibrate((32, 620_000), (16, 300_000)))
        self.assertEqual(bench.row(8, 32, 8, model).estimated_verify_gas, 620_000)
        for second in ((16, 620_000), (32, 300_000)):
            with self.assertRaises(ValueError):
                bench.calibrate((16, 300_000), second)

    def test_invalid_calibration_points(self):
        for point in ((7, 300_000), (129, 300_000), (8, 0), (8, -1)):
            for points in ((point, (16, 500_906)), ((16, 500_906), point)):
                with self.subTest(points=points), self.assertRaises(ValueError):
                    bench.calibrate(*points)

    def test_calibration_rejects_nonpositive_extrapolation(self):
        model = bench.calibrate((16, 500_906), (32, 2_000_000))
        self.assertEqual(bench.row(8, 32, 0, model).estimated_verify_gas, 2_000_000)
        with self.assertRaisesRegex(ValueError, "nonpositive"):
            bench.row(8, 8, 0, model)

    def test_table(self):
        rows = bench.table()
        self.assertEqual(rows, bench.table())
        self.assertEqual(len(rows), 80)
        self.assertEqual(len({(entry.blowup, entry.num_queries, entry.grinding_bits) for entry in rows}), 80)
        self.assertEqual(sum(entry.deployed_blowup for entry in rows), 20)
        lines = bench.render(rows).splitlines()
        self.assertEqual(len(lines), 81)
        self.assertEqual(lines[0].split(), [field.name for field in dataclasses.fields(bench.Row)])
        self.assertEqual(len({len(line) for line in lines}), 1)

    def test_invalid_parameters(self):
        self.assertEqual(bench.row(1 << 27, 8, 0).conjectured_proximity_bits, 8 * 27)
        invalid = [(0, 16, 0), (1, 16, 0), (3, 16, 0), (1 << 28, 16, 0)]
        invalid += [(8, 7, 0), (8, 129, 0), (8, 16, -1), (8, 16, 25)]
        for parameters in invalid:
            with self.assertRaises(ValueError):
                bench.row(*parameters)

    def test_cli(self):
        arguments = ["benchmark", "--blowups", "8", "--queries", "16", "--grinding-bits", "0,8", "--json"]
        output = io.StringIO()
        with patch("sys.argv", arguments), contextlib.redirect_stdout(output):
            bench.main()
        expected = [dataclasses.asdict(bench.row(8, 16, bits)) for bits in (0, 8)]
        self.assertEqual(json.loads(output.getvalue()), expected)
        output = io.StringIO()
        with patch("sys.argv", arguments[:-1] + ["--measured", "16:300000", "--measured", "32:620000"]):
            with contextlib.redirect_stdout(output):
                bench.main()
        self.assertIn("300000", output.getvalue().splitlines()[1].split())

    def test_cli_invalid_calibration(self):
        for options in (
            ["--measured", "16:500906"],
            ["--measured", "16:500906", "--measured", "32:"],
            ["--measured", "7:300000", "--measured", "32:996420"],
            ["--measured", "16:500906", "--measured", "32:2000000"],
        ):
            with self.subTest(options=options), patch("sys.argv", ["benchmark", *options]):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                    bench.main()
            self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
