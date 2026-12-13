# SPDX-License-Identifier: MIT
"""Tests of the analytical STARK aggregation batch cost model."""

import contextlib
import io
import json
import math
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from scripts.tools import pq_stark_batch_model as model

SLH = model.SCHEMES["slh-dsa-sha2-128s"]
LEAN = model.SCHEMES["lean-sphincs"]
L1_40 = model.Scenario("l1-floor40", "l1", 40, None)
L1_64 = model.Scenario("l1-floor64", "l1", 64, None)
L2_1 = model.Scenario("l2-blob1", "l2", 40, 1.0)
L2_60 = model.Scenario("l2-blob60", "l2", 40, 60.0)
L2_100 = model.Scenario("l2-blob100", "l2", 40, 100.0)
DEFAULTS = model.ModelParams()


def per_user(report, scenario, witness, size):
    for row in report["rows"]:
        if (row["scenario"], row["witness"], row["batch_size"]) == (scenario, witness, size):
            return row["usd"]["per_user"]
    raise KeyError((scenario, witness, size))


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = model.main(argv)
    return code, out.getvalue(), err.getvalue()


class DefaultGridTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = model.build_report()

    def test_grid_covers_every_scenario_witness_and_batch_size(self):
        rows = self.report["rows"]
        self.assertEqual(len(rows), 5 * 2 * 5)
        self.assertEqual({row["batch_size"] for row in rows}, {10, 50, 100, 250, 500})
        self.assertEqual({row["witness"] for row in rows}, {"slh-dsa-sha2-128s", "lean-sphincs"})
        self.assertEqual(
            {row["scenario"] for row in rows},
            {"l1-floor40", "l1-floor64", "l2-blob1", "l2-blob60", "l2-blob100"},
        )

    def test_every_output_is_labelled_analytical_model(self):
        self.assertEqual(self.report["source"], "analytical-model")
        for row in self.report["rows"]:
            self.assertEqual(row["source"], "analytical-model")
        self.assertNotIn("local-measured", json.dumps(self.report))

    def test_usd_breakdown_is_consistent(self):
        for row in self.report["rows"]:
            usd = row["usd"]
            self.assertAlmostEqual(usd["total"], usd["settlement"] + usd["data_availability"] + usd["prover"], 5)
            self.assertAlmostEqual(usd["per_user"], usd["total"] / row["batch_size"], 5)
            self.assertGreater(usd["per_user"], 0)

    def test_every_transaction_fits_the_eip7825_cap(self):
        for row in self.report["rows"]:
            self.assertEqual(row["tx_gas_cap"], 16_777_216)
            self.assertLessEqual(row["proof_tx"]["gas"], row["tx_gas_limit"])
            self.assertTrue(all(gas <= row["tx_gas_limit"] for gas in row["execution_gas_per_tx"]))
            self.assertEqual(sum(row["execution_group_sizes"]), row["batch_size"])
            self.assertEqual(row["settlement_txs"], 1 + row["execution_txs"])
            self.assertEqual(
                row["settlement_gas"], row["proof_tx"]["gas"] + sum(row["execution_gas_per_tx"])
            )


class ValidationTest(unittest.TestCase):
    def test_batch_sizes_reject_invalid_entries(self):
        for sizes in ([], [0], [-5], [True], [10.0], ["10"], [10, 10], [model.MAX_BATCH_SIZE + 1]):
            with self.subTest(sizes=sizes), self.assertRaises(ValueError):
                model.validate_batch_sizes(sizes)
        self.assertEqual(model.validate_batch_sizes([500, 10]), (500, 10))

    def test_blob_fees_reject_invalid_entries(self):
        for fees in ([], [-1.0], [math.inf], [math.nan], [None], [True], [1, 1.0]):
            with self.subTest(fees=fees), self.assertRaises(ValueError):
                model.validate_blob_gwei(fees)
        self.assertEqual(model.validate_blob_gwei([0, 60]), (0.0, 60.0))

    def test_floor_accepts_only_40_or_64_gas_per_byte(self):
        for floor in (0, 10, 16, 48, 40.0, True, "40", None):
            with self.subTest(floor=floor), self.assertRaises(ValueError):
                model.validate_floor(floor)
        self.assertEqual(model.validate_floor(40).eip, "EIP-7623")
        self.assertEqual(model.validate_floor(64).eip, "EIP-7976")

    def test_schemes_reject_unknown_empty_or_repeated_keys(self):
        for keys in ([], ["ml-dsa-44"], ["lean-sphincs", "lean-sphincs"]):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                model.validate_schemes(keys)

    def test_params_reject_out_of_range_values(self):
        bad = {
            "eth_usd": [0.0, -1.0, math.nan, math.inf],
            "l1_gas_gwei": [-0.1, math.nan],
            "l2_gas_gwei": [-1.0],
            "archive_blob_gwei": [math.inf],
            "prover_fixed_usd": [-0.01],
            "op_payload_zero_ratio": [-0.1, 1.5],
            "l2_op_compression": [0.0, 1.2],
            "gas_headroom": [-0.01, 0.5],
            "proof_base_bytes": [0, -1, 1.5, True],
            "account_exec_gas_per_op": [0, True],
            "signer_count": [0, 3, True, "2"],
            "public_mempool": ["no", 0],
            "archive_witnesses": ["yes", 1],
        }
        for field, values in bad.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    model.validate_params(replace(DEFAULTS, **{field: value}))
        self.assertIs(model.validate_params(DEFAULTS), DEFAULTS)

    def test_scenarios_reject_inconsistent_definitions(self):
        for scenario in (
            model.Scenario("bad-layer", "l3", 40, None),
            model.Scenario("l1-with-blob", "l1", 40, 5.0),
            model.Scenario("l2-no-blob", "l2", 40, None),
            model.Scenario("l2-bad-floor", "l2", 48, 1.0),
        ):
            with self.subTest(scenario=scenario.key), self.assertRaises(ValueError):
                model.model_batch(10, SLH, scenario, DEFAULTS)
        with self.assertRaises(ValueError):
            model.build_report(scenarios=[L1_40, L1_40])
        with self.assertRaises(ValueError):
            model.build_report(scenarios=[])

    def test_merkle_depth(self):
        cases = {1: 0, 2: 1, 10: 4, 50: 6, 100: 7, 250: 8, 500: 9, 512: 9, 513: 10}
        for size, depth in cases.items():
            self.assertEqual(model.merkle_depth(size), depth)
        for size in (0, -1, 2.0):
            with self.assertRaises(ValueError):
                model.merkle_depth(size)

    def test_report_validation_rejects_other_provenance(self):
        report = model.build_report(batch_sizes=[10], schemes=["slh-dsa-sha2-128s"], scenarios=[L1_40])
        tampered = json.loads(json.dumps(report))
        tampered["rows"][0]["source"] = "local-measured"
        with self.assertRaises(ValueError):
            model.validate_report(tampered)
        tampered = json.loads(json.dumps(report))
        tampered["source"] = "local-measured"
        with self.assertRaises(ValueError):
            model.validate_report(tampered)
        tampered = json.loads(json.dumps(report))
        tampered["notes"].append("local-measured")
        with self.assertRaises(ValueError):
            model.validate_report(tampered)
        with self.assertRaises(ValueError):
            model.validate_report({"source": "analytical-model", "rows": []})

        # Schema version, types, missing/extra keys, row invariant drift and non-finite numbers must all fail.
        for mutate in (
            lambda r: r.__setitem__("schema_version", 1),
            lambda r: r.pop("constants"),
            lambda r: r.__setitem__("unexpected", 1),
            lambda r: r["rows"][0].__setitem__("batch_size", "10"),
            lambda r: r["rows"][0]["usd"].__setitem__("per_user", float("nan")),
            lambda r: r["rows"][0]["usd"].__setitem__("total", float("inf")),
            lambda r: r["rows"][0].__setitem__("signer_count", 2),
        ):
            tampered = json.loads(json.dumps(report))
            mutate(tampered)
            with self.assertRaises(ValueError):
                model.validate_report(tampered)
            with self.assertRaises(ValueError):
                model.report_to_json(tampered)


class CalldataFloorTest(unittest.TestCase):
    def test_tx_gas_uses_standard_or_floor_pricing(self):
        gas = model.tx_gas(0, 1_000, 0, 40)
        self.assertEqual((gas.standard, gas.floor, gas.total, gas.binding), (37_000, 61_000, 61_000, "floor"))
        gas = model.tx_gas(0, 1_000, 0, 64)
        self.assertEqual((gas.floor, gas.binding), (85_000, "floor"))
        gas = model.tx_gas(100, 0, 0, 40)
        self.assertEqual((gas.standard, gas.floor), (21_400, 22_000))
        gas = model.tx_gas(100, 0, 0, 64)
        self.assertEqual(gas.floor, 27_400)
        gas = model.tx_gas(0, 1_000, 1_000_000, 40)
        self.assertEqual((gas.total, gas.binding), (1_037_000, "standard"))
        with self.assertRaises(ValueError):
            model.tx_gas(-1, 0, 0, 40)
        with self.assertRaises(ValueError):
            model.tx_gas(0, 0, 0, 48)

    def test_proof_transaction_switches_from_standard_to_floor_at_64_gas_per_byte(self):
        for size in model.DEFAULT_BATCH_SIZES:
            row40 = model.model_batch(size, SLH, L1_40, DEFAULTS)
            row64 = model.model_batch(size, SLH, L1_64, DEFAULTS)
            self.assertEqual(row40["proof_tx"]["binding"], "standard")
            self.assertEqual(row64["proof_tx"]["binding"], "floor")
            self.assertEqual(row40["proof_tx"]["gas"], row40["proof_tx"]["standard_gas"])
            self.assertEqual(row64["proof_tx"]["gas"], 21_000 + 64 * row64["proof_tx"]["calldata_bytes"])
            self.assertEqual(row40["floor_eip"], "EIP-7623")
            self.assertEqual(row64["floor_eip"], "EIP-7976")
            self.assertGreater(row64["usd"]["per_user"], row40["usd"]["per_user"])

    def test_floor_mode_changes_chunking_for_calldata_heavy_operations(self):
        heavy = replace(
            DEFAULTS,
            op_payload_bytes=20_000,
            op_payload_zero_ratio=0.0,
            entrypoint_gas_per_op=1,
            account_exec_gas_per_op=1,
        )
        row40 = model.model_batch(50, SLH, L1_40, heavy)
        row64 = model.model_batch(50, SLH, L1_64, heavy)
        self.assertEqual((row40["max_ops_per_tx"], row40["execution_txs"]), (19, 3))
        self.assertEqual((row64["max_ops_per_tx"], row64["execution_txs"]), (11, 5))
        for row in (row40, row64):
            self.assertEqual(set(row["execution_binding"]), {"floor"})
            self.assertTrue(all(gas <= row["tx_gas_limit"] for gas in row["execution_gas_per_tx"]))

    def test_proof_that_fits_at_40_can_exceed_the_cap_at_64(self):
        large_proof = replace(DEFAULTS, proof_base_bytes=300_000)
        row = model.model_batch(10, SLH, L1_40, large_proof)
        self.assertLessEqual(row["proof_tx"]["gas"], row["tx_gas_limit"])
        with self.assertRaisesRegex(ValueError, "cannot be split"):
            model.model_batch(10, SLH, L1_64, large_proof)


class Eip7825ChunkingTest(unittest.TestCase):
    def test_default_large_batches_need_several_execution_transactions(self):
        expected = {10: 1, 50: 1, 100: 1, 250: 2, 500: 4}
        for size, txs in expected.items():
            row = model.model_batch(size, SLH, L1_40, DEFAULTS)
            self.assertEqual(row["execution_txs"], txs, size)
        row = model.model_batch(500, SLH, L1_40, DEFAULTS)
        self.assertEqual(row["max_ops_per_tx"], 156)
        self.assertEqual(row["execution_group_sizes"], [125, 125, 125, 125])
        self.assertEqual(row["tx_gas_limit"], 15_938_355)
        self.assertEqual(set(row["execution_binding"]), {"standard"})

    def test_heavier_operations_split_into_more_groups(self):
        heavy = replace(DEFAULTS, account_exec_gas_per_op=400_000)
        row = model.model_batch(100, SLH, L1_40, heavy)
        self.assertGreater(row["execution_txs"], 1)
        self.assertLessEqual(max(row["execution_group_sizes"]) - min(row["execution_group_sizes"]), 1)
        self.assertTrue(all(gas <= model.EIP7825_TX_GAS_CAP for gas in row["execution_gas_per_tx"]))

    def test_zero_headroom_plans_against_the_exact_cap(self):
        row = model.model_batch(500, SLH, L1_40, replace(DEFAULTS, gas_headroom=0.0))
        self.assertEqual(row["tx_gas_limit"], model.EIP7825_TX_GAS_CAP)
        self.assertTrue(all(gas <= model.EIP7825_TX_GAS_CAP for gas in row["execution_gas_per_tx"]))

    def test_single_operation_above_the_cap_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "single operation"):
            model.model_batch(10, SLH, L1_40, replace(DEFAULTS, account_exec_gas_per_op=17_000_000))

    def test_split_groups_is_balanced(self):
        self.assertEqual(model.split_groups(10, 167), [10])
        self.assertEqual(model.split_groups(7, 3), [3, 2, 2])
        self.assertEqual(model.split_groups(9, 3), [3, 3, 3])
        with self.assertRaises(ValueError):
            model.split_groups(5, 0)


class AmortizationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = model.build_report()

    def test_higher_blob_fees_cost_more_per_user(self):
        for witness in model.SCHEMES:
            for size in model.DEFAULT_BATCH_SIZES:
                low = per_user(self.report, "l2-blob1", witness, size)
                mid = per_user(self.report, "l2-blob60", witness, size)
                high = per_user(self.report, "l2-blob100", witness, size)
                self.assertLess(low, mid)
                self.assertLess(mid, high)

    def test_blob_stress_amortizes_with_batch_size(self):
        for witness in model.SCHEMES:
            costs = [per_user(self.report, "l2-blob100", witness, size) for size in model.DEFAULT_BATCH_SIZES]
            self.assertEqual(min(costs), costs[-1])
            self.assertTrue(all(later <= earlier for earlier, later in zip(costs, costs[1:])), costs)
            self.assertGreater(costs[0] / costs[-1], 9)

    def test_l1_and_l2_cross_over_under_blob_stress(self):
        for witness in model.SCHEMES:
            l1 = {size: per_user(self.report, "l1-floor40", witness, size) for size in model.DEFAULT_BATCH_SIZES}
            cheap = {size: per_user(self.report, "l2-blob1", witness, size) for size in model.DEFAULT_BATCH_SIZES}
            stress = {size: per_user(self.report, "l2-blob100", witness, size) for size in model.DEFAULT_BATCH_SIZES}
            # A whole 100 gwei blob outweighs L1 calldata for a small batch and amortizes for a large one.
            self.assertGreater(stress[10], l1[10])
            self.assertLess(stress[500], l1[500])
            for size in model.DEFAULT_BATCH_SIZES:
                self.assertLess(cheap[size], l1[size])

    def test_data_availability_share_grows_with_blob_fee(self):
        low = model.model_batch(10, SLH, L2_1, DEFAULTS)["usd"]
        high = model.model_batch(10, SLH, L2_100, DEFAULTS)["usd"]
        self.assertGreater(high["data_availability"] / high["total"], low["data_availability"] / low["total"])

    def test_l2_blob_counts_follow_compressed_batch_bytes(self):
        expected = {10: 1, 50: 2, 100: 2, 250: 3, 500: 5}
        for size, blobs in expected.items():
            row = model.model_batch(size, SLH, L2_60, DEFAULTS)
            self.assertEqual(row["blobs"], blobs, size)
            self.assertEqual(row["blob_txs"], 1)
            self.assertEqual(row["blob_gwei"], 60.0)

    def test_l1_rows_without_archive_buy_no_blobs(self):
        row = model.model_batch(500, SLH, L1_40, DEFAULTS)
        self.assertEqual((row["blobs"], row["blob_txs"], row["blob_gwei"]), (0, 0, None))
        self.assertEqual(row["usd"]["data_availability"], 0)

    def test_witness_archive_separates_slh_dsa_and_lean_sphincs(self):
        archived = replace(DEFAULTS, archive_witnesses=True)
        slh = model.model_batch(500, SLH, L1_40, archived)
        lean = model.model_batch(500, LEAN, L1_40, archived)
        self.assertEqual((slh["blobs"], slh["blob_txs"]), (35, 6))
        self.assertEqual((lean["blobs"], lean["blob_txs"]), (20, 4))
        self.assertEqual(slh["archive_bytes"], 4_363_352)
        self.assertEqual(lean["archive_bytes"], 2_435_352)
        self.assertEqual(slh["blob_gwei"], archived.archive_blob_gwei)
        self.assertGreater(slh["usd"]["per_user"], lean["usd"]["per_user"])

        archived_two = replace(archived, signer_count=2)
        slh2 = model.model_batch(500, SLH, L1_40, archived_two)
        lean2 = model.model_batch(500, LEAN, L1_40, archived_two)
        self.assertEqual((slh2["blobs"], slh2["blob_txs"]), (66, 11))
        self.assertEqual((lean2["blobs"], lean2["blob_txs"]), (36, 6))
        self.assertEqual(slh2["archive_bytes"], 8_307_352)
        self.assertGreater(slh2["usd"]["per_user"], slh["usd"]["per_user"])

    def test_canonical_abi_framing_and_erc7562_public_mempool(self):
        self.assertEqual(model.HEADER_BYTES, 352)
        self.assertEqual(model.SUBMIT_BATCH_FRAMING_BYTES, 420)
        self.assertEqual(model.GROUP_FRAMING_BYTES, 324)
        self.assertEqual(model.submit_batch_calldata(1).size, 420 + 32)
        self.assertEqual(model.user_op_signature(1, 16).size, 800)
        self.assertEqual(model.user_op_signature(2, 16).size, 832)

        # Payloads that pass gas limits can still split further under ERC-7562 bundle limits.
        medium = replace(DEFAULTS, op_payload_bytes=5_000)
        gas_only = model.model_batch(60, SLH, L1_40, medium)
        mempool = model.model_batch(60, SLH, L1_40, replace(medium, public_mempool=True))
        self.assertFalse(gas_only["public_mempool_admissible"])
        self.assertTrue(mempool["public_mempool_admissible"])
        self.assertLess(mempool["group_capacity"], gas_only["max_ops_per_tx"])
        self.assertGreater(mempool["execution_txs"], gas_only["execution_txs"])

        # Payloads exceeding MAX_USEROP_SIZE fail only in public_mempool mode.
        oversized = replace(DEFAULTS, op_payload_bytes=8_000, public_mempool=True)
        with self.assertRaisesRegex(ValueError, "MAX_USEROP_SIZE"):
            model.model_batch(10, SLH, L1_40, oversized)

    def test_expiry_semantics(self):
        self.assertTrue(model.op_valid_at(100, 100))
        self.assertFalse(model.op_valid_at(101, 100))
        self.assertFalse(model.registration_window_ok(100, 100, 3_600))
        self.assertTrue(model.registration_window_ok(100, 101, 3_600))
        self.assertTrue(model.registration_window_ok(100, 3_700, 3_600))
        self.assertFalse(model.registration_window_ok(100, 3_701, 3_600))
        with self.assertRaises(ValueError):
            model.op_valid_at(100, 0)

    def test_lean_sphincs_placeholder_proves_cheaper_than_slh_dsa(self):
        for size in model.DEFAULT_BATCH_SIZES:
            slh = model.model_batch(size, SLH, L2_1, DEFAULTS)["usd"]["prover"]
            lean = model.model_batch(size, LEAN, L2_1, DEFAULTS)["usd"]["prover"]
            self.assertLess(lean, slh)


class CliTest(unittest.TestCase):
    def test_json_and_markdown_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "model.json"
            md_path = Path(tmp) / "model.md"
            code, out, err = run_cli(["--json-out", str(json_path), "--markdown-out", str(md_path)])
            self.assertEqual((code, out, err), (0, "", ""))
            report = json.loads(json_path.read_text(encoding="utf-8"))
            markdown = md_path.read_text(encoding="utf-8")
        self.assertEqual(report["source"], "analytical-model")
        self.assertEqual(len(report["rows"]), 50)
        self.assertTrue(all(row["source"] == "analytical-model" for row in report["rows"]))
        self.assertIn("`analytical-model`", markdown)
        self.assertNotIn("local-measured", markdown)
        table_rows = [line for line in markdown.splitlines() if line.startswith("| l")]
        self.assertEqual(len(table_rows), 50)
        self.assertEqual(markdown, model.render_markdown(model.build_report()))

    def test_custom_grid_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "model.json"
            code, _, _ = run_cli([
                "--batch-sizes", "20,40",
                "--blob-gwei", "5",
                "--witness", "lean-sphincs",
                "--l2-floor", "64",
                "--archive-witnesses",
                "--json-out", str(json_path),
            ])
            self.assertEqual(code, 0)
            report = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(len(report["rows"]), 2 * 1 * 3)
        self.assertEqual({row["scenario"] for row in report["rows"]}, {"l1-floor40", "l1-floor64", "l2-blob5"})
        self.assertTrue(report["params"]["archive_witnesses"])
        l2 = [row for row in report["rows"] if row["layer"] == "l2"]
        self.assertTrue(all(row["floor_gas_per_byte"] == 64 for row in l2))

    def test_markdown_goes_to_stdout_without_output_paths(self):
        code, out, _ = run_cli(["--batch-sizes", "10", "--witness", "slh-dsa-sha2-128s"])
        self.assertEqual(code, 0)
        self.assertIn("Transparent STARK aggregation batch cost model", out)

    def test_invalid_values_exit_with_status_2(self):
        for argv in (
            ["--batch-sizes", "0"],
            ["--batch-sizes", "10,10"],
            ["--eth-usd", "nan"],
            ["--blob-gwei", "-1"],
            ["--gas-headroom", "0.9"],
            ["--proof-base-bytes", "300000"],
        ):
            with self.subTest(argv=argv):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("pq_stark_batch_model:", err)

    def test_malformed_arguments_are_rejected_by_the_parser(self):
        for argv in (
            ["--batch-sizes", "ten"],
            ["--batch-sizes", ","],
            ["--witness", "ml-dsa-44"],
            ["--l2-floor", "48"],
        ):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as raised:
                run_cli(argv)
            self.assertEqual(raised.exception.code, 2)

    def test_unwritable_output_path_returns_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing" / "model.json"
            code, _, err = run_cli(["--batch-sizes", "10", "--json-out", str(missing)])
        self.assertEqual(code, 1)
        self.assertIn("cannot write output", err)


if __name__ == "__main__":
    unittest.main()
