"""Tests for the annual cost matrix: row validation, aggregation, fee arithmetic and output."""

import contextlib
import io
import json
import math
import tempfile
import unittest
from pathlib import Path

from scripts.tools import annual_cost_matrix as annual


def _row(system, operation, index=0, ops=1, exec_gas=50_000, zero=40, other=200, provenance="local-measured"):
    if provenance == "protocol-constant":
        exec_gas, zero, other = 0, 0, 0
    return {
        "scenario": f"{system}.{operation}.{index}",
        "system": system,
        "operation": operation,
        "execution_fork": "prague",
        "tx_index": index,
        "ops_count": ops,
        "exec_gas": exec_gas,
        "calldata_bytes": zero + other,
        "zero_bytes": zero,
        "nonzero_bytes": other,
        "eip7623_total_gas": annual.eip7623_total(exec_gas, zero, other),
        "provenance": provenance,
    }


def _system(system, rotation=True, migration=False, batch_txs=1):
    rows = [_row(system, "eth_transfer"), _row(system, "erc20_transfer", exec_gas=60_000)]
    if batch_txs == 1:
        rows.append(_row(system, "batch_spend_5", ops=5, exec_gas=120_000))
    else:
        rows += [_row(system, "batch_spend_5", index=i) for i in range(batch_txs)]
    if rotation:
        rows.append(_row(system, "key_rotation", exec_gas=70_000))
    if migration:
        rows.append(_row(system, "pq_reserve_migration", exec_gas=900_000, zero=100, other=8_000))
    return rows


def _eoa():
    rows = [_row("eoa", "eth_transfer", provenance="protocol-constant")]
    rows.append(_row("eoa", "erc20_transfer", exec_gas=30_000, zero=30, other=38))
    rows += [_row("eoa", "batch_spend_5", index=i, provenance="protocol-constant") for i in range(5)]
    rows.append(_row("eoa", "key_rotation", index=0, exec_gas=30_000, zero=30, other=38))
    rows.append(_row("eoa", "key_rotation", index=1, provenance="protocol-constant"))
    return rows


def _all_rows():
    return (
        _eoa()
        + _system("safe-2of3-reference", batch_txs=5)
        + _system("glaux-v0.8.0-classical")
        + _system("glaux-v0.8.0-pq", rotation=False, migration=True)
    )


class ValidationTests(unittest.TestCase):
    def test_eip7623_total(self):
        self.assertEqual(annual.eip7623_total(0, 0, 0), 21_000)
        # Standard pricing wins when execution dominates; the floor wins for large calldata.
        self.assertEqual(annual.eip7623_total(100_000, 10, 10), 21_000 + 4 * 50 + 100_000)
        self.assertEqual(annual.eip7623_total(1_000, 0, 10_000), 21_000 + 10 * 40_000)

    def test_valid_rows_pass(self):
        annual.validate(_all_rows())

    def test_schema(self):
        good = _row("eoa", "erc20_transfer")
        for rows in ([], {}, None, [None], [good, good], [dict(good, extra=1)], [{"scenario": "x"}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                annual.validate(rows)
        for key in annual.INT_FIELDS:
            for value in (-1, 1.5, True, "2", None, 2**64):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    annual.validate([{**good, key: value}])
        for key, value in (
            ("system", "safe"),
            ("operation", "swap"),
            ("provenance", "estimated"),
            ("execution_fork", None),
            ("scenario", "eoa.erc20_transfer.1"),
            ("ops_count", 0),
            ("zero_bytes", 41),
            ("eip7623_total_gas", good["eip7623_total_gas"] + 1),
            ("exec_gas", 0),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                annual.validate([{**good, key: value}])

    def test_protocol_constant_rows_carry_no_execution(self):
        row = _row("eoa", "eth_transfer", provenance="protocol-constant")
        annual.validate([row])
        self.assertEqual(row["eip7623_total_gas"], 21_000)
        bad = _row("eoa", "eth_transfer", exec_gas=1, zero=0, other=0)
        bad["provenance"] = "protocol-constant"
        with self.assertRaises(ValueError):
            annual.validate([bad])

    def test_transaction_indexes_and_batch_size(self):
        with self.assertRaises(ValueError):
            annual.validate([_row("eoa", "key_rotation", index=1)])
        with self.assertRaises(ValueError):
            annual.validate([_row("glaux-v0.8.0-classical", "batch_spend_5", ops=4)])
        rows = [_row("safe-2of3-reference", "batch_spend_5", index=i) for i in range(4)]
        with self.assertRaises(ValueError):
            annual.validate(rows)

    def test_partial_eoa_rotation_is_rejected(self):
        with self.assertRaises(ValueError):
            annual.validate(_eoa()[:-1])

    def test_mixed_execution_forks_are_rejected(self):
        rows = _all_rows()
        rows[-1]["execution_fork"] = "osaka"
        with self.assertRaisesRegex(ValueError, "mixed execution forks"):
            annual.validate(rows)


class MatrixTests(unittest.TestCase):
    def test_operations_sum_transactions(self):
        ops = annual.operations(_all_rows())
        rotation = ops["eoa"]["key_rotation"]
        self.assertEqual(rotation["transactions"], 2)
        self.assertEqual(rotation["eip7623_total_gas"], _eoa()[-2]["eip7623_total_gas"] + 21_000)
        self.assertEqual(rotation["sources"], ["local-measured", "protocol-constant"])
        self.assertEqual(rotation["provenance"], "derived")
        self.assertEqual(ops["safe-2of3-reference"]["batch_spend_5"]["transactions"], 5)
        self.assertEqual(ops["glaux-v0.8.0-classical"]["batch_spend_5"]["ops"], 5)
        share = ops["eoa"]["eth_transfer"]["blob_gas_share"]
        self.assertAlmostEqual(share, annual.OVERHEAD * annual.BLOB_GAS / annual.USABLE_BYTES)

    def test_fee_arithmetic(self):
        report = annual.matrix(_all_rows(), eth_usd=2000)
        agg = report["operations"]["glaux-v0.8.0-classical"]["erc20_transfer"]
        costs = report["operation-costs"]["glaux-v0.8.0-classical"]["erc20_transfer"]
        l1 = costs["ethereum-l1"]["busy"]
        self.assertAlmostEqual(l1["usd"], agg["eip7623_total_gas"] * 20 * 2000 / 1e9)
        self.assertEqual(l1["data_usd"], 0.0)
        self.assertEqual(l1["provenance"], "derived")
        base = costs["base"]["calm"]
        expected = (agg["eip7623_total_gas"] * 0.02 + agg["blob_gas_share"] * 1) * 2000 / 1e9
        self.assertAlmostEqual(base["usd"], expected)
        self.assertEqual(base["provenance"], "modeled")

    def test_annual_profiles(self):
        report = annual.matrix(_all_rows())
        light = report["annual"]["light"]
        self.assertEqual(light["counts_provenance"], "assumption")
        costs = report["operation-costs"]["eoa"]
        expected = sum(count * costs[op]["arbitrum"]["busy"]["usd"] for op, count in annual.PROFILES["light"].items())
        self.assertAlmostEqual(light["systems"]["eoa"]["usd_per_year"]["arbitrum"]["busy"]["usd"], expected)
        pq = light["systems"]["glaux-v0.8.0-pq"]
        self.assertEqual((pq["status"], pq["missing"]), ("n/a", ["key_rotation"]))
        reserve = report["annual"]["pq-reserve"]["systems"]
        self.assertEqual(reserve["glaux-v0.8.0-pq"]["status"], "ok")
        for system in ("eoa", "safe-2of3-reference", "glaux-v0.8.0-classical"):
            self.assertEqual(reserve[system]["missing"], ["pq_reserve_migration"])

    def test_missing_system_is_not_priced(self):
        report = annual.matrix(_eoa())
        for profile in report["annual"].values():
            self.assertEqual(profile["systems"]["glaux-v0.8.0-classical"]["status"], "n/a")

    def test_every_value_is_labeled(self):
        report = annual.matrix(_all_rows())
        labels = {"local-measured", "protocol-constant", "derived", "modeled", "assumption"}
        self.assertEqual(set(report["provenance"]), labels)
        self.assertEqual(report["fee-model"]["provenance"], "assumption")
        for row in report["transaction-rows"]:
            self.assertIn(row["provenance"], annual.ROW_PROVENANCE)
        for by_operation in report["operation-costs"].values():
            for networks in by_operation.values():
                for levels in networks.values():
                    for price in levels.values():
                        self.assertIn(price["provenance"], ("derived", "modeled"))
                        self.assertTrue(math.isfinite(price["usd"]))

    def test_eth_price(self):
        for price in (0, -1, math.inf, math.nan, "3000", None):
            with self.subTest(price=price), self.assertRaises(ValueError):
                annual.matrix(_all_rows(), eth_usd=price)

    def test_markdown(self):
        text = annual.markdown(annual.matrix(_all_rows()))
        for heading in (
            "## Transaction rows", "## operations (derived)", "## fee-model (assumption)", "### pq-reserve"
        ):
            self.assertIn(heading, text)
        self.assertIn("n/a: no key_rotation", text)
        self.assertIn("ethereum-l1 calm", text)
        lowered = text.lower()
        for word in ("cheaper", "cheapest", "better", "winner"):
            self.assertNotIn(word, lowered)


class CliTests(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp, "a.json"), Path(tmp, "b.json")
            rows = _all_rows()
            first.write_text(json.dumps(rows[:9]), encoding="utf-8")
            second.write_text(json.dumps(rows[9:]), encoding="utf-8")
            out, md = Path(tmp, "report.json"), Path(tmp, "report.md")
            argv = ["--input", str(first), "--input", str(second), "--json-out", str(out), "--markdown-out", str(md)]
            annual.main(argv)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(len(report["transaction-rows"]), len(rows))
            self.assertTrue(md.read_text(encoding="utf-8").startswith("# Annual personal-vault cost profiles"))

    def test_invalid_input_exits_with_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp, "bad.json")
            bad.write_text(json.dumps({"rows": []}), encoding="utf-8")
            for argv in (["--input", str(bad)], ["--input", str(Path(tmp, "missing.json"))]):
                with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        annual.main(argv)
                    self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
