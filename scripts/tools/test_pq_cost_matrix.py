"""Tests for Glaux measurement validation and fee arithmetic."""

import json
import tempfile
import unittest
from pathlib import Path

from scripts.tools import pq_cost_matrix as cost

SINGLE = {
    "scenario": "spend_secp256k1_eth_1",
    "ops_count": 1,
    "exec_gas": 55_000,
    "calldata_bytes": 274,
    "zero_bytes": 34,
    "nonzero_bytes": 240,
    "eip7623_total_gas": 79_976,
}
BATCH = {
    "scenario": "pq_spend_eth_5",
    "ops_count": 5,
    "exec_gas": 3_500_000,
    "calldata_bytes": 16_065,
    "zero_bytes": 265,
    "nonzero_bytes": 15_800,
    "eip7623_total_gas": 3_774_860,
}


class CostMatrixTests(unittest.TestCase):
    def test_schema(self):
        for rows in ([], {}, None, [None], [SINGLE, SINGLE], [dict(SINGLE, extra=1)], [{"scenario": "foo"}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                cost.matrix(rows)
        for key in SINGLE:
            values = ("", " ", None, 1) if key == "scenario" else (-1, 0, 1.5, True, "2", None, 2**64)
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    cost.matrix([{**SINGLE, key: value}])

    def test_inconsistent_measurements(self):
        for field in ("zero_bytes", "nonzero_bytes", "calldata_bytes", "exec_gas", "eip7623_total_gas"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                cost.matrix([{**BATCH, field: BATCH[field] + 1}])

    def test_invalid_prices(self):
        for price in (-1, 0, True, "3000", float("nan"), float("inf")):
            with self.subTest(price=price), self.assertRaises(ValueError):
                cost.matrix([SINGLE], price)

    def test_overflow(self):
        large = dict(SINGLE, exec_gas=100_000_000, eip7623_total_gas=100_024_976)
        with self.assertRaises(ValueError):
            cost.matrix([large], 1e308)

    def test_eip7623(self):
        self.assertEqual(cost.eip7623_total(55_000, 34, 240), 79_976)
        self.assertEqual(cost.eip7623_total(100, 100, 0), 22_000)
        self.assertEqual(cost.eip7623_total(100, 0, 100), 25_000)
        floor = dict(BATCH, exec_gas=100_000, eip7623_total_gas=655_650)
        prices = cost.matrix([floor])["fee-model"]["costs"][floor["scenario"]]
        self.assertAlmostEqual(prices["l1_5g"]["usd_per_tx"], 655_650 * 5e-9 * 3000)

    def test_profiles_and_amortization(self):
        report = cost.matrix([SINGLE, BATCH])
        prices = report["fee-model"]["costs"]
        blob = (16_065 + 120) * 131_072 / 126_976
        expected = {
            "l2_normal": 3_500_000 * 0.02 + blob,
            "l2_stress_60g": 3_500_000 * 0.5 + blob * 60,
            "l2_stress_100g": 3_500_000 * 0.5 + blob * 100,
            "l1_5g": 3_774_860 * 5,
            "l1_20g": 3_774_860 * 20,
        }
        self.assertEqual(set(prices[BATCH["scenario"]]), set(expected))
        for profile, gwei in expected.items():
            batch = prices[BATCH["scenario"]][profile]
            self.assertAlmostEqual(batch["usd_per_tx"], gwei * 3000 / 1e9)
            self.assertAlmostEqual(batch["usd_per_op"], gwei * 3000 / 5e9)
            single = prices[SINGLE["scenario"]][profile]
            self.assertEqual(single["usd_per_tx"], single["usd_per_op"])

    def test_cli_outputs(self):
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            source, out, md = (Path(tmp) / name for name in ("rows.json", "prices.json", "prices.md"))
            source.write_text(json.dumps([BATCH]))
            cost.main(["--input", str(source), "--eth-usd", "2000", "--json-out", str(out), "--markdown-out", str(md)])
            report = json.loads(out.read_text())
            self.assertEqual(report["local-measured"], [BATCH])
            self.assertEqual(report["fee-model"]["eth_usd"], 2000)
            for label in ("local-measured", "fee-model", "pq_spend_eth_5", "l2_normal", "USD per tx", "USD per op"):
                self.assertIn(label, md.read_text())
            self.assertIn("$37.74860000", md.read_text())


if __name__ == "__main__":
    unittest.main()
