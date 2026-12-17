"""Offline validation of checked-in deployment records."""

import copy
import unittest
from pathlib import Path

from scripts.testnet.deploy_dag import ROLES, validate_record
from scripts.tools.strict_json import loads

DEPLOY = Path(__file__).resolve().parents[3] / "deploy"
TIER_1_CHAIN_IDS = {11155111, 421614, 84532, 11155420}
SHARED_CORE_ROLES = {"C", "R", "I", "E"}


class ChainRecordTests(unittest.TestCase):
    def test_committed_records_match_candidate_manifest(self) -> None:
        manifest = loads((DEPLOY / "glaux-k1-testnet-candidate.json").read_text(encoding="utf-8"))
        chains_by_id = {entry["chain_id"]: entry for entry in manifest["chains"].values()}
        chain_ids: set[int] = set()
        seen_tx_hashes: set[str] = set()

        for path in sorted((DEPLOY / "chains").glob("*.json")):
            with self.subTest(record=path.name):
                expected_chain_id = int(path.stem)
                self.assertNotIn(expected_chain_id, chain_ids)
                record = loads(path.read_text(encoding="utf-8"))
                validate_record(record, manifest, expected_chain_id=expected_chain_id)
                self.assertIs(record["canonical"], False)

                tx_hashes = record["tx_hashes"]
                required_roles = set(ROLES) if expected_chain_id == 11155420 else SHARED_CORE_ROLES
                self.assertTrue(required_roles <= tx_hashes.keys())
                for tx in tx_hashes.values():
                    self.assertNotIn(tx, seen_tx_hashes)
                    seen_tx_hashes.add(tx)

                self.assertIn(expected_chain_id, chains_by_id)
                manifest_chain = chains_by_id[expected_chain_id]
                self.assertEqual(manifest_chain["nick"].lower(), manifest["deployer"].lower())
                chain_ids.add(expected_chain_id)

        self.assertFalse(TIER_1_CHAIN_IDS - chain_ids, "Missing Tier 1 deployment records")
        self.assertEqual(set(chains_by_id), chain_ids)

    def test_tampered_records_fail_validation(self) -> None:
        manifest = loads((DEPLOY / "glaux-k1-testnet-candidate.json").read_text(encoding="utf-8"))
        sample = loads((DEPLOY / "chains/11155420.json").read_text(encoding="utf-8"))

        bad_canonical = copy.deepcopy(sample)
        bad_canonical["canonical"] = True
        with self.assertRaises(ValueError):
            validate_record(bad_canonical, manifest, expected_chain_id=11155420)

        bad_hash = copy.deepcopy(sample)
        bad_hash["verified_codehashes"]["I"] = "0x" + "00" * 32
        with self.assertRaises(ValueError):
            validate_record(bad_hash, manifest, expected_chain_id=11155420)

        bad_addr = copy.deepcopy(sample)
        bad_addr["addresses"]["Entry" if "Entry" in bad_addr["addresses"] else "E"] = "0x" + "11" * 20
        with self.assertRaises(ValueError):
            validate_record(bad_addr, manifest, expected_chain_id=11155420)

        with self.assertRaises(ValueError):
            validate_record(sample, manifest, expected_chain_id=1)
