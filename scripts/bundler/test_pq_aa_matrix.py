"""Offline tests for the PQ-AA study, including scripted RPC responses."""

import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.bundler import pq_aa_matrix as matrix
from scripts.bundler import probe_bundler as probe

ENDPOINT = "https://provider.invalid/rpc/example-credential?apiKey=example-query"
OP_HASH = "0x" + "12" * 32
TX_HASH = "0x" + "34" * 32
SCENARIO = "commercial-bundler-admission"


def operation(signature_bytes, gas, *, profile="example", **fields):
    op = probe.build_user_operation("secp256k1_raw", "post_birth")
    op.update(signature="0x" + "ab" * signature_bytes, verificationGasLimit=hex(gas), **fields)
    return profile, "post_birth", op


def receipt(**fields):
    return {
        "transactionHash": TX_HASH, "blockNumber": "0x11", "gasUsed": "0x5555", "status": "0x1", **fields,
    }


def cell(result, chain, scenario=SCENARIO):
    return next(row for row in result["cells"] if (row["chain"], row["scenario"]) == (chain, scenario))


def envelope(chain, provenance, **fields):
    return {"chain": chain, "scenario": SCENARIO, "provenance": provenance, **fields}


class ProbeMetricsTest(unittest.TestCase):
    def test_explicit_and_plain_language_size_rejections_are_redacted(self):
        for wording in ("MAX_USEROP_SIZE: 8192", "UserOperation is too large", "LIM-010", "max size of user op"):
            with self.subTest(wording=wording):
                error = {"code": -32602, "message": f"{wording} at {ENDPOINT} example-query"}
                outcome = probe.classify_bundler_error(error, rpc_url=ENDPOINT)
                self.assertEqual(outcome.category, probe.USEROP_SIZE_EXCEEDED)
                self.assertEqual(outcome.rejection_rule, "MAX_USEROP_SIZE")
                self.assertNotIn("example-query", outcome.message)
                self.assertIn("<redacted>", outcome.message)

    def test_size_and_gas_patterns_are_linear_on_long_remote_errors(self):
        long_messages = (
            "exceed" * 20_000,
            "exceeds " * 20_000,
            "max" * 40_000,
            "verification gas " + "exceed" * 20_000,
        )
        for message in long_messages:
            with self.subTest(prefix=message[:24]):
                started = time.monotonic()
                probe.classify_bundler_error({"code": -32602, "message": message})
                self.assertLess(time.monotonic() - started, 1.0)
        for wording in (
            "UserOp exceeds maximum size 8192",
            "max userop size exceeded",
            "userOperation size exceeds the limit",
            "exceeded maximum size for useroperation",
        ):
            with self.subTest(wording=wording):
                outcome = probe.classify_bundler_error({"code": -32602, "message": wording})
                self.assertEqual(outcome.category, probe.USEROP_SIZE_EXCEEDED)
                self.assertEqual(outcome.rejection_rule, "MAX_USEROP_SIZE")
        for wording in (
            "verificationGasLimit exceeded",
            "exceeded verification gas limit",
            "exceeds max verification gas",
        ):
            with self.subTest(wording=wording):
                outcome = probe.classify_bundler_error({"code": -32602, "message": wording})
                self.assertEqual(outcome.category, probe.GAS_EXCEEDED)

    def test_structural_limits_for_pq_operations_and_curve_control(self):
        cases = (
            ("single_slh", 7_856, 812_000, 8_320, True, True),
            ("migra_pair", 15_778, 1_700_000, 16_256, True, True),
            ("falcon_session", 666, 510_000, 1_120, False, True),
            ("secp256k1", 65, 150_000, 544, False, False),
            ("at_limits", 7_744, 500_000, 8_192, False, True),
            ("above_size_limit", 7_745, 499_999, 8_224, True, False),
        )
        for name, signature, gas, size, size_exceeded, gas_exceeded in cases:
            with self.subTest(profile=name):
                _, _, payload = operation(signature, gas)
                metrics = probe.operation_metrics(payload)
                self.assertEqual(metrics["serialized_bytes"], size)
                self.assertIs(metrics["exceeds_erc7562_size_limit"], size_exceeded)
                self.assertIs(metrics["exceeds_lim060"], gas_exceeded)

    def test_factory_and_paymaster_packing(self):
        address = "0x" + "12" * 20
        _, _, expanded = operation(
            32, 499_999, factory=address, factoryData="0x1234", paymaster=address,
            paymasterVerificationGasLimit=hex(500_000), paymasterPostOpGasLimit="0x0", paymasterData="0x1234",
        )
        _, _, packed = operation(
            32, 499_999, initCode=address + "1234",
            paymasterAndData=address + f"{500_000:032x}" + "00" * 16 + "1234",
        )
        self.assertEqual(probe.operation_metrics(expanded), probe.operation_metrics(packed))
        self.assertEqual(probe.estimate_serialized_userop_bytes(expanded), 576)
        self.assertTrue(probe.operation_metrics(packed)["exceeds_lim060"])
        self.assertIsNone(probe.estimate_serialized_userop_bytes({**expanded, "signature": "0x1"}))

    def test_dry_run_metrics_preserve_the_exact_request(self):
        operations = [operation(7_856, 500_000)]
        legacy = probe.dry_run_payloads([], custom_operations=operations)[0]
        measured = probe.dry_run_payloads([], custom_operations=operations, report_metrics=True)[0]
        self.assertEqual(legacy["params"], measured["params"])
        self.assertEqual(measured["measurement_origin"], "dry-run")
        self.assertTrue(measured["exceeds_erc7562_size_limit"])

    def test_estimate_success_and_real_submission_rejection_are_independent(self):
        transport = Mock(side_effect=[
            {"result": hex(11155111)}, {"result": [probe.ENTRYPOINT_V07]},
            {"result": {"verificationGasLimit": "0x74000"}},
            {"error": {"code": -32500, "message": f"LIM-060 {ENDPOINT} example-credential"}},
        ])
        signed = operation(666, 500_000)
        report = probe.probe_bundler(
            ENDPOINT, [], transport=transport, custom_operations=[signed], chain_id=11155111, submit=True,
        )
        result = report.results[0]
        self.assertEqual(result.simulation_verdict, "accepted")
        self.assertEqual(result.bundler_admission, "rejected")
        self.assertEqual(result.rejection_reason, "LIM-060")
        self.assertEqual(result.outcome.verification_gas_limit, 0x74000)
        self.assertTrue(result.exceeds_lim060)
        self.assertIsNone(result.onchain_inclusion_gas)
        self.assertNotIn("example-credential", result.submission_outcome.message)
        transport.assert_called_with(probe.SEND_METHOD, [signed[2], probe.ENTRYPOINT_V07])

    def test_bundler_receipt_keeps_op_gas_separate_from_transaction_fee(self):
        signed = operation(65, 150_000)
        transport = Mock(side_effect=[
            {"result": hex(84532)}, {"result": [probe.ENTRYPOINT_V07]},
            {"result": {"verificationGasLimit": "0x2"}},
            {"result": OP_HASH},
            {"result": {
                "userOpHash": OP_HASH, "actualGasUsed": "0x99", "success": False, "receipt": receipt(l1Fee="0x42"),
            }},
        ])
        result = probe.probe_bundler(
            ENDPOINT, [], transport=transport, custom_operations=[signed], chain_id=84532, submit=True,
        ).results[0]
        self.assertEqual((result.onchain_inclusion_gas, result.l1_data_fee_wei), (0x99, 0x42))
        self.assertFalse(result.onchain_success)
        transport.assert_called_with(probe.USEROP_RECEIPT_METHOD, [OP_HASH])

    def test_receipt_lookup_does_not_resubmit_or_reestimate(self):
        signed = operation(65, 150_000)
        transport = Mock(side_effect=[{"result": hex(84532)}, {"result": None}])
        result = probe.probe_bundler(
            ENDPOINT, [], transport=transport, custom_operations=[signed], chain_id=84532, userop_hash=OP_HASH,
        ).results[0]
        self.assertIsNone(result.bundler_admission)
        self.assertIsNone(result.onchain_inclusion_gas)
        self.assertEqual(transport.call_count, 2)

    def test_native_receipt_and_chain_id_gate(self):
        transport = Mock(side_effect=[
            {"result": hex(421614)}, {"result": receipt(gasUsedForL1="0x5", effectiveGasPrice="0x7")},
        ])
        report = probe.probe_bundler(ENDPOINT, [], transport=transport, chain_id=421614, transaction_hash=TX_HASH)
        result = report.results[0]
        self.assertEqual((result.onchain_inclusion_gas, result.l1_data_fee_wei), (0x5555, 35))
        transport.assert_called_with(probe.TX_RECEIPT_METHOD, [TX_HASH])
        wrong_chain = Mock(return_value={"result": hex(8453)})
        with self.assertRaisesRegex(ValueError, "chain ID"):
            probe.probe_bundler(ENDPOINT, [], transport=wrong_chain, chain_id=421614, transaction_hash=TX_HASH)
        wrong_chain.assert_called_once_with(probe.CHAIN_ID_METHOD, [])

    def test_native_estimate_is_read_only(self):
        tx = {"to": "0x" + "12" * 20, "data": "0x1234"}
        transport = Mock(side_effect=[{"result": "0x1"}, {"result": "0x1234"}])
        report = probe.probe_bundler(ENDPOINT, [], transport=transport, chain_id=1, native_transaction=tx)
        result = report.results[0]
        self.assertEqual((result.simulation_verdict, result.native_estimate_gas), ("accepted", 0x1234))
        self.assertIsNone(result.onchain_inclusion_gas)
        transport.assert_called_with(probe.NATIVE_ESTIMATE_METHOD, [tx, "latest"])


class MatrixTest(unittest.TestCase):
    def test_cli_writes_reproducible_json_and_markdown_across_all_chains(self):
        pending = envelope(
            "ethereum", "pending-live-run", status="pending-live-run",
            probe=probe.dry_run_payloads([], custom_operations=[operation(7_856, 500_000)]),
        )
        local = envelope(
            "base", "v0.6.0-candidate", source="local-measured", reference="fixture with measured validation gas",
            measurements=[{"profile": "compact session", "local_verification_gas_used": 498_000}],
        )
        transport = Mock(side_effect=[
            {"result": hex(421614)}, {"result": receipt(gasUsedForL1="0x2", effectiveGasPrice="0x7")},
        ])
        report = probe.probe_bundler(ENDPOINT, [], transport=transport, chain_id=421614, transaction_hash=TX_HASH)
        historical = envelope(
            "arbitrum", "historical-v0.4.0", source="live-probe", probe=probe.report_document(report),
        )
        documents = [pending, local, historical]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = []
            for index, document in enumerate(documents):
                path = root / f"input-{index}.json"
                path.write_text(json.dumps(document), encoding="utf-8")
                inputs.append(str(path))
            output, markdown = root / "matrix.json", root / "matrix.md"
            args = ["--json-out", str(output), "--markdown-out", str(markdown)]
            self.assertEqual(matrix.main([*inputs, *args]), 0)
            result = json.loads(output.read_text(encoding="utf-8"))
            rendered = markdown.read_text(encoding="utf-8")
            self.assertEqual(matrix.main([*reversed(inputs), *args]), 0)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), result)
            self.assertEqual(markdown.read_text(encoding="utf-8"), rendered)
        self.assertEqual(len(result["cells"]), 18)
        self.assertTrue(cell(result, "ethereum")["observations"][0]["exceeds_erc7562_size_limit"])
        self.assertEqual(cell(result, "base")["observations"][0]["local_minimum_verification_gas"], 502_000)
        arbitrum = cell(result, "arbitrum")
        self.assertEqual(arbitrum["status"], "pending-live-run")
        self.assertEqual(arbitrum["live_provenance"], ["historical-v0.4.0"])
        self.assertEqual(arbitrum["observations"][0]["l1_data_fee_wei"], 14)
        for label in ("Ethereum", "Base", "Arbitrum", "historical-v0.4.0", "GlauxEntry", "EIP-7623", "OP Stack L1 DA"):
            self.assertIn(label, rendered)

    def test_missing_conflicting_or_unsupported_provenance_is_rejected(self):
        local = envelope(
            "base", "v0.6.0-candidate", source="local-measured", reference="bench run",
            measurements=[{"local_execution_gas": 100_000}],
        )
        bad_inputs = (
            {key: value for key, value in local.items() if key != "provenance"},
            {**local, "release": "v0.4.0"},
            {**local, "source": "live-probe"},
            {**local, "measurements": [{"onchain_inclusion_gas": 100_000}]},
            envelope("base", "pending-live-run", status="pending-live-run", measurements=[{"l1_data_fee_wei": 5}]),
            envelope("base", "pending-live-run", status="pending-live-run", measurements=[{"local_execution_gas": 5}]),
        )
        for document in bad_inputs:
            with self.subTest(document=document), self.assertRaises(ValueError):
                matrix.build_matrix([document])
        historical = {**local, "provenance": "historical-v0.4.0"}
        rows = cell(matrix.build_matrix([historical, local]), "base")["observations"]
        self.assertEqual({(row["provenance"], row["release"]) for row in rows}, {
            ("historical-v0.4.0", "v0.4.0"), ("v0.6.0-candidate", "v0.6.0"),
        })

    def test_live_rows_require_evidence_and_redact_urls(self):
        transport = Mock(side_effect=[
            {"result": hex(84532)}, {"result": [probe.ENTRYPOINT_V07]},
            {"error": {"code": -32502, "message": f"MAX_USEROP_SIZE {ENDPOINT} example-query"}},
        ])
        report = probe.probe_bundler(
            ENDPOINT, [], transport=transport, chain_id=84532, custom_operations=[operation(7_856, 510_000)],
        )
        document = envelope(
            "base", "v0.6.0-candidate", source="live-probe", probe=probe.report_document(report),
            provider="Example vendor", reference=f"EVM run {ENDPOINT} example-credential", rpc_url=ENDPOINT,
        )
        result = matrix.build_matrix([document])
        row = cell(result, "base")["observations"][0]
        self.assertEqual(row["simulation_verdict"], "rejected")
        self.assertEqual(row["rejection_reason"], "MAX_USEROP_SIZE")
        self.assertIsNone(row["bundler_admission"])
        for text in (json.dumps(result), matrix.render_markdown(result)):
            self.assertNotIn("provider.invalid", text)
            self.assertNotIn("example-credential", text)
            self.assertNotIn("example-query", text)
        document["probe"]["results"][0]["onchain_inclusion_gas"] = 100
        with self.assertRaisesRegex(ValueError, "receipt evidence"):
            matrix.build_matrix([document])

    def test_cli_rejects_duplicate_provenance_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "input.json"
            path.write_text('{"provenance":"historical-v0.4.0","provenance":"v0.6.0-candidate"}', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                matrix.main([str(path), "--json-out", str(root / "out.json"), "--markdown-out", str(root / "out.md")])
            self.assertEqual(exc.exception.code, 2)
            self.assertFalse((root / "out.json").exists())

    def test_cli_dry_run_is_offline_with_metrics(self):
        output = io.StringIO()
        with patch.object(probe, "http_transport") as transport, contextlib.redirect_stdout(output):
            self.assertEqual(probe.main(["--dry-run", "--report-metrics"]), 0)
        transport.assert_not_called()
        self.assertTrue(all(row["measurement_origin"] == "dry-run" for row in json.loads(output.getvalue())))


if __name__ == "__main__":
    unittest.main()
