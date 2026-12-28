"""Offline deployment planner, Cast executor and record validation tests."""

import copy
import io
import json
import shlex
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from eth_utils import keccak

from scripts.testnet import deploy_dag as deploy
from scripts.testnet.manifest import SCHEMA, create2_address
from scripts.testnet.qualify_network import NICK, NICK_RUNTIME_HEX, NICK_RUNTIME_KECCAK, RpcError

RPC = "https://rpc.invalid/synthetic-path?token=synthetic-query"
ROLES = ("F", "V", "C", "R", "I", "E")
CHAIN_ID = 98765
CANDIDATE = Path(__file__).resolve().parents[3] / "deploy" / "glaux-k1-testnet-candidate.json"


def _codehash(code: bytes) -> str:
    return "0x" + keccak(code).hex()


class DeployDagTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = self.enterContext(tempfile.TemporaryDirectory())
        self.manifest_path = Path(self.directory) / "manifest.json"
        self.record_path = Path(self.directory) / "chains" / f"{CHAIN_ID}.json"
        self.runtimes = {role: b"\x60" + bytes([i]) for i, role in enumerate(ROLES)}
        self.steps = {}
        for i, role in enumerate(ROLES):
            salt = i.to_bytes(32, "big")
            initcode = b"\x61\x00" + bytes([i])
            self.steps[role] = {
                "role": "Entry" if role == "E" else role,
                "contract": role,
                "address": create2_address(NICK, salt, initcode),
                "runtime_codehash": _codehash(self.runtimes[role]),
                "calldata": "0x" + (salt + initcode).hex(),
                "to": NICK,
            }
        self.manifest = {
            "schema": SCHEMA,
            "canonical": False,
            "deployable": True,
            "deployer": NICK,
            "steps": list(reversed(self.steps.values())),
            "nick_dag": {
                "nodes": [{key: value for key, value in step.items() if key != "calldata"}
                          for step in self.steps.values()],
            },
        }
        self.write_manifest()
        self.code = {NICK: "0x" + NICK_RUNTIME_HEX}
        self.chain_id = hex(CHAIN_ID)
        self.requests: list[tuple[str, list[Any]]] = []
        self.chain_pin = ("--chain-id", str(CHAIN_ID))
        self.sleep = self.enterContext(patch.object(deploy, "sleep"))

    def write_manifest(self) -> None:
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")

    def rpc(self, url: str, method: str, params: list[Any]) -> str:
        self.requests.append((method, params))
        if method == "eth_chainId":
            return self.chain_id
        self.assertEqual(method, "eth_getCode")
        self.assertEqual(params[1], "latest")
        return self.code.get(params[0], "0x")

    def mark_deployed(self, *roles: str) -> None:
        for role in roles:
            self.code[self.steps[role]["address"]] = "0x" + self.runtimes[role].hex()

    def cli(self, *args: str, rpc_call: deploy.RpcCall | None = None) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                result = deploy.main(["--manifest", str(self.manifest_path), *args], rpc_call or self.rpc)
            except SystemExit as exc:
                result = exc.code
        return result, stdout.getvalue(), stderr.getvalue()

    def test_candidate_manifest_has_six_valid_deployment_steps(self) -> None:
        self.manifest_path = CANDIDATE
        result, output, error = self.cli("--rpc", RPC)
        self.assertEqual((result, error), (0, ""))
        self.assertEqual([node["role"] for node in json.loads(output)["nodes"]], list(ROLES))

    def test_all_missing_is_a_deterministic_read_only_plan(self) -> None:
        script = Path(self.directory) / "send.sh"
        with patch.object(deploy.subprocess, "run") as cast:
            result, output, error = self.cli("--rpc", RPC, "--cast-script", str(script))
            self.assertEqual((result, error), (0, ""))
            self.assertEqual(self.cli("--rpc", RPC, "--dry-run"), (0, output, ""))
            cast.assert_not_called()
        plan = json.loads(output)
        self.assertEqual(plan["chain_id"], CHAIN_ID)
        self.assertEqual([node["role"] for node in plan["nodes"]], list(ROLES))
        self.assertEqual([method for method, _ in self.requests[:8]], ["eth_chainId", *["eth_getCode"] * 7])
        self.assertEqual([params[0] for _, params in self.requests[1:8]],
                         [NICK, *(self.steps[role]["address"] for role in ROLES)])
        commands = script.read_text(encoding="utf-8")
        for role, node in zip(ROLES, plan["nodes"], strict=True):
            data = self.steps[role]["calldata"]
            self.assertEqual(node["status"], "missing")
            self.assertEqual(node["transaction"], {"to": NICK, "data": data, "value": "0x0"})
            self.assertEqual(shlex.split(node["cast_send"])[:5], ["cast", "send", NICK, "--data", data])
            self.assertIn(node["cast_send"], commands)
        self.assertNotIn(RPC, output + commands)
        self.assertEqual(self.cli("--rpc", RPC, "--cast-script", "-"), (0, commands, output))

    def test_existing_f_and_v_are_skipped_with_a_steps_only_manifest(self) -> None:
        self.mark_deployed("F", "V")  # The candidate reuses matching verifier deployments.
        del self.manifest["nick_dag"]
        self.write_manifest()
        result, output, error = self.cli("--rpc", RPC, "--account", "deployer")
        self.assertEqual((result, error), (0, ""))
        nodes = json.loads(output)["nodes"]
        self.assertEqual([node["status"] for node in nodes], ["deployed"] * 2 + ["missing"] * 4)
        self.assertTrue(all("transaction" not in node and "cast_send" not in node for node in nodes[:2]))
        self.assertTrue(all(node["cast_send"].endswith("--account deployer") for node in nodes[2:]))

    def test_runtime_mismatch_at_a_later_node_blocks_all_broadcast(self) -> None:
        self.code[self.steps["R"]["address"]] = "0xdead"
        with patch.object(deploy.subprocess, "run") as cast:
            result, output, error = self.cli("--rpc", RPC, "--broadcast", "--ledger", *self.chain_pin)
            cast.assert_not_called()
        self.assertEqual((result, output), (1, ""))
        self.assertIn("R: runtime codehash mismatch", error)
        self.assertEqual(self.requests[-1][1][0], self.steps["R"]["address"])

    def test_preflight_rejects_bad_factory_or_chain_id(self) -> None:
        for factory_code, chain_id, pin, message in (
            ("0x", hex(CHAIN_ID), self.chain_pin, "NICK factory"),
            ("0x" + "00" * 69, hex(CHAIN_ID), self.chain_pin, "NICK factory"),
            ("0x" + NICK_RUNTIME_HEX, "0x0", self.chain_pin, "chain ID must be positive"),
            ("0x" + NICK_RUNTIME_HEX, hex(CHAIN_ID), ["--chain-id", "1"], "expected chain ID 1"),
        ):
            with self.subTest(message=message):
                self.code[NICK], self.chain_id = factory_code, chain_id
                self.requests.clear()
                with patch.object(deploy.subprocess, "run") as cast:
                    result, output, error = self.cli("--rpc", RPC, "--broadcast", "--trezor", *pin)
                    cast.assert_not_called()
                self.assertEqual((result, output), (1, ""))
                self.assertIn(message, error)
                self.assertTrue(all(params == [] or params[0] == NICK for _, params in self.requests))

    def test_broadcast_requires_chain_id_before_rpc(self) -> None:
        with patch.object(deploy.subprocess, "run") as cast:
            result, output, error = self.cli("--rpc", RPC, "--broadcast", "--ledger")
            cast.assert_not_called()
        self.assertEqual((result, output, self.requests), (2, "", []))
        self.assertIn("--broadcast requires --chain-id", error)

    def test_broadcast_refuses_noncanonical_manifest_on_known_mainnets(self) -> None:
        for chain_id in (1, 10, 42161, 8453, 137, 534352, 59144, 324, 100, 43114, 56):
            with self.subTest(chain_id=chain_id), patch.object(deploy.subprocess, "run") as cast:
                self.chain_id = hex(chain_id)
                self.requests.clear()
                result, output, error = self.cli("--rpc", RPC, "--broadcast", "--ledger", "--chain-id", str(chain_id))
                cast.assert_not_called()
                self.assertEqual((result, output, self.requests), (1, "", [("eth_chainId", [])]))
                self.assertIn(f"non-canonical manifest on mainnet chain ID {chain_id}", error)

    def test_broadcast_allows_testnets_and_canonical_mainnet(self) -> None:
        self.mark_deployed(*ROLES)
        for chain_id, canonical in ((31337, False), (11155111, False), (421614, False),
                                    (84532, False), (11155420, False), (1, True)):
            with self.subTest(chain_id=chain_id):
                self.chain_id = hex(chain_id)
                self.manifest["canonical"] = canonical
                self.write_manifest()
                code, output, error = self.cli("--rpc", RPC, "--broadcast", "--ledger", "--chain-id", str(chain_id))
                self.assertEqual((code, error), (0, ""))
                self.assertEqual(json.loads(output)["chain_id"], chain_id)

    def test_invalid_calldata_is_rejected_before_rpc(self) -> None:
        self.steps["E"]["calldata"] = self.steps["F"]["calldata"]
        self.write_manifest()
        result, output, error = self.cli("--rpc", RPC)
        self.assertEqual((result, output, self.requests), (2, "", []))
        self.assertIn("different CREATE2 address", error)

    def mock_cast(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        self.assertEqual(command[:4], ["cast", "send", NICK, "--data"])
        self.assertEqual(command[5:7], ["--chain", str(CHAIN_ID)])
        self.assertNotIn(RPC, command)
        self.assertEqual(kwargs["env"]["ETH_RPC_URL"], RPC)
        self.assertIn("FOUNDRY_CONFIG", kwargs["env"])
        self.assertNotIn("ETH_PRIVATE_KEY", kwargs["env"])
        self.assertNotIn("ETH_KEYSTORE_ACCOUNT", kwargs["env"])
        self.assertTrue((Path(kwargs["cwd"]) / ".git").is_dir())
        role = next(role for role, step in self.steps.items() if step["calldata"] == command[4])
        self.mark_deployed(role)
        receipt = {"status": "0x1", "transactionHash": _codehash(role.encode())}
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(receipt).encode())

    def test_broadcast_uses_keystore_and_writes_a_valid_record_then_reruns_without_cast(self) -> None:
        self.mark_deployed("F", "V")
        args = ["--rpc", RPC, "--broadcast", *self.chain_pin, "--account", "deployer",
                "--record-out", str(self.record_path)]
        env = {"ETH_PRIVATE_KEY": "unused-synthetic-value", "ETH_KEYSTORE_ACCOUNT": "ignored"}
        with (
            patch.object(deploy.os, "environ", env),
            patch.object(deploy.subprocess, "run", side_effect=self.mock_cast) as cast,
        ):
            code, output, error = self.cli(*args)
            self.assertEqual((code, output), (0, ""))
            self.assertEqual(error.splitlines(), [self.progress_line(role) for role in ROLES[2:]])
            self.assertEqual([item.args[0][4] for item in cast.call_args_list],
                             [self.steps[role]["calldata"] for role in ROLES[2:]])
            self.assertTrue(all(item.args[0][-2:] == ["--account", "deployer"] for item in cast.call_args_list))
            self.assertEqual(self.cli("--rpc", RPC, "--broadcast", "--trezor", *self.chain_pin)[0], 0)
            self.assertEqual(cast.call_count, 4)
        expected = {
            "chain_id": CHAIN_ID,
            "manifest_schema": SCHEMA,
            "canonical": False,
            "addresses": {role: step["address"] for role, step in self.steps.items()},
            "verified_codehashes": {role: step["runtime_codehash"] for role, step in self.steps.items()},
            "tx_hashes": {role: _codehash(role.encode()) for role in ROLES[2:]},
        }
        text = self.record_path.read_text(encoding="utf-8")
        self.assertEqual(text, json.dumps(expected, indent=2, sort_keys=True) + "\n")
        self.assertNotIn(RPC, text)
        self.requests.clear()
        self.assertEqual(
            self.cli("--validate-record", str(self.record_path)), (0, "Chain record matches the manifest.\n", "")
        )
        self.assertEqual(self.requests, [])
        for field, value in (
            ("chain_id", True), ("canonical", True), ("manifest_schema", "other"),
            ("addresses", {"F": NICK}), ("verified_codehashes", {"E": NICK_RUNTIME_KECCAK}),
            ("tx_hashes", {"F": RPC}), ("rpc", RPC),
        ):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    deploy.validate_record(expected | {field: value}, self.manifest)
        wrong_hashes = copy.deepcopy(expected)
        wrong_hashes["verified_codehashes"]["F"] = NICK_RUNTIME_KECCAK
        with self.assertRaisesRegex(ValueError, "differs from the manifest"):
            deploy.validate_record(wrong_hashes, self.manifest)

    def test_receipt_or_runtime_failure_stops_and_leaves_no_record(self) -> None:
        tx = _codehash(b"transaction")
        for status, message in [("0x0", "did not confirm success"), ("0x1", "runtime code is missing")]:
            with self.subTest(status=status):
                self.sleep.reset_mock()
                receipt = json.dumps({"status": status, "transactionHash": tx}).encode()
                result = subprocess.CompletedProcess([], 0, stdout=receipt)
                with patch.object(deploy.subprocess, "run", return_value=result) as cast:
                    args = ["--rpc", RPC, "--broadcast", *self.chain_pin, "--ledger",
                            "--record-out", str(self.record_path)]
                    code, output, error = self.cli(*args)
                self.assertEqual((code, output), (1, ""))
                self.assertIn(message, error)
                self.assertIn(tx, error)
                self.assertEqual(cast.call_count, 1)
                self.assertEqual(self.sleep.call_count, 0 if status == "0x0" else 2)
                self.assertIn("--ledger", cast.call_args.args[0])
                self.assertFalse(self.record_path.exists())

    def progress_entry(self, role: str) -> dict[str, str]:
        return {"node": role, "address": self.steps[role]["address"], "tx_hash": _codehash(role.encode())}

    def progress_line(self, role: str) -> str:
        return "deploy_dag: broadcast " + json.dumps({"chain_id": CHAIN_ID, **self.progress_entry(role)})

    def test_lagging_rpc_retries_empty_post_receipt_code(self) -> None:
        self.mark_deployed(*ROLES[1:])
        address = self.steps["F"]["address"]
        confirmed_reads = []

        def delayed_code(url: str, method: str, params: list[Any]) -> str:
            code = self.rpc(url, method, params)
            if method == "eth_getCode" and params[0] == address and code != "0x":
                confirmed_reads.append(code)
                if len(confirmed_reads) == 1:
                    return "0x"
            return code

        with patch.object(deploy.subprocess, "run", side_effect=self.mock_cast) as cast:
            result, output, error = self.cli("--rpc", RPC, "--broadcast", "--ledger", *self.chain_pin,
                                             rpc_call=delayed_code)
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output)["tx_hashes"], {"F": _codehash(b"F")})
        self.assertEqual(error.splitlines(), [self.progress_line("F")])
        self.assertEqual(len(confirmed_reads), 2)
        self.sleep.assert_called_once()
        cast.assert_called_once()

    def test_partial_broadcast_reports_all_hashes_and_leaves_no_record(self) -> None:
        def mismatching_cast(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
            result = self.mock_cast(command, **kwargs)
            if command[4] == self.steps["C"]["calldata"]:
                self.code[self.steps["C"]["address"]] = "0xdead"
            return result

        with patch.object(deploy.subprocess, "run", side_effect=mismatching_cast) as cast:
            args = ["--rpc", RPC, "--broadcast", *self.chain_pin, "--ledger", "--record-out", str(self.record_path)]
            code, output, error = self.cli(*args)
        self.assertEqual((code, output, cast.call_count), (1, "", 3))
        lines = error.splitlines()
        self.assertEqual(lines[:3], [self.progress_line(role) for role in ROLES[:3]])
        self.assertIn("C: runtime codehash mismatch", lines[3])
        prefix = "deploy_dag: recovery "
        self.assertTrue(lines[4].startswith(prefix))
        self.assertEqual(json.loads(lines[4].removeprefix(prefix)), {
            "chain_id": CHAIN_ID, "transactions": [self.progress_entry(role) for role in ROLES[:3]],
        })
        self.sleep.assert_not_called()
        self.assertFalse(self.record_path.exists())

    def test_broadcast_refuses_missing_signer_and_raw_key_arguments(self) -> None:
        synthetic = "a" * 64
        for args in ([], ["--private-key", synthetic], ["--private-key=" + synthetic], ["--account", "0x" + synthetic]):
            with self.subTest(args=args):
                result, output, error = self.cli("--rpc", RPC, "--broadcast", *self.chain_pin, *args)
                self.assertEqual((result, output), (2, ""))
                self.assertNotIn(synthetic, error)
                self.assertEqual(self.requests, [])

    def test_rpc_errors_are_redacted_and_plain_http_needs_opt_in(self) -> None:
        def refusing(url: str, method: str, params: list[Any]) -> None:
            raise RpcError(f"rejected {url} and synthetic-path and token=synthetic-query")

        result, output, error = self.cli("--rpc", RPC, rpc_call=refusing)
        self.assertEqual((result, output), (1, ""))
        self.assertIn("<redacted>", error)
        for fragment in ("rpc.invalid", "synthetic-path", "synthetic-query"):
            self.assertNotIn(fragment, error)
        local = ["--rpc", "http://localhost:8545"]
        self.assertEqual(self.cli(*local)[0], 2)
        self.assertEqual(self.requests, [])
        self.assertEqual(self.cli(*local, "--allow-insecure-rpc")[0], 0)

    def test_validate_record_enforces_chain_id_and_rejects_online_flags(self) -> None:
        record = {
            "chain_id": CHAIN_ID,
            "manifest_schema": self.manifest["schema"],
            "canonical": False,
            "addresses": {role: self.steps[role]["address"] for role in ROLES},
            "verified_codehashes": {role: self.steps[role]["runtime_codehash"] for role in ROLES},
            "tx_hashes": {},
        }
        self.record_path.parent.mkdir(parents=True, exist_ok=True)
        self.record_path.write_text(json.dumps(record), encoding="utf-8")
        self.assertEqual(self.cli("--validate-record", str(self.record_path), "--chain-id", str(CHAIN_ID))[0], 0)
        code, output, error = self.cli("--validate-record", str(self.record_path), "--chain-id", "10")
        self.assertEqual((code, output), (2, ""))
        self.assertIn("differs from expected 10", error)
        for bad in (["--rpc", RPC], ["--allow-insecure-rpc"], ["--account", "deployer"], ["--ledger"]):
            with self.subTest(bad=bad):
                code, output, _ = self.cli("--validate-record", str(self.record_path), *bad)
                self.assertEqual((code, output), (2, ""))

    def test_url_in_a_local_path_flag_is_refused_without_echo(self) -> None:
        misplaced = "https://user:synthetic-secret@other.invalid/v1"
        for args in (
            ["--rpc", RPC, "--manifest", misplaced],
            ["--validate-record", misplaced],
            ["--rpc", RPC, "--cast-script", misplaced],
            ["--rpc", RPC, "--broadcast", "--ledger", "--record-out", misplaced],
        ):
            with self.subTest(flag=args[-2]):
                with patch.object(deploy.subprocess, "run") as cast:
                    code, output, error = self.cli(*args)
                    cast.assert_not_called()
                self.assertEqual((code, output, self.requests), (2, "", []))
                self.assertIn("expected a local file path", error)
                self.assertNotIn("synthetic-secret", error)
                self.assertNotIn("other.invalid", error)

    def test_unsafe_output_paths_are_rejected_before_rpc_or_broadcast(self) -> None:
        target = Path(self.directory) / "target"
        target.write_text("keep", encoding="utf-8")
        link = Path(self.directory) / "out-link"
        link.symlink_to(target)
        dangling = Path(self.directory) / "dangling-link"
        dangling.symlink_to(Path(self.directory) / "absent")
        cases = (
            ["--cast-script", str(link)],
            ["--cast-script", str(dangling)],
            ["--cast-script", str(self.directory)],
            ["--cast-script", str(self.manifest_path)],
            ["--broadcast", *self.chain_pin, "--ledger", "--record-out", str(link)],
            ["--broadcast", *self.chain_pin, "--ledger", "--record-out", str(self.directory)],
            ["--broadcast", *self.chain_pin, "--ledger", "--record-out", str(self.manifest_path)],
        )
        for flags in cases:
            with self.subTest(flags=flags):
                self.requests.clear()
                with patch.object(deploy.subprocess, "run") as cast:
                    code, output, error = self.cli("--rpc", RPC, *flags)
                    cast.assert_not_called()
                self.assertEqual((code, output, self.requests), (2, "", []))
                self.assertNotIn(RPC, error)
                self.assertEqual(target.read_text(encoding="utf-8"), "keep")
