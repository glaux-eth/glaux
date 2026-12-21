"""Offline tests of the live Day-0 runner.

A fake JSON-RPC node replaces the transport and any real HTTP request fails the test. The bundle is signed once per
process with test seeds derived from labels. The fake `ecRecover` uses the oracle secp256k1 implementation, which is
independent of the runner's. Every command runs against an endpoint URL full of fake credentials, and `run` checks
that none of them reaches the standard streams.
"""

from __future__ import annotations

import ast
import contextlib
import copy
import functools
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any, NamedTuple
from unittest import mock

from eth_account import Account
from eth_utils import keccak

from scripts.oracle.glaux_oracle import k1
from scripts.testnet import hegota_devnet1_prep as prep
from scripts.testnet import hegota_devnet1_runner as runner
from scripts.testnet.qualify_network import NICK, NICK_RUNTIME_HEX, RpcError

CHAIN_ID = 705537178
ACCOUNT_KEY, ACCOUNT = k1.keypair(b"hegota-runner-test/account")
SHELL, ANCHOR, LOGIC, RECIPIENT, RELAYER = (
    keccak(f"hegota-runner-test/{name}".encode())[12:] for name in ("shell", "anchor", "logic", "recipient", "relayer")
)
SEEDS = [hashlib.sha512(f"hegota-runner-test/seed/{i}".encode()).digest()[:48] for i in (0, 1)]
#: Stand-in for the verifier runtime: the `probe-live` tests pin its hash instead of the real one.
VERIFIER_CODE = b"\x60\x00verifier"
PINNED_VERIFIER_CODEHASH = prep.SLH_VERIFIER_CODEHASH
MIGRATE_TX, SPEND_TX = "0x" + "a1" * 32, "0x" + "b2" * 32
MIGRATE_BLOCK, SPEND_BLOCK = 100, 103

# Fake, low-entropy endpoint parts that must never reach a stream or a file.
LEAK_PATH = "pathsecret-pathsecret"
LEAK_QUERY = "querysecret-querysecret"
LEAK_PASS = "hunterhunter2"
LEAK_HOST = "leaky.example.invalid"
URL = f"https://leaky-user:{LEAK_PASS}@{LEAK_HOST}/v3/{LEAK_PATH}?apikey={LEAK_QUERY}"
LEAKS = (LEAK_PATH, LEAK_QUERY, LEAK_PASS, LEAK_HOST, "leaky-user")


def hx(data: bytes) -> str:
    return "0x" + data.hex()


def sign_probe(key: bytes, digest: bytes) -> bytes:
    r, vs = k1.sign(key, digest)
    parity, s = divmod(int.from_bytes(vs, "big"), 2**255)
    return r + s.to_bytes(32, "big") + bytes([27 + parity])


PROBE_HASH = keccak(b"hegota-runner-test/probe")
PROBE_SIGNATURE = sign_probe(ACCOUNT_KEY, PROBE_HASH)


@functools.lru_cache(maxsize=None)
def signed_bundle() -> dict[str, Any]:
    """The Day-0 bundle, built once. Callers copy it before changing it."""
    return prep.build_day0(
        seeds=SEEDS, account=ACCOUNT, shell=SHELL, anchor=ANCHOR, recipient=RECIPIENT, value_wei=12345, account_nonce=7
    )


def good_trace() -> dict[str, Any]:
    calldata = signed_bundle()["migrate"]["calldata"]
    inner = {"type": "STATICCALL", "from": hx(ACCOUNT), "to": prep.SLH_VERIFIER, "input": "0x", "output": "0x01"}
    return {
        "type": "CALL",
        "from": hx(ACCOUNT),
        "to": hx(ACCOUNT),
        "input": calldata,
        "output": "0x",
        "calls": [
            {
                "type": "DELEGATECALL",
                "from": hx(ACCOUNT),
                "to": hx(LOGIC),
                "input": calldata,
                "output": hx(prep.MIGRATE_MAGIC),
                "calls": [inner],
            }
        ],
    }


class NodeError(Exception):
    """The fake node answers with this JSON-RPC error message."""


class FakeNode:
    """A node after a successful Day-0 run. Tests change its attributes to break one thing."""

    def __init__(self) -> None:
        self.endpoint = URL
        self.requests: list[dict[str, Any]] = []
        self.chain_id = hex(CHAIN_ID)
        self.client = "Geth/v1.99.0-hegota/linux-amd64"
        self.codes = {
            NICK.lower(): "0x" + NICK_RUNTIME_HEX,
            prep.SLH_VERIFIER.lower(): hx(VERIFIER_CODE),
            hx(SHELL): hx(prep.shell_runtime(LOGIC, ANCHOR)),
        }
        migrated = "0xef0101" + ANCHOR.hex()
        self.account_code = {"latest": migrated, hex(MIGRATE_BLOCK): migrated}
        self.restricted = True
        self.blind_ecrecover = False
        self.state_overrides = True
        self.trace: Any = None
        #: Method name to a complete reply body, or to the message of an error reply.
        self.bodies: dict[str, bytes] = {}
        self.errors: dict[str, str] = {}
        self.txs: dict[str, dict[str, Any]] = {}
        self.receipts: dict[str, dict[str, Any]] = {}

    def mine(self, tx_hash: str, sender: bytes, data: str, block: int, **fields: Any) -> None:
        block_hash = hx(keccak(block.to_bytes(8, "big")))
        place = {"blockNumber": hex(block), "blockHash": block_hash, "transactionIndex": "0x1"}
        ends = {"from": hx(sender), "to": hx(ACCOUNT)}
        self.txs[tx_hash] = {"hash": tx_hash, "input": data, "chainId": hex(CHAIN_ID), **place, **ends, **fields}
        self.receipts[tx_hash] = {
            "transactionHash": tx_hash, "status": "0x1", "gasUsed": hex(4_112_212), **place, **ends,
        }  # fmt: skip

    def mine_day0(self) -> FakeNode:
        bundle = signed_bundle()
        auth = Account.sign_authorization({"chainId": CHAIN_ID, "address": SHELL, "nonce": 8}, ACCOUNT_KEY)
        authorization = {
            "chainId": hex(CHAIN_ID), "address": hx(SHELL), "nonce": "0x8",
            "yParity": hex(auth.y_parity), "r": hex(auth.r), "s": hex(auth.s),
        }
        self.mine(
            MIGRATE_TX, ACCOUNT, bundle["migrate"]["calldata"], MIGRATE_BLOCK,
            type="0x4", nonce="0x7", authorizationList=[authorization],
        )  # fmt: skip
        self.mine(SPEND_TX, RELAYER, bundle["postMigration"]["pqSpend"]["calldata"], SPEND_BLOCK, type="0x2")
        return self

    @property
    def methods(self) -> list[str]:
        return [request["method"] for request in self.requests]

    def __call__(self, url: str, body: bytes) -> bytes:
        assert url == self.endpoint
        request = json.loads(body)
        self.requests.append(request)
        method = request["method"]
        if method in self.bodies:
            return self.bodies[method]
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        try:
            if method in self.errors:
                raise NodeError(self.errors[method])
            reply["result"] = getattr(self, "on_" + method)(*request["params"])
        except NodeError as exc:
            reply["error"] = {"code": -32601, "message": str(exc)}
        return json.dumps(reply).encode()

    def on_eth_chainId(self) -> Any:
        return self.chain_id

    def on_web3_clientVersion(self) -> Any:
        return self.client

    def on_eth_blockNumber(self) -> Any:
        return hex(SPEND_BLOCK + 5)

    def on_eth_getCode(self, address: str, block: str) -> Any:
        if address.lower() != hx(ACCOUNT):
            return self.codes.get(address.lower(), "0x")
        if block not in self.account_code:
            raise NodeError("missing trie node")
        return self.account_code[block]

    def on_eth_getTransactionByHash(self, tx_hash: str) -> Any:
        return self.txs.get(tx_hash)

    def on_eth_getTransactionReceipt(self, tx_hash: str) -> Any:
        return self.receipts.get(tx_hash)

    def on_eth_call(self, call: dict[str, str], block: str) -> Any:
        assert (call["to"], block) == (prep.ECRECOVER, "latest")
        words = bytes.fromhex(call["data"][2:])
        digest, v, r, s = (words[i : i + 32] for i in range(0, 128, 32))
        number = functools.partial(int.from_bytes, byteorder="big")
        signer = k1.recover(digest, number(r), number(s), number(v) - 27)
        if self.blind_ecrecover or signer is None or (self.restricted and signer == ACCOUNT):
            return "0x"
        return hx(bytes(12) + signer)

    def on_debug_traceCall(self, call: dict[str, str], block: str, config: dict[str, Any]) -> Any:
        assert block == "latest" and config["tracer"] == "callTracer"
        if call["to"] != runner.TRACE_PROBE_ACCOUNT:
            return self.trace
        assert config["stateOverrides"] == {runner.TRACE_PROBE_ACCOUNT: {"code": runner.TRACE_PROBE_CODE}}
        return {
            "type": "CALL", "to": call["to"], "from": hx(bytes(20)), "input": "0x",
            "output": runner.TRACE_PROBE_OUTPUT if self.state_overrides else "0x",
        }


class Result(NamedTuple):
    code: Any
    out: str
    err: str

    @property
    def report(self) -> dict[str, Any]:
        return json.loads(self.out)

    @property
    def failed(self) -> list[str]:
        return [check["name"] for check in self.report["checks"] if not check["ok"]]


class RunnerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        no_http = mock.patch.object(
            urllib.request.OpenerDirector, "open", side_effect=AssertionError("unexpected HTTP request")
        )
        no_http.start()
        self.addCleanup(no_http.stop)

    def run_cli(self, transport: Any, *argv: str) -> Result:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = runner.main(list(argv), transport=transport)
            except SystemExit as exc:
                code = exc.code
        result = Result(code, out.getvalue(), err.getvalue())
        self.assert_no_leak(result.out + result.err)
        return result

    def assert_no_leak(self, text: str) -> None:
        for leak in LEAKS:
            self.assertNotIn(leak, text)

    def write(self, name: str, document: Any) -> Path:
        path = self.dir / name
        path.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
        return path


class ProbeLiveTests(RunnerTestCase):
    SHELL_ARGS = ("--logic", hx(LOGIC), "--anchor", hx(ANCHOR), "--shell", hx(SHELL))

    def setUp(self) -> None:
        super().setUp()
        pin = mock.patch.object(prep, "SLH_VERIFIER_CODEHASH", keccak(VERIFIER_CODE))
        pin.start()
        self.addCleanup(pin.stop)
        self.node = FakeNode()

    def probe(self, *argv: str) -> Result:
        return self.run_cli(self.node, "probe-live", "--rpc-url", URL, *argv)

    def test_go_when_every_pin_matches(self) -> None:
        result = self.probe(*self.SHELL_ARGS)
        self.assertEqual(result.code, 0, result.err)
        report = result.report
        self.assertEqual((report["verdict"], report["rpc"], report["skipped"]), ("GO", "<redacted>", []))
        self.assertEqual(
            [check["name"] for check in report["checks"]],
            ["chain_id", "client_version", "block_number", "nick_factory", "slh_verifier", "shell_runtime",
             "debug_trace_call"],
        )  # fmt: skip
        self.assertLessEqual(set(self.node.methods), runner.READ_ONLY_METHODS)

    def test_go_without_the_shell_reports_the_skipped_check(self) -> None:
        result = self.probe()
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(result.report["skipped"], ["shell_runtime"])

    def test_wrong_chain_id(self) -> None:
        self.node.chain_id = "0x1"
        result = self.probe()
        self.assertEqual((result.code, result.report["verdict"], result.failed), (1, "NO_GO", ["chain_id"]))

    def test_custom_chain_id(self) -> None:
        self.node.chain_id = hex(31337)
        self.assertEqual(self.probe("--chain-id", "31337").code, 0)
        for bad in ("0", "-1", "0x1", "one"):
            with self.subTest(bad):
                self.assertEqual(self.probe("--chain-id", bad).code, 2)

    def test_wrong_or_missing_code(self) -> None:
        cases = ((NICK, "nick_factory"), (prep.SLH_VERIFIER, "slh_verifier"), (hx(SHELL), "shell_runtime"))
        for address, name in cases:
            for code in ("0x", "0x6000", hx(prep.shell_runtime(LOGIC, RECIPIENT))):
                with self.subTest(name, code=code[:10]):
                    self.node = FakeNode()
                    self.node.codes[address.lower()] = code
                    result = self.probe(*self.SHELL_ARGS)
                    self.assertEqual((result.code, result.failed), (1, [name]))

    def test_the_real_verifier_pin_refuses_other_code(self) -> None:
        with mock.patch.object(prep, "SLH_VERIFIER_CODEHASH", PINNED_VERIFIER_CODEHASH):
            self.assertEqual(self.probe().failed, ["slh_verifier"])

    def test_missing_debug_trace_call(self) -> None:
        self.node.errors["debug_traceCall"] = "the method debug_traceCall does not exist/is not available"
        result = self.probe()
        self.assertEqual((result.code, result.failed), (1, ["debug_trace_call"]))
        self.assertIs(result.report["checks"][-1]["detail"]["exposed"], False)

    def test_ignored_state_override(self) -> None:
        self.node.state_overrides = False
        result = self.probe()
        self.assertEqual((result.code, result.failed), (1, ["debug_trace_call"]))
        detail = result.report["checks"][-1]["detail"]
        self.assertEqual((detail["exposed"], detail["stateOverrides"]), (True, False))

    def test_malformed_replies_are_failed_checks(self) -> None:
        bodies = {
            "not json": b"<html>",
            "duplicate member": b'{"jsonrpc":"2.0","id":1,"result":"0x1","result":"0x2a0d2a5a"}',
            "wrong id": json.dumps({"jsonrpc": "2.0", "id": 2, "result": hex(CHAIN_ID)}).encode(),
            "no result": b'{"jsonrpc":"2.0","id":1}',
            "null error": json.dumps({"jsonrpc": "2.0", "id": 1, "error": None, "result": hex(CHAIN_ID)}).encode(),
            "oversized": json.dumps({"jsonrpc": "2.0", "id": 1, "result": "0x" + "f" * 5000}).encode(),
            "leading zero": json.dumps({"jsonrpc": "2.0", "id": 1, "result": "0x0" + hex(CHAIN_ID)[2:]}).encode(),
            "bare list": b"[]",
        }
        for name, body in bodies.items():
            with self.subTest(name):
                self.node.bodies["eth_chainId"] = body
                self.assertEqual(self.probe().failed, ["chain_id"])

    def test_probe_needs_a_successful_call_to_the_override(self) -> None:
        frame = {"type": "CALL", "to": runner.TRACE_PROBE_ACCOUNT, "from": hx(bytes(20)),
                 "input": "0x", "output": runner.TRACE_PROBE_OUTPUT}
        for change in ({"failed": True}, {"status": "0x0"}, {"type": "STATICCALL"}, {"to": hx(ACCOUNT)},
                       {"calls": [frame]}, {"input": "0x12"}):
            with self.subTest(change):
                reply = {"jsonrpc": "2.0", "id": 1, "result": {**frame, **change}}
                self.node.bodies["debug_traceCall"] = json.dumps(reply).encode()
                self.assertEqual(self.probe().failed, ["debug_trace_call"])

    def test_credentials_never_reach_an_output(self) -> None:
        self.node.client = f"Geth at {URL} key={LEAK_QUERY}\n\x1b[31m"
        self.node.errors["debug_traceCall"] = f"forbidden for {LEAK_PATH} on {LEAK_HOST}"
        out = self.dir / "report.json"
        result = self.probe("--out", str(out))
        self.assertEqual((result.code, result.out), (1, ""))
        text = out.read_text(encoding="utf-8")
        self.assert_no_leak(text)
        self.assertNotIn("\\u001b", text)
        self.assertEqual(json.loads(text)["verdict"], "NO_GO")

    def test_transport_failures_are_failed_checks(self) -> None:
        for error in (RpcError(f"cannot reach {URL}"), OSError(URL), ValueError(URL)):
            with self.subTest(type(error).__name__):
                result = self.run_cli(mock.Mock(side_effect=error), "probe-live", "--rpc-url", URL)
                self.assertEqual((result.code, len(result.failed)), (1, 6))

    def test_partial_endpoint_echoes_and_numeric_head(self) -> None:
        endpoint = "https://subdomain123.example.invalid/key=samplepath?query=literal+plus&number=93939812"
        self.node.client = "Geth subdomain123 samplepath literal+plus"
        self.node.bodies["eth_blockNumber"] = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "result": hex(93939812)}
        ).encode()
        self.node.endpoint = endpoint
        result = self.run_cli(self.node, "probe-live", "--rpc-url", endpoint)
        self.assertEqual(result.failed, ["block_number"])
        for value in ("subdomain123", "samplepath", "literal+plus", "93939812"):
            self.assertNotIn(value, result.out + result.err)

    def test_chain_id_subdomain_short_path_and_local_port_do_not_false_nogo(self) -> None:
        cases = (
            ("https://705537178.rpc.example.com/v3/secret123", (), ("secret123", "705537178.rpc.example.com")),
            ("https://rpc.example.com/chain=1?a+b=1&chain=10", (), ("rpc.example.com", "chain=1")),
            ("http://127.0.0.1:8545", ("--allow-insecure-rpc",), ("127.0.0.1:8545", "127.0.0.1")),
        )
        for endpoint, extra, hidden in cases:
            with self.subTest(endpoint):
                self.node = FakeNode()
                self.node.endpoint = endpoint
                if endpoint.endswith(":8545"):
                    self.node.bodies["eth_blockNumber"] = json.dumps(
                        {"jsonrpc": "2.0", "id": 1, "result": hex(8545)}
                    ).encode()
                result = self.run_cli(self.node, "probe-live", "--rpc-url", endpoint, *extra)
                self.assertEqual((result.code, result.report["verdict"]), (0, "GO"), result.err)
                for secret in hidden:
                    self.assertNotIn(secret, result.out + result.err)
        # When found != expected, an echoed subdomain/token must still be rejected as non-public.
        self.node = FakeNode()
        self.node.endpoint = "https://705537178.rpc.example.com/v3/secret123"
        mismatch = self.run_cli(
            self.node, "probe-live", "--rpc-url", self.node.endpoint, "--chain-id", "1"
        )
        self.assertEqual((mismatch.code, mismatch.failed), (1, ["chain_id"]))
        self.assertNotIn("705537178", mismatch.out + mismatch.err)

    def test_invalid_arguments_send_nothing(self) -> None:
        existing = self.write("report.json", "keep")
        cases = {
            "partial shell": self.SHELL_ARGS[:4],
            "same addresses": ("--logic", hx(LOGIC), "--anchor", hx(LOGIC), "--shell", hx(SHELL)),
            "bad address": ("--logic", "0x12", "--anchor", hx(ANCHOR), "--shell", hx(SHELL)),
            "existing output": ("--out", str(existing)),
            "url as output": ("--out", URL),
            "stray url": (URL,),
        }
        for name, argv in cases.items():
            with self.subTest(name):
                self.assertEqual(self.probe(*argv).code, 2)
        self.assertEqual(self.node.requests, [])
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")

    def test_plain_http_needs_the_flag(self) -> None:
        insecure = URL.replace("https://", "http://")
        node = mock.Mock(side_effect=RpcError("offline"))
        self.assertEqual(self.run_cli(node, "probe-live", "--rpc-url", insecure).code, 2)
        node.assert_not_called()
        self.assertEqual(self.run_cli(node, "probe-live", "--rpc-url", insecure, "--allow-insecure-rpc").code, 1)
        node.assert_called()


class PreflightTests(RunnerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.node = FakeNode()
        self.node.trace = good_trace()
        self.bundle = self.write("bundle.json", signed_bundle())
        self.request = self.write("preflight.json", signed_bundle()["preflight"])
        self.trace = self.dir / "trace.json"

    def preflight(self, *argv: str) -> Result:
        return self.run_cli(
            self.node, "run-preflight", "--rpc-url", URL, "--bundle", str(self.bundle),
            "--preflight-json", str(self.request), "--trace-out", str(self.trace), *argv,
        )  # fmt: skip

    def assert_no_go(self, reason: str) -> Result:
        result = self.preflight("--overwrite")
        self.assertEqual((result.code, result.report["verdict"]), (1, "NO_GO"))
        self.assertTrue(any(item.startswith(reason) for item in result.report["reasons"]), result.report["reasons"])
        self.assertNotIn("delegateTarget", result.report)
        return result

    def test_go_saves_the_raw_reply(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": good_trace()}, indent=1).encode()
        self.node.bodies["debug_traceCall"] = body
        result = self.preflight()
        self.assertEqual((result.code, result.report["verdict"], result.report["reasons"]), (0, "GO", []), result.err)
        self.assertEqual(result.report["delegateTarget"], hx(LOGIC))
        self.assertEqual(self.trace.read_bytes(), body)
        trace = {"file": "trace.json", "sha256": hashlib.sha256(body).hexdigest(), "redacted": False}
        self.assertEqual(result.report["trace"], trace)
        self.assertEqual(self.node.methods, ["eth_chainId", "debug_traceCall"])
        self.assertEqual(self.node.requests[1], signed_bundle()["preflight"])
        with contextlib.redirect_stdout(io.StringIO()):
            code = prep.main(["check-trace", "--bundle", str(self.bundle), "--trace", str(self.trace)])
        self.assertEqual(code, 0)

    def test_report_file(self) -> None:
        report = self.dir / "report.json"
        result = self.preflight("--out", str(report))
        self.assertEqual((result.code, result.out), (0, ""))
        self.assertEqual(json.loads(report.read_text(encoding="utf-8"))["verdict"], "GO")

    def test_invalid_opcode(self) -> None:
        self.node.trace["error"] = "invalid opcode: opcode 0xa7 not defined"
        self.assert_no_go("SETSELFDELEGATE_NOT_LIVE")
        self.assertTrue(self.trace.exists())

    def test_inner_revert(self) -> None:
        self.node.trace["calls"][0]["calls"][0]["error"] = "execution reverted"
        self.assert_no_go("INNER_FRAME_ERROR")

    def test_mismatched_trace_calldata(self) -> None:
        for frame in ("top", "delegate"):
            with self.subTest(frame):
                self.node.trace = good_trace()
                target = self.node.trace if frame == "top" else self.node.trace["calls"][0]
                target["input"] = target["input"][:-2] + "ff"
                self.assert_no_go("INPUT_MISMATCH")

    def test_missing_method_saves_the_error_reply(self) -> None:
        self.node.errors["debug_traceCall"] = "method not found"
        self.assert_no_go("NODE_ERROR: method not found")
        self.assertIn("error", json.loads(self.trace.read_text(encoding="utf-8")))

    def test_wrong_chain_sends_no_trace_request(self) -> None:
        self.node.chain_id = "0x1"
        self.assert_no_go("WRONG_CHAIN_ID")
        self.assertEqual(self.node.methods, ["eth_chainId"])
        self.assertFalse(self.trace.exists())

    def test_unusable_reply_saves_nothing(self) -> None:
        good = json.dumps({"jsonrpc": "2.0", "id": 1, "result": good_trace()})
        for body in (b"oops", b"\xff", ('{"id": 1, ' + good[1:]).encode()):
            with self.subTest(body[:20]):
                self.node.bodies["debug_traceCall"] = body
                self.assert_no_go("RPC_FAILURE")
                self.assertFalse(self.trace.exists())

    def test_echoed_credentials_are_redacted_in_the_trace(self) -> None:
        self.trace = self.dir / f"{LEAK_QUERY}.json"
        self.node.trace["note"] = f"traced by {URL}"
        result = self.preflight()
        self.assertEqual((result.code, result.report["trace"]["redacted"]), (0, True))
        self.assert_no_leak(self.trace.read_text(encoding="utf-8"))

    def test_numeric_and_short_credential_echoes(self) -> None:
        self.node.trace["extra"] = [912347891, "prefixAbC789suffix", "encoded/echo"]
        endpoint = URL + "&number=912347891&short=AbC789&value=encoded%2Fecho"

        self.node.endpoint = endpoint
        report = self.dir / "report.json"
        result = self.run_cli(
            self.node, "run-preflight", "--rpc-url", endpoint, "--bundle", str(self.bundle),
            "--preflight-json", str(self.request), "--trace-out", str(self.trace), "--out", str(report),
        )
        self.assertEqual(result.code, 0, result.err)
        for value in ("912347891", "AbC789", "encoded/echo"):
            self.assertNotIn(value, self.trace.read_text() + report.read_text() + result.err)

    def test_redaction_cannot_hide_a_failed_trace(self) -> None:
        self.node.trace["reverted"] = True
        endpoint = URL + "&key=reverted"
        self.node.endpoint = endpoint
        result = self.run_cli(
            self.node, "run-preflight", "--rpc-url", endpoint,
            "--bundle", str(self.bundle), "--preflight-json", str(self.request), "--trace-out", str(self.trace),
        )
        self.assertEqual(result.code, 1)
        self.assertNotIn("delegateTarget", result.report)

    def test_chain_id_subdomain_short_path_and_local_port_do_not_false_nogo(self) -> None:
        cases = (
            ("https://705537178.rpc.example.com/v3/secret123", (), ("secret123", "705537178.rpc.example.com")),
            ("https://rpc.example.com/chain=1?a+b=1&chain=10", (), ("rpc.example.com", "chain=1")),
            ("http://127.0.0.1:8545", ("--allow-insecure-rpc",), ("127.0.0.1:8545", "127.0.0.1")),
        )
        for index, (endpoint, extra, hidden) in enumerate(cases):
            with self.subTest(endpoint):
                self.node = FakeNode()
                self.node.trace = good_trace()
                self.node.endpoint = endpoint
                trace = self.dir / f"trace-{index}.json"
                result = self.run_cli(
                    self.node, "run-preflight", "--rpc-url", endpoint, *extra,
                    "--bundle", str(self.bundle), "--preflight-json", str(self.request), "--trace-out", str(trace),
                )
                self.assertEqual((result.code, result.report["verdict"]), (0, "GO"), result.err)
                self.assertEqual(result.report["delegateTarget"], hx(LOGIC))
                self.assertIs(result.report["trace"]["redacted"], False)
                combined = result.out + result.err + trace.read_text(encoding="utf-8")
                for secret in hidden:
                    self.assertNotIn(secret, combined)

    def test_existing_trace_needs_overwrite(self) -> None:
        self.trace.write_text("keep", encoding="utf-8")
        self.assertEqual(self.preflight().code, 2)
        self.assertEqual(self.trace.read_text(encoding="utf-8"), "keep")
        self.assertEqual(self.node.requests, [])
        self.assertEqual(self.preflight("--overwrite").code, 0)
        self.assertIn("result", json.loads(self.trace.read_text(encoding="utf-8")))

    def test_escaped_seed_schema_and_input_aliases_are_protected(self) -> None:
        encoded = json.dumps({"schema": prep.SEED_SCHEMA, "seeds": []}).replace("/", r"\/")
        for encoding in ("utf-8", "utf-16"):
            self.trace.write_bytes(encoded.encode(encoding))
            self.assertEqual(self.preflight("--overwrite").code, 2)
            self.assertEqual(self.trace.read_bytes(), encoded.encode(encoding))
        alias = self.dir / "alias"
        alias.hardlink_to(self.bundle)
        self.trace = self.dir / "unused"
        self.assertEqual(self.preflight("--overwrite", "--out", str(alias)).code, 2)
        self.assertEqual(self.node.requests, [])

    def test_seed_created_during_rpc_is_preserved(self) -> None:
        seeds = json.dumps({"schema": prep.SEED_SCHEMA, "seeds": []})
        original = self.node.on_debug_traceCall

        def during_call(*args):
            self.trace.write_text(seeds, encoding="utf-8")
            return original(*args)

        with mock.patch.object(self.node, "on_debug_traceCall", during_call):
            self.assertEqual(self.preflight("--overwrite").code, 2)
        self.assertEqual(self.trace.read_text(encoding="utf-8"), seeds)

    def test_overwrite_never_replaces_inputs_or_seeds(self) -> None:
        seeds = self.write("seeds.json", {"schema": prep.SEED_SCHEMA, "seeds": []})
        link = self.dir / "link.json"
        link.symlink_to(self.dir / "elsewhere.json")
        for path in (seeds, self.bundle, self.request, link, self.dir / "missing" / "trace.json"):
            with self.subTest(path.name):
                before = path.read_bytes() if path.exists() else None
                self.trace = path
                self.assertEqual(self.preflight("--overwrite").code, 2)
                self.assertEqual(path.read_bytes() if path.exists() else None, before)
        self.assertEqual(self.node.requests, [])

    def test_request_must_equal_the_bundle_preflight(self) -> None:
        changed = copy.deepcopy(signed_bundle()["preflight"])
        changed["params"][2]["stateOverrides"] = {}
        text = json.dumps(signed_bundle()["preflight"])
        mutation = {**signed_bundle()["preflight"], "method": "eth_sendTransaction"}
        for document in (changed, mutation, {}, [], "not json", '{"id": 1, ' + text[1:]):
            with self.subTest(str(document)[:20]):
                self.write("preflight.json", document)
                self.assertEqual(self.preflight().code, 2)
        self.assertEqual(self.node.requests, [])

    def test_tampered_bundle(self) -> None:
        for path, value in (
            (("schema",), "other"), (("chainId",), 1), (("account",), hx(SHELL)), (("type4",), None),
            (("type4", "to"), hx(SHELL)), (("migrate", "calldata"), "0x00"),
        ):  # fmt: skip
            with self.subTest(path):
                bundle = copy.deepcopy(signed_bundle())
                parent = functools.reduce(lambda node, key: node[key], path[:-1], bundle)
                parent[path[-1]] = value
                self.write("bundle.json", bundle)
                self.assertEqual(self.preflight().code, 2)
        self.assertEqual(self.node.requests, [])

    def test_overwrite_restores_both_files_if_report_changed(self) -> None:
        self.trace.write_text("original")
        report = self.write("report", "old")
        original = self.node.on_debug_traceCall
        seeds = json.dumps({"schema": prep.SEED_SCHEMA, "seeds": []})

        def during_call(*args):
            report.write_text(seeds)
            return original(*args)

        with mock.patch.object(self.node, "on_debug_traceCall", during_call):
            self.assertEqual(self.preflight("--overwrite", "--out", str(report)).code, 2)
        self.assertEqual(self.trace.read_text(), "original")
        self.assertEqual(report.read_text(), seeds)
        self.assertEqual(list(self.dir.glob(".hegota-*")), [])


class CaptureProofTests(RunnerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.bundle = self.write("bundle.json", signed_bundle())
        self.node = FakeNode().mine_day0()
        self.out_dir = self.dir / "proof"

    def capture(self, endpoint: str = URL, extra_args: tuple[str, ...] = (), **changes: str) -> Result:
        options = {
            "--bundle": str(self.bundle),
            "--migrate-tx": MIGRATE_TX,
            "--spend-tx": SPEND_TX,
            "--ecrecover-hash": hx(PROBE_HASH),
            "--ecrecover-sig": hx(PROBE_SIGNATURE),
            "--out-dir": str(self.out_dir),
        }
        options.update({"--" + key.replace("_", "-"): value for key, value in changes.items()})
        argv = [item for option in options.items() for item in option]
        self.node.endpoint = endpoint
        return self.run_cli(self.node, "capture-proof", "--rpc-url", endpoint, *extra_args, *argv)

    def assert_fails(self, *names: str) -> Result:
        result = self.capture()
        self.assertEqual((result.code, result.report["verdict"]), (1, "NO_GO"))
        self.assertEqual(result.failed, list(names), result.err)
        self.assertFalse(self.out_dir.exists())
        return result

    def test_pass_writes_the_proof(self) -> None:
        result = self.capture()
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(result.report["files"], ["receipts.json", "SUMMARY.md"])
        self.assertEqual(sorted(path.name for path in self.out_dir.iterdir()), ["SUMMARY.md", "receipts.json"])
        proof = json.loads((self.out_dir / "receipts.json").read_text(encoding="utf-8"))
        self.assertEqual((proof["verdict"], proof["chainId"], proof["rpc"]), ("PASS", CHAIN_ID, "<redacted>"))
        self.assertEqual((proof["migration"]["txHash"], proof["migration"]["blockNumber"]), (MIGRATE_TX, MIGRATE_BLOCK))
        self.assertEqual((proof["pqSpend"]["txHash"], proof["pqSpend"]["blockNumber"]), (SPEND_TX, SPEND_BLOCK))
        self.assertEqual(proof["migration"]["gasUsed"], 4_112_212)
        self.assertEqual((proof["accountCode"]["kind"], proof["accountCode"]["delegate"]), ("eip7851", hx(ANCHOR)))
        self.assertEqual(proof["accountCode"]["atMigrationBlock"], "verified")
        self.assertEqual((proof["ecRecover"]["result"], proof["ecRecover"]["eip8151Restricted"]), ("empty", True))
        self.assertLessEqual(set(self.node.methods), runner.READ_ONLY_METHODS)
        summary = (self.out_dir / "SUMMARY.md").read_text(encoding="utf-8")
        for expected in (MIGRATE_TX, SPEND_TX, "4,112,212", self.node.client, hx(ACCOUNT), "`<redacted>`"):
            self.assertIn(expected, summary)

    def test_output_is_deterministic(self) -> None:
        self.assertEqual(self.capture().code, 0)
        other = self.dir / "nested" / "proof"
        self.assertEqual(self.capture(out_dir=str(other)).code, 0)
        for name in ("receipts.json", "SUMMARY.md"):
            self.assertEqual((self.out_dir / name).read_bytes(), (other / name).read_bytes())

    def test_proof_holds_no_credential_and_no_signature(self) -> None:
        self.node.client = f"Geth|`{LEAK_HOST}` {URL}"
        self.assertEqual(self.capture().code, 0)
        for path in self.out_dir.iterdir():
            text = path.read_text(encoding="utf-8")
            self.assert_no_leak(text)
            self.assertNotIn(PROBE_SIGNATURE[:32].hex(), text)

    def test_bad_receipt_or_transaction(self) -> None:
        cases = (
            ("receipts", "status", "0x0"),
            ("receipts", "status", None),
            ("receipts", "gasUsed", "0x0"),
            ("receipts", "gasUsed", "0x0G"),
            ("receipts", "gasUsed", 21000),
            ("receipts", "blockNumber", "0x063"),
            ("receipts", "blockHash", "0x" + "00" * 32),
            ("receipts", "transactionHash", "0x" + "00" * 32),
            ("receipts", "to", hx(SHELL)),
            ("receipts", "from", hx(SHELL)),
            ("receipts", "from", None),
            ("receipts", "type", "0x1"),
            ("txs", "from", None),
            ("txs", "from", "not a sender"),
            ("txs", "from", hx(bytes(20))),
            ("txs", "chainId", None),
            ("txs", "to", None),
            ("txs", "input", "0x"),
            ("txs", "input", "0xabc"),
            ("txs", "chainId", "0x1"),
            ("txs", "blockNumber", None),
        )
        for tx_hash, name in ((MIGRATE_TX, "migration"), (SPEND_TX, "pq_spend")):
            for table, key, value in cases:
                with self.subTest(name, table=table, key=key, value=value):
                    self.node = FakeNode().mine_day0()
                    getattr(self.node, table)[tx_hash][key] = value
                    self.assert_fails(name, "spend_after_migration")

    def test_credential_echo_as_a_block_hash_cannot_be_published(self) -> None:
        value = "abc123de" * 4
        for table in (self.node.receipts, self.node.txs):
            table[SPEND_TX]["blockHash"] = "0x" + value + "99" * 16
        result = self.capture(endpoint=URL + "&extra=" + value)
        self.assertEqual(result.code, 1)
        self.assertNotIn(value, result.out + result.err)
        self.assertFalse(self.out_dir.exists())

    def test_chain_id_subdomain_short_path_and_local_port_do_not_false_nogo(self) -> None:
        cases = (
            ("https://705537178.rpc.example.com/v3/secret123", (), ("secret123", "705537178.rpc.example.com")),
            ("https://rpc.example.com/chain=1?a+b=1&chain=10", (), ("rpc.example.com", "chain=1")),
            ("http://127.0.0.1:8545", ("--allow-insecure-rpc",), ("127.0.0.1:8545", "127.0.0.1")),
        )
        for index, (endpoint, extra, hidden) in enumerate(cases):
            with self.subTest(endpoint):
                self.node = FakeNode().mine_day0()
                out_dir = self.dir / f"proof-{index}"
                result = self.capture(endpoint=endpoint, extra_args=extra, out_dir=str(out_dir))
                self.assertEqual((result.code, result.report["verdict"]), (0, "PASS"), result.err)
                proof_text = (out_dir / "receipts.json").read_text(encoding="utf-8")
                summary_text = (out_dir / "SUMMARY.md").read_text(encoding="utf-8")
                for secret in hidden:
                    self.assertNotIn(secret, result.out + result.err + proof_text + summary_text)

    def test_swapped_calldata(self) -> None:
        first, second = self.node.txs[MIGRATE_TX], self.node.txs[SPEND_TX]
        first["input"], second["input"] = second["input"], first["input"]
        self.assert_fails("migration", "pq_spend", "spend_after_migration")

    def test_unknown_or_pending_transaction(self) -> None:
        del self.node.receipts[SPEND_TX]
        self.assert_fails("pq_spend", "spend_after_migration")
        del self.node.txs[SPEND_TX]
        self.assert_fails("pq_spend", "spend_after_migration")

    def test_migration_must_follow_the_type4_template(self) -> None:
        good = self.node.txs[MIGRATE_TX]["authorizationList"][0]
        for changes in (
            {"type": "0x2"},
            {"nonce": "0x6"},
            {"nonce": None},
            {"from": hx(RELAYER)},
            {"authorizationList": []},
            {"authorizationList": [good, good]},
            {"authorizationList": [{**good, "address": hx(ANCHOR)}]},
            {"authorizationList": [{**good, "nonce": "0x7"}]},
            {"authorizationList": [{**good, "chainId": "0x0"}]},
            {"authorizationList": [{**good, "r": None}]},
            {"authorizationList": [{**good, "yParity": "0x2"}]},
            {"authorizationList": [{**good, "yParity": hex(1 - int(good["yParity"], 16))}]},
            {"authorizationList": [{**good, "s": hex(k1.N - int(good["s"], 16)),
                                     "yParity": hex(1 - int(good["yParity"], 16))}]},
        ):
            with self.subTest(str(changes)[:60]):
                self.node = FakeNode().mine_day0()
                self.node.txs[MIGRATE_TX].update(changes)
                self.assert_fails("migration", "spend_after_migration")

    def test_spend_must_be_relayed(self) -> None:
        self.node.txs[SPEND_TX]["from"] = hx(ACCOUNT)
        self.node.receipts[SPEND_TX]["from"] = hx(ACCOUNT)
        self.assert_fails("pq_spend", "spend_after_migration")

    def test_null_nonces_cannot_prove_the_template(self) -> None:
        bundle = copy.deepcopy(signed_bundle())
        bundle["type4"]["txNonce"] = None
        bundle["type4"]["authorizationList"][0]["nonce"] = None
        self.write("bundle.json", bundle)
        self.assert_fails("migration", "spend_after_migration")

    def test_spend_must_follow_the_migration(self) -> None:
        bundle = signed_bundle()
        before, same = MIGRATE_BLOCK - 1, MIGRATE_BLOCK
        for block, index, fails in ((before, "0x9", True), (same, "0x0", True), (same, "0x1", True),
                                    (same, "0x2", False)):
            with self.subTest(block=block, index=index):
                self.node.mine(SPEND_TX, RELAYER, bundle["postMigration"]["pqSpend"]["calldata"], block)
                for table in (self.node.txs, self.node.receipts):
                    table[SPEND_TX]["transactionIndex"] = index
                if fails:
                    self.assert_fails("spend_after_migration")
                else:
                    self.assertEqual(self.capture().code, 0)

    def test_block_hash_and_height_must_agree_across_receipts(self) -> None:
        for table in (self.node.txs, self.node.receipts):
            table[SPEND_TX].update(blockNumber=hex(MIGRATE_BLOCK), transactionIndex="0x2")
        self.assert_fails("spend_after_migration")

    def test_historical_code_transport_failure_is_not_pruned_state(self) -> None:
        original = self.node.on_eth_getCode

        def get_code(address, block):
            if block != "latest":
                raise TimeoutError()
            return original(address, block)

        with mock.patch.object(self.node, "on_eth_getCode", get_code):
            self.assert_fails("account_code")

    def test_account_code_must_be_the_anchor_indicator(self) -> None:
        shell, anchor = SHELL.hex(), ANCHOR.hex()
        wrong = ("0xef0100" + shell, "0xef0100" + anchor, "0xef0101" + shell, "0xef0101" + anchor[:-2], "0x", "0xe")
        for code in wrong:
            with self.subTest(code):
                self.node = FakeNode().mine_day0()
                self.node.account_code["latest"] = code
                self.assert_fails("account_code")

    def test_account_code_at_the_migration_block(self) -> None:
        self.node.account_code[hex(MIGRATE_BLOCK)] = "0xef0100" + SHELL.hex()
        self.assert_fails("account_code")
        del self.node.account_code[hex(MIGRATE_BLOCK)]
        self.assertEqual(self.capture().code, 0)
        proof = json.loads((self.out_dir / "receipts.json").read_text(encoding="utf-8"))
        self.assertEqual(proof["accountCode"]["atMigrationBlock"], "unavailable")
        self.assertIn("only the head was checked", (self.out_dir / "SUMMARY.md").read_text(encoding="utf-8"))

    def test_ecrecover_still_returns_the_old_address(self) -> None:
        self.node.restricted = False
        detail = self.assert_fails("ecrecover").report["checks"][-1]["detail"]
        self.assertEqual((detail["result"], detail["eip8151Restricted"]), ("account", False))

    def test_empty_ecrecover_needs_an_answering_precompile(self) -> None:
        self.node.blind_ecrecover = True
        detail = self.assert_fails("ecrecover").report["checks"][-1]["detail"]
        self.assertEqual((detail["result"], detail["controlAnswered"]), ("empty", False))

    def test_control_must_return_the_exact_other_signer(self) -> None:
        with mock.patch.object(self.node, "on_eth_call", side_effect=["0x", hx(bytes(12) + RELAYER)]):
            self.assert_fails("ecrecover")

    def test_wrong_chain(self) -> None:
        self.node.chain_id = "0x1"
        self.assert_fails("chain_id")

    def test_rpc_errors_fail_closed(self) -> None:
        for method, names in (
            ("eth_chainId", ["chain_id"]),
            ("web3_clientVersion", ["client_version"]),
            ("eth_getCode", ["account_code"]),
            ("eth_call", ["ecrecover"]),
            ("eth_getTransactionReceipt", ["migration", "pq_spend", "spend_after_migration"]),
        ):
            with self.subTest(method):
                self.node = FakeNode().mine_day0()
                self.node.errors[method] = f"unavailable at {URL}"
                self.assert_fails(*names)

    def test_invalid_arguments_send_nothing(self) -> None:
        other_key, _ = k1.keypair(b"hegota-runner-test/stranger")
        cases = (
            {"migrate_tx": "0x12"},
            {"migrate_tx": "0x" + "zz" * 32},
            {"spend_tx": MIGRATE_TX},
            {"ecrecover_hash": "0x" + "00" * 31},
            {"ecrecover_hash": hx(keccak(b"another hash"))},
            {"ecrecover_sig": hx(PROBE_SIGNATURE[:64])},
            {"ecrecover_sig": hx(PROBE_SIGNATURE[:64] + b"\x02")},
            {"ecrecover_sig": hx(bytes(64) + b"\x1b")},
            {"ecrecover_sig": hx(sign_probe(other_key, PROBE_HASH))},
            {"bundle": str(self.dir / "missing.json")},
            {"out_dir": str(self.bundle)},
        )
        for changes in cases:
            with self.subTest(str(changes)[:60]):
                self.assertEqual(self.capture(**changes).code, 2)
        self.assertEqual(self.node.requests, [])
        self.assertFalse(self.out_dir.exists())

    def test_existing_proof_is_never_replaced(self) -> None:
        self.out_dir.mkdir()
        (self.out_dir / "SUMMARY.md").write_text("keep", encoding="utf-8")
        self.assertEqual(self.capture().code, 2)
        self.assertEqual(self.node.requests, [])
        self.assertEqual([path.name for path in self.out_dir.iterdir()], ["SUMMARY.md"])
        self.assertEqual((self.out_dir / "SUMMARY.md").read_text(encoding="utf-8"), "keep")

    def test_a_failed_write_leaves_no_partial_proof(self) -> None:
        link = os.link

        def fail_on_summary(source: Any, target: Any) -> None:
            if Path(target).name == "SUMMARY.md":
                raise OSError("disk full")
            link(source, target)

        with mock.patch.object(runner.os, "link", fail_on_summary):
            result = self.capture()
        self.assertEqual((result.code, result.out), (2, ""))
        self.assertEqual(list(self.out_dir.iterdir()), [])

    def test_a_failed_report_rolls_back_both_proof_files(self) -> None:
        with mock.patch.object(runner, "_emit", side_effect=BrokenPipeError):
            self.assertEqual(self.capture().code, 2)
        self.assertEqual(list(self.out_dir.iterdir()), [])

    def test_staging_cleanup_failure_cannot_leave_a_pass(self) -> None:
        unlink = Path.unlink
        failed = False

        def fail_once(path, **kwargs):
            nonlocal failed
            if not failed and path.suffix == ".tmp":
                failed = True
                raise OSError("cleanup failed")
            unlink(path, **kwargs)

        with mock.patch.object(Path, "unlink", fail_once):
            result = self.capture()
        self.assertEqual((result.code, result.out), (2, ""))
        self.assertEqual(list(self.out_dir.iterdir()), [])


class PrimitiveTests(RunnerTestCase):
    REQUEST = b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'

    def test_recover_signer_matches_the_oracle(self) -> None:
        for i in range(4):
            key, address = k1.keypair(bytes([i]))
            digest = keccak(bytes([i]))
            signature = sign_probe(key, digest)
            r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big")
            self.assertEqual(runner.recover_signer(digest, signature), address)
            parity = signature[64] - 27
            low_v = signature[:64] + bytes([parity])
            self.assertEqual(runner.recover_signer(digest, low_v), address)
            high_s = signature[:32] + (k1.N - s).to_bytes(32, "big") + bytes([28 - parity])
            self.assertEqual(runner.recover_signer(digest, high_s), address)
            flipped = signature[:64] + bytes([28 - parity])
            self.assertEqual(runner.recover_signer(digest, flipped), k1.recover(digest, r, s, 1 - parity))
        self.assertIsNone(runner.recover_signer(PROBE_HASH, bytes(64) + b"\x1b"))

    def test_client_refuses_other_methods(self) -> None:
        self.assertEqual(runner.READ_ONLY_METHODS, {
            "eth_chainId", "eth_blockNumber", "eth_getCode", "web3_clientVersion", "debug_traceCall",
            "eth_call", "eth_getTransactionByHash", "eth_getTransactionReceipt",
        })
        node = FakeNode()
        for method in ("eth_sendRawTransaction", "eth_sendTransaction", "eth_sign", "debug_setHead"):
            with self.subTest(method), self.assertRaises(RpcError):
                runner.RpcClient(URL, node).call(method, [])
        self.assertEqual(node.requests, [])

    def test_transport_refuses_non_read_only_wire_bodies_before_http(self) -> None:
        for body in (
            b'{"method":"eth_sendTransaction"}',
            b'{"method":"eth_sendTransaction","method":"eth_chainId"}',
            b'[{"method":"eth_chainId"},{"method":"eth_sign"}]',
            b'{"method":[]}',
        ):
            with self.subTest(body), self.assertRaises(RpcError):
                runner.http_transport(URL, body)

    def test_http_transport_errors(self) -> None:
        error_reply = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "no"}}).encode()

        def refuse(status: int, body: bytes) -> urllib.error.HTTPError:
            return urllib.error.HTTPError(URL, status, URL, Message(), io.BytesIO(body))

        for failure, expected in (
            (refuse(302, b""), "redirect rejected"),
            (refuse(502, b"<html>"), "HTTP status 502"),
            (refuse(500, b'{"jsonrpc":"2.0","id":1,"result":"0x1"}'), "HTTP status 500"),
            (urllib.error.URLError(URL), "transport failure (URLError)"),
            (TimeoutError(URL), "transport failure (TimeoutError)"),
        ):
            with self.subTest(expected), mock.patch.object(runner._OPENER, "open", side_effect=failure):
                with self.assertRaises(RpcError) as raised:
                    runner.http_transport(URL, self.REQUEST)
                self.assertEqual(str(raised.exception), expected)
        with mock.patch.object(runner._OPENER, "open", side_effect=refuse(404, error_reply)):
            self.assertEqual(runner.http_transport(URL, self.REQUEST), error_reply)

    def test_http_transport_bounds_the_reply(self) -> None:
        with mock.patch.object(runner, "MAX_REPLY_BYTES", 4):
            for body, accepted in ((b"1234", True), (b"12345", False)):
                with mock.patch.object(runner._OPENER, "open", return_value=io.BytesIO(body)):
                    if accepted:
                        self.assertEqual(runner.http_transport(URL, self.REQUEST), body)
                    else:
                        with self.assertRaises(RpcError):
                            runner.http_transport(URL, self.REQUEST)

    def test_redirects_are_not_followed(self) -> None:
        headers = Message()
        headers["Location"] = "https://elsewhere.example.invalid/"
        request = urllib.request.Request("https://node.example.invalid/", data=b"{}")
        self.assertIsNone(runner._NoRedirect().http_error_302(request, io.BytesIO(), 302, "Found", headers))

    def test_imports_are_standard_library_or_repository(self) -> None:
        tree = ast.parse(Path(runner.__file__).read_text(encoding="utf-8"))
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots - set(sys.stdlib_module_names) - {"__future__"}, {"scripts"})


if __name__ == "__main__":
    unittest.main()
