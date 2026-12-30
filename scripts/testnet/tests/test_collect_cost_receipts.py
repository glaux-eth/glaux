"""Offline tests for the live cost-comparison receipt collector."""

from __future__ import annotations

import copy
import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from itertools import count
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from scripts.bundler.probe_bundler import TransportError
from scripts.testnet import collect_cost_receipts as collector
from scripts.testnet.qualify_network import RpcError
from scripts.tools import compare_glaux_safe_eoa as comparator

ETHEREUM = 11155111
ARBITRUM = 421614
BASE = 84532
OP = 11155420
CHAINS = (ETHEREUM, ARBITRUM, BASE, OP)
URLS = {chain_id: f"https://node-{chain_id}.example.invalid/v3/chainkey{chain_id}" for chain_id in CHAINS}
# Fake, low-entropy endpoint parts that must never reach stderr, stdout or an output file.
LEAK_PATH = "pathsecret-pathsecret"
LEAK_QUERY = "querysecret-querysecret"
LEAK_PASS = "hunterhunter2"
LEAK_HOST = "leaky.example.invalid"
LEAK_URL = f"https://leaky-user:{LEAK_PASS}@{LEAK_HOST}/v3/{LEAK_PATH}?apikey={LEAK_QUERY}"
LEAKS = (LEAK_PATH, LEAK_QUERY, LEAK_PASS, LEAK_HOST)
BLOCK_HASH = "0x" + "bc" * 32
CALLDATA = "0x" + "ab" * 100
GAS_USED = 65_000
GAS_PRICE = 1_000_000_007
L1_FEE = 12_345
RECEIPT_KEYS = {
    "wallet", "operation", "tx_hash", "block_number", "gas_used", "effective_gas_price_wei", "calldata_bytes",
}
DROP = object()
HASHES = count(1)


@pytest.fixture(autouse=True)
def forbid_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", Mock(side_effect=AssertionError("unexpected HTTP")))


def _result(value: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "result": value}


class FakeNode:
    """A JSON-RPC node that answers from fixed tables and records every request."""

    def __init__(self, chain_id: int | str) -> None:
        self.chain_id = hex(chain_id) if isinstance(chain_id, int) else chain_id
        self.txs: dict[str, Any] = {}
        self.receipts: dict[str, Any] = {}
        self.calls: list[tuple[str, list[Any]]] = []

    def __call__(self, method: str, params: list[Any]) -> dict[str, Any]:
        self.calls.append((method, params))
        if method == "eth_chainId":
            return _result(self.chain_id)
        if method == "eth_getTransactionByHash":
            return _result(self.txs.get(params[0]))
        if method == "eth_getTransactionReceipt":
            return _result(self.receipts.get(params[0]))
        raise AssertionError(f"unexpected RPC method {method}")

    @property
    def methods(self) -> list[str]:
        return [method for method, _ in self.calls]


def _merge(base: dict[str, Any], overrides: dict[str, Any] | None) -> dict[str, Any]:
    merged = {**base, **(overrides or {})}
    return {key: value for key, value in merged.items() if value is not DROP}


def _add(
    node: FakeNode,
    chain_id: int,
    wallet: str = "glaux",
    operation: str = "spend",
    *,
    tx: dict[str, Any] | None = None,
    receipt: dict[str, Any] | None = None,
    tx_hash: str | None = None,
) -> dict[str, str]:
    """Register a mined transaction and its receipt on `node`; return its manifest entry."""
    tx_hash = tx_hash or f"0x{next(HASHES):064x}"
    key = tx_hash.lower()
    block = hex(4_000_000 + len(node.txs))
    node.txs[key] = _merge({
        "hash": tx_hash,
        "blockNumber": block,
        "blockHash": BLOCK_HASH,
        "chainId": hex(chain_id),
        "input": CALLDATA,
        "gasPrice": hex(GAS_PRICE),
    }, tx)
    fields: dict[str, Any] = {
        "transactionHash": tx_hash,
        "blockNumber": block,
        "blockHash": BLOCK_HASH,
        "status": "0x1",
        "gasUsed": hex(GAS_USED),
        "effectiveGasPrice": hex(GAS_PRICE),
    }
    if chain_id in (BASE, OP):
        fields["l1Fee"] = hex(L1_FEE)
    if chain_id == ARBITRUM:
        fields["gasUsedForL1"] = hex(1_234)
    node.receipts[key] = _merge(fields, receipt)
    return {"wallet": wallet, "operation": operation, "tx_hash": tx_hash}


def _factory(
    nodes: dict[str, Callable[[str, list[Any]], Any]], opened: list[tuple[str, float]] | None = None
) -> collector.TransportFactory:
    def factory(url: str, timeout: float) -> Callable[[str, list[Any]], Any]:
        if opened is not None:
            opened.append((url, timeout))
        return nodes[url]

    return factory


def _collect(chain_id: int, node: FakeNode, *rows: dict[str, str], allow_zero_l1_fee: bool = False) -> dict:
    chains = collector.load_manifest({"chains": [{"chain_id": chain_id, "txs": list(rows)}]})
    return collector.collect(
        chains, {chain_id: URLS[chain_id]},
        transport_factory=_factory({URLS[chain_id]: node}), allow_zero_l1_fee=allow_zero_l1_fee,
    )


def _collect_one(
    chain_id: int,
    *,
    tx: dict[str, Any] | None = None,
    receipt: dict[str, Any] | None = None,
    allow_zero_l1_fee: bool = False,
    **entry: Any,
) -> dict[str, Any]:
    node = FakeNode(chain_id)
    row = _add(node, chain_id, tx=tx, receipt=receipt, **entry)
    return _collect(chain_id, node, row, allow_zero_l1_fee=allow_zero_l1_fee)["chains"][0]["receipts"][0]


def _four_chain_world(*, op_stack_l1_fee: bool = True) -> tuple[dict[str, Any], dict[str, FakeNode]]:
    """Every wallet and operation on all four networks, with one RPC URL per chain in the manifest."""
    nodes = {URLS[chain_id]: FakeNode(chain_id) for chain_id in CHAINS}
    chains = []
    for chain_id in CHAINS:
        node = nodes[URLS[chain_id]]
        receipt = None if op_stack_l1_fee or chain_id not in (BASE, OP) else {"l1Fee": DROP}
        txs = [
            _add(node, chain_id, wallet, operation, receipt=receipt)
            for operation in comparator.OPERATIONS
            for wallet in comparator.WALLETS
        ]
        fork = "glamsterdam" if chain_id == OP else "osaka"
        chains.append({"chain_id": chain_id, "execution_fork": fork, "rpc_url": URLS[chain_id], "txs": txs})
    return {"chains": chains}, nodes


def _write_json(path: Path, value: Any) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _assert_no_secret(*texts: str) -> None:
    for text in texts:
        for leak in LEAKS:
            assert leak.lower() not in text.lower()


# Happy path and round trip into the comparison tool.


def test_four_chain_collection_round_trips_into_the_comparator() -> None:
    manifest, nodes = _four_chain_world()
    chains = collector.load_manifest(manifest)
    bundle = collector.collect(chains, collector.resolve_rpc_urls(chains, {}), transport_factory=_factory(nodes))

    assert bundle == comparator.normalize_bundle(bundle)
    assert [chain["chain_id"] for chain in bundle["chains"]] == sorted(CHAINS)
    by_chain = {chain["chain_id"]: chain for chain in bundle["chains"]}
    assert by_chain[OP]["execution_fork"] == "glamsterdam"
    assert by_chain[ETHEREUM]["execution_fork"] == "osaka"
    for chain_id in CHAINS:
        receipts = by_chain[chain_id]["receipts"]
        assert len(receipts) == len(comparator.OPERATIONS) * len(comparator.WALLETS)
        for row in receipts:
            assert set(row) == RECEIPT_KEYS | {"l1_fee_wei"}
            assert row["gas_used"] == GAS_USED
            assert row["effective_gas_price_wei"] == GAS_PRICE
            assert row["calldata_bytes"] == 100
            assert row["block_number"] >= 4_000_000
            assert row["l1_fee_wei"] == (L1_FEE if chain_id in (BASE, OP) else 0)

    for node in nodes.values():
        assert node.methods[0] == "eth_chainId"
        assert node.methods.count("eth_chainId") == 1
        assert set(node.methods) <= collector.READ_ONLY_METHODS

    report = comparator.compare(bundle)
    assert [chain["network"] for chain in report["chains"]] == [comparator.NETWORKS[c] for c in sorted(CHAINS)]
    base = next(chain for chain in report["chains"] if chain["chain_id"] == BASE)
    spend = next(row for row in base["comparisons"] if row["operation"] == "spend")
    assert spend["total_fee_wei"]["glaux"] == GAS_USED * GAS_PRICE + L1_FEE
    assert spend["glaux_over_eoa"] == {"numerator": 1, "denominator": 1}
    arbitrum = next(chain for chain in report["chains"] if chain["chain_id"] == ARBITRUM)
    assert all(row["l1_fee_wei"] == 0 and not row["l1_fee_assumed_zero"] for row in arbitrum["receipts"])

    markdown = comparator.markdown(report)
    for chain_id, network in comparator.NETWORKS.items():
        assert f"## {network} ({chain_id})" in markdown
    assert "(assumed)" not in markdown


@pytest.mark.parametrize(("manifest_version", "version_args", "expected"), [
    (None, [], "v0.6.0"),
    (None, ["--protocol-version", "v0.15.0"], "v0.15.0"),
    ("0.15.0", [], "v0.15.0"),
    ("v0.6.0", ["--protocol-version", "v0.15.0"], "v0.15.0"),
])
def test_cli_writes_bundle_and_reports_that_the_comparator_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
    manifest_version: str | None, version_args: list[str], expected: str,
) -> None:
    manifest, nodes = _four_chain_world()
    if manifest_version is not None:
        manifest["protocol_version"] = manifest_version
    manifest_path = _write_json(tmp_path / "manifest.json", manifest)
    out, report_json, report_md = tmp_path / "bundle.json", tmp_path / "report.json", tmp_path / "report.md"
    out.write_text("stale\n", encoding="utf-8")

    status = collector.main(
        [
            "--manifest", str(manifest_path), "--out", str(out),
            "--report-json", str(report_json), "--report-md", str(report_md), *version_args,
        ],
        transport_factory=_factory(nodes),
    )
    captured = capsys.readouterr()

    assert status == 0, captured.err
    assert captured.out == ""
    assert "collected 60 receipts on 4 chains" in captured.err
    bundle = json.loads(out.read_text(encoding="utf-8"))
    assert bundle == comparator.normalize_bundle(bundle)
    if manifest_version is None and not version_args:
        assert set(bundle) == {"chains"}
    else:
        assert bundle["protocol_version"] == expected
    assert json.loads(report_json.read_text(encoding="utf-8"))["glaux_version"] == expected
    markdown = report_md.read_text(encoding="utf-8")
    assert markdown.splitlines()[0] == f"# Live receipt costs for Glaux {expected}, EOA and Safe 2-of-3"
    assert f"| Spend | Glaux {expected} |" in markdown
    if expected == "v0.15.0":
        assert "v0.6.0" not in markdown
    check = ["--input", str(out), "--json-out", str(report_json), "--md-out", str(report_md), "--check"]
    assert comparator.main(check) == 0
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "bundle.json", "manifest.json", "report.json", "report.md",
    ]
    written = "".join(path.read_text(encoding="utf-8") for path in (out, report_json, report_md))
    assert "example.invalid" not in written
    assert "chainkey" not in written


def test_cli_prints_the_bundle_without_out(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    node = FakeNode(ETHEREUM)
    row = _add(node, ETHEREUM)
    manifest_path = _write_json(
        tmp_path / "manifest.json", {"chains": [{"chain_id": ETHEREUM, "rpc_url": LEAK_URL, "txs": [row]}]}
    )

    status = collector.main(["--manifest", str(manifest_path)], transport_factory=_factory({LEAK_URL: node}))
    captured = capsys.readouterr()

    assert status == 0, captured.err
    _assert_no_secret(captured.out, captured.err)
    bundle = json.loads(captured.out)
    assert bundle == comparator.normalize_bundle(bundle)
    assert bundle["chains"][0]["receipts"][0]["tx_hash"] == row["tx_hash"]
    assert bundle["chains"][0]["receipts"][0]["l1_fee_wei"] == 0
    assert sorted(path.name for path in tmp_path.iterdir()) == ["manifest.json"]


def test_tx_hash_comparison_is_case_insensitive() -> None:
    upper = "0x" + "AB" * 32
    row = _collect_one(BASE, tx_hash=upper)
    assert row["tx_hash"] == upper.lower()


def test_empty_input_has_zero_calldata_bytes() -> None:
    assert _collect_one(ETHEREUM, tx={"input": "0x"})["calldata_bytes"] == 0
    assert _collect_one(ETHEREUM, tx={"input": "0xABcd"})["calldata_bytes"] == 2


def test_gas_price_falls_back_to_the_transaction_only_without_effective_gas_price() -> None:
    row = _collect_one(ETHEREUM, tx={"type": "0x0", "gasPrice": hex(7)}, receipt={"effectiveGasPrice": DROP})
    assert row["effective_gas_price_wei"] == 7
    row = _collect_one(ETHEREUM, tx={"type": "0x2", "gasPrice": hex(7), "maxFeePerGas": hex(GAS_PRICE * 2)})
    assert row["effective_gas_price_wei"] == GAS_PRICE
    with pytest.raises(collector.CollectionError, match="gasPrice"):
        _collect_one(ETHEREUM, tx={"gasPrice": DROP}, receipt={"effectiveGasPrice": DROP})
    with pytest.raises(collector.CollectionError, match="effectiveGasPrice"):
        _collect_one(ETHEREUM, receipt={"effectiveGasPrice": None})


def test_uint64_boundary_is_accepted() -> None:
    row = _collect_one(ETHEREUM, receipt={"gasUsed": hex(2**64 - 1)})
    assert row["gas_used"] == 2**64 - 1


# RPC URL precedence and redaction.


@pytest.mark.parametrize(
    "manifest_url", ["https://manifest.example.invalid/v3/manifestkey", "http://insecure.invalid/"]
)
def test_cli_rpc_override_takes_precedence_over_the_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], manifest_url: str
) -> None:
    node = FakeNode(BASE)
    row = _add(node, BASE)
    override = "https://override.example.invalid/v3/overridekey"
    manifest_path = _write_json(
        tmp_path / "manifest.json", {"chains": [{"chain_id": BASE, "rpc_url": manifest_url, "txs": [row]}]}
    )
    opened: list[tuple[str, float]] = []

    status = collector.main(
        ["--manifest", str(manifest_path), "--rpc", f"{BASE}={override}", "--timeout", "7.5"],
        transport_factory=_factory({override: node}, opened),
    )

    assert status == 0, capsys.readouterr().err
    assert opened == [(override, 7.5)]


def test_cli_uses_the_manifest_rpc_url_without_an_override(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    node = FakeNode(BASE)
    row = _add(node, BASE)
    manifest_path = _write_json(
        tmp_path / "manifest.json", {"chains": [{"chain_id": BASE, "rpc_url": URLS[BASE], "txs": [row]}]}
    )
    opened: list[tuple[str, float]] = []

    status = collector.main(["--manifest", str(manifest_path)], transport_factory=_factory({URLS[BASE]: node}, opened))

    assert status == 0, capsys.readouterr().err
    assert opened == [(URLS[BASE], collector.DEFAULT_TIMEOUT_SECONDS)]


def _raising_transport(method: str, params: list[Any]) -> dict[str, Any]:
    raise TransportError(f"connection refused by {LEAK_URL} ({LEAK_PATH}, {LEAK_PASS})")


def _echoing_transport(method: str, params: list[Any]) -> dict[str, Any]:
    message = f"invalid api key {LEAK_PATH} for {LEAK_URL}; query {LEAK_QUERY}"
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": message}}


@pytest.mark.parametrize("transport", [_raising_transport, _echoing_transport])
@pytest.mark.parametrize("source", ["cli", "manifest"])
def test_rpc_failures_never_leak_the_rpc_url(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], transport: Callable[..., Any], source: str
) -> None:
    row = {"wallet": "glaux", "operation": "spend", "tx_hash": "0x" + "1" * 64}
    chain: dict[str, Any] = {"chain_id": BASE, "txs": [row]}
    argv: list[str] = []
    if source == "cli":
        argv = ["--rpc", f"{BASE}={LEAK_URL}"]
    else:
        chain["rpc_url"] = LEAK_URL
    manifest_path = _write_json(tmp_path / "manifest.json", {"chains": [chain]})
    out, report_md = tmp_path / "bundle.json", tmp_path / "report.md"

    status = collector.main(
        ["--manifest", str(manifest_path), "--out", str(out), "--report-md", str(report_md), *argv],
        transport_factory=_factory({LEAK_URL: transport}),
    )
    captured = capsys.readouterr()

    assert status == 1
    assert "eth_chainId" in captured.err
    assert "<redacted>" in captured.err
    _assert_no_secret(captured.err, captured.out)
    assert not out.exists() and not report_md.exists()


def test_default_http_transport_failure_is_redacted_and_read_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    opener = Mock(side_effect=urllib.error.URLError(f"refused {LEAK_URL} {LEAK_PATH}"))
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", opener)
    row = {"wallet": "glaux", "operation": "spend", "tx_hash": "0x" + "2" * 64}
    manifest_path = _write_json(tmp_path / "manifest.json", {"chains": [{"chain_id": BASE, "txs": [row]}]})

    status = collector.main(["--manifest", str(manifest_path), "--rpc", f"{BASE}={LEAK_URL}", "--timeout", "3"])
    captured = capsys.readouterr()

    assert status == 1
    _assert_no_secret(captured.err, captured.out)
    request = opener.call_args.args[0]
    assert request.get_method() == "POST"
    assert json.loads(request.data)["method"] == "eth_chainId"
    assert opener.call_args.kwargs["timeout"] == 3.0


@pytest.mark.parametrize("source", ["transport", "node"])
def test_rpc_errors_omit_partial_endpoint_echoes(source: str) -> None:
    url = f"https://{LEAK_PATH}.example.invalid"
    message = f"unknown project {LEAK_PATH}"
    transport = Mock(return_value={"jsonrpc": "2.0", "id": 1, "error": {"message": message}})
    if source == "transport":
        transport.side_effect = TransportError(message)
    with pytest.raises(RpcError, match="eth_chainId") as error:
        collector.rpc_caller(transport, url)("eth_chainId", [])
    _assert_no_secret(str(error.value))


@pytest.mark.parametrize(
    "argv",
    [
        ["--rpc", f"{BASE}=http://leaky-user:{LEAK_PASS}@{LEAK_HOST}/{LEAK_PATH}"],
        ["--rpc", LEAK_URL],
        ["--rpc", f"1={LEAK_URL}"],
        ["--rpc", f"{ETHEREUM}={LEAK_URL}"],
        ["--rpc", f"{BASE}={LEAK_URL}", "--rpc", f"{BASE}={LEAK_URL}"],
        ["--rpc", f"{BASE}=ftp://{LEAK_HOST}/{LEAK_PATH}"],
    ],
)
def test_cli_rejects_bad_rpc_overrides_without_leaking(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    node = FakeNode(BASE)
    manifest_path = _write_json(tmp_path / "manifest.json", {"chains": [{"chain_id": BASE, "txs": [_add(node, BASE)]}]})

    status = collector.main(["--manifest", str(manifest_path), *argv], transport_factory=_factory({}))
    captured = capsys.readouterr()

    assert status == 2
    assert "--rpc" in captured.err
    _assert_no_secret(captured.err, captured.out)
    assert node.calls == []


def test_cli_does_not_echo_unrecognized_arguments(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exit_info:
        collector.main(["--manifest", str(tmp_path / "m.json"), LEAK_URL])
    assert exit_info.value.code == 2
    _assert_no_secret(capsys.readouterr().err)


@pytest.mark.parametrize("argv", [["--manifest", LEAK_URL], ["--manifest", "m", f"--allow-zero-l1-fee={LEAK_URL}"]])
def test_cli_does_not_echo_misplaced_urls(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        collector.main(argv)
    assert exit_info.value.code == 2
    captured = capsys.readouterr()
    _assert_no_secret(captured.err, captured.out)


def test_cli_handles_transport_setup_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_json(tmp_path / "manifest.json", _valid_manifest())
    factory = Mock(side_effect=OSError(f"failed to open {LEAK_URL}"))
    assert collector.main(["--manifest", str(path), "--rpc", f"{BASE}={LEAK_URL}"], transport_factory=factory) == 1
    captured = capsys.readouterr()
    _assert_no_secret(captured.err, captured.out)


# Fail-closed collection.


def test_chain_id_mismatch_stops_before_reading_transactions() -> None:
    node = FakeNode(BASE)
    row = _add(node, ETHEREUM)
    with pytest.raises(collector.CollectionError, match="eth_chainId returned 84532"):
        _collect(ETHEREUM, node, row)
    assert node.methods == ["eth_chainId"]


@pytest.mark.parametrize("chain_id_reply", ["0x0", "0xzz", "", None, 11155111, f"0x0{ETHEREUM:x}", hex(2**64)])
def test_malformed_chain_id_fails_closed(chain_id_reply: Any) -> None:
    node = FakeNode(ETHEREUM)
    node.chain_id = chain_id_reply
    row = _add(node, ETHEREUM)
    with pytest.raises(collector.CollectionError, match="eth_chainId (must be|exceeds)"):
        _collect(ETHEREUM, node, row)
    assert node.methods == ["eth_chainId"]


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda node, key: node.txs.pop(key), "transaction not found"),
        (lambda node, key: node.txs[key].update(blockNumber=None), "transaction is pending"),
        (lambda node, key: node.txs[key].pop("blockNumber"), "transaction is pending"),
        (lambda node, key: node.txs[key].update(blockHash=None), "transaction is pending"),
        (lambda node, key: node.txs[key].pop("blockHash"), "transaction is pending"),
        (lambda node, key: node.receipts.pop(key), "receipt not found"),
        (lambda node, key: node.txs.__setitem__(key, ["not", "an", "object"]), "malformed transaction"),
        (lambda node, key: node.receipts.__setitem__(key, "0x1"), "malformed receipt"),
    ],
)
def test_missing_pending_or_malformed_objects_fail_closed(
    mutate: Callable[[FakeNode, str], Any], message: str
) -> None:
    node = FakeNode(ETHEREUM)
    row = _add(node, ETHEREUM)
    mutate(node, row["tx_hash"])
    with pytest.raises(collector.CollectionError, match=message):
        _collect(ETHEREUM, node, row)


@pytest.mark.parametrize(
    "status, message",
    [("0x0", "transaction reverted"), ("0x01", "status must be 0x1"), (DROP, "status must be 0x1"), (1, "0x1")],
)
def test_unsuccessful_receipt_status_fails_closed(status: Any, message: str) -> None:
    with pytest.raises(collector.CollectionError, match=message):
        _collect_one(ARBITRUM, receipt={"status": status})


@pytest.mark.parametrize(
    "tx, receipt, message",
    [
        (None, {"blockNumber": hex(1)}, "blockNumber differ"),
        ({"blockNumber": hex(2)}, None, "blockNumber differ"),
        (None, {"blockHash": "0x" + "cd" * 32}, "blockHash differ"),
        (None, {"blockHash": None}, "blockHash"),
        (None, {"blockHash": DROP}, "blockHash"),
        ({"blockHash": "0x12"}, {"blockHash": "0x12"}, "blockHash"),
        ({"blockHash": "0x" + "z" * 64}, {"blockHash": "0x" + "z" * 64}, "blockHash"),
        (None, {"transactionHash": "0x" + "ee" * 32}, "receipt hash does not match"),
        (None, {"transactionHash": DROP}, "receipt hash does not match"),
        ({"hash": "0x" + "ee" * 32}, None, "transaction hash does not match"),
        ({"chainId": hex(1)}, None, "chainId does not match"),
    ],
)
def test_inconsistent_transaction_and_receipt_fail_closed(
    tx: dict[str, Any] | None, receipt: dict[str, Any] | None, message: str
) -> None:
    with pytest.raises(collector.CollectionError, match=message):
        _collect_one(ETHEREUM, tx=tx, receipt=receipt)


@pytest.mark.parametrize("calldata", ["0xabc", "abcd", "0xzz", "0x 1", None, DROP, 1234])
def test_malformed_calldata_fails_closed(calldata: Any) -> None:
    with pytest.raises(collector.CollectionError, match="transaction input must be 0x"):
        _collect_one(ETHEREUM, tx={"input": calldata})


@pytest.mark.parametrize(
    "chain_id, receipt, message",
    [
        (ETHEREUM, {"gasUsed": hex(20_999)}, "at least 21000"),
        (ETHEREUM, {"gasUsed": hex(2**64)}, "uint64"),
        (ETHEREUM, {"effectiveGasPrice": hex(2**64)}, "uint64"),
        (ETHEREUM, {"blockNumber": hex(2**64)}, "uint64"),
        (BASE, {"l1Fee": hex(2**64)}, "uint64"),
        (ETHEREUM, {"gasUsed": "0x0fde8"}, "canonical"),
        (ETHEREUM, {"gasUsed": GAS_USED}, "canonical"),
        (ETHEREUM, {"gasUsed": "0x"}, "canonical"),
        (ETHEREUM, {"gasUsed": "-0x1"}, "canonical"),
        (ETHEREUM, {"gasUsed": DROP}, "canonical"),
        (OP, {"l1Fee": "0x"}, "canonical"),
        (BASE, {"l1Fee": "0x00"}, "canonical"),
        (OP, {"l1Fee": "0x01"}, "canonical"),
        (OP, {"l1Fee": 5}, "canonical"),
    ],
)
def test_invalid_quantities_fail_closed(chain_id: int, receipt: dict[str, Any], message: str) -> None:
    with pytest.raises(collector.CollectionError, match=message):
        _collect_one(chain_id, receipt=receipt)


# L1 data fees.


@pytest.mark.parametrize("chain_id", [BASE, OP])
@pytest.mark.parametrize("missing", [DROP, None])
def test_op_stack_requires_l1_fee_unless_allowed(chain_id: int, missing: Any) -> None:
    with pytest.raises(collector.CollectionError, match="no l1Fee.*--allow-zero-l1-fee"):
        _collect_one(chain_id, receipt={"l1Fee": missing})

    node = FakeNode(chain_id)
    row = _add(node, chain_id, receipt={"l1Fee": missing})
    bundle = _collect(chain_id, node, row, allow_zero_l1_fee=True)
    assert set(bundle["chains"][0]["receipts"][0]) == RECEIPT_KEYS
    with pytest.raises(ValueError, match="l1_fee_wei is required"):
        comparator.compare(bundle)
    report = comparator.compare(bundle, allow_zero_l1_fee=True)
    priced = report["chains"][0]["receipts"][0]
    assert priced["l1_fee_wei"] == 0
    assert priced["l1_fee_assumed_zero"] is True


@pytest.mark.parametrize("chain_id", [BASE, OP])
def test_op_stack_reads_the_receipt_l1_fee(chain_id: int) -> None:
    assert _collect_one(chain_id)["l1_fee_wei"] == L1_FEE
    assert _collect_one(chain_id, receipt={"l1Fee": "0x0"})["l1_fee_wei"] == 0
    assert _collect_one(chain_id, allow_zero_l1_fee=True)["l1_fee_wei"] == L1_FEE


@pytest.mark.parametrize("chain_id, where", [(ETHEREUM, "on L1"), (ARBITRUM, "on Arbitrum")])
@pytest.mark.parametrize("allow_zero_l1_fee", [False, True])
def test_nonzero_l1_fee_is_rejected_on_ethereum_and_arbitrum(
    chain_id: int, where: str, allow_zero_l1_fee: bool
) -> None:
    with pytest.raises(collector.CollectionError, match=f"nonzero l1Fee {where}"):
        _collect_one(chain_id, receipt={"l1Fee": "0x1"}, allow_zero_l1_fee=allow_zero_l1_fee)


@pytest.mark.parametrize("chain_id", [ETHEREUM, ARBITRUM])
@pytest.mark.parametrize("l1_fee", ["0x0", None, DROP])
def test_ethereum_and_arbitrum_record_a_zero_l1_fee(chain_id: int, l1_fee: Any) -> None:
    assert _collect_one(chain_id, receipt={"l1Fee": l1_fee})["l1_fee_wei"] == 0


def test_cli_missing_op_stack_l1_fee_needs_the_flag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest, nodes = _four_chain_world(op_stack_l1_fee=False)
    manifest_path = _write_json(tmp_path / "manifest.json", manifest)
    out, report_json, report_md = tmp_path / "bundle.json", tmp_path / "report.json", tmp_path / "report.md"
    argv = [
        "--manifest", str(manifest_path), "--out", str(out),
        "--report-json", str(report_json), "--report-md", str(report_md),
    ]

    assert collector.main(argv, transport_factory=_factory(nodes)) == 1
    assert "--allow-zero-l1-fee" in capsys.readouterr().err
    assert not out.exists()

    assert collector.main([*argv, "--allow-zero-l1-fee"], transport_factory=_factory(nodes)) == 0
    assert "(assumed)" in report_md.read_text(encoding="utf-8")
    check = ["--input", str(out), "--json-out", str(report_json), "--md-out", str(report_md), "--check"]
    assert comparator.main([*check, "--allow-zero-l1-fee"]) == 0


# Manifest validation.


def _valid_manifest() -> dict[str, Any]:
    return {
        "chains": [{
            "chain_id": BASE,
            "execution_fork": "osaka",
            "rpc_url": URLS[BASE],
            "txs": [
                {"wallet": "glaux", "operation": "spend", "tx_hash": "0x" + "aa" * 32},
                {"wallet": "eoa", "operation": "spend", "tx_hash": "0x" + "bb" * 32},
            ],
        }],
    }


def test_valid_manifest_is_normalized() -> None:
    chains = collector.load_manifest(_valid_manifest())
    assert chains == [{
        "chain_id": BASE,
        "execution_fork": "osaka",
        "rpc_url": URLS[BASE],
        "txs": [
            {"wallet": "glaux", "operation": "spend", "tx_hash": "0x" + "aa" * 32},
            {"wallet": "eoa", "operation": "spend", "tx_hash": "0x" + "bb" * 32},
        ],
    }]


def _second_chain(tx_hash: str) -> dict[str, Any]:
    return {"chain_id": ETHEREUM, "txs": [{"wallet": "glaux", "operation": "spend", "tx_hash": tx_hash}]}


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda m: m["chains"][0]["txs"][1].update(tx_hash="0x" + "aa" * 32), "duplicate tx_hash"),
        (lambda m: m["chains"][0]["txs"][1].update(tx_hash="0x" + "AA" * 32), "duplicate tx_hash"),
        (lambda m: m["chains"].append(_second_chain("0x" + "aa" * 32)), "duplicate tx_hash"),
        (lambda m: m["chains"][0]["txs"][1].update(wallet="glaux"), "duplicate transaction for chain 84532"),
        (lambda m: m["chains"][0]["txs"][0].update(wallet="safe_3of5"), "unknown wallet"),
        (lambda m: m["chains"][0]["txs"][0].update(wallet=None), "unknown wallet"),
        (lambda m: m["chains"][0]["txs"][0].update(operation="swap"), "unknown operation"),
        (lambda m: m["chains"][0]["txs"][0].update(note="x"), "unexpected field"),
        (lambda m: m["chains"][0].update(receipts=[]), "unexpected field"),
        (lambda m: m.update(version=1), "unexpected field"),
        (lambda m: m.update(protocol_version=None), "manifest.protocol_version"),
        (lambda m: m["chains"][0]["txs"][0].pop("tx_hash"), "missing tx_hash"),
        (lambda m: m["chains"][0].pop("txs"), "missing txs"),
        (lambda m: m.pop("chains"), "missing chains"),
        (lambda m: m["chains"][0].update(chain_id=1), "chain_id must be one of"),
        (lambda m: m["chains"][0].update(chain_id=True), "chain_id must be one of"),
        (lambda m: m["chains"][0].update(chain_id=str(BASE)), "chain_id must be one of"),
        (lambda m: m["chains"].append(copy.deepcopy(m["chains"][0])), "duplicate chain_id"),
        (lambda m: m["chains"].clear(), "chains must be a nonempty array"),
        (lambda m: m.update(chains={}), "chains must be a nonempty array"),
        (lambda m: m["chains"][0]["txs"].clear(), "txs must be a nonempty array"),
        (lambda m: m["chains"][0].update(txs="0x"), "txs must be a nonempty array"),
        (lambda m: m["chains"][0]["txs"][0].update(tx_hash="0x1234"), "tx_hash must be 0x"),
        (lambda m: m["chains"][0]["txs"][0].update(tx_hash="0x" + "g" * 64), "tx_hash must be 0x"),
        (lambda m: m["chains"][0]["txs"][0].update(tx_hash=None), "tx_hash must be 0x"),
        (lambda m: m["chains"][0].update(execution_fork="prague"), "execution_fork must be one of"),
        (lambda m: m["chains"][0].update(rpc_url=42), "rpc_url must be a nonempty string"),
        (lambda m: m["chains"][0].update(rpc_url=""), "rpc_url must be a nonempty string"),
        (lambda m: m["chains"].append("chain"), "must be a JSON object"),
        (lambda m: m["chains"][0]["txs"].append([]), "must be a JSON object"),
    ],
)
def test_invalid_manifest_is_rejected(mutate: Callable[[dict[str, Any]], Any], message: str) -> None:
    manifest = _valid_manifest()
    mutate(manifest)
    with pytest.raises(collector.UsageError, match=message):
        collector.load_manifest(manifest)


@pytest.mark.parametrize("document", [[], None, "chains", 1])
def test_manifest_must_be_an_object(document: Any) -> None:
    with pytest.raises(collector.UsageError, match="manifest must be a JSON object"):
        collector.load_manifest(document)


def test_unknown_manifest_field_is_not_echoed() -> None:
    manifest = _valid_manifest()
    manifest["chains"][0][LEAK_URL] = True
    with pytest.raises(collector.UsageError) as error:
        collector.load_manifest(manifest)
    _assert_no_secret(str(error.value))


@pytest.mark.parametrize(
    "content",
    [
        b"{",
        b'{"chains": [], "chains": []}',
        b'{"chains": NaN}',
        b"\xff\xfe",
        b"[]",
        json.dumps({"chains": [{"chain_id": BASE, "txs": [{"wallet": "glaux"}]}]}).encode(),
        json.dumps({"chains": [_second_chain("0x" + "aa" * 32)]}).encode(),
    ],
)
def test_cli_rejects_a_malformed_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes
) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(content)
    transport = Mock()

    status = collector.main(["--manifest", str(manifest_path)], transport_factory=Mock(return_value=transport))

    assert status == 2
    assert "collect_cost_receipts: error:" in capsys.readouterr().err
    transport.assert_not_called()


def test_cli_rejects_a_missing_manifest_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert collector.main(["--manifest", str(tmp_path / "absent.json")], transport_factory=_factory({})) == 2
    assert "collect_cost_receipts: error:" in capsys.readouterr().err


def test_cli_requires_an_rpc_url_for_every_chain(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest_path = _write_json(tmp_path / "manifest.json", {"chains": [_second_chain("0x" + "aa" * 32)]})
    assert collector.main(["--manifest", str(manifest_path)], transport_factory=_factory({})) == 2
    assert f"--rpc {ETHEREUM}=URL" in capsys.readouterr().err


@pytest.mark.parametrize("source", ["manifest", "cli"])
@pytest.mark.parametrize("version", ["", "v0.15", "v0.15.0-rc1", "v0.15.0\n", "v0.15.0 | injected", LEAK_URL])
def test_cli_rejects_a_malformed_protocol_version_before_any_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], source: str, version: str
) -> None:
    manifest = _valid_manifest()
    # A valid manifest version must not stand in for a malformed override.
    manifest["protocol_version"] = version if source == "manifest" else "v0.15.0"
    manifest_path = _write_json(tmp_path / "manifest.json", manifest)
    argv = ["--manifest", str(manifest_path), "--out", str(tmp_path / "bundle.json")]
    if source == "cli":
        argv += ["--protocol-version", version]
    factory = Mock()

    status = collector.main(argv, transport_factory=factory)
    captured = capsys.readouterr()

    assert status == 2
    label = "manifest.protocol_version" if source == "manifest" else "--protocol-version"
    assert f"{label} must use vMAJOR.MINOR.PATCH" in captured.err
    _assert_no_secret(captured.err, captured.out)
    factory.assert_not_called()
    assert list(tmp_path.iterdir()) == [manifest_path]


def test_cli_rejects_repeated_protocol_version_before_any_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path = _write_json(tmp_path / "manifest.json", _valid_manifest())
    factory = Mock()
    status = collector.main(
        ["--manifest", str(manifest_path), "--out", str(tmp_path / "bundle.json"),
         "--protocol-version", "v0.15", "--protocol-version", "v0.15.0"],
        transport_factory=factory,
    )

    assert status == 2
    assert "--protocol-version may be specified only once" in capsys.readouterr().err
    factory.assert_not_called()
    assert list(tmp_path.iterdir()) == [manifest_path]


@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "inf", "-inf", "abc", ""])
def test_cli_rejects_a_bad_timeout(tmp_path: Path, timeout: str) -> None:
    manifest_path = _write_json(tmp_path / "manifest.json", _valid_manifest())
    with pytest.raises(SystemExit) as exit_info:
        collector.main(["--manifest", str(manifest_path), "--timeout", timeout], transport_factory=_factory({}))
    assert exit_info.value.code == 2


@pytest.mark.parametrize("which", ["manifest", "duplicate", "directory", "missing-parent"])
def test_cli_rejects_bad_output_paths_before_any_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], which: str
) -> None:
    manifest_path = _write_json(tmp_path / "manifest.json", _valid_manifest())
    report = tmp_path / "report.json"
    argv = {
        "manifest": ["--out", str(manifest_path)],
        "duplicate": ["--out", str(report), "--report-json", str(report)],
        "directory": ["--report-md", str(tmp_path)],
        "missing-parent": ["--out", str(tmp_path / "absent" / "bundle.json")],
    }[which]
    transport = Mock()

    status = collector.main(
        ["--manifest", str(manifest_path), *argv], transport_factory=Mock(return_value=transport)
    )

    assert status == 2, capsys.readouterr().err
    transport.assert_not_called()
    assert json.loads(manifest_path.read_text(encoding="utf-8")) == _valid_manifest()


@pytest.mark.parametrize("kind", ["symlink", "dangling", "hardlink"])
def test_cli_rejects_output_links_before_rpc(tmp_path: Path, kind: str) -> None:
    manifest = _write_json(tmp_path / "manifest.json", _valid_manifest())
    alias = tmp_path / "bundle.json"
    if kind == "hardlink":
        alias.hardlink_to(manifest)
    else:
        alias.symlink_to(manifest if kind == "symlink" else tmp_path / "missing")
    factory = Mock()
    assert collector.main(["--manifest", str(manifest), "--out", str(alias)], transport_factory=factory) == 2
    factory.assert_not_called()
    assert json.loads(manifest.read_bytes()) == _valid_manifest()


def test_new_output_aliases_follow_filesystem_rules(tmp_path: Path) -> None:
    manifest, nodes = _four_chain_world()
    source = _write_json(tmp_path / "manifest.json", manifest)
    bundle, report = tmp_path / "result", tmp_path / "RESULT"
    bundle.touch()
    aliases = report.exists()
    bundle.unlink()
    argv = ["--manifest", str(source), "--out", str(bundle), "--report-json", str(report)]
    status = collector.main(argv, transport_factory=_factory(nodes))
    if aliases:
        assert status == 2
        assert list(tmp_path.iterdir()) == [source]
    else:
        assert status == 0
        assert json.loads(report.read_bytes()) == comparator.compare(json.loads(bundle.read_bytes()))


def test_staging_failure_removes_temps_before_publishing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest, nodes = _four_chain_world()
    source = _write_json(tmp_path / "manifest.json", manifest)
    bundle, report = tmp_path / "bundle", tmp_path / "report"
    bundle.write_bytes(b"old bundle")
    monkeypatch.setattr(os, "fsync", Mock(side_effect=[None, OSError("flush failed")]))
    argv = ["--manifest", str(source), "--out", str(bundle), "--report-json", str(report)]
    assert collector.main(argv, transport_factory=_factory(nodes)) == 2
    assert bundle.read_bytes() == b"old bundle"
    assert set(tmp_path.iterdir()) == {source, bundle}


@pytest.mark.parametrize("existing", [True, False])
def test_last_replace_failure_restores_outputs_and_removes_temps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: bool
) -> None:
    manifest, nodes = _four_chain_world()
    source = _write_json(tmp_path / "manifest.json", manifest)
    bundle, report, markdown = tmp_path / "bundle", tmp_path / "report", tmp_path / "markdown"
    if existing:
        bundle.write_bytes(b"old bundle")
        report.write_bytes(b"old report")
    markdown.write_bytes(b"old markdown")
    before = {path: path.read_bytes() for path in tmp_path.iterdir()}
    replace = os.replace

    def fail_markdown(src: Path, dst: Path) -> None:
        if dst == markdown:
            raise OSError("replacement failed")
        replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_markdown)
    argv = ["--manifest", str(source), "--out", str(bundle), "--report-json", str(report), "--report-md", str(markdown)]
    assert collector.main(argv, transport_factory=_factory(nodes)) == 2
    assert {path: path.read_bytes() for path in tmp_path.iterdir()} == before


# Read-only allowlist.


def test_allowlist_is_exactly_the_three_read_only_methods() -> None:
    assert collector.READ_ONLY_METHODS == frozenset(
        {"eth_chainId", "eth_getTransactionByHash", "eth_getTransactionReceipt"}
    )


@pytest.mark.parametrize(
    "method",
    ["eth_sendRawTransaction", "eth_sendTransaction", "eth_call", "eth_getBalance", "personal_sign", "debug_traceCall"],
)
def test_rpc_caller_refuses_methods_outside_the_allowlist(method: str) -> None:
    transport = Mock()
    call = collector.rpc_caller(transport, URLS[BASE])
    with pytest.raises(RpcError, match="read-only allowlist"):
        call(method, [])
    transport.assert_not_called()


@pytest.mark.parametrize(
    "response",
    [
        ["not", "an", "object"], {"jsonrpc": "2.0", "id": 1}, {"error": {"code": -1}}, {"error": "boom"},
        {"result": "0x1"}, dict(_result("0x1"), id=2), dict(_result("0x1"), id=True),
        dict(_result("0x1"), jsonrpc="1.0"), dict(_result("0x1"), error=None),
        dict(_result("0x1"), jsonrpc=None), dict(_result("0x1"), id="2"), dict(_result("0x1"), id=1.0),
    ],
)
def test_rpc_caller_rejects_malformed_or_error_responses(response: Any) -> None:
    call = collector.rpc_caller(Mock(return_value=response), URLS[BASE])
    with pytest.raises(RpcError, match="eth_chainId"):
        call("eth_chainId", [])


@pytest.mark.parametrize(
    "response",
    [dict(_result("0x1"), id="1"), {"id": 1, "result": "0x1"}, {"id": "1", "result": "0x1"}],
)
def test_rpc_caller_accepts_a_string_id_and_an_absent_jsonrpc(response: dict[str, Any]) -> None:
    call = collector.rpc_caller(Mock(return_value=response), URLS[BASE])
    assert call("eth_chainId", []) == "0x1"


def test_rpc_caller_returns_the_bare_result() -> None:
    transport = Mock(return_value=_result("0x14a34"))
    call = collector.rpc_caller(transport, URLS[BASE])
    assert call("eth_chainId", []) == "0x14a34"
    transport.assert_called_once_with("eth_chainId", [])


def test_rpc_caller_scrubs_recursion_error_from_transport() -> None:
    transport = Mock(side_effect=RecursionError(f"deep reply from {LEAK_URL}"))
    call = collector.rpc_caller(transport, LEAK_URL)
    with pytest.raises(RpcError, match="eth_chainId: transport failure"):
        call("eth_chainId", [])
    try:
        call("eth_chainId", [])
    except RpcError as exc:
        _assert_no_secret(str(exc))
