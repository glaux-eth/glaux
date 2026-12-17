"""Offline benchmarks over JSON-RPC replies for a signed four-seat recovery history."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import requests

from scripts.recovery import crypto
from scripts.testnet import bench_pruned_rpc_discovery as bench
from scripts.tools import verify_recovery_proof as proof
from scripts.tools.test_verify_recovery_proof import fixture as recovery_bundle_fixture

ARCHIVE = "https://archive.example.invalid/credential-archive"
PRUNED = "https://pruned.example.invalid/credential-pruned"
FROM_BLOCK = 100
TO_BLOCK = 1350
FINALIZED = 1400
LATEST = 1500


def block_hash(number: int) -> str:
    return f"0x{number:064x}"


class MockTransport:
    def __init__(self, bundle: dict[str, Any]) -> None:
        self.requests = []
        self.response_bytes = []
        self.override: Callable[[str, str, list], dict | None] = lambda *_: None
        self.origin = bundle["origin"]
        self.account = self.origin["account"]
        self.implementation = bundle["manifest"]["I"]["address"]
        self.logs = []
        self.transactions = {}
        for step in proof.ORIGIN:
            tx = self.origin[step]
            receipt = tx["receipt"]
            tx_hash = receipt["transactionHash"]
            self.transactions[tx_hash] = {"hash": tx_hash, "to": receipt["to"], "input": tx["input"],
                                          "blockNumber": receipt["blockNumber"]}
            for index, log in enumerate(receipt["logs"]):
                self.logs.append({**log, "logIndex": hex(index), "transactionIndex": "0x0",
                                  "transactionHash": tx_hash, "blockNumber": receipt["blockNumber"],
                                  "blockHash": receipt["blockHash"]})

    def __call__(self, url: str, request: bytes) -> requests.Response:
        assert url in {ARCHIVE, PRUNED}
        payload = json.loads(request)
        method, params = payload["method"], payload["params"]
        self.requests.append((url, method, params))
        answer = self.override(url, method, params)
        if answer is None:
            answer = self.answer(url, method, params)
        reply = requests.Response()
        reply.status_code = answer.pop("http_status", 200)
        reply._content = json.dumps({"jsonrpc": "2.0", "id": payload["id"], **answer}).encode()
        self.response_bytes.append(len(reply.content))
        return reply

    def answer(self, url: str, method: str, params: list) -> dict:
        if method == "eth_chainId":
            return {"result": hex(self.origin["chainId"])}
        if method == "eth_getBlockByNumber":
            assert params[1] is False
            number = {"finalized": FINALIZED, "latest": LATEST}.get(params[0])
            if number is None:
                number = int(params[0], 16)
            return {"result": {"number": hex(number), "hash": block_hash(number)}}
        if method in {"eth_getBalance", "eth_getCode"} and params[1] == hex(FROM_BLOCK):
            assert params[0].lower() == self.implementation
            if url == PRUNED:
                return {"error": {"code": -32000, "message": "historical state unavailable: missing trie node"}}
            return {"result": "0x10" if method == "eth_getBalance" else "0x6000"}
        if method == "eth_getCode":
            assert params[1] == hex(TO_BLOCK)
            code = crypto.clone_runtime(bytes.fromhex(self.implementation[2:]))
            return {"result": proof.hx(code) if params[0].lower() == self.account else "0x"}
        if method == "eth_getStorageAt":
            address, _, block = params
            assert address.lower() == self.account and block == hex(TO_BLOCK)
            return {"result": proof.hx(crypto.ZERO_WORD)}
        if method == "eth_call":
            call, block = params
            assert call["to"].lower() == self.account and block == hex(TO_BLOCK)
            final = self.origin["spend"]["after"]
            if call["data"] == proof.hx(crypto.ABI_PQ_ROOT):
                return {"result": final["pqRoot"]}
            assert call["data"] == proof.hx(crypto.ABI_STATE)
            prefix = int(final["commitment"], 16) >> 64 << 64
            state = (prefix | crypto.ANCHORED | crypto.ROTATED
                     | (final["updateNonce"] << crypto.UPDATE_NONCE_SHIFT) | final["nonce"])
            return {"result": f"0x{state:064x}"}
        if method == "eth_getLogs":
            query, = params
            low, high = (int(query[key], 16) for key in ("fromBlock", "toBlock"))
            assert FROM_BLOCK <= low <= high <= TO_BLOCK
            addresses = {address.lower() for address in query.get("address", [])}
            return {"result": [
                log for log in self.logs
                if low <= int(log["blockNumber"], 16) <= high
                and (not addresses or log["address"] in addresses)
                and log["topics"][:len(query["topics"])] == query["topics"]
            ]}
        if method == "eth_getTransactionByHash":
            return {"result": self.transactions[params[0]]}
        raise AssertionError(f"unexpected RPC method {method}")


@pytest.fixture(scope="module")
def bundle() -> dict:
    return recovery_bundle_fixture()


@pytest.fixture(autouse=True)
def forbid_http(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*_args, **_kwargs):
        raise AssertionError("the benchmark tests only allow the mock transport")

    monkeypatch.setattr(requests.Session, "send", blocked)


@pytest.fixture
def node(bundle: dict) -> MockTransport:
    return MockTransport(bundle)


@pytest.fixture
def deployment(tmp_path: Path, bundle: dict) -> Path:
    manifest = bundle["manifest"]
    data = {field: manifest[role]["address"] for field, role in (
        ("implementation", "I"), ("entry", "Entry"), ("p256_soft", "F"),
        ("slh_verifier", "V"), ("checks", "C"), ("cold", "R"),
    )}
    data["deployer"] = proof.hx(crypto.NICK)
    data["init_hash"] = proof.hx(crypto.init_hash(bytes.fromhex(data["implementation"][2:])))
    path = tmp_path / "deployment.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def slot_hashes(node: MockTransport) -> list[str]:
    return [log["topics"][1] for log in node.origin["birth"]["receipt"]["logs"][1:]]


def arguments(deployment: Path, *slots: str) -> list[str]:
    return ["--rpc", f"archive={ARCHIVE}", "--deployment", str(deployment),
            "--from-block", str(FROM_BLOCK), "--to-block", str(TO_BLOCK),
            *(arg for slot in slots for arg in ("--slot-hash", slot))]


def run(node: MockTransport, argv: list[str], sleeps: list[float] | None = None) -> int:
    ticks = iter(range(0, 10**12, 1_000_000))

    def sleep(seconds: float) -> None:
        assert sleeps is not None, "unexpected retry"
        sleeps.append(seconds)

    return bench.main(argv, transport=node, clock=lambda: next(ticks), sleep=sleep)


def test_state_probe_distinguishes_retention_from_log_availability(node, deployment, capsys):
    slot = proof.hx(bytes([42]) * 32)
    assert run(node, arguments(deployment, slot) + ["--rpc", f"pruned={PRUNED}", "--repeats", "1"]) == 0
    archive, pruned = json.loads(capsys.readouterr().out)["endpoints"]
    assert archive["state_probe"]["results"] == {
        "eth_getBalance": {"status": "ok", "result": "0x10"},
        "eth_getCode": {"status": "ok", "result": "0x6000"},
    }
    assert archive["state_probe"]["observed_retention"] == "archive"
    assert pruned["state_probe"]["observed_retention"] == "pruned"
    assert pruned["state_probe"]["status"] == "error"
    assert pruned["state_probe"]["rpc"]["errors"] == {"retention": 2}
    assert [sweep["chunk_size"] for sweep in pruned["sweeps"]] == [100, 500, 2000, 10000]
    assert all(sweep["status"] == "ok" for sweep in pruned["sweeps"])
    assert [req[2][1] for req in node.requests if req[1] in ("eth_getBalance", "eth_getCode")] == [hex(FROM_BLOCK)] * 4


def test_chunk_sweep_counts_calls_bytes_and_latency(node, deployment, capsys):
    slot = proof.hx(bytes([42]) * 32)
    assert run(node, arguments(deployment, slot) + ["--chunk-sizes", "100,500,2000"]) == 0
    endpoint, = json.loads(capsys.readouterr().out)["endpoints"]
    assert node.requests[1] == (ARCHIVE, "eth_getBlockByNumber", ["finalized", False])
    log_requests = [params[0] for _, method, params in node.requests if method == "eth_getLogs"]
    expected = []
    for sweep, size, chunks in zip(endpoint["sweeps"], [100, 500, 2000], [13, 3, 1], strict=True):
        assert sweep["chunk_size"] == size
        assert sweep["successful_runs"] == 3
        stats = sweep["rpc"]["by_method"]["eth_getLogs"]
        assert stats["calls"] == chunks * 3 and stats["p50_ms"] == stats["p95_ms"] == 1
        elapsed = 2 * sweep["runs"][0]["rpc"]["calls"] + 1
        assert sweep["end_to_end"] == {"p50_ms": elapsed, "p95_ms": elapsed}
        for trial in sweep["runs"]:
            assert trial["metrics"]["blocks_scanned"] == 1251
            assert trial["metrics"]["rpc_chunks"] == chunks
            assert trial["metrics"]["matched_accounts"] == 0
            expected += [
                {"fromBlock": hex(start), "toBlock": hex(min(start + size - 1, TO_BLOCK)),
                 "topics": [proof.hx(crypto.TOPIC_DISCOVER), slot]}
                for start in range(FROM_BLOCK, TO_BLOCK + 1, size)
            ]
    assert log_requests == expected
    reports = [endpoint["setup"], endpoint["state_probe"], *endpoint["sweeps"]]
    assert sum(report["rpc"]["response_bytes"] for report in reports) == sum(node.response_bytes)
    assert sum(report["rpc"]["calls"] for report in reports) == len(node.requests)


def test_percentiles_rank_unequal_latencies(node, deployment, tmp_path, capsys):
    now = 0
    log_calls = 0

    def transport(url: str, request: bytes) -> requests.Response:
        # The n-th eth_getLogs of the benchmark takes n ms. Every other call takes no time.
        nonlocal now, log_calls
        if json.loads(request)["method"] == "eth_getLogs":
            log_calls += 1
            now += log_calls * 1_000_000
        return node(url, request)

    summary_file = tmp_path / "benchmark.md"
    argv = arguments(deployment, proof.hx(bytes([42]) * 32)) + [
        "--chunk-sizes", "50", "--repeats", "2", "--markdown-out", str(summary_file),
    ]
    assert bench.main(argv, transport=transport, clock=lambda: now) == 0
    sweep, = json.loads(capsys.readouterr().out)["endpoints"][0]["sweeps"]
    first, second = sweep["runs"]
    # Each run reads 26 chunks, in 1..26 ms then 27..52 ms. Nearest rank takes the 13th and the 25th of 26
    # samples, the 26th and the 50th of 52.
    for report, calls, p50, p95 in ((first, 26, 13, 25), (second, 26, 39, 51), (sweep, 52, 26, 50)):
        stats = report["rpc"]["by_method"]["eth_getLogs"]
        assert (stats["calls"], stats["p50_ms"], stats["p95_ms"]) == (calls, p50, p95)
        assert report["rpc"]["by_group"]["discovery_logs"] == stats
    assert (first["elapsed_ms"], second["elapsed_ms"]) == (351, 1027)
    assert sweep["end_to_end"] == {"p50_ms": 351, "p95_ms": 1027}
    assert "| 351.000 / 1027.000 | — |" in summary_file.read_text(encoding="utf-8")


@pytest.mark.parametrize(("reply", "kind"), [
    ({"result": [], "error": {"code": -32005, "message": "maximum block range is 100"}}, "range_limit"),
    ({"error": {"code": -32001, "message": "log history has been pruned"}}, "retention"),
    ({"result": None}, "unavailable"),
])
def test_failed_range_is_never_an_empty_success(node, deployment, capsys, reply, kind):
    def fail_range(_url, method, params):
        if method == "eth_getLogs" and int(params[0]["fromBlock"], 16) > FROM_BLOCK:
            return reply.copy()
        return None

    node.override = fail_range
    assert run(node, arguments(deployment, slot_hashes(node)[2]) + ["--chunk-sizes", "100", "--repeats", "1"]) == 1
    sweep = json.loads(capsys.readouterr().out)["endpoints"][0]["sweeps"][0]
    trial, = sweep["runs"]
    assert trial["status"] == sweep["status"] == "error"
    assert "metrics" not in trial and "candidates" not in trial
    assert sweep["end_to_end"] == {"p50_ms": None, "p95_ms": None}
    failure, = trial["rpc"]["failures"]
    assert failure["kind"] == kind and failure["method"] == "eth_getLogs"
    assert (failure["from_block"], failure["to_block"]) == (200, 299)
    assert trial["rpc"]["by_method"]["eth_getLogs"]["calls"] == 2
    assert trial["rpc"]["retries"] == 0


def test_authenticates_surviving_pair_and_rejects_retired_pair(node, deployment, capsys):
    a, b, c, d = slot_hashes(node)
    for slots, expected_matches in (((a, b), 0), ((c, d), 1), ((a, b, c, d, d), 1)):
        argv = arguments(deployment, *slots) + ["--chunk-sizes", "2000", "--repeats", "1", "--min-matching-keys", "2"]
        assert run(node, argv) == 0
        report = json.loads(capsys.readouterr().out)
        trial, = report["endpoints"][0]["sweeps"][0]["runs"]
        assert trial["metrics"]["matched_accounts"] == expected_matches
        assert trial["metrics"]["total_discover_logs"] == len(set(slots))
        for query in trial["queries"]:
            retired = query["slot_hash"] in (a, b)
            assert query["metrics"]["rejected_unverified_clones"] == int(retired)
            assert query["metrics"]["matched_accounts"] == int(not retired)
        if expected_matches:
            match, = trial["candidates"]
            assert match["account"] == node.account
            assert match["matching_slot_hashes"] == [c, d]
            assert [log["log_index"] for log in match["discover_logs"]] == [3, 4]
        assert trial["rpc"]["by_method"]["eth_getTransactionByHash"]["calls"] == 3 * len(set(slots))
        assert trial["rpc"]["by_group"]["discovery_logs"]["calls"] == len(set(slots))
        assert trial["rpc"]["by_method"]["eth_getLogs"]["calls"] == 3 * len(set(slots))


@pytest.mark.parametrize("missing", [
    {"result": None}, {"error": {"code": -32000, "message": "transaction history has been pruned"}},
])
def test_missing_authentication_transaction_fails_run(node, deployment, capsys, missing):
    node.override = lambda _url, method, _params: missing.copy() if method == "eth_getTransactionByHash" else None
    assert run(node, arguments(deployment, slot_hashes(node)[2]) + ["--chunk-sizes", "2000", "--repeats", "1"]) == 1
    trial = json.loads(capsys.readouterr().out)["endpoints"][0]["sweeps"][0]["runs"][0]
    assert trial["status"] == "error"
    assert "candidates" not in trial
    failure, = trial["rpc"]["failures"]
    assert failure["method"] == "eth_getTransactionByHash" and failure["group"] == "authentication"


def test_retries_and_redacts_a_transient_error(node, deployment, capsys):
    first = iter([{"http_status": 503, "error": {"code": -32000, "message": f"temporary failure at {ARCHIVE}"}}])
    node.override = lambda _url, method, _params: next(first, None) if method == "eth_getLogs" else None
    sleeps = []
    slot = proof.hx(bytes([42]) * 32)
    assert run(node, arguments(deployment, slot) + ["--chunk-sizes", "2000", "--repeats", "1"], sleeps) == 0
    text = capsys.readouterr().out
    assert ARCHIVE not in text and "credential-archive" not in text
    rpc = json.loads(text)["endpoints"][0]["sweeps"][0]["runs"][0]["rpc"]
    assert sleeps == [0.5]
    assert rpc["retries"] == 1
    assert rpc["by_method"]["eth_getLogs"]["calls"] == 2
    assert rpc["errors"] == {"transport": 1}
    assert rpc["failures"][0]["message"] == "temporary failure at ****"


def test_counts_authentication_retry_across_web3_chain_id_reads(node, deployment, capsys):
    first = iter([{"http_status": 503, "error": {"code": -32000, "message": "temporarily overloaded"}}])
    node.override = lambda _url, method, _params: next(first, None) if method == "eth_call" else None
    sleeps = []
    argv = arguments(deployment, slot_hashes(node)[2]) + ["--chunk-sizes", "2000", "--repeats", "1"]
    assert run(node, argv, sleeps) == 0
    trial = json.loads(capsys.readouterr().out)["endpoints"][0]["sweeps"][0]["runs"][0]
    assert trial["metrics"]["matched_accounts"] == 1
    assert sleeps == [0.5]
    assert trial["rpc"]["by_method"]["eth_call"]["retries"] == 1
    assert trial["rpc"]["by_group"]["authentication"]["retries"] == 1


def test_refuses_to_scan_unfinalized_range(node, deployment, capsys):
    node.override = lambda _url, method, params: (
        {"result": {"number": hex(TO_BLOCK - 1), "hash": block_hash(TO_BLOCK - 1)}}
        if method == "eth_getBlockByNumber" and params[0] == "finalized" else None
    )
    assert run(node, arguments(deployment, slot_hashes(node)[0])) == 1
    endpoint, = json.loads(capsys.readouterr().out)["endpoints"]
    assert endpoint["setup"]["status"] == "error"
    assert endpoint["setup"]["finalized_block"] == TO_BLOCK - 1
    assert endpoint["sweeps"] == []
    assert len(node.requests) == 2


def test_missing_historical_account_logs_fail_authentication_run(node, deployment, capsys):
    def missing_history(_url, method, params):
        if method == "eth_getLogs" and "address" in params[0]:
            return {"error": {"code": -32000, "message": "historical logs unavailable"}}
        return None

    node.override = missing_history
    assert run(node, arguments(deployment, slot_hashes(node)[2]) + ["--chunk-sizes", "2000", "--repeats", "1"]) == 1
    trial = json.loads(capsys.readouterr().out)["endpoints"][0]["sweeps"][0]["runs"][0]
    assert trial["status"] == "error"
    assert trial["rpc"]["failures"] == [{
        "method": "eth_getLogs", "group": "authentication", "kind": "retention", "code": -32000,
        "from_block": FROM_BLOCK, "to_block": TO_BLOCK, "message": "historical logs unavailable",
    }]


def test_transport_failure_echoing_a_pruned_host_fails_authentication_run(node, deployment, capsys):
    def drop_connection(url, method, params):
        if url == PRUNED and method == "eth_getLogs" and "address" in params[0]:
            # The recovery client reads the host name in this message as a pruned-history answer.
            raise requests.ConnectionError("HTTPSConnectionPool(host='pruned.example.invalid', port=443): timed out")
        return None

    node.override = drop_connection
    argv = arguments(deployment, slot_hashes(node)[2]) + [
        "--rpc", f"pruned={PRUNED}", "--chunk-sizes", "2000", "--repeats", "1",
    ]
    assert run(node, argv) == 1
    text = capsys.readouterr().out
    assert "example.invalid" not in text
    archive, pruned = json.loads(text)["endpoints"]
    assert archive["status"] == "ok"
    assert archive["sweeps"][0]["runs"][0]["metrics"]["matched_accounts"] == 1
    trial, = pruned["sweeps"][0]["runs"]
    assert trial["status"] == pruned["status"] == "error"
    assert trial["error"] == "ConnectionError"
    assert "metrics" not in trial and "candidates" not in trial
    assert trial["rpc"]["retries"] == 0
    assert trial["rpc"]["failures"] == [{
        "method": "eth_getLogs", "group": "authentication", "kind": "transport", "message": "ConnectionError",
        "from_block": FROM_BLOCK, "to_block": TO_BLOCK,
    }]


def test_default_http_transport_posts_read_only_rpc(node, deployment, capsys, monkeypatch):
    def post(_session, url, *, data, headers, timeout, allow_redirects):
        assert headers == {"Content-Type": "application/json"} and timeout > 0 and not allow_redirects
        return node(url, data)

    monkeypatch.setattr(requests.Session, "post", post)
    options = ["--chunk-sizes", "2000", "--repeats", "1"]
    assert bench.main(arguments(deployment, slot_hashes(node)[2]) + options) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "ok"


def test_deterministic_reports_include_offline_bundle_timing(node, deployment, bundle, tmp_path):
    bundle_file = tmp_path / "proof.json"
    raw = json.dumps(bundle).encode()
    bundle_file.write_bytes(raw)
    report_file, summary_file = tmp_path / "benchmark.json", tmp_path / "benchmark.md"
    argv = arguments(deployment, *slot_hashes(node)[2:]) + [
        "--chunk-sizes", "500", "--repeats", "2", "--min-matching-keys", "2", "--bundle", str(bundle_file),
        "--json-out", str(report_file), "--markdown-out", str(summary_file),
    ]
    assert run(node, argv) == 0
    expected_json, expected_md = report_file.read_bytes(), summary_file.read_bytes()
    assert run(MockTransport(bundle), argv) == 0
    assert report_file.read_bytes() == expected_json and summary_file.read_bytes() == expected_md
    result = json.loads(expected_json)["recovery_bundle"]
    assert result["sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["bundle_bytes"] == len(raw)
    assert result["mode"] == "offline" and result["status"] == "ok"
    assert result["end_to_end"] == {"p50_ms": 1, "p95_ms": 1}
    summary = expected_md.decode()
    assert "| archive (1) | 11155111 | archive | 500 | ok (2/2) | 1, 1 |" in summary
    assert "Verification p50 / p95 1.000 / 1.000 ms." in summary
    assert block_hash(TO_BLOCK) in summary and ARCHIVE not in summary


def test_invalid_bundle_is_reported_as_error(node, deployment, tmp_path, capsys):
    path = tmp_path / "invalid.json"
    path.write_text("{", encoding="utf-8")
    argv = arguments(deployment, proof.hx(bytes([42]) * 32)) + ["--repeats", "1", "--bundle", str(path)]
    assert run(node, argv) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "error"
    assert report["recovery_bundle"]["runs"] == [
        {"elapsed_ms": 1, "error": "bundle.json", "repeat": 1, "status": "error"},
    ]
