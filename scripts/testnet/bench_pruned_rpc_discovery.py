"""Benchmark authenticated Discover(slotHash) reads over a finalized block range."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import requests
from web3 import Web3
from web3.exceptions import Web3Exception
from web3.providers.base import JSONBaseProvider

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.recovery import chain, cli, crypto  # noqa: E402
from scripts.tools import verify_recovery_proof  # noqa: E402
from scripts.tools.rpc_url import PLACEHOLDER, redact_and_truncate, validate_rpc_url  # noqa: E402

SCHEMA = "glaux.pruned-rpc-discovery-benchmark.v1"
DEFAULT_CHUNK_SIZES = (100, 500, 2000, 10000)
RANGE_LIMIT = re.compile(
    r"block range|range limit|range is too (?:wide|large)|too many (?:blocks|logs|results)|"
    r"query returned more than|response (?:size )?(?:limit|too large|exceeded)|log (?:response|result) limit|"
    r"limit.{0,30}blocks|exceed.{0,30}(?:blocks|results|logs)",
    re.IGNORECASE,
)
UNAVAILABLE_RANGE = re.compile(
    r"(?:block|range|logs|history|data).{0,30}(?:not (?:found|available)|unavailable|outside (?:the )?retention)",
    re.IGNORECASE,
)
READ_METHODS = frozenset({
    "eth_chainId", "eth_getBlockByNumber", "eth_getLogs", "eth_getBalance", "eth_getCode",
    "eth_getStorageAt", "eth_call", "eth_getTransactionByHash",
})
RPC_EXCEPTIONS = (chain.ChainError, Web3Exception, OSError, ValueError, TypeError, KeyError)
Transport = Callable[[str, bytes], requests.Response]
Clock = Callable[[], int]


def _hex(value: bytes) -> str:
    return "0x" + value.hex()


def _milliseconds(ns: int) -> float:
    return round(ns / 1_000_000, 6)


def _safe_message(message: str, url: str) -> str:
    return redact_and_truncate(message, 300, url).replace(PLACEHOLDER, "****")


def _percentiles(samples: Sequence[float]) -> dict[str, float | None]:
    ordered = sorted(samples)
    return {
        name: ordered[math.ceil(q * len(ordered)) - 1] if ordered else None
        for name, q in (("p50_ms", 0.50), ("p95_ms", 0.95))
    }


@dataclass(frozen=True, slots=True)
class Attempt:
    method: str
    group: str
    latency_ms: float
    response_bytes: int
    retry: bool
    error: dict[str, Any] | None
    transient: bool


class MeteredProvider(JSONBaseProvider):
    """Record each HTTP attempt below the recovery client's retry and authentication logic."""

    def __init__(self, url: str, transport: Transport, clock: Clock) -> None:
        super().__init__()
        self.url = url
        self.transport = transport
        self.clock = clock
        self.reset("setup")

    def reset(self, phase: str) -> None:
        self.phase = phase
        self.attempts: list[Attempt] = []
        self._retry_params: dict[str, Any] = {}

    def make_request(self, method: str, params: Any) -> Any:
        if method not in READ_METHODS:
            raise ValueError(f"unsupported RPC method {method}")
        request = self.encode_rpc_request(method, params)
        log_filter = params[0] if method == "eth_getLogs" else None
        group = self.phase
        if group == "scan":
            group = "discovery_logs" if log_filter is not None and "address" not in log_filter else "authentication"
        # Web3 may read the chain ID again before retrying an eth_call.
        retry = self._retry_params.pop(method, None) == params
        start = self.clock()
        body = b""
        error = None
        transient = False
        try:
            response = self.transport(self.url, request)
            body = response.content
            answer, error = self._reply(request, response.status_code, body, method)
            if error is None:
                return answer
            if error["kind"] == "transport" and (response.status_code == 429 or 500 <= response.status_code < 600):
                raise requests.HTTPError(error["message"], response=response)
            exception = chain.PrunedHistoryError if error["kind"] in {"retention", "unavailable"} else chain.ChainError
            raise exception(error["message"])
        except OSError as exc:
            if error is None:
                error = {"kind": "transport", "message": type(exc).__name__}
            transient = chain._is_transient_rpc_error(exc)
            if transient:
                self._retry_params[method] = params
            raise
        finally:
            if error is not None and log_filter is not None:
                error.update({"from_block": int(log_filter["fromBlock"], 16),
                              "to_block": int(log_filter["toBlock"], 16)})
            self.attempts.append(
                Attempt(method, group, _milliseconds(self.clock() - start), len(body), retry, error, transient)
            )

    def _reply(self, request: bytes, status: int, body: bytes, method: str) -> tuple[Any, dict[str, Any] | None]:
        try:
            answer = json.loads(body)
        except (ValueError, RecursionError):
            answer = None
        if isinstance(answer, dict) and isinstance(answer.get("error"), dict):
            rpc_error = answer["error"]
            message = rpc_error.get("message")
            if isinstance(message, str):
                kind = self._error_kind(method, message)
                if kind == "rpc" and (status == 429 or 500 <= status < 600):
                    kind = "transport"
                error = {"kind": kind, "message": _safe_message(message, self.url)}
                if type(rpc_error.get("code")) is int:
                    error["code"] = rpc_error["code"]
                return answer, error
        if status != 200:
            kind = "range_limit" if method == "eth_getLogs" and status == 413 else "transport"
            return answer, {"kind": kind, "message": f"HTTP {status}"}
        if (not isinstance(answer, dict) or answer.get("jsonrpc") != "2.0"
                or type(answer.get("id")) is not int or answer["id"] != json.loads(request)["id"]
                or "result" not in answer or answer.get("error") is not None):
            return answer, {"kind": "malformed_reply", "message": "invalid JSON-RPC response"}
        result = answer["result"]
        if result is None:
            return answer, {"kind": "unavailable", "message": f"{method} returned null"}
        if method == "eth_getLogs" and not isinstance(result, list):
            return answer, {"kind": "malformed_reply", "message": "eth_getLogs result must be an array"}
        if method in {"eth_getBalance", "eth_getCode"}:
            pattern = r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)" if method == "eth_getBalance" else r"0x(?:[0-9a-fA-F]{2})*"
            if not isinstance(result, str) or re.fullmatch(pattern, result) is None:
                return answer, {"kind": "malformed_reply", "message": f"invalid {method} result"}
        return answer, None

    @staticmethod
    def _error_kind(method: str, message: str) -> str:
        if chain._is_pruned_message(message):
            return "retention"
        if UNAVAILABLE_RANGE.search(message):
            return "unavailable"
        if method == "eth_getLogs" and RANGE_LIMIT.search(message):
            return "range_limit"
        return "rpc"


def _rpc_stats(attempts: Sequence[Attempt]) -> dict[str, Any]:
    return {
        "calls": len(attempts),
        "response_bytes": sum(attempt.response_bytes for attempt in attempts),
        "retries": sum(attempt.retry for attempt in attempts),
        "errors": dict(Counter(attempt.error["kind"] for attempt in attempts if attempt.error is not None)),
        **_percentiles([attempt.latency_ms for attempt in attempts]),
    }


def _rpc_report(attempts: Sequence[Attempt]) -> dict[str, Any]:
    by_method = defaultdict(list)
    by_group = defaultdict(list)
    failures = []
    for attempt in attempts:
        by_method[attempt.method].append(attempt)
        by_group[attempt.group].append(attempt)
        if attempt.error is not None:
            failures.append({"method": attempt.method, "group": attempt.group, **attempt.error})
    return {
        **_rpc_stats(attempts),
        "by_method": {method: _rpc_stats(calls) for method, calls in by_method.items()},
        "by_group": {group: _rpc_stats(calls) for group, calls in by_group.items()},
        "failures": failures,
    }


def _error_report(exc: Exception, url: str) -> dict[str, str]:
    return {"status": "error", "error": _safe_message(str(exc), url) or type(exc).__name__}


def _probe_state(w3: Web3, rpc: chain.Web3RpcClient, provider: MeteredProvider,
                 address: bytes, from_block: int) -> dict[str, Any]:
    provider.reset("state_probe")
    results = {}
    target = Web3.to_checksum_address(address)
    for method, call, serialize in (
        ("eth_getBalance", w3.eth.get_balance, hex),
        ("eth_getCode", w3.eth.get_code, _hex),
    ):
        try:
            value = rpc._with_retry(lambda: call(target, block_identifier=from_block))
            results[method] = {"status": "ok", "result": serialize(value)}
        except RPC_EXCEPTIONS as exc:
            results[method] = _error_report(exc, provider.url)
    available = all(result["status"] == "ok" for result in results.values())
    rpc = _rpc_report(provider.attempts)
    observed = "archive" if available else "pruned" if "retention" in rpc["errors"] else "unknown"
    return {
        "status": "ok" if available else "error",
        "block_number": from_block,
        "address": _hex(address),
        "observed_retention": observed,
        "results": results,
        "rpc": rpc,
    }


def _matches(results: Sequence[chain.SlotHashDiscoveryResult], slot_hashes: Sequence[bytes], minimum: int) -> list:
    by_account = defaultdict(list)
    for result in results:
        for candidate in result.candidates:
            by_account[candidate.account].append(candidate)
    matches = []
    for account, logs in by_account.items():
        held = {log.slot_hash for log in logs}
        if len(held) >= minimum:
            logs.sort(key=lambda log: (log.block_number, log.log_index))
            matches.append({
                "account": _hex(account),
                "matching_slot_hashes": [_hex(slot_hash) for slot_hash in slot_hashes if slot_hash in held],
                "discover_logs": [
                    {"slot_hash": _hex(log.slot_hash), "block_number": log.block_number,
                     "tx_hash": _hex(log.tx_hash), "log_index": log.log_index}
                    for log in logs
                ],
            })
    return sorted(matches, key=lambda match: (
        match["discover_logs"][0]["block_number"], match["discover_logs"][0]["log_index"], match["account"],
    ))


def _scan(rpc: chain.Web3RpcClient, provider: MeteredProvider, args: argparse.Namespace,
          to_hash: bytes, chunk_size: int, repeat: int) -> dict[str, Any]:
    provider.reset("scan")
    start = provider.clock()
    run: dict[str, Any] = {"repeat": repeat, "status": "ok"}
    try:
        results = [
            chain.discover_accounts_by_slot_hash(
                rpc, args.deployment, slot_hash, from_block=args.from_block, to_block=args.to_block,
                chunk_size=chunk_size,
            )
            for slot_hash in args.slot_hash
        ]
        # Discovery can reject an individual emitter when a read of its state or history fails. Only a failure
        # the client retries is harmless: every other one fails the run, where a partial result would otherwise
        # look complete. The kind does not decide it, since a transport error that echoes a host named after
        # pruning reads as missing history to the client.
        failure = next((attempt.error for attempt in provider.attempts if attempt.error is not None
                        and not attempt.transient), None)
        if failure is not None:
            raise chain.ChainError(failure["message"])
        if args.release_manifest is not None:
            chain.verify_release_code(rpc, args.release_manifest, block_number=args.to_block)
        chain._verify_pinned_block(rpc, args.to_block, to_hash)
        matches = _matches(results, args.slot_hash, args.min_matching_keys)
        run.update({
            "metrics": {
                "from_block": args.from_block,
                "to_block": args.to_block,
                "blocks_scanned": args.to_block - args.from_block + 1,
                "rpc_chunks": sum(result.metrics.rpc_chunks for result in results),
                "total_discover_logs": sum(result.metrics.total_discover_logs for result in results),
                "rejected_malformed_logs": sum(result.metrics.rejected_malformed_logs for result in results),
                "matched_accounts": len(matches),
            },
            "queries": [
                {"slot_hash": _hex(slot_hash), "metrics": asdict(result.metrics)}
                for slot_hash, result in zip(args.slot_hash, results, strict=True)
            ],
            "candidates": matches,
        })
    except RPC_EXCEPTIONS as exc:
        run.update(_error_report(exc, provider.url))
    run["elapsed_ms"] = _milliseconds(provider.clock() - start)
    run["rpc"] = _rpc_report(provider.attempts)
    return run


def _endpoint(args: argparse.Namespace, label: str, provider: MeteredProvider, sleep: Callable[[float], None]) -> dict:
    w3 = Web3(provider)
    rpc = chain.Web3RpcClient(w3, sleep=sleep)
    setup: dict[str, Any] = {"status": "ok"}
    try:
        setup["chain_id"] = rpc.chain_id()
        finalized = rpc._with_retry(lambda: w3.eth.get_block("finalized"))
        setup["finalized_block"] = finalized["number"]
        if args.to_block > finalized["number"]:
            raise chain.ChainError("to-block is above the endpoint's finalized block")
        _, to_hash = rpc.get_block(args.to_block)
        setup["to_block_hash"] = _hex(to_hash)
    except RPC_EXCEPTIONS as exc:
        setup.update(_error_report(exc, provider.url))
    setup["rpc"] = _rpc_report(provider.attempts)
    endpoint = {"retention_label": label, "setup": setup, "state_probe": None, "sweeps": []}
    if setup["status"] == "error":
        return {**endpoint, "status": "error"}

    endpoint["state_probe"] = _probe_state(w3, rpc, provider, args.probe_address, args.from_block)
    for size in args.chunk_sizes:
        runs = []
        attempts = []
        for repeat in range(1, args.repeats + 1):
            runs.append(_scan(rpc, provider, args, to_hash, size, repeat))
            attempts.extend(provider.attempts)
        successful = [run["elapsed_ms"] for run in runs if run["status"] == "ok"]
        endpoint["sweeps"].append({
            "chunk_size": size,
            "status": "ok" if len(successful) == len(runs) else "error",
            "successful_runs": len(successful),
            "failed_runs": len(runs) - len(successful),
            "end_to_end": _percentiles(successful),
            "rpc": _rpc_report(attempts),
            "runs": runs,
        })
    endpoint["status"] = "ok" if all(sweep["status"] == "ok" for sweep in endpoint["sweeps"]) else "error"
    return endpoint


def _time_bundle(path: Path, repeats: int, clock: Clock) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError:
        return {"mode": "offline", "status": "error", "error": "bundle.read", "runs": []}
    runs = []
    for repeat in range(1, repeats + 1):
        # Match independent verifier invocations by keeping prior runs out of the caches.
        verify_recovery_proof.keccak.cache_clear()
        verify_recovery_proof.valid_signature.cache_clear()
        start = clock()
        run: dict[str, Any] = {"repeat": repeat, "status": "ok"}
        try:
            verify_recovery_proof.verify(verify_recovery_proof.strict_json(raw, "bundle.json"))
        except verify_recovery_proof.Failure as exc:
            run.update({"status": "error", "error": str(exc)})
        run["elapsed_ms"] = _milliseconds(clock() - start)
        runs.append(run)
    successful = [run["elapsed_ms"] for run in runs if run["status"] == "ok"]
    return {
        "mode": "offline",
        "status": "ok" if len(successful) == len(runs) else "error",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bundle_bytes": len(raw),
        "end_to_end": _percentiles(successful),
        "runs": runs,
    }


def _markdown(report: dict[str, Any]) -> str:
    def latency(stats: dict[str, Any]) -> str:
        return " / ".join("—" if stats[key] is None else f"{stats[key]:.3f}" for key in ("p50_ms", "p95_ms"))

    lines = [
        "## Pruned-RPC Discover(slotHash) benchmark ([#46](https://github.com/glaux-eth/glaux/issues/46))",
        "",
        f"Finalized blocks {report['from_block']}–{report['to_block']} inclusive. "
        f"{report['repeats']} repeats per chunk size. Minimum matching keys per account is "
        f"{report['min_matching_keys']}.",
        "",
        "Slot hashes " + ", ".join(f"`{value}`" for value in report["slot_hashes"]) + ".",
        "",
        "| Endpoint | Chain ID | State at start | Chunk | Status (runs passed) | Matched accounts per run | "
        "Discover calls | Authentication calls | Retries | Response bytes | RPC p50 / p95 (ms) | "
        "Discovery p50 / p95 (ms) | RPC errors |",
        "| --- | ---: | --- | ---: | --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- |",
    ]
    for number, endpoint in enumerate(report["endpoints"], 1):
        name = f"{endpoint['retention_label']} ({number})"
        setup = endpoint["setup"]
        chain_id = setup.get("chain_id", "—")
        if setup["status"] == "error":
            lines.append(f"| {name} | {chain_id} | — | — | error (setup) | — | — | — | — | — | — | — | — |")
            continue
        observed = endpoint["state_probe"]["observed_retention"]
        for sweep in endpoint["sweeps"]:
            rpc = sweep["rpc"]
            groups = rpc["by_group"]
            matched = ", ".join(str(run["metrics"]["matched_accounts"]) if run["status"] == "ok" else "—"
                                for run in sweep["runs"])
            errors = ", ".join(f"{kind} ({count})" for kind, count in sorted(rpc["errors"].items())) or "—"
            lines.append(
                f"| {name} | {chain_id} | {observed} | {sweep['chunk_size']} | {sweep['status']} "
                f"({sweep['successful_runs']}/{report['repeats']}) | {matched} | "
                f"{groups.get('discovery_logs', {}).get('calls', 0)} | "
                f"{groups.get('authentication', {}).get('calls', 0)} | {rpc['retries']} | {rpc['response_bytes']} | "
                f"{latency(rpc)} | {latency(sweep['end_to_end'])} | {errors} |"
            )
    lines.extend([
        "",
        "State classification applies to the two historical reads at the first block. "
        "Log and transaction retention are measured by the scan. RPC counts and decoded body bytes include retries. "
        "Discovery percentiles use successful repeats. All percentiles use nearest rank.",
    ])
    for number, endpoint in enumerate(report["endpoints"], 1):
        if block_hash := endpoint["setup"].get("to_block_hash"):
            lines.extend(["", f"Endpoint {number} scan end block hash `{block_hash}`."])
    if "recovery_bundle" in report:
        bundle = report["recovery_bundle"]
        lines.extend(["", f"Offline recovery bundle verification {bundle['status']}."])
        if "sha256" in bundle:
            lines.append(f"SHA-256 `{bundle['sha256']}`. Verification p50 / p95 {latency(bundle['end_to_end'])} ms.")
    return "\n".join(lines) + "\n"


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def _chunk_sizes(value: str) -> tuple[int, ...]:
    try:
        return tuple(dict.fromkeys(_positive(item) for item in value.split(",")))
    except (ValueError, argparse.ArgumentTypeError) as exc:
        raise argparse.ArgumentTypeError("expected comma-separated positive chunk sizes") from exc


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, allow_abbrev=False,
        epilog="A failed discovery run, endpoint setup, or bundle verification exits 1 after reporting. "
        "The historical state probe is reported separately from discovery.",
    )
    parser.add_argument("--rpc", action="append", required=True, metavar="RETENTION=URL",
                        help="repeat for archive and pruned endpoints")
    parser.add_argument("--allow-insecure-rpc", action="store_true", help="allow plain HTTP for a local node")
    parser.add_argument("--deployment", type=Path, required=True, help="recovery CLI deployment JSON")
    parser.add_argument("--release-manifest", help="pin the deployment and check runtime code at to-block")
    parser.add_argument("--from-block", required=True, type=int, help="first block, at or before account birth")
    parser.add_argument("--to-block", required=True, type=int, help="last block, already finalized")
    parser.add_argument("--slot-hash", action="append", required=True, help="repeat for each 32-byte slot hash")
    parser.add_argument("--min-matching-keys", type=_positive, default=1)
    parser.add_argument("--probe-address", help="historical state probe address (default: deployment implementation)")
    parser.add_argument("--chunk-sizes", type=_chunk_sizes, default=DEFAULT_CHUNK_SIZES,
                        help="default: 100,500,2000,10000")
    parser.add_argument("--repeats", type=_positive, default=3)
    parser.add_argument("--bundle", type=Path, help="also time offline verification of a public recovery proof bundle")
    parser.add_argument("--json-out", type=Path, help="write JSON instead of printing it")
    parser.add_argument("--markdown-out", type=Path, help="write a Markdown summary for docs/evidence.md")
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error("unrecognized arguments")
    if args.from_block < 0 or args.to_block < args.from_block:
        parser.error("block range must satisfy 0 <= from-block <= to-block")
    endpoints = []
    for item in args.rpc:
        label, _, url = item.partition("=")
        if label not in {"archive", "pruned"} or not url:
            parser.error("--rpc takes archive=URL or pruned=URL")
        try:
            validate_rpc_url(url, allow_insecure_http=args.allow_insecure_rpc)
        except ValueError as exc:
            parser.error(f"--rpc {label}: {exc}")
        endpoints.append((label, url))
    args.rpc = endpoints
    try:
        args.slot_hash = list(dict.fromkeys(cli._parse_hex(value, "slot_hash", 32) for value in args.slot_hash))
        if crypto.ZERO_WORD in args.slot_hash or args.min_matching_keys > len(args.slot_hash):
            raise ValueError("slot hashes must be nonzero and the match threshold must be reachable")
        args.release_manifest = cli._release_from_args(args)
        args.deployment = cli._load_deployment_file(args.deployment, args.release_manifest)
        args.probe_address = (args.deployment.implementation if args.probe_address is None
                              else cli._parse_hex(args.probe_address, "probe_address", 20))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.json_out is not None and args.markdown_out is not None:
        if args.json_out.resolve() == args.markdown_out.resolve():
            parser.error("--json-out and --markdown-out must be different files")
    return args


def main(argv: list[str] | None = None, *, transport: Transport | None = None,
         clock: Clock = time.perf_counter_ns, sleep: Callable[[float], None] = time.sleep) -> int:
    args = _arguments(argv)
    with requests.Session() as session:
        def http(url: str, body: bytes) -> requests.Response:
            return session.post(url, data=body, headers={"Content-Type": "application/json"},
                                timeout=30, allow_redirects=False)

        endpoints = [
            _endpoint(args, label, MeteredProvider(url, transport or http, clock), sleep) for label, url in args.rpc
        ]
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "from_block": args.from_block,
        "to_block": args.to_block,
        "slot_hashes": [_hex(slot_hash) for slot_hash in args.slot_hash],
        "min_matching_keys": args.min_matching_keys,
        "deployment": {field: _hex(value) for field, value in asdict(args.deployment).items()},
        "deployment_pinned": args.release_manifest is not None,
        "chunk_sizes": args.chunk_sizes,
        "repeats": args.repeats,
        "endpoints": endpoints,
    }
    if args.release_manifest is not None:
        report["release_canonical"] = args.release_manifest.canonical
    ok = all(endpoint["status"] == "ok" for endpoint in endpoints)
    if args.bundle is not None:
        report["recovery_bundle"] = _time_bundle(args.bundle, args.repeats, clock)
        ok = ok and report["recovery_bundle"]["status"] == "ok"
    report["status"] = "ok" if ok else "error"
    data = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out is None:
        sys.stdout.write(data)
    else:
        args.json_out.write_text(data, encoding="utf-8")
    if args.markdown_out is not None:
        args.markdown_out.write_text(_markdown(report), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
