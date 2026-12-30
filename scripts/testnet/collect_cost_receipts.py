"""Collect live receipts for the Glaux, EOA and Safe 2-of-3 cost comparison.

The collector reads a manifest of transaction hashes, fetches every transaction
and its receipt over JSON-RPC, and writes the receipt bundle that
`scripts/tools/compare_glaux_safe_eoa.py` reads. The same run can also write
that tool's JSON and Markdown reports.

Only three read-only methods are ever sent: `eth_chainId`,
`eth_getTransactionByHash` and `eth_getTransactionReceipt`. Any other method is
refused before it reaches the transport.

The manifest is strict UTF-8 JSON (duplicate keys and non-finite numbers are
rejected)::

    {"chains": [{"chain_id": 84532, "execution_fork": "osaka", "rpc_url": "https://...",
                 "txs": [{"wallet": "glaux", "operation": "spend", "tx_hash": "0x..."}]}]}

The manifest may include a top-level `protocol_version`. `--protocol-version`
overrides it. When either is supplied, the version is saved in the bundle and
used in the reports. Otherwise reports default to `v0.6.0`.

`execution_fork` and `rpc_url` are optional. `--rpc CHAIN_ID=URL` overrides
`rpc_url` for one chain, and every RPC URL must be `https://`. The manifest is
rejected for unknown fields, a repeated transaction hash, or two transactions
for the same chain, wallet and operation.

Each chain's `eth_chainId` must equal its `chain_id`. A transaction is rejected
when it is missing or pending, when its receipt is missing or its status is not
`0x1`, when the transaction and the receipt disagree on hash, block number or
block hash, and when `gasUsed` is below 21,000. Every quantity must be a
canonical `0x` hex uint64. `effectiveGasPrice` falls back to the transaction's
`gasPrice` only when the receipt has no `effectiveGasPrice` field.
`calldata_bytes` is the byte length of the transaction `input`.

L1 data fees follow the comparison tool. On Ethereum Sepolia `l1_fee_wei` is
zero. On Arbitrum Sepolia it is also zero, because `gasUsed` already includes
the L1 data gas. On both, a nonzero receipt `l1Fee` is rejected. On Base
Sepolia and OP Sepolia, `l1_fee_wei` is the receipt `l1Fee`. If the receipt has
no `l1Fee`, the run fails unless `--allow-zero-l1-fee` is given; the receipt
then has no `l1_fee_wei`, and the comparison treats the fee as an assumed zero.

The bundle is passed through `compare_glaux_safe_eoa.normalize_bundle` before
it is written, so its schema matches the comparison tool. No output contains an
RPC URL. Errors omit remote messages and are scrubbed of URLs and endpoint
secrets (`scripts.tools.rpc_url.redact`). Each output file is written atomically.

Usage::

    python3 -m scripts.testnet.collect_cost_receipts --manifest FILE [--rpc CHAIN_ID=URL ...]
        [--out FILE] [--report-json FILE] [--report-md FILE] [--protocol-version VERSION]
        [--allow-zero-l1-fee] [--timeout SECONDS]

Without `--out`, the bundle is printed to standard output. The exit status is 0
on success, 1 for an RPC or receipt validation error, and 2 for an invalid
argument, manifest or output path.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import re
import sys
import tempfile
from collections.abc import Callable, Iterable
from contextlib import ExitStack
from pathlib import Path
from typing import Any

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.bundler.probe_bundler import Transport, TransportError, http_transport  # noqa: E402
from scripts.testnet.qualify_network import RpcError, is_request_id  # noqa: E402
from scripts.tools import compare_glaux_safe_eoa as comparator  # noqa: E402
from scripts.tools import strict_json  # noqa: E402
from scripts.tools.rpc_url import PLACEHOLDER, redact_and_truncate, validate_rpc_url  # noqa: E402

CHAIN_ID_METHOD = "eth_chainId"
TX_METHOD = "eth_getTransactionByHash"
RECEIPT_METHOD = "eth_getTransactionReceipt"
#: The only JSON-RPC methods the collector sends; every one is read-only.
READ_ONLY_METHODS = frozenset({CHAIN_ID_METHOD, TX_METHOD, RECEIPT_METHOD})
#: L2s whose receipts report the L1 data fee separately as `l1Fee`.
OP_STACK_CHAINS = frozenset(comparator.L2_CHAINS - {comparator.ARBITRUM})
MIN_GAS_USED = 21_000
UINT64_LIMIT = 2**64
DEFAULT_TIMEOUT_SECONDS = 20.0
MESSAGE_LIMIT = 500
_TRANSPORT_ERRORS = (TransportError, http.client.HTTPException, OSError, ValueError, OverflowError, RecursionError)

MANIFEST_FIELDS = frozenset({"chains"})
MANIFEST_OPTIONAL_FIELDS = frozenset({"protocol_version"})
CHAIN_FIELDS = frozenset({"chain_id", "txs"})
CHAIN_OPTIONAL_FIELDS = frozenset({"execution_fork", "rpc_url"})
TX_FIELDS = frozenset({"wallet", "operation", "tx_hash"})

_QUANTITY = re.compile(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)")
_DATA = re.compile(r"0x(?:[0-9a-fA-F]{2})*")
_CHAIN_ID = re.compile(r"[0-9]{1,20}")

#: `(method, params) -> result`, raising `RpcError` on any failure.
RpcCaller = Callable[[str, list[Any]], Any]
#: `(rpc_url, timeout) -> transport`; the transport returns the decoded JSON-RPC response object.
TransportFactory = Callable[[str, float], Transport]


class UsageError(ValueError):
    """An argument, the manifest or an output path is invalid (exit status 2)."""


class CollectionError(Exception):
    """A chain, transaction or receipt failed validation (exit status 1)."""


def _scrub(text: str, *urls: str) -> str:
    return redact_and_truncate(text, MESSAGE_LIMIT, *urls)


def _fields(
    value: object, required: frozenset[str], label: str, optional: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """Require a JSON object with every `required` field and no field outside `required | optional`."""
    if not isinstance(value, dict):
        raise UsageError(f"{label} must be a JSON object")
    missing = sorted(required - value.keys())
    if missing:
        raise UsageError(f"{label} is missing {', '.join(missing)}")
    allowed = required | optional
    if not value.keys() <= allowed:
        # The unexpected key is not echoed: a misplaced field may hold an endpoint secret.
        raise UsageError(f"{label} has an unexpected field (allowed: {', '.join(sorted(allowed))})")
    return value


def load_manifest(document: object) -> list[dict[str, Any]]:
    """Validate a decoded manifest and return its chains in manifest order with lowercase transaction hashes."""
    chains, _ = _parse_manifest(document)
    return chains


def _parse_manifest(document: object) -> tuple[list[dict[str, Any]], str | None]:
    data = _fields(document, MANIFEST_FIELDS, "manifest", MANIFEST_OPTIONAL_FIELDS)
    version = None
    if "protocol_version" in data:
        try:
            version = comparator.normalize_protocol_version(data["protocol_version"], label="manifest.protocol_version")
        except ValueError as exc:
            raise UsageError(str(exc)) from None
    rows = data["chains"]
    if not isinstance(rows, list) or not rows:
        raise UsageError("manifest.chains must be a nonempty array")

    chains: list[dict[str, Any]] = []
    chain_ids: set[int] = set()
    hashes: set[str] = set()
    slots: set[tuple[int, str, str]] = set()
    supported = ", ".join(str(chain_id) for chain_id in sorted(comparator.NETWORKS))
    for index, value in enumerate(rows):
        where = f"chains[{index}]"
        row = _fields(value, CHAIN_FIELDS, where, CHAIN_OPTIONAL_FIELDS)
        chain_id = row["chain_id"]
        if type(chain_id) is not int or chain_id not in comparator.NETWORKS:
            raise UsageError(f"{where}.chain_id must be one of {supported}")
        if chain_id in chain_ids:
            raise UsageError(f"duplicate chain_id {chain_id}")
        chain_ids.add(chain_id)

        chain: dict[str, Any] = {"chain_id": chain_id, "txs": []}
        if "execution_fork" in row:
            fork = row["execution_fork"]
            if not isinstance(fork, str) or fork not in comparator.FORK_LABELS:
                forks = ", ".join(comparator.FORK_LABELS)
                raise UsageError(f"chain {chain_id} execution_fork must be one of {forks}")
            chain["execution_fork"] = fork
        if "rpc_url" in row:
            url = row["rpc_url"]
            if not isinstance(url, str) or not url:
                raise UsageError(f"chain {chain_id} rpc_url must be a nonempty string")
            chain["rpc_url"] = url

        txs = row["txs"]
        if not isinstance(txs, list) or not txs:
            raise UsageError(f"chain {chain_id} txs must be a nonempty array")
        for tx_index, raw in enumerate(txs):
            label = f"chain {chain_id} txs[{tx_index}]"
            tx = _fields(raw, TX_FIELDS, label)
            wallet, operation, tx_hash = tx["wallet"], tx["operation"], tx["tx_hash"]
            if not isinstance(wallet, str) or wallet not in comparator.WALLETS:
                raise UsageError(f"{label} has an unknown wallet (expected {', '.join(comparator.WALLETS)})")
            if not isinstance(operation, str) or operation not in comparator.OPERATIONS:
                raise UsageError(f"{label} has an unknown operation (expected {', '.join(comparator.OPERATIONS)})")
            if not isinstance(tx_hash, str) or not comparator.TX_HASH.fullmatch(tx_hash):
                raise UsageError(f"{label}.tx_hash must be 0x followed by 64 hex digits")
            tx_hash = tx_hash.lower()
            if tx_hash in hashes:
                raise UsageError(f"duplicate tx_hash {tx_hash}")
            slot = (chain_id, wallet, operation)
            if slot in slots:
                raise UsageError(f"duplicate transaction for chain {chain_id}, {wallet}, {operation}")
            hashes.add(tx_hash)
            slots.add(slot)
            chain["txs"].append({"wallet": wallet, "operation": operation, "tx_hash": tx_hash})
        chains.append(chain)
    return chains, version


def parse_rpc_overrides(items: Iterable[str]) -> dict[int, str]:
    """Parse repeated `CHAIN_ID=URL` items; no error message echoes the item."""
    overrides: dict[int, str] = {}
    for item in items:
        name, separator, url = item.partition("=")
        if not separator or not _CHAIN_ID.fullmatch(name) or int(name) not in comparator.NETWORKS:
            raise UsageError("--rpc takes CHAIN_ID=URL with a supported chain ID")
        chain_id = int(name)
        if chain_id in overrides:
            raise UsageError(f"--rpc repeats chain {chain_id}")
        try:
            validate_rpc_url(url)
        except ValueError as exc:
            raise UsageError(f"--rpc {chain_id}: {exc}") from None
        overrides[chain_id] = url
    return overrides


def resolve_rpc_urls(chains: list[dict[str, Any]], overrides: dict[int, str]) -> dict[int, str]:
    """Pick each chain's endpoint: the `--rpc` override first, then the manifest `rpc_url`."""
    listed = {chain["chain_id"] for chain in chains}
    for chain_id in overrides:
        if chain_id not in listed:
            raise UsageError(f"--rpc names chain {chain_id}, which the manifest does not list")
    urls: dict[int, str] = {}
    for chain in chains:
        chain_id = chain["chain_id"]
        url = overrides.get(chain_id, chain.get("rpc_url"))
        if url is None:
            raise UsageError(
                f"chain {chain_id} has no RPC URL: set rpc_url in the manifest or pass --rpc {chain_id}=URL"
            )
        try:
            validate_rpc_url(url)
        except ValueError as exc:
            raise UsageError(f"chain {chain_id} RPC URL: {exc}") from None
        urls[chain_id] = url
    return urls


def rpc_caller(transport: Transport, rpc_url: str = "") -> RpcCaller:
    """Wrap a transport so that it sends only `READ_ONLY_METHODS` and returns the bare `result`.

    Every failure raises `RpcError`, whose message is scrubbed of any URL and of the echoes of `rpc_url`.
    """

    def call(method: str, params: list[Any]) -> Any:
        if method not in READ_ONLY_METHODS:
            allowed = ", ".join(sorted(READ_ONLY_METHODS))
            raise RpcError(f"refused to send a method outside the read-only allowlist ({allowed})")
        try:
            response = transport(method, params)
        except _TRANSPORT_ERRORS:
            # A provider may echo just part of a credential, e.g. one hostname label.
            raise RpcError(_scrub(f"{method}: transport failure: {PLACEHOLDER}", rpc_url)) from None
        # http_transport sends JSON-RPC 2.0 requests with integer ID 1. `jsonrpc` may be absent, not different.
        if (
            not isinstance(response, dict)
            or response.get("jsonrpc", "2.0") != "2.0"
            or not is_request_id(response.get("id"))
        ):
            raise RpcError(f"{method}: malformed JSON-RPC response")
        if "error" in response:
            raise RpcError(_scrub(f"{method}: JSON-RPC error: {PLACEHOLDER}", rpc_url))
        if "result" not in response:
            raise RpcError(f"{method}: malformed JSON-RPC response")
        return response["result"]

    return call


def _quantity(value: Any, label: str) -> int:
    """Decode a canonical `0x` hex quantity (no leading zeros) that fits in uint64."""
    if not isinstance(value, str) or _QUANTITY.fullmatch(value) is None:
        raise CollectionError(f"{label} must be a canonical 0x hex quantity")
    number = int(value, 16)
    if number >= UINT64_LIMIT:
        raise CollectionError(f"{label} exceeds the uint64 range")
    return number


def _calldata_bytes(value: Any, label: str) -> int:
    if not isinstance(value, str) or _DATA.fullmatch(value) is None:
        raise CollectionError(f"{label}: transaction input must be 0x followed by an even number of hex digits")
    return len(bytes.fromhex(value[2:]))


def _l1_fee(receipt: dict[str, Any], chain_id: int, label: str, *, allow_zero_l1_fee: bool) -> int | None:
    """Return `l1_fee_wei` for the bundle, or None to leave it out (an assumed zero on an OP Stack chain)."""
    raw = receipt.get("l1Fee")
    if chain_id in OP_STACK_CHAINS:
        if raw is None:
            if allow_zero_l1_fee:
                return None
            raise CollectionError(
                f"{label}: receipt has no l1Fee on an OP Stack chain (pass --allow-zero-l1-fee to assume zero)"
            )
        return _quantity(raw, f"{label}: receipt l1Fee")
    if raw is not None and _quantity(raw, f"{label}: receipt l1Fee") != 0:
        if chain_id == comparator.ARBITRUM:
            raise CollectionError(
                f"{label}: receipt reports a nonzero l1Fee on Arbitrum, where gasUsed already includes L1 data gas"
            )
        raise CollectionError(f"{label}: receipt reports a nonzero l1Fee on L1")
    return 0


def collect_receipt(
    call: RpcCaller, chain_id: int, entry: dict[str, str], *, allow_zero_l1_fee: bool = False
) -> dict[str, Any]:
    """Fetch one transaction and its receipt and return the bundle receipt; raise `CollectionError` if invalid."""
    tx_hash = entry["tx_hash"].lower()
    label = f"chain {chain_id} {entry['wallet']}/{entry['operation']} {tx_hash}"

    tx = call(TX_METHOD, [tx_hash])
    if tx is None:
        raise CollectionError(f"{label}: transaction not found")
    if not isinstance(tx, dict):
        raise CollectionError(f"{label}: malformed transaction object")
    if tx.get("blockNumber") is None or tx.get("blockHash") is None:
        raise CollectionError(f"{label}: transaction is pending")
    receipt = call(RECEIPT_METHOD, [tx_hash])
    if receipt is None:
        raise CollectionError(f"{label}: receipt not found")
    if not isinstance(receipt, dict):
        raise CollectionError(f"{label}: malformed receipt object")

    for name, source, key in (("transaction", tx, "hash"), ("receipt", receipt, "transactionHash")):
        found = source.get(key)
        if not isinstance(found, str) or found.lower() != tx_hash:
            raise CollectionError(f"{label}: {name} hash does not match the requested hash")
    status = receipt.get("status")
    if status != "0x1":
        if status == "0x0":
            raise CollectionError(f"{label}: transaction reverted (receipt status 0x0)")
        raise CollectionError(f"{label}: receipt status must be 0x1")
    if tx.get("chainId") is not None and _quantity(tx["chainId"], f"{label}: transaction chainId") != chain_id:
        raise CollectionError(f"{label}: transaction chainId does not match chain {chain_id}")

    block_number = _quantity(receipt.get("blockNumber"), f"{label}: receipt blockNumber")
    if _quantity(tx["blockNumber"], f"{label}: transaction blockNumber") != block_number:
        raise CollectionError(f"{label}: transaction and receipt blockNumber differ")
    for name, source in (("transaction", tx), ("receipt", receipt)):
        block_hash = source.get("blockHash")
        if not isinstance(block_hash, str) or not comparator.TX_HASH.fullmatch(block_hash):
            raise CollectionError(f"{label}: {name} blockHash must be 0x followed by 64 hex digits")
    if tx["blockHash"].lower() != receipt["blockHash"].lower():
        raise CollectionError(f"{label}: transaction and receipt blockHash differ")

    gas_used = _quantity(receipt.get("gasUsed"), f"{label}: receipt gasUsed")
    if gas_used < MIN_GAS_USED:
        raise CollectionError(f"{label}: receipt gasUsed must be at least {MIN_GAS_USED}")
    if "effectiveGasPrice" in receipt:
        gas_price = _quantity(receipt["effectiveGasPrice"], f"{label}: receipt effectiveGasPrice")
    else:
        gas_price = _quantity(
            tx.get("gasPrice"), f"{label}: transaction gasPrice (receipt has no effectiveGasPrice)"
        )

    row: dict[str, Any] = {
        "wallet": entry["wallet"],
        "operation": entry["operation"],
        "tx_hash": tx_hash,
        "block_number": block_number,
        "gas_used": gas_used,
        "effective_gas_price_wei": gas_price,
        "calldata_bytes": _calldata_bytes(tx.get("input"), label),
    }
    l1_fee = _l1_fee(receipt, chain_id, label, allow_zero_l1_fee=allow_zero_l1_fee)
    if l1_fee is not None:
        row["l1_fee_wei"] = l1_fee
    return row


def _check_chain_id(call: RpcCaller, expected: int) -> None:
    found = _quantity(call(CHAIN_ID_METHOD, []), f"chain {expected}: eth_chainId")
    if not found:
        raise CollectionError(f"chain {expected}: eth_chainId must be positive")
    if found != expected:
        raise CollectionError(f"chain {expected}: eth_chainId returned {found}; refusing to read another chain")


def _http_transport(rpc_url: str, timeout: float) -> Transport:
    return http_transport(rpc_url, timeout=timeout)


def collect(
    chains: list[dict[str, Any]],
    rpc_urls: dict[int, str],
    *,
    transport_factory: TransportFactory = _http_transport,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    allow_zero_l1_fee: bool = False,
) -> comparator.Bundle:
    """Collect every manifest transaction and return the bundle normalized by the comparison tool.

    `chains` comes from `load_manifest` and `rpc_urls` from `resolve_rpc_urls`. Raise `RpcError` or
    `CollectionError` on the first failure; nothing is returned for a partial collection.
    """
    bundle_chains: list[dict[str, Any]] = []
    for chain in chains:
        chain_id = chain["chain_id"]
        url = rpc_urls[chain_id]
        try:
            transport = transport_factory(url, timeout)
        except _TRANSPORT_ERRORS:
            raise RpcError(f"chain {chain_id}: cannot open the RPC transport: {PLACEHOLDER}") from None
        call = rpc_caller(transport, url)
        _check_chain_id(call, chain_id)
        receipts = [
            collect_receipt(call, chain_id, entry, allow_zero_l1_fee=allow_zero_l1_fee) for entry in chain["txs"]
        ]
        collected: dict[str, Any] = {"chain_id": chain_id, "receipts": receipts}
        if "execution_fork" in chain:
            collected["execution_fork"] = chain["execution_fork"]
        bundle_chains.append(collected)
    try:
        return comparator.normalize_bundle({"chains": bundle_chains}, allow_zero_l1_fee=allow_zero_l1_fee)
    except ValueError as exc:
        raise CollectionError(f"the collected bundle failed validation: {exc}") from None


def _timeout(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive number of seconds")
    return value


def _manifest_urls(document: object) -> list[str]:
    """Best-effort list of the manifest endpoints, read before validation so that every error can be scrubbed."""
    chains = document.get("chains") if isinstance(document, dict) else None
    if not isinstance(chains, list):
        return []
    return [
        chain["rpc_url"] for chain in chains if isinstance(chain, dict) and isinstance(chain.get("rpc_url"), str)
    ]


def _check_output_paths(manifest: Path, outputs: list[Path]) -> None:
    taken = [manifest.resolve()]
    for path in outputs:
        if path.is_symlink():
            raise UsageError(f"output path must not be a symlink: {path}")
        if path.exists() and not path.is_file():
            raise UsageError(f"output path must be a regular file: {path}")
        if not path.parent.is_dir():
            raise UsageError(f"output directory does not exist: {path.parent}")
        resolved = path.resolve()
        if resolved in taken or (path.exists() and any(other.exists() and path.samefile(other) for other in taken)):
            raise UsageError("the manifest and every output path must be distinct")
        taken.append(resolved)


def _write_atomic(manifest: Path, outputs: dict[Path, bytes]) -> None:
    """Stage complete files and undo earlier replacements if a later output fails."""
    staged: dict[Path, Path] = {}
    with ExitStack() as cleanup, ExitStack() as rollback:
        for path, data in outputs.items():
            with tempfile.NamedTemporaryFile(dir=path.parent.resolve(), delete=False) as handle:
                staged[path] = Path(handle.name)
                cleanup.callback(staged[path].unlink, missing_ok=True)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())

        # Recheck after RPC and after each creation. A new file can make a
        # case or Unicode variant of its name resolve to the same inode.
        for index, (path, temp) in enumerate(staged.items()):
            _check_output_paths(manifest, list(staged))
            backup = None
            new = not path.exists()
            if not new and index + 1 < len(staged):
                directory = cleanup.enter_context(tempfile.TemporaryDirectory(dir=temp.parent))
                backup = Path(directory) / "original"
                backup.hardlink_to(path)
            os.replace(temp, path)
            if new:
                rollback.callback(path.unlink, missing_ok=True)
            elif backup is not None:
                rollback.callback(os.replace, backup, path)
        rollback.pop_all()


def _dump(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _fail(message: str, secrets: list[str], status: int) -> int:
    print(f"collect_cost_receipts: error: {_scrub(message, *secrets)}", file=sys.stderr)
    return status


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse can echo an unexpected value attached to a flag.
        super().error(_scrub(message))


def _local_path(value: str) -> Path:
    # Path collapses the double slash, making a misplaced URL harder to redact.
    if "://" in value:
        raise argparse.ArgumentTypeError("expected a local file path")
    return Path(value)


def main(argv: list[str] | None = None, *, transport_factory: TransportFactory | None = None) -> int:
    """Run the command line and return the exit status; `transport_factory` replaces the HTTP transport."""
    parser = _Parser(
        prog="collect_cost_receipts", description=__doc__.splitlines()[0], allow_abbrev=False
    )
    parser.add_argument("--manifest", type=_local_path, required=True, metavar="PATH", help="transaction manifest JSON")
    parser.add_argument(
        "--rpc", action="append", default=[], metavar="CHAIN_ID=URL",
        help="https:// endpoint for one chain; overrides the manifest rpc_url (repeatable)",
    )
    parser.add_argument("--out", type=_local_path, metavar="PATH", help="receipt bundle (default: standard output)")
    parser.add_argument("--report-json", type=_local_path, metavar="PATH", help="write the comparison JSON report")
    parser.add_argument("--report-md", type=_local_path, metavar="PATH", help="write the comparison Markdown report")
    parser.add_argument(
        "--protocol-version", action="append", default=[], metavar="VERSION",
        help="Glaux version for the bundle and reports (overrides the manifest's protocol_version, "
        f"default for reports: {comparator.DEFAULT_PROTOCOL_VERSION})",
    )
    parser.add_argument(
        "--allow-zero-l1-fee", action="store_true",
        help="accept OP Stack receipts without l1Fee and leave l1_fee_wei out (an assumed zero)",
    )
    parser.add_argument(
        "--timeout", type=_timeout, default=DEFAULT_TIMEOUT_SECONDS, metavar="SECONDS",
        help=f"HTTP timeout per request (default: {DEFAULT_TIMEOUT_SECONDS})",
    )
    # Unknown arguments are not echoed: a misplaced one may be an RPC URL with an API key.
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error("unrecognized arguments")

    secrets = [*args.rpc, *(item.partition("=")[2] for item in args.rpc)]
    try:
        if len(args.protocol_version) > 1:
            raise UsageError("--protocol-version may be specified only once")
        overrides = parse_rpc_overrides(args.rpc)
        document = strict_json.loads(args.manifest.read_text(encoding="utf-8"))
        secrets += _manifest_urls(document)
        chains, version = _parse_manifest(document)
        if args.protocol_version:
            version = comparator.normalize_protocol_version(args.protocol_version[0], label="--protocol-version")
        rpc_urls = resolve_rpc_urls(chains, overrides)
        _check_output_paths(args.manifest, [p for p in (args.out, args.report_json, args.report_md) if p is not None])
    except (json.JSONDecodeError, strict_json.StrictJsonError, RecursionError) as exc:
        return _fail(f"the manifest is not valid strict JSON: {exc}", secrets, 2)
    except (OSError, ValueError) as exc:
        return _fail(str(exc), secrets, 2)

    try:
        bundle = collect(
            chains, rpc_urls,
            transport_factory=transport_factory or _http_transport,
            timeout=args.timeout,
            allow_zero_l1_fee=args.allow_zero_l1_fee,
        )
        if version is not None:
            bundle["protocol_version"] = version
        serialized = _dump(bundle)
        outputs: dict[Path, bytes] = {}
        if args.out is not None:
            outputs[args.out] = serialized
        if args.report_json is not None or args.report_md is not None:
            report = comparator.compare(bundle, allow_zero_l1_fee=args.allow_zero_l1_fee)
            if args.report_json is not None:
                outputs[args.report_json] = _dump(report)
            if args.report_md is not None:
                outputs[args.report_md] = comparator.markdown(report).encode("utf-8")
    except (RpcError, CollectionError, TransportError, ValueError) as exc:
        return _fail(str(exc), secrets, 1)

    try:
        _write_atomic(args.manifest, outputs)
    except (OSError, UsageError) as exc:
        return _fail(f"cannot write the outputs: {exc}", secrets, 2)
    if args.out is None:
        sys.stdout.write(serialized.decode("utf-8"))
    count = sum(len(chain["receipts"]) for chain in bundle["chains"])
    print(f"collect_cost_receipts: collected {count} receipts on {len(bundle['chains'])} chains", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
