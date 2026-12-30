"""Compare Glaux, EOA and Safe 2-of-3 receipt costs offline.

The UTF-8 input is a JSON object with a nonempty `chains` array and an optional
`protocol_version`. The report uses `--protocol-version` if supplied, then the
bundle's `protocol_version` if present, with `v0.6.0` as the default. Each chain
object has an integer `chain_id`, a nonempty `receipts` array and, optionally,
`execution_fork` ("osaka" or "glamsterdam"). A receipt has `wallet`,
`operation`, `tx_hash`, `block_number`, `gas_used`, `effective_gas_price_wei`,
`calldata_bytes` and, on L2, `l1_fee_wei`. Receipt quantities are uint64 JSON
integers. Transaction hashes must be unique across the bundle and `gas_used`
must be at least 21,000. Fee components must be disjoint. On Arbitrum
(421614), `gas_used` already includes L1 data gas, so `l1_fee_wei` must be zero.

The SHA-256 covers compact UTF-8 JSON with sorted object keys, chains ordered
by chain ID, and receipts ordered by operation and wallet as listed below.
An included protocol version is normalized to `vMAJOR.MINOR.PATCH` in the
digest input. Transaction hashes are lowercased and omitted L1 fees are
normalized to zero on Ethereum. Omitted L2 fees remain absent in the digest input.

Ratios use total wei within a chain and operation. An absent operand or zero
denominator yields null. The optional fresh-EOA model is a gas-only scenario.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from contextlib import ExitStack
from fractions import Fraction
from html import escape
from pathlib import Path
from typing import NotRequired, TypedDict

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools import strict_json  # noqa: E402

ARBITRUM = 421614
NETWORKS = {
    11155111: "Ethereum Sepolia",
    ARBITRUM: "Arbitrum Sepolia",
    84532: "Base Sepolia",
    11155420: "OP Sepolia",
}
L2_CHAINS = {ARBITRUM, 84532, 11155420}
DEFAULT_PROTOCOL_VERSION = "v0.6.0"
WALLETS = ("glaux", "eoa", "safe_2of3")
WALLET_LABELS = {"eoa": "EOA", "safe_2of3": "Safe 2-of-3"}
OPERATIONS = ("deploy", "spend", "key_rotation", "recovery_replace", "pq_migra")
OPERATION_LABELS = {
    "deploy": "Deploy",
    "spend": "Spend",
    "key_rotation": "Key rotation",
    "recovery_replace": "Recovery replacement",
    "pq_migra": "PQ MIGRA",
}
FORK_LABELS = {"osaka": "Osaka", "glamsterdam": "Glamsterdam"}
INTEGER_FIELDS = ("block_number", "gas_used", "effective_gas_price_wei", "calldata_bytes")
RECEIPT_FIELDS = {"tx_hash", "wallet", "operation", *INTEGER_FIELDS}
TX_HASH = re.compile(r"0x[0-9a-fA-F]{64}")
_PROTOCOL_VERSION = re.compile(r"v?[0-9]+\.[0-9]+\.[0-9]+")
CELL_ESCAPES = {ord(char): f"&#{ord(char)};" for char in "\\|`*_[]~"}


class Receipt(TypedDict):
    wallet: str
    operation: str
    tx_hash: str
    block_number: int
    gas_used: int
    effective_gas_price_wei: int
    calldata_bytes: int
    l1_fee_wei: NotRequired[int]


class Chain(TypedDict):
    chain_id: int
    execution_fork: NotRequired[str]
    receipts: list[Receipt]


class Bundle(TypedDict):
    chains: list[Chain]
    protocol_version: NotRequired[str]


class PricedReceipt(Receipt):
    l1_fee_assumed_zero: bool
    l2_exec_fee_wei: int
    total_fee_wei: int


class Ratio(TypedDict):
    numerator: int
    denominator: int


class Comparison(TypedDict):
    operation: str
    total_fee_wei: dict[str, int]
    glaux_over_eoa: Ratio | None
    glaux_over_safe_2of3: Ratio | None


class ChainReport(TypedDict):
    chain_id: int
    network: str
    execution_fork: str | None
    receipts: list[PricedReceipt]
    comparisons: list[Comparison]


class RotationModel(TypedDict):
    osaka_gas: int
    glamsterdam_gas: int
    delta_gas: int


class Report(TypedDict):
    glaux_version: str
    bundle_sha256: str
    chains: list[ChainReport]
    glamsterdam_fresh_eoa_rotation: NotRequired[RotationModel]


def _object(
    value: object, required: set[str], label: str, *, optional: tuple[str, ...] = ()
) -> dict[str, object]:
    if not isinstance(value, dict) or not required <= value.keys() <= required.union(optional):
        raise ValueError(f"{label} has missing or unexpected fields")
    return value


def _uint64(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError(f"{label} must be an unsigned 64-bit integer")
    return value


def normalize_protocol_version(value: object, *, label: str) -> str:
    """Validate a numeric release version and return its label with a leading `v`."""
    if not isinstance(value, str) or not _PROTOCOL_VERSION.fullmatch(value):
        raise ValueError(f"{label} must use vMAJOR.MINOR.PATCH (the v is optional)")
    return "v" + value.removeprefix("v")


def _receipt(value: object, label: str, *, chain_id: int, allow_zero_l1_fee: bool) -> Receipt:
    row = _object(value, RECEIPT_FIELDS, label, optional=("l1_fee_wei",))
    wallet = row["wallet"]
    if not isinstance(wallet, str) or wallet not in WALLETS:
        raise ValueError(f"{label} has an unknown wallet")
    operation = row["operation"]
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise ValueError(f"{label} has an unknown operation")
    tx_hash = row["tx_hash"]
    if not isinstance(tx_hash, str) or not TX_HASH.fullmatch(tx_hash):
        raise ValueError(f"{label}.tx_hash must be 0x followed by 64 hex digits")
    receipt = Receipt(
        wallet=wallet,
        operation=operation,
        tx_hash=tx_hash.lower(),
        block_number=_uint64(row["block_number"], f"{label}.block_number"),
        gas_used=_uint64(row["gas_used"], f"{label}.gas_used"),
        effective_gas_price_wei=_uint64(row["effective_gas_price_wei"], f"{label}.effective_gas_price_wei"),
        calldata_bytes=_uint64(row["calldata_bytes"], f"{label}.calldata_bytes"),
    )
    if receipt["gas_used"] < 21_000:
        raise ValueError(f"{label}.gas_used must be at least 21000")
    is_l2 = chain_id in L2_CHAINS
    if "l1_fee_wei" in row or not is_l2:
        l1_fee = _uint64(row.get("l1_fee_wei", 0), f"{label}.l1_fee_wei")
        if not is_l2 and l1_fee > 0:
            raise ValueError(f"{label}.l1_fee_wei must be zero on L1")
        if chain_id == ARBITRUM and l1_fee > 0:
            raise ValueError(f"{label}.l1_fee_wei must be zero on Arbitrum because gas_used includes L1 data gas")
        receipt["l1_fee_wei"] = l1_fee
    elif not allow_zero_l1_fee:
        raise ValueError(f"{label}.l1_fee_wei is required on L2 (use --allow-zero-l1-fee to assume zero)")
    return receipt


def normalize_bundle(bundle: object, *, allow_zero_l1_fee: bool = False) -> Bundle:
    """Validate the bundle and build its canonical receipt representation."""
    data = _object(bundle, {"chains"}, "bundle", optional=("protocol_version",))
    chains = data["chains"]
    if not isinstance(chains, list) or not chains:
        raise ValueError("bundle.chains must be a nonempty array")

    normalized: dict[int, Chain] = {}
    seen_hashes: set[str] = set()
    for index, value in enumerate(chains):
        where = f"chains[{index}]"
        row = _object(value, {"chain_id", "receipts"}, where, optional=("execution_fork",))
        chain_id = _uint64(row["chain_id"], f"{where}.chain_id")
        if chain_id not in NETWORKS:
            raise ValueError(f"{where} has an unsupported chain_id {chain_id}")
        if chain_id in normalized:
            raise ValueError(f"duplicate chain_id {chain_id}")

        rows = row["receipts"]
        if not isinstance(rows, list) or not rows:
            raise ValueError(f"chain {chain_id} receipts must be a nonempty array")
        chain = Chain(chain_id=chain_id, receipts=[])
        if "execution_fork" in row:
            fork = row["execution_fork"]
            if not isinstance(fork, str) or fork not in FORK_LABELS:
                raise ValueError(f"chain {chain_id} has an unknown execution_fork")
            chain["execution_fork"] = fork

        receipts: dict[tuple[int, int], Receipt] = {}
        for receipt_index, raw in enumerate(rows):
            receipt = _receipt(
                raw, f"chain {chain_id} receipts[{receipt_index}]",
                chain_id=chain_id, allow_zero_l1_fee=allow_zero_l1_fee,
            )
            tx_hash = receipt["tx_hash"]
            if tx_hash in seen_hashes:
                raise ValueError(f"duplicate tx_hash {tx_hash}")
            seen_hashes.add(tx_hash)
            operation, wallet = receipt["operation"], receipt["wallet"]
            key = (OPERATIONS.index(operation), WALLETS.index(wallet))
            if key in receipts:
                raise ValueError(f"duplicate receipt for chain {chain_id}, {wallet}, {operation}")
            receipts[key] = receipt
        chain["receipts"] = [receipts[key] for key in sorted(receipts)]
        normalized[chain_id] = chain

    result = Bundle(chains=[normalized[chain_id] for chain_id in sorted(normalized)])
    if "protocol_version" in data:
        result["protocol_version"] = normalize_protocol_version(
            data["protocol_version"], label="bundle.protocol_version",
        )
    return result


def _ratio(glaux: int | None, baseline: int | None) -> Ratio | None:
    if glaux is None or baseline is None or baseline == 0:
        return None
    ratio = Fraction(glaux, baseline)
    return {"numerator": ratio.numerator, "denominator": ratio.denominator}


def _compare_chain(chain: Chain) -> ChainReport:
    priced: list[PricedReceipt] = []
    totals: dict[str, dict[str, int]] = {}
    for receipt in chain["receipts"]:
        execution = receipt["gas_used"] * receipt["effective_gas_price_wei"]
        l1_fee = receipt.get("l1_fee_wei", 0)
        total = execution + l1_fee
        row: PricedReceipt = {
            **receipt,
            "l1_fee_wei": l1_fee,
            "l1_fee_assumed_zero": "l1_fee_wei" not in receipt,
            "l2_exec_fee_wei": execution,
            "total_fee_wei": total,
        }
        priced.append(row)
        totals.setdefault(receipt["operation"], {})[receipt["wallet"]] = total

    comparisons: list[Comparison] = []
    for operation, by_wallet in totals.items():
        glaux = by_wallet.get("glaux")
        comparisons.append({
            "operation": operation,
            "total_fee_wei": by_wallet,
            "glaux_over_eoa": _ratio(glaux, by_wallet.get("eoa")),
            "glaux_over_safe_2of3": _ratio(glaux, by_wallet.get("safe_2of3")),
        })
    return {
        "chain_id": chain["chain_id"],
        "network": NETWORKS[chain["chain_id"]],
        "execution_fork": chain.get("execution_fork"),
        "receipts": priced,
        "comparisons": comparisons,
    }


def compare(
    bundle: object,
    *,
    allow_zero_l1_fee: bool = False,
    glamsterdam_fresh_eoa: bool = False,
    protocol_version: str | None = None,
) -> Report:
    """Build the report using exact integer fees and reduced fractions."""
    normalized = normalize_bundle(bundle, allow_zero_l1_fee=allow_zero_l1_fee)
    version = normalized.get("protocol_version", DEFAULT_PROTOCOL_VERSION)
    if protocol_version is not None:
        version = normalize_protocol_version(protocol_version, label="--protocol-version")
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"), allow_nan=False)
    report: Report = {
        "glaux_version": version,
        "bundle_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "chains": [_compare_chain(chain) for chain in normalized["chains"]],
    }
    if glamsterdam_fresh_eoa:
        osaka_gas, fresh_eoa_gas = 21_000, 183_600
        report["glamsterdam_fresh_eoa_rotation"] = {
            "osaka_gas": osaka_gas,
            "glamsterdam_gas": osaka_gas + fresh_eoa_gas,
            "delta_gas": fresh_eoa_gas,
        }
    return report


def _markdown_cell(value: object) -> str:
    single_line = " ".join(str(value).splitlines())
    return escape(single_line, quote=False).translate(CELL_ESCAPES)


def _table_row(*values: object) -> str:
    return "| " + " | ".join(_markdown_cell(value) for value in values) + " |"


def _format_fee(value: int | None) -> str:
    return "—" if value is None else f"{value:,}"


def _format_ratio(value: Ratio | None) -> str:
    return "—" if value is None else f"{value['numerator']}/{value['denominator']}"


def markdown(report: Report) -> str:
    """Render the fee comparisons and the receipt evidence as Markdown tables."""
    glaux_label = f"Glaux {report['glaux_version']}"
    wallet_labels = {**WALLET_LABELS, "glaux": glaux_label}
    lines = [
        f"# Live receipt costs for {glaux_label}, EOA and Safe 2-of-3",
        "",
        f"Receipt bundle SHA-256 `{report['bundle_sha256']}`.",
        "",
        "Total fees are gas used × effective gas price plus the supplied L1 fee. Ratios compare total wei "
        "for the same network and operation. A dash indicates a missing receipt or an undefined ratio.",
        "An EOA key-rotation receipt represents an asset transfer to a different address.",
    ]
    for chain in report["chains"]:
        fork = chain["execution_fork"]
        fork_label = FORK_LABELS[fork] if fork is not None else "Fork unspecified"
        lines += [
            "",
            f"## {chain['network']} ({chain['chain_id']})",
            "",
            f"{fork_label}.",
            "",
        ]
        if chain["chain_id"] == ARBITRUM:
            lines += [
                "On Arbitrum Sepolia, `gas_used` already includes L1 data gas (`l1_fee_wei = 0`).",
                "",
            ]
        lines += [
            _table_row(
                "Operation", "Glaux (wei)", "EOA (wei)", "Safe 2-of-3 (wei)", "Glaux / EOA", "Glaux / Safe 2-of-3"
            ),
            "|---|---:|---:|---:|---:|---:|",
        ]
        for comparison in chain["comparisons"]:
            totals = comparison["total_fee_wei"]
            lines.append(_table_row(
                OPERATION_LABELS[comparison["operation"]],
                *(_format_fee(totals.get(wallet)) for wallet in WALLETS),
                _format_ratio(comparison["glaux_over_eoa"]),
                _format_ratio(comparison["glaux_over_safe_2of3"]),
            ))
        lines += [
            "",
            "### Receipt evidence",
            "",
            _table_row(
                "Operation", "Wallet", "Transaction hash", "Block", "Gas used", "Effective gas price (wei)",
                "Calldata (bytes)", "Execution fee (wei)", "L1 fee (wei)",
            ),
            "|---|---|---|---:|---:|---:|---:|---:|---:|",
        ]
        for receipt in chain["receipts"]:
            l1_fee = f"{receipt['l1_fee_wei']:,}"
            if receipt["l1_fee_assumed_zero"]:
                l1_fee += " (assumed)"
            lines.append(_table_row(
                OPERATION_LABELS[receipt["operation"]], wallet_labels[receipt["wallet"]], receipt["tx_hash"],
                f"{receipt['block_number']:,}", f"{receipt['gas_used']:,}", f"{receipt['effective_gas_price_wei']:,}",
                f"{receipt['calldata_bytes']:,}", f"{receipt['l2_exec_fee_wei']:,}", l1_fee,
            ))
    if "glamsterdam_fresh_eoa_rotation" in report:
        model = report["glamsterdam_fresh_eoa_rotation"]
        lines += [
            "",
            "## Modeled fresh-EOA rotation gas",
            "",
            "This scenario models a transfer to a fresh EOA.",
            "",
            _table_row("Scenario", "Osaka gas", "Glamsterdam gas", "Delta gas"),
            "|---|---:|---:|---:|",
            _table_row(
                "Fresh-EOA rotation", f"{model['osaka_gas']:,}", f"{model['glamsterdam_gas']:,}",
                f"{model['delta_gas']:+,}",
            ),
        ]
    return "\n".join(lines) + "\n"


def _validate_paths(source: Path, targets: list[Path]) -> None:
    existing = [source]
    for path in targets:
        if path.is_symlink():
            raise ValueError(f"report path must not be a symlink: {path}")
        if not path.exists():
            continue
        if not path.is_file():
            raise ValueError(f"report path must be a regular file: {path}")
        if any(path.samefile(other) for other in existing):
            raise ValueError("input and report paths must be distinct")
        existing.append(path)


def _write_reports(source: Path, outputs: dict[Path, bytes]) -> None:
    """Stage both reports and roll back the first replacement if the second fails."""
    with ExitStack() as cleanup, ExitStack() as rollback:
        staged: dict[Path, Path] = {}
        for path, data in outputs.items():
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
                staged[path] = Path(temp.name)
                cleanup.callback(staged[path].unlink, missing_ok=True)
                temp.write(data)

        # Reserve new names before comparing inodes. The filesystem decides
        # whether case or Unicode variants refer to the same directory entry.
        new: set[Path] = set()
        for path in outputs:
            if not path.exists():
                with path.open("xb"):
                    rollback.callback(path.unlink, missing_ok=True)
                    new.add(path)
        _validate_paths(source, list(outputs))

        # Each replace is atomic. Keep the original inode available until
        # the last replace succeeds, without moving the live report aside.
        first = next(iter(outputs))
        backup = None
        if len(outputs) == 2 and first not in new:
            directory = cleanup.enter_context(tempfile.TemporaryDirectory(dir=first.parent))
            backup = Path(directory) / "original"
            backup.hardlink_to(first)
        for path, temp_path in staged.items():
            os.replace(temp_path, path)
            if path == first and backup is not None:
                rollback.callback(os.replace, backup, first)
        rollback.pop_all()


def main(argv: list[str] | None = None) -> int:
    """Generate reports or verify existing report bytes."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", type=Path, required=True, help="receipt bundle JSON")
    parser.add_argument("--json-out", type=Path, help="JSON report path")
    parser.add_argument("--md-out", type=Path, help="Markdown report path (defaults to stdout with no report paths)")
    parser.add_argument(
        "--protocol-version", action="append", default=[], metavar="VERSION",
        help="Glaux version for reports (overrides the bundle's protocol_version, "
        f"default: {DEFAULT_PROTOCOL_VERSION})",
    )
    parser.add_argument("--check", action="store_true", help="verify the given report paths byte-for-byte")
    parser.add_argument("--allow-zero-l1-fee", action="store_true", help="assume zero for omitted L2 L1 fees")
    parser.add_argument("--glamsterdam-fresh-eoa", action="store_true", help="include the fresh-EOA rotation gas model")
    args = parser.parse_args(argv)
    if args.check and args.json_out is None and args.md_out is None:
        parser.error("--check requires --json-out or --md-out")
    if len(args.protocol_version) > 1:
        parser.error("--protocol-version may be specified only once")

    try:
        report = compare(
            strict_json.loads(args.input.read_text(encoding="utf-8")),
            allow_zero_l1_fee=args.allow_zero_l1_fee,
            glamsterdam_fresh_eoa=args.glamsterdam_fresh_eoa,
            protocol_version=args.protocol_version[0] if args.protocol_version else None,
        )
        outputs: dict[Path, bytes] = {}
        paths = [path for path in (args.json_out, args.md_out) if path is not None]
        if len(set(paths)) != len(paths):
            raise ValueError("input and report paths must be distinct")
        _validate_paths(args.input, paths)
        if args.json_out is not None:
            serialized = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
            outputs[args.json_out] = serialized.encode("utf-8")
        if args.md_out is not None:
            outputs[args.md_out] = markdown(report).encode("utf-8")

        if args.check:
            drift = [path for path, expected in outputs.items() if path.read_bytes() != expected]
            for path in drift:
                print(f"report differs: {path}", file=sys.stderr)
            return int(bool(drift))
        if outputs:
            _write_reports(args.input, outputs)
        else:
            print(markdown(report), end="")
    except strict_json.DuplicateKeyError as error:
        key = error.key if len(error.key) <= 80 else error.key[:80] + "..."
        parser.error(f"duplicate key {key!r}")
    except (OSError, ValueError, RecursionError, RuntimeError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
