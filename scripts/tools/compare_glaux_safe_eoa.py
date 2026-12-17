"""Compare Glaux v0.6.0, EOA and Safe 2-of-3 receipt costs offline.

The UTF-8 input is a JSON object with a nonempty `chains` array. Each chain
object has an integer `chain_id`, a nonempty `receipts` array and, optionally,
`execution_fork` ("osaka" or "glamsterdam"). A receipt has `wallet`,
`operation`, `tx_hash`, `block_number`, `gas_used`, `effective_gas_price_wei`,
`calldata_bytes` and, on L2, `l1_fee_wei`. Receipt quantities are uint64 JSON
integers. Fee components supplied for a receipt must be disjoint.
On Arbitrum (421614), `gas_used` includes L1 data gas by default. Supply `l1_fee_wei` only if that gas was excluded.

The SHA-256 covers compact UTF-8 JSON with sorted object keys, chains ordered
by chain ID, and receipts ordered by operation and wallet as listed below.
Transaction hashes are lowercased and omitted L1 fees are normalized to zero
on Ethereum. Omitted L2 fees remain absent in the digest input.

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
from fractions import Fraction
from html import escape
from pathlib import Path
from typing import NotRequired, TypedDict

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools import strict_json  # noqa: E402

NETWORKS = {
    11155111: "Ethereum Sepolia",
    421614: "Arbitrum Sepolia",
    84532: "Base Sepolia",
    11155420: "OP Sepolia",
}
L2_CHAINS = {421614, 84532, 11155420}
WALLETS = ("glaux", "eoa", "safe_2of3")
WALLET_LABELS = {"glaux": "Glaux v0.6.0", "eoa": "EOA", "safe_2of3": "Safe 2-of-3"}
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


def _receipt(value: object, label: str, *, is_l2: bool, allow_zero_l1_fee: bool) -> Receipt:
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
    if "l1_fee_wei" in row or not is_l2:
        l1_fee = _uint64(row.get("l1_fee_wei", 0), f"{label}.l1_fee_wei")
        if not is_l2 and l1_fee > 0:
            raise ValueError(f"{label}.l1_fee_wei must be zero on L1")
        receipt["l1_fee_wei"] = l1_fee
    elif not allow_zero_l1_fee:
        raise ValueError(f"{label}.l1_fee_wei is required on L2 (use --allow-zero-l1-fee to assume zero)")
    return receipt


def normalize_bundle(bundle: object, *, allow_zero_l1_fee: bool = False) -> dict[str, list[Chain]]:
    """Validate the bundle and build its canonical receipt representation."""
    data = _object(bundle, {"chains"}, "bundle")
    chains = data["chains"]
    if not isinstance(chains, list) or not chains:
        raise ValueError("bundle.chains must be a nonempty array")

    normalized: dict[int, Chain] = {}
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
                is_l2=chain_id in L2_CHAINS, allow_zero_l1_fee=allow_zero_l1_fee,
            )
            operation, wallet = receipt["operation"], receipt["wallet"]
            key = (OPERATIONS.index(operation), WALLETS.index(wallet))
            if key in receipts:
                raise ValueError(f"duplicate receipt for chain {chain_id}, {wallet}, {operation}")
            receipts[key] = receipt
        chain["receipts"] = [receipts[key] for key in sorted(receipts)]
        normalized[chain_id] = chain

    return {"chains": [normalized[chain_id] for chain_id in sorted(normalized)]}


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
    bundle: object, *, allow_zero_l1_fee: bool = False, glamsterdam_fresh_eoa: bool = False
) -> Report:
    """Build the report using exact integer fees and reduced fractions."""
    normalized = normalize_bundle(bundle, allow_zero_l1_fee=allow_zero_l1_fee)
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"), allow_nan=False)
    report: Report = {
        "glaux_version": "v0.6.0",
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
    lines = [
        f"# Live receipt costs for Glaux {report['glaux_version']}, EOA and Safe 2-of-3",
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
                OPERATION_LABELS[receipt["operation"]], WALLET_LABELS[receipt["wallet"]], receipt["tx_hash"],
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


def _samefile(first: Path, second: Path) -> bool:
    try:
        return os.path.samefile(first, second)
    except FileNotFoundError:
        return False


def main(argv: list[str] | None = None) -> int:
    """Generate reports or verify existing report bytes."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", type=Path, required=True, help="receipt bundle JSON")
    parser.add_argument("--json-out", type=Path, help="JSON report path")
    parser.add_argument("--md-out", type=Path, help="Markdown report path (defaults to stdout with no report paths)")
    parser.add_argument("--check", action="store_true", help="verify the given report paths byte-for-byte")
    parser.add_argument("--allow-zero-l1-fee", action="store_true", help="assume zero for omitted L2 L1 fees")
    parser.add_argument("--glamsterdam-fresh-eoa", action="store_true", help="include the fresh-EOA rotation gas model")
    args = parser.parse_args(argv)
    if args.check and args.json_out is None and args.md_out is None:
        parser.error("--check requires --json-out or --md-out")

    try:
        report = compare(
            strict_json.loads(args.input.read_text(encoding="utf-8")),
            allow_zero_l1_fee=args.allow_zero_l1_fee,
            glamsterdam_fresh_eoa=args.glamsterdam_fresh_eoa,
        )
        outputs: dict[Path, bytes] = {}
        paths = [args.input.resolve()]
        for path in (args.json_out, args.md_out):
            if path is not None:
                resolved = path.resolve()
                if resolved in paths or any(_samefile(resolved, previous) for previous in paths):
                    raise ValueError("input and report paths must be distinct")
                paths.append(resolved)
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
            for path, output in outputs.items():
                path.write_bytes(output)
        else:
            print(markdown(report), end="")
    except (OSError, ValueError, RecursionError, RuntimeError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
