"""Annual personal-vault cost profiles for an EOA, a 2-of-3 multisig reference and Glaux v0.9.0.

Input: the per-transaction rows written by test/comparison/SafeEoaAnnualMatrix.t.sol
(test/gas/out/annual-matrix-*.json). Every number of the report carries one
provenance label:

- local-measured: gas measured by the forge benchmark on this tree;
- protocol-constant: a cost fixed by the protocol (a plain value transfer);
- derived: arithmetic on labeled inputs (sums per operation, annual totals);
- modeled: a fee formula applied to measured rows (the L2 data fee as an
  uncompressed blob share);
- assumption: an input of this report (fee levels, ETH price, yearly counts).

The report states costs under its assumptions only; it ranks nothing.
"""

import argparse
import json
import math
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parents[2] / "test/gas/out"
DEFAULT_INPUTS = tuple(
    OUT_DIR / name
    for name in (
        "annual-matrix-safe-eoa.json",
        "annual-matrix-glaux-classical.json",
        "annual-matrix-glaux-pq.json",
    )
)

SYSTEMS = ("eoa", "safe-2of3-reference", "glaux-v0.9.0-classical", "glaux-v0.9.0-pq")
OPERATIONS = ("eth_transfer", "erc20_transfer", "key_rotation", "batch_spend_5", "pq_reserve_migration")
ROW_PROVENANCE = ("local-measured", "protocol-constant")
INT_FIELDS = (
    "tx_index",
    "ops_count",
    "exec_gas",
    "calldata_bytes",
    "zero_bytes",
    "nonzero_bytes",
    "eip7623_total_gas",
)
FIELDS = {"scenario", "system", "operation", "provenance", "execution_fork", *INT_FIELDS}
BATCH_OPS = {"batch_spend_5": 5}
TRANSACTION_BASE_GAS = 21_000
GLAMSTERDAM_FRESH_EOA_GAS = 204_600
EOA_ETH_SWEEP = "eoa.key_rotation.1"

PROVENANCE = {
    "local-measured": "gas measured by test/comparison/SafeEoaAnnualMatrix.t.sol on this tree",
    "protocol-constant": "a cost fixed by the protocol: a plain value transfer is 21,000 gas with no calldata",
    "derived": "arithmetic on labeled inputs: per-operation sums and annual totals",
    "modeled": "a fee formula on measured rows: the L2 data fee as an uncompressed blob share",
    "assumption": "an input of this report, not an observation: fee levels, ETH price, yearly counts",
}

BLOB_GAS = 131_072
USABLE_BYTES = 126_976
OVERHEAD = 120
ETH_USD = 3000

#: Assumed fee levels in gwei. All scenarios use EIP-7623 execution accounting. The Base and Arbitrum models
#: add a blob share of each transaction's calldata and OVERHEAD envelope bytes at the same assumed prices.
NETWORKS = {
    "ethereum-l1": {"calm": (5, None), "busy": (20, None)},
    "base": {"calm": (0.02, 1), "busy": (0.5, 60)},
    "arbitrum": {"calm": (0.02, 1), "busy": (0.5, 60)},
}

#: Yearly operation counts of a personal vault.
PROFILES = {
    "light": {"eth_transfer": 24, "erc20_transfer": 12, "batch_spend_5": 4, "key_rotation": 1},
    "active": {"eth_transfer": 120, "erc20_transfer": 60, "batch_spend_5": 24, "key_rotation": 2},
    "pq-reserve": {"eth_transfer": 24, "erc20_transfer": 12, "batch_spend_5": 4, "pq_reserve_migration": 1},
}


def eip7623_total(exec_gas, zero_bytes, nonzero_bytes):
    tokens = zero_bytes + 4 * nonzero_bytes
    return TRANSACTION_BASE_GAS + max(4 * tokens + exec_gas, 10 * tokens)


def validate(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected a nonempty array of measurements")
    seen = set()
    execution_fork = None
    for i, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) != FIELDS:
            raise ValueError(f"unexpected fields in row {i}")
        for key in INT_FIELDS:
            if type(row[key]) is not int or not 0 <= row[key] < 2**64:
                raise ValueError(f"invalid {key} in row {i}")
        system, operation, provenance = row["system"], row["operation"], row["provenance"]
        if system not in SYSTEMS or operation not in OPERATIONS or provenance not in ROW_PROVENANCE:
            raise ValueError(f"unknown system, operation or provenance in row {i}")
        fork = row["execution_fork"]
        if not isinstance(fork, str) or not fork.isalnum():
            raise ValueError(f"invalid execution fork in row {i}")
        if execution_fork is not None and fork != execution_fork:
            raise ValueError(f"mixed execution forks in row {i}")
        execution_fork = fork
        name = row["scenario"]
        if name != f"{system}.{operation}.{row['tx_index']}" or name in seen:
            raise ValueError(f"missing, malformed or duplicate scenario in row {i}")
        seen.add(name)
        if row["ops_count"] < 1:
            raise ValueError(f"invalid ops_count in {name}")
        zero, other = row["zero_bytes"], row["nonzero_bytes"]
        if zero + other != row["calldata_bytes"]:
            raise ValueError(f"byte counts disagree in {name}")
        if eip7623_total(row["exec_gas"], zero, other) != row["eip7623_total_gas"]:
            raise ValueError(f"EIP-7623 total disagrees in {name}")
        if provenance == "local-measured" and row["exec_gas"] < 1:
            raise ValueError(f"measured row without execution gas in {name}")
        if provenance == "protocol-constant" and (row["exec_gas"] or row["calldata_bytes"]):
            raise ValueError(f"protocol-constant row with execution or calldata in {name}")
    for (system, operation), group in _groups(rows).items():
        if sorted(row["tx_index"] for row in group) != list(range(len(group))):
            raise ValueError(f"transaction indexes of {system}.{operation} are not 0..{len(group) - 1}")
        ops = sum(row["ops_count"] for row in group)
        expected_ops = 2 if (system, operation) == ("eoa", "key_rotation") else BATCH_OPS.get(operation, 1)
        if ops != expected_ops:
            raise ValueError(f"{system}.{operation} performs {ops} operations, expected {expected_ops}")
        if (system, operation) == ("eoa", "key_rotation"):
            sources = {row["tx_index"]: row["provenance"] for row in group}
            if sources != {0: "local-measured", 1: "protocol-constant"}:
                raise ValueError("eoa.key_rotation requires a token sweep followed by an ETH sweep")


def _groups(rows):
    groups = {}
    for row in rows:
        groups.setdefault((row["system"], row["operation"]), []).append(row)
    return groups


def _blob_gas(calldata_bytes):
    return (calldata_bytes + OVERHEAD) * BLOB_GAS / USABLE_BYTES


def operations(rows):
    validate(rows)
    return _aggregate_operations(rows)


def _aggregate_operations(rows):
    out = {}
    for (system, operation), group in sorted(_groups(rows).items()):
        out.setdefault(system, {})[operation] = {
            "transactions": len(group),
            "ops": sum(row["ops_count"] for row in group),
            "exec_gas": sum(row["exec_gas"] for row in group),
            "calldata_bytes": sum(row["calldata_bytes"] for row in group),
            "eip7623_total_gas": sum(row["eip7623_total_gas"] for row in group),
            "blob_gas_share": sum(_blob_gas(row["calldata_bytes"]) for row in group),
            "sources": sorted({row["provenance"] for row in group}),
            "provenance": "derived",
        }
    return out


def _usd(gwei, eth_usd):
    usd = gwei * eth_usd / 1e9
    if not math.isfinite(usd) or usd < 0:
        raise ValueError("USD cost outside numeric range")
    return usd


def operation_costs(ops, eth_usd):
    costs = {}
    for system, by_operation in ops.items():
        for operation, agg in by_operation.items():
            per_network = {}
            for network, levels in NETWORKS.items():
                per_network[network] = {}
                for level, (exec_gwei, blob_gwei) in levels.items():
                    execution = _usd(agg["eip7623_total_gas"] * exec_gwei, eth_usd)
                    data = 0.0 if blob_gwei is None else _usd(agg["blob_gas_share"] * blob_gwei, eth_usd)
                    per_network[network][level] = {
                        "execution_usd": execution,
                        "data_usd": data,
                        "usd": execution + data,
                        "provenance": "derived" if blob_gwei is None else "modeled",
                    }
            costs.setdefault(system, {})[operation] = per_network
    return costs


def _yearly(known, counts, network, level):
    return sum(count * known[operation][network][level]["usd"] for operation, count in counts.items())


def annual(costs):
    out = {}
    for profile, counts in PROFILES.items():
        systems = {}
        for system in SYSTEMS:
            known = costs.get(system, {})
            missing = [operation for operation in OPERATIONS if counts.get(operation) and operation not in known]
            if missing:
                systems[system] = {"status": "n/a", "missing": missing, "provenance": "derived"}
                continue
            totals = {
                network: {
                    level: {"usd": _yearly(known, counts, network, level), "provenance": "derived"} for level in levels
                }
                for network, levels in NETWORKS.items()
            }
            systems[system] = {"status": "ok", "usd_per_year": totals}
        out[profile] = {"counts": dict(counts), "counts_provenance": "assumption", "systems": systems}
    return out


def matrix(rows, eth_usd=ETH_USD, *, fork="osaka"):
    if type(eth_usd) not in (int, float) or not math.isfinite(eth_usd) or eth_usd <= 0:
        raise ValueError("ETH price must be finite and positive")
    validate(rows)
    provenance = PROVENANCE
    sensitivity = {}
    if fork == "glamsterdam":
        # Price the fresh account's state creation separately from benchmark execution gas.
        rows = [
            {**row, "eip7623_total_gas": GLAMSTERDAM_FRESH_EOA_GAS} if row["scenario"] == EOA_ETH_SWEEP else row
            for row in rows
        ]
        provenance = {
            **PROVENANCE,
            "protocol-constant": "a protocol gas cost for an ETH transfer with no calldata under the selected fork",
        }
        sensitivity["fork-sensitivity"] = {
            "fork": fork,
            "scenario": EOA_ETH_SWEEP,
            "gas_delta": GLAMSTERDAM_FRESH_EOA_GAS - TRANSACTION_BASE_GAS,
        }
    ops = _aggregate_operations(rows)
    costs = operation_costs(ops, eth_usd)
    return {
        "provenance": provenance,
        **sensitivity,
        "transaction-rows": rows,
        "operations": ops,
        "fee-model": {
            "provenance": "assumption",
            "eth_usd": eth_usd,
            "networks": {
                network: {level: {"exec_gwei": e, "blob_gwei": b} for level, (e, b) in levels.items()}
                for network, levels in NETWORKS.items()
            },
            "gas_per_blob": BLOB_GAS,
            "usable_bytes_per_blob": USABLE_BYTES,
            "overhead_bytes_per_tx": OVERHEAD,
        },
        "operation-costs": costs,
        "annual": annual(costs),
    }


def _columns():
    return [(network, level) for network, levels in NETWORKS.items() for level in levels]


def markdown(report):
    columns = _columns()
    head = " | ".join(f"{network} {level}" for network, level in columns)
    rule = "|---|---|" + "---:|" * len(columns)
    lines = ["# Annual personal-vault cost profiles", "", "| Label | Meaning |", "|---|---|"]
    lines += [f"| {label} | {meaning} |" for label, meaning in report["provenance"].items()]
    lines += [
        "",
        "## Transaction rows",
        "",
        f"Local execution fork is {report['transaction-rows'][0]['execution_fork']}. Gas refunds are excluded.",
        "Glaux rows use the frozen v0.6.0 core in the v0.9.0 candidate tree.",
    ]
    if sensitivity := report.get("fork-sensitivity"):
        lines += [
            "",
            f"Glamsterdam sensitivity prices the ETH sweep to a fresh EOA at {GLAMSTERDAM_FRESH_EOA_GAS:,} gas "
            f"(+{sensitivity['gas_delta']:,} gas, {GLAMSTERDAM_FRESH_EOA_GAS / TRANSACTION_BASE_GAS:.2f}x "
            f"the {TRANSACTION_BASE_GAS:,}-gas baseline). Plain ETH transfers to funded EOAs use "
            f"{TRANSACTION_BASE_GAS:,} gas.",
        ]
    lines += [
        "",
        "| Scenario | Ops | Execution gas | Bytes | Zero | Nonzero | EIP-7623 total gas | Provenance |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in report["transaction-rows"]:
        lines.append(
            f"| {row['scenario']} | {row['ops_count']} | {row['exec_gas']} | {row['calldata_bytes']} "
            f"| {row['zero_bytes']} | {row['nonzero_bytes']} | {row['eip7623_total_gas']} | {row['provenance']} |"
        )
    lines += [
        "",
        "## operations (derived)",
        "",
        "| System | Operation | Txs | Ops | Execution gas | Bytes | EIP-7623 total gas | Sources |",
        "|---|---|---:|---:|---:|---:|---:|---|",
    ]
    for system, by_operation in report["operations"].items():
        for operation, agg in by_operation.items():
            lines.append(
                f"| {system} | {operation} | {agg['transactions']} | {agg['ops']} | {agg['exec_gas']} "
                f"| {agg['calldata_bytes']} | {agg['eip7623_total_gas']} | {', '.join(agg['sources'])} |"
            )
    model = report["fee-model"]
    lines += [
        "",
        "## fee-model (assumption)",
        "",
        f"ETH price is ${model['eth_usd']:g}. The model prices the EIP-7623 gas total at each assumed execution price. "
        f"The L2 data fee allocates {BLOB_GAS:,} blob gas per {USABLE_BYTES:,} usable bytes of uncompressed payload, "
        f"including {OVERHEAD} envelope bytes per transaction.",
        "",
        "| Network | Level | Execution (gwei) | Blob (gwei) |",
        "|---|---|---:|---:|",
    ]
    for network, levels in model["networks"].items():
        for level, price in levels.items():
            blob = "—" if price["blob_gwei"] is None else f"{price['blob_gwei']:g}"
            lines.append(f"| {network} | {level} | {price['exec_gwei']:g} | {blob} |")
    lines += ["", "## operation-costs (USD per operation; L1 derived, L2 modeled)", ""]
    lines += [f"| System | Operation | {head} |", rule]
    for system, by_operation in report["operation-costs"].items():
        for operation, networks in by_operation.items():
            cells = " | ".join(f"${networks[n][lv]['usd']:.6f}" for n, lv in columns)
            lines.append(f"| {system} | {operation} | {cells} |")
    lines += ["", "## annual (USD per year, derived from assumed yearly counts)", ""]
    for profile, entry in report["annual"].items():
        counts = ", ".join(f"{operation} {count}" for operation, count in entry["counts"].items())
        lines += [f"### {profile}", "", f"Yearly counts (assumption): {counts}.", ""]
        lines += [f"| System | Status | {head} |", rule]
        for system, result in entry["systems"].items():
            if result["status"] == "ok":
                cells = " | ".join(f"${result['usd_per_year'][n][lv]['usd']:.4f}" for n, lv in columns)
            else:
                cells = " | ".join("n/a" for _ in columns)
            status = result["status"] if result["status"] == "ok" else f"n/a: no {', '.join(result['missing'])}"
            lines.append(f"| {system} | {status} | {cells} |")
        lines.append("")
    return "\n".join(lines)


def load(paths):
    rows = []
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"{path}: expected an array of rows")
        rows.extend(data)
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", type=Path, action="append")
    parser.add_argument("--eth-usd", type=float, default=ETH_USD)
    parser.add_argument("--fork", choices=("osaka", "glamsterdam"), default="osaka",
                        help="fork used to price the fresh-EOA ETH sweep (default: %(default)s)")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args(argv)
    try:
        report = matrix(load(args.input or DEFAULT_INPUTS), args.eth_usd, fork=args.fork)
        if args.json_out:
            args.json_out.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        if args.markdown_out:
            args.markdown_out.write_text(markdown(report), encoding="utf-8")
        elif not args.json_out:
            print(markdown(report), end="")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
