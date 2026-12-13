"""Price local Glaux benchmark rows under fixed fee assumptions."""

import argparse
import json
import math
from pathlib import Path

DEFAULT_INPUT = Path(__file__).resolve().parents[2] / "test/gas/out/pq-spend-usd-bench.json"
BLOB_GAS = 131_072
USABLE_BYTES = 126_976
OVERHEAD = 120
L2 = {"l2_normal": (0.02, 1), "l2_stress_60g": (0.5, 60), "l2_stress_100g": (0.5, 100)}
L1 = {"l1_5g": 5, "l1_20g": 20}
FIELDS = {"ops_count", "exec_gas", "calldata_bytes", "zero_bytes", "nonzero_bytes", "eip7623_total_gas"}


def eip7623_total(exec_gas, zero_bytes, nonzero_bytes):
    tokens = zero_bytes + 4 * nonzero_bytes
    return 21_000 + max(4 * tokens + exec_gas, 10 * tokens)


def validate(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected a nonempty array of measurements")
    seen = set()
    for i, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) != FIELDS | {"scenario"}:
            raise ValueError(f"unexpected fields in row {i}")
        name = row["scenario"]
        if not isinstance(name, str) or not name.strip() or name in seen:
            raise ValueError(f"missing or duplicate scenario in row {i}")
        seen.add(name)
        for key in FIELDS:
            low = 0 if key in {"zero_bytes", "nonzero_bytes"} else 1
            if type(row[key]) is not int or not low <= row[key] < 2**64:
                raise ValueError(f"invalid {key} in {name}")
        zero, other = row["zero_bytes"], row["nonzero_bytes"]
        if zero + other != row["calldata_bytes"]:
            raise ValueError(f"byte counts disagree in {name}")
        if eip7623_total(row["exec_gas"], zero, other) != row["eip7623_total_gas"]:
            raise ValueError(f"EIP-7623 total disagrees in {name}")


def matrix(rows, eth_usd=3000):
    validate(rows)
    if type(eth_usd) not in (int, float) or not math.isfinite(eth_usd) or eth_usd <= 0:
        raise ValueError("ETH price must be finite and positive")
    costs = {}
    for row in rows:
        blob_gas = (row["calldata_bytes"] + OVERHEAD) * BLOB_GAS / USABLE_BYTES
        fees = {k: row["eip7623_total_gas"] * execution + blob_gas * blob for k, (execution, blob) in L2.items()}
        fees.update({k: row["eip7623_total_gas"] * price for k, price in L1.items()})
        prices = {}
        for profile, gwei in fees.items():
            tx = gwei * eth_usd / 1e9
            op = tx / row["ops_count"]
            if not math.isfinite(tx) or op <= 0:
                raise ValueError("USD cost outside numeric range")
            prices[profile] = {"usd_per_tx": tx, "usd_per_op": op}
        costs[row["scenario"]] = prices
    return {
        "local-measured": rows,
        "fee-model": {
            "eth_usd": eth_usd,
            "l1_gwei": L1,
            "l2_gwei": {k: {"exec": e, "blob": b} for k, (e, b) in L2.items()},
            "gas_per_blob": BLOB_GAS,
            "usable_bytes_per_blob": USABLE_BYTES,
            "overhead_bytes_per_tx": OVERHEAD,
            "costs": costs,
        },
    }


def markdown(report):
    model = report["fee-model"]
    lines = [
        "# Glaux spend costs",
        "",
        "## local-measured",
        "",
        "| Scenario | Ops | Execution gas | Bytes | Zero | Nonzero | EIP-7623 total gas |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["local-measured"]:
        lines.append(
            f"| {row['scenario']} | {row['ops_count']} | {row['exec_gas']} | {row['calldata_bytes']} "
            f"| {row['zero_bytes']} | {row['nonzero_bytes']} | {row['eip7623_total_gas']} |"
        )
    lines += [
        "",
        "## fee-model",
        "",
        f"ETH price is ${model['eth_usd']:g}. Both L1 and L2 execution use the EIP-7623 total "
        f"(pre-refund execution gas plus intrinsic 21,000 and calldata floor), and L2 adds a share of "
        f"{BLOB_GAS:,} blob gas per {USABLE_BYTES:,} usable bytes with {OVERHEAD} extra bytes per transaction.",
        "",
        "| Scenario | Profile | Gas (gwei) | Blob (gwei) | USD per tx | USD per op |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for name, profiles in model["costs"].items():
        for profile, price in profiles.items():
            gas, blob = L2.get(profile, (L1.get(profile), "—"))
            lines.append(
                f"| {name} | {profile} | {gas} | {blob} | ${price['usd_per_tx']:.8f} "
                f"| ${price['usd_per_op']:.8f} |"
            )
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--eth-usd", type=float, default=3000)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args(argv)
    try:
        report = matrix(json.loads(args.input.read_text(encoding="utf-8")), args.eth_usd)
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
