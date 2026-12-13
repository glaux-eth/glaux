# SPDX-License-Identifier: MIT
"""Analytical per-user cost model for transparent STARK aggregation of post-quantum signatures.

The model prices one aggregated batch of N user operations settled through an
ERC-4337 EntryPoint v0.7 ``IAggregator``. One proof verification transaction
registers the batch root. Execution groups then carry the operations, split so
that every transaction fits the EIP-7825 per-transaction gas cap.

Every figure is an ``analytical-model`` estimate derived from the constants and
parameters below. Nothing here is measured on a chain or on a local bench, and
the report refuses any other provenance label.

Usage::

    python3 scripts/tools/pq_stark_batch_model.py --json-out model.json --markdown-out model.md
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SOURCE = "analytical-model"
FORBIDDEN_SOURCES = frozenset({"local-measured", "live-probe"})
MODEL_ID = "pq-stark-batch-model"
SCHEMA_VERSION = 1

#: EIP-7825 per-transaction gas limit cap (2^24).
EIP7825_TX_GAS_CAP = 16_777_216
TX_BASE_GAS = 21_000
#: EIP-2028 / EIP-7623 standard calldata price: 4 gas per token, 16 gas per non-zero byte.
STANDARD_TOKEN_GAS = 4
GWEI = 1e-9

#: EIP-4844 blob geometry. Usable bytes assume 31 payload bytes per 32-byte field element.
BLOB_BYTES = 131_072
BLOB_USABLE_BYTES = 126_976
GAS_PER_BLOB = 131_072
#: EIP-7594 per-transaction blob limit.
MAX_BLOBS_PER_TX = 6

#: Fixed ABI framing of a `BatchHeader` (eleven static words) and of one `handleAggregatedOps` group.
HEADER_BYTES = 352
HEADER_ZERO_BYTES = 176
GROUP_CALLDATA_BYTES = 228
GROUP_CALLDATA_ZERO_BYTES = 114
MERKLE_NODE_BYTES = 32

DEFAULT_BATCH_SIZES = (10, 50, 100, 250, 500)
DEFAULT_BLOB_GWEI = (1.0, 60.0, 100.0)
#: Upper bound on operations per batch (Merkle depth at most 16).
MAX_BATCH_SIZE = 65_536


@dataclass(frozen=True)
class FloorMode:
    """Calldata floor pricing: gas per non-zero byte, gas per zero byte and the defining proposal."""

    gas_per_byte: int
    zero_byte_gas: int
    eip: str
    status: str


#: 40 gas/B is the EIP-7623 floor (10 gas per token). The 64 gas/B mode models the proposed
#: EIP-7976 floor and charges it on every calldata byte, which is conservative for zero bytes.
FLOOR_MODES: dict[int, FloorMode] = {
    40: FloorMode(40, 10, "EIP-7623", "current"),
    64: FloorMode(64, 64, "EIP-7976", "future"),
}


@dataclass(frozen=True)
class WitnessScheme:
    """Off-chain signature witness proven inside the STARK; only prover cost and archive size are priced."""

    key: str
    label: str
    signature_bytes: int
    public_key_bytes: int
    verify_hash_calls: int
    prover_usd_per_hash: float
    status: str


SCHEMES: dict[str, WitnessScheme] = {
    "slh-dsa-sha2-128s": WitnessScheme(
        key="slh-dsa-sha2-128s",
        label="FIPS 205 SLH-DSA-SHA2-128s",
        signature_bytes=7_856,
        public_key_bytes=32,
        # Estimated mean SHA-256 compressions per verification (FORS plus seven WOTS+ layers).
        verify_hash_calls=2_200,
        prover_usd_per_hash=2.0e-6,
        status="frozen reserve scheme",
    ),
    "lean-sphincs": WitnessScheme(
        key="lean-sphincs",
        label="leanSPHINCS (candidate)",
        # Placeholders until the leanSPHINCS parameter set is frozen.
        signature_bytes=4_000,
        public_key_bytes=32,
        verify_hash_calls=1_200,
        prover_usd_per_hash=2.0e-7,
        status="candidate, provisional parameters",
    ),
}


@dataclass(frozen=True)
class Scenario:
    """Settlement layer, calldata floor mode and blob base fee for one column of the grid."""

    key: str
    layer: str
    floor_gas_per_byte: int
    blob_gwei: float | None


@dataclass(frozen=True)
class ModelParams:
    """Prices and gas or byte assumptions. Every field is an input to the analytical model."""

    eth_usd: float = 3_000.0
    l1_gas_gwei: float = 2.0
    l2_gas_gwei: float = 0.01
    archive_blob_gwei: float = 1.0
    op_payload_bytes: int = 400
    op_payload_zero_ratio: float = 0.4
    l2_op_compression: float = 0.6
    proof_base_bytes: int = 80_000
    proof_bytes_per_level: int = 2_000
    verifier_base_gas: int = 3_000_000
    verifier_gas_per_level: int = 60_000
    proof_tx_fixed_gas: int = 45_000
    group_fixed_gas: int = 62_100
    entrypoint_gas_per_op: int = 35_000
    account_exec_gas_per_op: int = 45_000
    aggregator_gas_per_op: int = 3_000
    aggregator_gas_per_level: int = 300
    #: ABI framing of `userOp.signature` besides the Merkle path: small integers, offsets and lengths
    #: (mostly zero bytes) plus the header hash and one signer key ID (non-zero bytes).
    sig_framing_zero_bytes: int = 184
    sig_framing_nonzero_bytes: int = 72
    prover_fixed_usd: float = 0.05
    gas_headroom: float = 0.05
    archive_witnesses: bool = False


@dataclass(frozen=True)
class Calldata:
    """Calldata split into zero and non-zero bytes."""

    zero: int = 0
    nonzero: int = 0

    def __add__(self, other: Calldata) -> Calldata:
        return Calldata(self.zero + other.zero, self.nonzero + other.nonzero)

    def scale(self, factor: int) -> Calldata:
        return Calldata(self.zero * factor, self.nonzero * factor)

    @property
    def size(self) -> int:
        return self.zero + self.nonzero


@dataclass(frozen=True)
class TxGas:
    """Gas of one transaction under EIP-7623: the larger of standard pricing and the calldata floor."""

    standard: int
    floor: int

    @property
    def total(self) -> int:
        return max(self.standard, self.floor)

    @property
    def binding(self) -> str:
        return "floor" if self.floor > self.standard else "standard"


HEADER_CALLDATA = Calldata(HEADER_ZERO_BYTES, HEADER_BYTES - HEADER_ZERO_BYTES)
GROUP_CALLDATA = Calldata(GROUP_CALLDATA_ZERO_BYTES, GROUP_CALLDATA_BYTES - GROUP_CALLDATA_ZERO_BYTES)


# --------------------------------------------------------------------------------------------------
# Validation


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)) and math.isfinite(value)


def validate_batch_sizes(batch_sizes: Iterable[object]) -> tuple[int, ...]:
    """Return the batch sizes as a tuple after rejecting empty, duplicate or out-of-range entries."""
    sizes = tuple(batch_sizes)
    if not sizes:
        raise ValueError("at least one batch size is required")
    for size in sizes:
        if not _is_int(size) or not 1 <= size <= MAX_BATCH_SIZE:
            raise ValueError(f"batch size must be an integer in [1, {MAX_BATCH_SIZE}], got {size!r}")
    if len(set(sizes)) != len(sizes):
        raise ValueError("batch sizes must be unique")
    return sizes  # type: ignore[return-value]


def validate_blob_gwei(values: Iterable[object]) -> tuple[float, ...]:
    """Return the blob base fees after rejecting empty, duplicate, negative or non-finite entries."""
    fees = tuple(values)
    if not fees:
        raise ValueError("at least one blob base fee is required")
    for fee in fees:
        if not _is_number(fee) or fee < 0:
            raise ValueError(f"blob base fee must be a finite non-negative number of gwei, got {fee!r}")
    if len({float(fee) for fee in fees}) != len(fees):
        raise ValueError("blob base fees must be unique")
    return tuple(float(fee) for fee in fees)  # type: ignore[arg-type]


def validate_floor(floor_gas_per_byte: object) -> FloorMode:
    """Return the floor mode for 40 or 64 gas per byte."""
    if not _is_int(floor_gas_per_byte) or floor_gas_per_byte not in FLOOR_MODES:
        raise ValueError(
            f"calldata floor must be one of {sorted(FLOOR_MODES)} gas per byte, got {floor_gas_per_byte!r}"
        )
    return FLOOR_MODES[floor_gas_per_byte]  # type: ignore[index]


def validate_schemes(keys: Iterable[object]) -> tuple[WitnessScheme, ...]:
    """Resolve witness scheme keys, rejecting unknown or repeated entries."""
    names = tuple(keys)
    if not names:
        raise ValueError("at least one witness scheme is required")
    if len(set(names)) != len(names):
        raise ValueError("witness schemes must be unique")
    for name in names:
        if name not in SCHEMES:
            raise ValueError(f"unknown witness scheme {name!r}; expected one of {sorted(SCHEMES)}")
    return tuple(SCHEMES[name] for name in names)  # type: ignore[index]


_POSITIVE_INTS = (
    "op_payload_bytes",
    "proof_base_bytes",
    "verifier_base_gas",
    "entrypoint_gas_per_op",
    "account_exec_gas_per_op",
)
_NON_NEGATIVE_INTS = (
    "proof_bytes_per_level",
    "verifier_gas_per_level",
    "proof_tx_fixed_gas",
    "group_fixed_gas",
    "aggregator_gas_per_op",
    "aggregator_gas_per_level",
    "sig_framing_zero_bytes",
    "sig_framing_nonzero_bytes",
)
_NON_NEGATIVE_FLOATS = ("l1_gas_gwei", "l2_gas_gwei", "archive_blob_gwei", "prover_fixed_usd")


def validate_params(params: ModelParams) -> ModelParams:
    """Reject non-finite, negative or out-of-range parameters."""
    if not isinstance(params, ModelParams):
        raise ValueError("params must be a ModelParams instance")
    for name in _POSITIVE_INTS:
        value = getattr(params, name)
        if not _is_int(value) or value <= 0:
            raise ValueError(f"{name} must be a positive integer, got {value!r}")
    for name in _NON_NEGATIVE_INTS:
        value = getattr(params, name)
        if not _is_int(value) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    if not _is_number(params.eth_usd) or params.eth_usd <= 0:
        raise ValueError(f"eth_usd must be a finite positive number, got {params.eth_usd!r}")
    for name in _NON_NEGATIVE_FLOATS:
        value = getattr(params, name)
        if not _is_number(value) or value < 0:
            raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    if not _is_number(params.op_payload_zero_ratio) or not 0 <= params.op_payload_zero_ratio <= 1:
        raise ValueError(f"op_payload_zero_ratio must lie in [0, 1], got {params.op_payload_zero_ratio!r}")
    if not _is_number(params.l2_op_compression) or not 0 < params.l2_op_compression <= 1:
        raise ValueError(f"l2_op_compression must lie in (0, 1], got {params.l2_op_compression!r}")
    if not _is_number(params.gas_headroom) or not 0 <= params.gas_headroom < 0.5:
        raise ValueError(f"gas_headroom must lie in [0, 0.5), got {params.gas_headroom!r}")
    if not isinstance(params.archive_witnesses, bool):
        raise ValueError("archive_witnesses must be a boolean")
    return params


# --------------------------------------------------------------------------------------------------
# Gas and data primitives


def merkle_depth(batch_size: int) -> int:
    """Depth of a binary Merkle tree over `batch_size` leaves padded to a power of two."""
    if not _is_int(batch_size) or batch_size < 1:
        raise ValueError(f"batch size must be a positive integer, got {batch_size!r}")
    return (batch_size - 1).bit_length()


def tx_gas(zero_bytes: int, nonzero_bytes: int, execution_gas: int, floor_gas_per_byte: int) -> TxGas:
    """Price one transaction: 21,000 + max(standard calldata + execution, calldata floor)."""
    mode = validate_floor(floor_gas_per_byte)
    if min(zero_bytes, nonzero_bytes, execution_gas) < 0:
        raise ValueError("byte counts and execution gas must be non-negative")
    tokens = zero_bytes + 4 * nonzero_bytes
    standard = TX_BASE_GAS + STANDARD_TOKEN_GAS * tokens + execution_gas
    floor = TX_BASE_GAS + mode.zero_byte_gas * zero_bytes + mode.gas_per_byte * nonzero_bytes
    return TxGas(standard, floor)


def tx_gas_limit(params: ModelParams) -> int:
    """Planning limit per transaction: the EIP-7825 cap reduced by the configured headroom."""
    return math.floor(EIP7825_TX_GAS_CAP * (1 - params.gas_headroom))


def blobs_for(data_bytes: int) -> int:
    return math.ceil(data_bytes / BLOB_USABLE_BYTES) if data_bytes > 0 else 0


def blob_txs_for(blobs: int) -> int:
    return math.ceil(blobs / MAX_BLOBS_PER_TX) if blobs > 0 else 0


def proof_bytes(params: ModelParams, depth: int) -> int:
    return params.proof_base_bytes + params.proof_bytes_per_level * depth


def proof_tx(params: ModelParams, depth: int, floor_gas_per_byte: int) -> tuple[Calldata, TxGas]:
    """Proof verification transaction: `BatchHeader` plus a high-entropy STARK proof in calldata."""
    data = HEADER_CALLDATA + Calldata(0, proof_bytes(params, depth))
    execution = params.verifier_base_gas + params.verifier_gas_per_level * depth + params.proof_tx_fixed_gas
    return data, tx_gas(data.zero, data.nonzero, execution, floor_gas_per_byte)


def op_calldata(params: ModelParams, depth: int) -> Calldata:
    """One user operation: its payload plus a `userOp.signature` carrying framing and the Merkle path."""
    payload_zero = round(params.op_payload_bytes * params.op_payload_zero_ratio)
    path = MERKLE_NODE_BYTES * depth
    return Calldata(
        payload_zero + params.sig_framing_zero_bytes,
        params.op_payload_bytes - payload_zero + params.sig_framing_nonzero_bytes + path,
    )


def op_da_bytes(params: ModelParams, depth: int) -> int:
    """Rollup data bytes of one operation: payload and zero framing compress, key IDs and paths do not."""
    compressible = params.op_payload_bytes + params.sig_framing_zero_bytes
    incompressible = params.sig_framing_nonzero_bytes + MERKLE_NODE_BYTES * depth
    return math.ceil(compressible * params.l2_op_compression) + incompressible


def op_execution_gas(params: ModelParams, depth: int) -> int:
    return (
        params.entrypoint_gas_per_op
        + params.account_exec_gas_per_op
        + params.aggregator_gas_per_op
        + params.aggregator_gas_per_level * depth
    )


def group_tx(ops: int, params: ModelParams, depth: int, floor_gas_per_byte: int) -> tuple[Calldata, TxGas]:
    """One `handleAggregatedOps` execution group carrying `ops` operations."""
    data = GROUP_CALLDATA + op_calldata(params, depth).scale(ops)
    execution = params.group_fixed_gas + op_execution_gas(params, depth) * ops
    return data, tx_gas(data.zero, data.nonzero, execution, floor_gas_per_byte)


def max_ops_per_tx(params: ModelParams, depth: int, floor_gas_per_byte: int) -> int:
    """Largest group size whose transaction gas stays within the EIP-7825 planning limit."""
    limit = tx_gas_limit(params)
    _, base = group_tx(0, params, depth, floor_gas_per_byte)
    _, one = group_tx(1, params, depth, floor_gas_per_byte)
    if one.total > limit:
        raise ValueError(
            f"a single operation needs {one.total:,} gas, above the {limit:,} gas EIP-7825 planning limit"
        )
    std_step = one.standard - base.standard
    floor_step = one.floor - base.floor
    by_standard = (limit - base.standard) // std_step
    by_floor = (limit - base.floor) // floor_step if floor_step > 0 else by_standard
    return min(by_standard, by_floor)


def split_groups(batch_size: int, per_tx: int) -> list[int]:
    """Split a batch into the fewest balanced groups of at most `per_tx` operations."""
    if per_tx < 1:
        raise ValueError("per_tx must be positive")
    groups = math.ceil(batch_size / per_tx)
    base, extra = divmod(batch_size, groups)
    return [base + 1] * extra + [base] * (groups - extra)


# --------------------------------------------------------------------------------------------------
# Scenarios and rows


def default_scenarios(blob_gwei: Sequence[float] = DEFAULT_BLOB_GWEI, l2_floor: int = 40) -> tuple[Scenario, ...]:
    """L1 at the 40 and 64 gas/B floors, then one L2 scenario per blob base fee."""
    validate_floor(l2_floor)
    fees = validate_blob_gwei(blob_gwei)
    l1 = tuple(Scenario(f"l1-floor{floor}", "l1", floor, None) for floor in sorted(FLOOR_MODES))
    l2 = tuple(Scenario(f"l2-blob{fee:g}", "l2", l2_floor, fee) for fee in fees)
    return l1 + l2


def _validate_scenario(scenario: Scenario) -> None:
    if not isinstance(scenario, Scenario):
        raise ValueError("scenario must be a Scenario instance")
    if scenario.layer not in ("l1", "l2"):
        raise ValueError(f"unknown settlement layer {scenario.layer!r}")
    validate_floor(scenario.floor_gas_per_byte)
    if scenario.layer == "l2":
        validate_blob_gwei([scenario.blob_gwei])
    elif scenario.blob_gwei is not None:
        raise ValueError("L1 scenarios price archive blobs through archive_blob_gwei")


def model_batch(batch_size: int, scheme: WitnessScheme, scenario: Scenario, params: ModelParams) -> dict[str, Any]:
    """Price one batch and return a provenance-labelled row."""
    validate_batch_sizes([batch_size])
    validate_params(params)
    _validate_scenario(scenario)
    floor = scenario.floor_gas_per_byte
    limit = tx_gas_limit(params)
    depth = merkle_depth(batch_size)

    proof_data, proof_gas = proof_tx(params, depth, floor)
    if proof_gas.total > limit:
        raise ValueError(
            f"proof verification transaction needs {proof_gas.total:,} gas, above the {limit:,} gas "
            "EIP-7825 planning limit; a single proof cannot be split across transactions"
        )

    per_tx = max_ops_per_tx(params, depth, floor)
    sizes = split_groups(batch_size, per_tx)
    groups = [group_tx(size, params, depth, floor) for size in sizes]
    group_gas = [gas.total for _, gas in groups]
    if max(group_gas) > limit:  # Defensive: the closed-form bound above must hold.
        raise ValueError("execution group exceeds the EIP-7825 planning limit")
    settlement_gas = proof_gas.total + sum(group_gas)

    archive_bytes = batch_size * (scheme.signature_bytes + scheme.public_key_bytes) + HEADER_BYTES
    archive_bytes = archive_bytes if params.archive_witnesses else 0

    if scenario.layer == "l1":
        da_bytes = archive_bytes
        blob_gwei = params.archive_blob_gwei if archive_bytes else None
        settlement_eth = settlement_gas * params.l1_gas_gwei * GWEI
    else:
        # The proof is high-entropy and is posted as is.
        op_da = op_da_bytes(params, depth)
        da_bytes = proof_data.size + batch_size * op_da + GROUP_CALLDATA_BYTES * len(sizes) + archive_bytes
        blob_gwei = scenario.blob_gwei
        settlement_eth = settlement_gas * params.l2_gas_gwei * GWEI

    blobs = blobs_for(da_bytes)
    blob_txs = blob_txs_for(blobs)
    blob_fee_gwei = blob_gwei if blob_gwei is not None else 0.0
    da_eth = blobs * GAS_PER_BLOB * blob_fee_gwei * GWEI + blob_txs * TX_BASE_GAS * params.l1_gas_gwei * GWEI

    settlement_usd = settlement_eth * params.eth_usd
    da_usd = da_eth * params.eth_usd
    prover_usd = params.prover_fixed_usd + batch_size * scheme.verify_hash_calls * scheme.prover_usd_per_hash
    total_usd = settlement_usd + da_usd + prover_usd
    mode = FLOOR_MODES[floor]

    return {
        "source": SOURCE,
        "scenario": scenario.key,
        "layer": scenario.layer,
        "witness": scheme.key,
        "batch_size": batch_size,
        "merkle_depth": depth,
        "floor_gas_per_byte": floor,
        "floor_eip": mode.eip,
        "blob_gwei": blob_gwei,
        "tx_gas_cap": EIP7825_TX_GAS_CAP,
        "tx_gas_limit": limit,
        "proof_tx": {
            "calldata_bytes": proof_data.size,
            "standard_gas": proof_gas.standard,
            "floor_gas": proof_gas.floor,
            "gas": proof_gas.total,
            "binding": proof_gas.binding,
        },
        "max_ops_per_tx": per_tx,
        "execution_txs": len(sizes),
        "execution_group_sizes": sizes,
        "execution_gas_per_tx": group_gas,
        "execution_binding": [gas.binding for _, gas in groups],
        "settlement_txs": 1 + len(sizes),
        "settlement_gas": settlement_gas,
        "da_bytes": da_bytes,
        "blobs": blobs,
        "blob_txs": blob_txs,
        "usd": {
            "settlement": round(settlement_usd, 6),
            "data_availability": round(da_usd, 6),
            "prover": round(prover_usd, 6),
            "total": round(total_usd, 6),
            "per_user": round(total_usd / batch_size, 6),
        },
    }


def build_report(
    batch_sizes: Sequence[int] = DEFAULT_BATCH_SIZES,
    schemes: Sequence[str] = tuple(SCHEMES),
    scenarios: Sequence[Scenario] | None = None,
    params: ModelParams | None = None,
) -> dict[str, Any]:
    """Build the full grid of rows with its assumptions."""
    params = validate_params(params if params is not None else ModelParams())
    sizes = validate_batch_sizes(batch_sizes)
    resolved = validate_schemes(schemes)
    grid = tuple(scenarios) if scenarios is not None else default_scenarios()
    if not grid:
        raise ValueError("at least one scenario is required")
    if len({scenario.key for scenario in grid}) != len(grid):
        raise ValueError("scenario keys must be unique")
    rows = [
        model_batch(size, scheme, scenario, params)
        for scenario in grid
        for scheme in resolved
        for size in sizes
    ]
    report = {
        "source": SOURCE,
        "model": MODEL_ID,
        "schema_version": SCHEMA_VERSION,
        "constants": {
            "eip7825_tx_gas_cap": EIP7825_TX_GAS_CAP,
            "tx_base_gas": TX_BASE_GAS,
            "standard_token_gas": STANDARD_TOKEN_GAS,
            "floor_modes": {str(key): asdict(mode) for key, mode in FLOOR_MODES.items()},
            "blob_bytes": BLOB_BYTES,
            "blob_usable_bytes": BLOB_USABLE_BYTES,
            "gas_per_blob": GAS_PER_BLOB,
            "max_blobs_per_tx": MAX_BLOBS_PER_TX,
            "header_bytes": HEADER_BYTES,
            "group_calldata_bytes": GROUP_CALLDATA_BYTES,
        },
        "params": asdict(params),
        "schemes": [asdict(scheme) for scheme in resolved],
        "scenarios": [asdict(scenario) for scenario in grid],
        "notes": [
            "All values are analytical-model estimates; none is measured on a chain or a local bench.",
            "One proof verification transaction registers the batch root; execution groups follow.",
            "Every transaction is sized to the EIP-7825 cap minus the configured headroom.",
            "Calldata is priced as max(standard, floor) under EIP-7623; the 64 gas/B mode models EIP-7976.",
            "Blobs are purchased whole for the batch; no sharing with unrelated rollup data is assumed.",
            "leanSPHINCS witness sizes and prover costs are placeholders pending a parameter freeze.",
        ],
        "rows": rows,
    }
    validate_report(report)
    return report


def validate_report(report: dict[str, Any]) -> dict[str, Any]:
    """Require the analytical-model label on the report and on every row."""
    if report.get("source") != SOURCE:
        raise ValueError(f"report source must be {SOURCE!r}, got {report.get('source')!r}")
    rows = report.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("report must contain at least one row")
    for index, row in enumerate(rows):
        source = row.get("source") if isinstance(row, dict) else None
        if source != SOURCE:
            raise ValueError(f"row {index} source must be {SOURCE!r}, got {source!r}")
    serialized = json.dumps(report)
    for label in sorted(FORBIDDEN_SOURCES):
        if label in serialized:
            raise ValueError(f"analytical output must not carry the {label!r} label")
    return report


# --------------------------------------------------------------------------------------------------
# Rendering and CLI


def _usd(value: float) -> str:
    return f"${value:,.4f}"


def render_markdown(report: dict[str, Any]) -> str:
    """Render the report as a Markdown table."""
    validate_report(report)
    params = report["params"]
    cap = report["constants"]["eip7825_tx_gas_cap"]
    limit = report["rows"][0]["tx_gas_limit"]
    lines = [
        "# Transparent STARK aggregation batch cost model",
        "",
        f"Source: `{report['source']}`. Every value is computed from the stated assumptions; none is measured.",
        "",
        f"- EIP-7825 cap {cap:,} gas per transaction; planning limit {limit:,} gas "
        f"({params['gas_headroom']:.0%} headroom).",
        f"- ETH {_usd(params['eth_usd'])}; L1 gas {params['l1_gas_gwei']:g} gwei; "
        f"L2 gas {params['l2_gas_gwei']:g} gwei.",
        f"- Witness archive in blobs: {'on' if params['archive_witnesses'] else 'off'}.",
        "",
        "| Scenario | Witness | N | Execution txs | Max ops per tx | Proof tx binding | Blobs "
        "| Total USD | USD per user |",
        "| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |",
    ]
    for row in report["rows"]:
        lines.append(
            f"| {row['scenario']} | {row['witness']} | {row['batch_size']} | {row['execution_txs']} "
            f"| {row['max_ops_per_tx']} | {row['proof_tx']['binding']} | {row['blobs']} "
            f"| {_usd(row['usd']['total'])} | {_usd(row['usd']['per_user'])} |"
        )
    lines.append("")
    lines.extend(f"- {note}" for note in report["notes"])
    return "\n".join(lines) + "\n"


def _list_of(kind: type, text: str) -> list[Any]:
    try:
        values = [kind(part.strip()) for part in text.split(",") if part.strip()]
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid list {text!r}: {error}") from error
    if not values:
        raise argparse.ArgumentTypeError("list must not be empty")
    return values


def _int_list(text: str) -> list[int]:
    return _list_of(int, text)


def _float_list(text: str) -> list[float]:
    return _list_of(float, text)


def _parser() -> argparse.ArgumentParser:
    defaults = ModelParams()
    parser = argparse.ArgumentParser(
        description="Analytical per-user cost model for transparent STARK aggregation (analytical-model only).",
    )
    parser.add_argument("--batch-sizes", type=_int_list, default=list(DEFAULT_BATCH_SIZES))
    parser.add_argument("--blob-gwei", type=_float_list, default=list(DEFAULT_BLOB_GWEI))
    parser.add_argument("--witness", nargs="+", choices=sorted(SCHEMES), default=list(SCHEMES))
    parser.add_argument("--l2-floor", type=int, choices=sorted(FLOOR_MODES), default=40)
    parser.add_argument("--eth-usd", type=float, default=defaults.eth_usd)
    parser.add_argument("--l1-gas-gwei", type=float, default=defaults.l1_gas_gwei)
    parser.add_argument("--l2-gas-gwei", type=float, default=defaults.l2_gas_gwei)
    parser.add_argument("--proof-base-bytes", type=int, default=defaults.proof_base_bytes)
    parser.add_argument("--verifier-base-gas", type=int, default=defaults.verifier_base_gas)
    parser.add_argument("--account-exec-gas", type=int, default=defaults.account_exec_gas_per_op)
    parser.add_argument("--gas-headroom", type=float, default=defaults.gas_headroom)
    parser.add_argument("--archive-witnesses", action="store_true")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--markdown-out", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        params = ModelParams(
            eth_usd=args.eth_usd,
            l1_gas_gwei=args.l1_gas_gwei,
            l2_gas_gwei=args.l2_gas_gwei,
            proof_base_bytes=args.proof_base_bytes,
            verifier_base_gas=args.verifier_base_gas,
            account_exec_gas_per_op=args.account_exec_gas,
            gas_headroom=args.gas_headroom,
            archive_witnesses=args.archive_witnesses,
        )
        report = build_report(
            batch_sizes=args.batch_sizes,
            schemes=args.witness,
            scenarios=default_scenarios(args.blob_gwei, args.l2_floor),
            params=params,
        )
        markdown = render_markdown(report)
    except ValueError as error:
        print(f"pq_stark_batch_model: {error}", file=sys.stderr)
        return 2
    try:
        if args.json_out is not None:
            args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.markdown_out is not None:
            args.markdown_out.write_text(markdown, encoding="utf-8")
    except OSError as error:
        print(f"pq_stark_batch_model: cannot write output: {error}", file=sys.stderr)
        return 1
    if args.json_out is None and args.markdown_out is None:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
