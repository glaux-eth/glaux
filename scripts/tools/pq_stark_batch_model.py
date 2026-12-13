# SPDX-License-Identifier: MIT
"""Analytical per-user cost model for transparent STARK aggregation of post-quantum signatures.

The model prices one aggregated batch of N user operations settled through an
ERC-4337 EntryPoint v0.7 ``IAggregator``. One proof verification transaction
registers the batch root. Execution groups then carry the operations, split so
that every transaction fits the EIP-7825 per-transaction gas cap.

Encoded calldata lengths are exact: they follow the canonical Solidity ABI of
``submitBatch``, ``handleAggregatedOps``, ``PackedUserOperation`` and the
per-operation signature envelope, including selectors, offsets, length words
and padding. Execution gas, prover cost and prices remain analytical inputs.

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
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

SOURCE = "analytical-model"
FORBIDDEN_SOURCES = frozenset({"local-measured", "live-probe"})
MODEL_ID = "pq-stark-batch-model"
#: Version 2 derives every encoded length from the canonical ABI and adds signer-count,
#: public-mempool and archive fields.
SCHEMA_VERSION = 2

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

#: ERC-7562 public-mempool limits: one ABI-encoded packed user operation, and one bundle's calldata.
ERC7562_MAX_USEROP_SIZE = 8_192
ERC7562_MAX_BUNDLE_SIZE = 262_144

DEFAULT_BATCH_SIZES = (10, 50, 100, 250, 500)
DEFAULT_BLOB_GWEI = (1.0, 60.0, 100.0)
#: Upper bound on operations per batch (Merkle depth at most 16).
MAX_BATCH_SIZE = 65_536
MAX_MERKLE_DEPTH = 16
#: The daily module policy fixes one or two signers per operation.
SIGNER_COUNTS = (1, 2)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)) and math.isfinite(value)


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
    #: Length of `PackedUserOperation.callData`. `initCode` and `paymasterAndData` are empty.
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
    #: Daily signers per operation (1 or 2). Scales key IDs, prover work and archived witnesses.
    signer_count: int = 1
    #: Split groups to ERC-7562 public-mempool limits and reject operations that exceed them.
    public_mempool: bool = False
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


# --------------------------------------------------------------------------------------------------
# Canonical ABI encoding
#
# Encoded lengths are exact for the canonical Solidity ABI. The zero / non-zero split is a
# conservative upper bound on non-zero bytes, which bounds gas from above under both standard
# and floor pricing: left padding of static words and right padding of dynamic tails count as
# zero, every value byte of a typed field counts as non-zero, and offsets and lengths count four
# value bytes, enough for any calldata below 4 GiB.

ABI_WORD = 32
SELECTOR_BYTES = 4
OFFSET_VALUE_BYTES = 4


def abi_padded(length: int) -> int:
    """Round a byte length up to the next 32-byte ABI word boundary."""
    if not _is_int(length) or length < 0:
        raise ValueError(f"byte length must be a non-negative integer, got {length!r}")
    return -(-length // ABI_WORD) * ABI_WORD


def _word(value_bytes: int) -> Calldata:
    """One static ABI word whose value occupies `value_bytes` low-order bytes."""
    return Calldata(ABI_WORD - value_bytes, value_bytes)


SELECTOR = Calldata(0, SELECTOR_BYTES)
OFFSET_WORD = _word(OFFSET_VALUE_BYTES)
ADDRESS_WORD = _word(20)
BYTES32_WORD = _word(32)
UINT256_WORD = _word(32)


def abi_bytes_tail(data: Calldata) -> Calldata:
    """Tail of a dynamic `bytes` value: length word, data and zero padding to a word boundary."""
    return OFFSET_WORD + data + Calldata(abi_padded(data.size) - data.size, 0)


def abi_bytes32_array_tail(items: int) -> Calldata:
    """Tail of a dynamic `bytes32[]` value: length word followed by high-entropy elements."""
    return OFFSET_WORD + Calldata(0, ABI_WORD * items)


#: `BatchHeader` value widths in bytes, in declaration order. Eleven static ABI words.
HEADER_FIELDS: tuple[tuple[str, int], ...] = (
    ("version", 4),
    ("chainId", 8),
    ("entryPoint", 20),
    ("aggregator", 20),
    ("batchSeq", 8),
    ("prevHeaderHash", 32),
    ("opCount", 4),
    ("merkleBatchRoot", 32),
    ("validUntil", 6),
    ("programId", 32),
    ("daCommitment", 32),
)
HEADER_CALLDATA = sum((_word(width) for _, width in HEADER_FIELDS), Calldata())
HEADER_BYTES = HEADER_CALLDATA.size

#: `PackedUserOperation` head: sender, nonce, initCode offset, callData offset, accountGasLimits,
#: preVerificationGas, gasFees, paymasterAndData offset and signature offset.
USER_OP_HEAD = (
    ADDRESS_WORD
    + UINT256_WORD
    + OFFSET_WORD
    + OFFSET_WORD
    + BYTES32_WORD
    + UINT256_WORD
    + BYTES32_WORD
    + OFFSET_WORD
    + OFFSET_WORD
)

#: Fixed calldata of `handleAggregatedOps(UserOpsPerAggregator[], address)` with one
#: `UserOpsPerAggregator` element whose signature is `abi.encode(bytes32 headerHash)`.
#: Per-operation offsets inside `userOps` are charged per operation.
GROUP_FIXED_CALLDATA = (
    SELECTOR
    + OFFSET_WORD  # offset of opsPerAggregator
    + ADDRESS_WORD  # beneficiary
    + OFFSET_WORD  # opsPerAggregator length (1)
    + OFFSET_WORD  # offset of the single UserOpsPerAggregator element
    + OFFSET_WORD  # offset of userOps
    + ADDRESS_WORD  # aggregator
    + OFFSET_WORD  # offset of signature
    + OFFSET_WORD  # userOps length
    + abi_bytes_tail(Calldata(0, ABI_WORD))  # signature = abi.encode(headerHash)
)
GROUP_FRAMING_BYTES = GROUP_FIXED_CALLDATA.size

#: Archive entry prefix: uint32 preimage length, uint8 schemeId and uint8 signerCount.
ARCHIVE_ENTRY_PREFIX_BYTES = 6


def submit_batch_calldata(proof_len: int) -> Calldata:
    """`submitBatch(BatchHeader,bytes)`: selector, inline header, proof offset, length, proof and padding."""
    if not _is_int(proof_len) or proof_len < 0:
        raise ValueError(f"proof length must be a non-negative integer, got {proof_len!r}")
    return SELECTOR + HEADER_CALLDATA + OFFSET_WORD + abi_bytes_tail(Calldata(0, proof_len))


#: `submitBatch` calldata besides the proof payload and its padding.
SUBMIT_BATCH_FRAMING_BYTES = submit_batch_calldata(0).size


def _check_signers(signers: object) -> int:
    if not _is_int(signers) or signers not in SIGNER_COUNTS:
        raise ValueError(f"signer count must be one of {list(SIGNER_COUNTS)}, got {signers!r}")
    return signers  # type: ignore[return-value]


def user_op_signature(signers: int, depth: int) -> Calldata:
    """Per-operation envelope `abi.encode(headerHash, leafIndex, schemeId, validUntil, keyIds, path)`."""
    _check_signers(signers)
    if not _is_int(depth) or not 0 <= depth <= MAX_MERKLE_DEPTH:
        raise ValueError(f"Merkle depth must be an integer in [0, {MAX_MERKLE_DEPTH}], got {depth!r}")
    head = BYTES32_WORD + _word(4) + _word(1) + _word(6) + OFFSET_WORD + OFFSET_WORD
    return head + abi_bytes32_array_tail(signers) + abi_bytes32_array_tail(depth)


def packed_user_op(
    call_data: Calldata,
    signature: Calldata,
    init_code: Calldata = Calldata(),
    paymaster_and_data: Calldata = Calldata(),
) -> Calldata:
    """ABI tuple encoding of one EntryPoint v0.7 `PackedUserOperation`, without a leading offset word."""
    return (
        USER_OP_HEAD
        + abi_bytes_tail(init_code)
        + abi_bytes_tail(call_data)
        + abi_bytes_tail(paymaster_and_data)
        + abi_bytes_tail(signature)
    )


# --------------------------------------------------------------------------------------------------
# Validation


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
)
_NON_NEGATIVE_FLOATS = ("l1_gas_gwei", "l2_gas_gwei", "archive_blob_gwei", "prover_fixed_usd")
_BOOLEANS = ("public_mempool", "archive_witnesses")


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
    _check_signers(params.signer_count)
    for name in _BOOLEANS:
        if not isinstance(getattr(params, name), bool):
            raise ValueError(f"{name} must be a boolean")
    return params


# --------------------------------------------------------------------------------------------------
# Expiry semantics


def op_valid_at(block_timestamp: int, valid_until: int) -> bool:
    """EntryPoint v0.7 expiry: valid while `block.timestamp <= validUntil`; equality is still valid.

    EntryPoint reads `validUntil == 0` as "no expiry", so a batch expiry of zero is rejected.
    """
    if not _is_int(block_timestamp) or block_timestamp < 0:
        raise ValueError(f"block timestamp must be a non-negative integer, got {block_timestamp!r}")
    if not _is_int(valid_until) or not 0 < valid_until < 2**48:
        raise ValueError(f"validUntil must be a non-zero uint48, got {valid_until!r}")
    return block_timestamp <= valid_until


def registration_window_ok(block_timestamp: int, valid_until: int, max_batch_ttl: int) -> bool:
    """`submitBatch` window: `block.timestamp < validUntil <= block.timestamp + MAX_BATCH_TTL`."""
    if not _is_int(max_batch_ttl) or max_batch_ttl <= 0:
        raise ValueError(f"MAX_BATCH_TTL must be a positive integer, got {max_batch_ttl!r}")
    op_valid_at(block_timestamp, valid_until)  # type and range checks
    return block_timestamp < valid_until <= block_timestamp + max_batch_ttl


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
    """Proof verification transaction: canonical `submitBatch` calldata with a high-entropy proof."""
    data = submit_batch_calldata(proof_bytes(params, depth))
    execution = params.verifier_base_gas + params.verifier_gas_per_level * depth + params.proof_tx_fixed_gas
    return data, tx_gas(data.zero, data.nonzero, execution, floor_gas_per_byte)


def _payload(params: ModelParams) -> Calldata:
    zero = round(params.op_payload_bytes * params.op_payload_zero_ratio)
    return Calldata(zero, params.op_payload_bytes - zero)


def op_calldata(params: ModelParams, depth: int) -> Calldata:
    """One operation inside `userOps`: its array offset word plus the `PackedUserOperation` tuple.

    The size equals `abi.encode(userOp)`, which is what ERC-7562 bounds by `MAX_USEROP_SIZE`.
    """
    signature = user_op_signature(params.signer_count, depth)
    return OFFSET_WORD + packed_user_op(_payload(params), signature)


def op_preimage_bytes(params: ModelParams) -> int:
    """Archived operation preimage: `PackedUserOperation` tuple encoding with an empty signature."""
    return packed_user_op(_payload(params), Calldata()).size


def archive_bytes(params: ModelParams, scheme: WitnessScheme, batch_size: int) -> int:
    """Witness archive: header, then per operation a prefix, the preimage and every signer's key and signature."""
    witness = params.signer_count * (scheme.public_key_bytes + scheme.signature_bytes)
    entry = ARCHIVE_ENTRY_PREFIX_BYTES + op_preimage_bytes(params) + witness
    return HEADER_BYTES + batch_size * entry


def op_da_bytes(params: ModelParams, depth: int) -> int:
    """Rollup data bytes of one operation: the header hash, key IDs and path are incompressible."""
    total = op_calldata(params, depth).size
    incompressible = ABI_WORD * (1 + params.signer_count + depth)
    return math.ceil((total - incompressible) * params.l2_op_compression) + incompressible


def op_execution_gas(params: ModelParams, depth: int) -> int:
    return (
        params.entrypoint_gas_per_op
        + params.account_exec_gas_per_op
        + params.aggregator_gas_per_op
        + params.aggregator_gas_per_level * depth
    )


def group_tx(ops: int, params: ModelParams, depth: int, floor_gas_per_byte: int) -> tuple[Calldata, TxGas]:
    """One `handleAggregatedOps` execution group carrying `ops` operations."""
    data = GROUP_FIXED_CALLDATA + op_calldata(params, depth).scale(ops)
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


def max_ops_per_bundle(params: ModelParams, depth: int) -> int:
    """Largest group size whose `handleAggregatedOps` calldata fits the ERC-7562 bundle size limit."""
    per_op = op_calldata(params, depth).size
    return max(0, (ERC7562_MAX_BUNDLE_SIZE - GROUP_FRAMING_BYTES) // per_op)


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
    if not isinstance(scenario.key, str) or not scenario.key:
        raise ValueError("scenario key must be a non-empty string")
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

    op_bytes = op_calldata(params, depth).size
    op_fits_mempool = op_bytes <= ERC7562_MAX_USEROP_SIZE
    per_tx = max_ops_per_tx(params, depth, floor)
    per_bundle = max_ops_per_bundle(params, depth)
    if params.public_mempool:
        if not op_fits_mempool:
            raise ValueError(
                f"encoded operation is {op_bytes:,} B, above the ERC-7562 MAX_USEROP_SIZE of "
                f"{ERC7562_MAX_USEROP_SIZE:,} B; it cannot enter the public mempool"
            )
        capacity = min(per_tx, per_bundle)
    else:
        capacity = per_tx
    sizes = split_groups(batch_size, capacity)
    groups = [group_tx(size, params, depth, floor) for size in sizes]
    group_gas = [gas.total for _, gas in groups]
    group_bytes = [data.size for data, _ in groups]
    if max(group_gas) > limit:  # Defensive: the closed-form bound above must hold.
        raise ValueError("execution group exceeds the EIP-7825 planning limit")
    public_admissible = op_fits_mempool and all(size <= ERC7562_MAX_BUNDLE_SIZE for size in group_bytes)
    settlement_gas = proof_gas.total + sum(group_gas)

    archive = archive_bytes(params, scheme, batch_size) if params.archive_witnesses else 0

    if scenario.layer == "l1":
        da_bytes = archive
        blob_gwei = params.archive_blob_gwei if archive else None
        settlement_eth = settlement_gas * params.l1_gas_gwei * GWEI
    else:
        # The proof is high-entropy and is posted as is.
        op_da = op_da_bytes(params, depth)
        da_bytes = proof_data.size + batch_size * op_da + GROUP_FRAMING_BYTES * len(sizes) + archive
        blob_gwei = scenario.blob_gwei
        settlement_eth = settlement_gas * params.l2_gas_gwei * GWEI

    blobs = blobs_for(da_bytes)
    blob_txs = blob_txs_for(blobs)
    blob_fee_gwei = blob_gwei if blob_gwei is not None else 0.0
    da_eth = blobs * GAS_PER_BLOB * blob_fee_gwei * GWEI + blob_txs * TX_BASE_GAS * params.l1_gas_gwei * GWEI

    settlement_usd = settlement_eth * params.eth_usd
    da_usd = da_eth * params.eth_usd
    prover_usd = (
        params.prover_fixed_usd
        + batch_size * params.signer_count * scheme.verify_hash_calls * scheme.prover_usd_per_hash
    )
    total_usd = settlement_usd + da_usd + prover_usd
    if not all(math.isfinite(value) for value in (settlement_usd, da_usd, prover_usd, total_usd)):
        raise ValueError("derived USD cost is not finite; the price inputs overflow double precision")
    mode = FLOOR_MODES[floor]

    return {
        "source": SOURCE,
        "scenario": scenario.key,
        "layer": scenario.layer,
        "witness": scheme.key,
        "signer_count": params.signer_count,
        "batch_size": batch_size,
        "merkle_depth": depth,
        "floor_gas_per_byte": floor,
        "floor_eip": mode.eip,
        "blob_gwei": blob_gwei,
        "tx_gas_cap": EIP7825_TX_GAS_CAP,
        "tx_gas_limit": limit,
        "proof_tx": {
            "proof_bytes": proof_bytes(params, depth),
            "calldata_bytes": proof_data.size,
            "standard_gas": proof_gas.standard,
            "floor_gas": proof_gas.floor,
            "gas": proof_gas.total,
            "binding": proof_gas.binding,
        },
        "user_op_signature_bytes": user_op_signature(params.signer_count, depth).size,
        "op_calldata_bytes": op_bytes,
        "max_ops_per_tx": per_tx,
        "max_ops_per_bundle": per_bundle,
        "group_capacity": capacity,
        "execution_txs": len(sizes),
        "execution_group_sizes": sizes,
        "execution_calldata_bytes": group_bytes,
        "execution_gas_per_tx": group_gas,
        "execution_binding": [gas.binding for _, gas in groups],
        "public_mempool_admissible": public_admissible,
        "settlement_txs": 1 + len(sizes),
        "settlement_gas": settlement_gas,
        "archive_bytes": archive,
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


def report_constants() -> dict[str, Any]:
    """Constants recorded in every report; `validate_report` requires an exact match."""
    return {
        "eip7825_tx_gas_cap": EIP7825_TX_GAS_CAP,
        "tx_base_gas": TX_BASE_GAS,
        "standard_token_gas": STANDARD_TOKEN_GAS,
        "floor_modes": {str(key): asdict(mode) for key, mode in FLOOR_MODES.items()},
        "blob_bytes": BLOB_BYTES,
        "blob_usable_bytes": BLOB_USABLE_BYTES,
        "gas_per_blob": GAS_PER_BLOB,
        "max_blobs_per_tx": MAX_BLOBS_PER_TX,
        "header_bytes": HEADER_BYTES,
        "submit_batch_framing_bytes": SUBMIT_BATCH_FRAMING_BYTES,
        "group_framing_bytes": GROUP_FRAMING_BYTES,
        "erc7562_max_userop_size": ERC7562_MAX_USEROP_SIZE,
        "erc7562_max_bundle_size": ERC7562_MAX_BUNDLE_SIZE,
        "archive_entry_prefix_bytes": ARCHIVE_ENTRY_PREFIX_BYTES,
        "signer_counts": list(SIGNER_COUNTS),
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
    for scenario in grid:
        _validate_scenario(scenario)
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
        "constants": report_constants(),
        "params": asdict(params),
        "schemes": [asdict(scheme) for scheme in resolved],
        "scenarios": [asdict(scenario) for scenario in grid],
        "notes": [
            "All values are analytical-model estimates; none is measured on a chain or a local bench.",
            "One proof verification transaction registers the batch root; execution groups follow.",
            "Every transaction is sized to the EIP-7825 cap minus the configured headroom.",
            "Calldata is priced as max(standard, floor) under EIP-7623; the 64 gas/B mode models EIP-7976.",
            "Encoded lengths follow the canonical ABI; the zero/non-zero split bounds gas from above.",
            "Gas-feasible groups are not public-mempool evidence; see public_mempool_admissible.",
            "Blobs are purchased whole for the batch; no sharing with unrelated rollup data is assumed.",
            "leanSPHINCS witness sizes and prover costs are placeholders pending a parameter freeze.",
        ],
        "rows": rows,
    }
    validate_report(report)
    return report


# --------------------------------------------------------------------------------------------------
# Report schema validation

_REPORT_SCHEMA = {
    "source": "str",
    "model": "str",
    "schema_version": "int",
    "constants": "dict",
    "params": "dict",
    "schemes": "dict[]",
    "scenarios": "dict[]",
    "notes": "str[]",
    "rows": "dict[]",
}
_ROW_SCHEMA = {
    "source": "str",
    "scenario": "str",
    "layer": "str",
    "witness": "str",
    "signer_count": "int",
    "batch_size": "int",
    "merkle_depth": "int",
    "floor_gas_per_byte": "int",
    "floor_eip": "str",
    "blob_gwei": "number|null",
    "tx_gas_cap": "int",
    "tx_gas_limit": "int",
    "proof_tx": "dict",
    "user_op_signature_bytes": "int",
    "op_calldata_bytes": "int",
    "max_ops_per_tx": "int",
    "max_ops_per_bundle": "int",
    "group_capacity": "int",
    "execution_txs": "int",
    "execution_group_sizes": "int[]",
    "execution_calldata_bytes": "int[]",
    "execution_gas_per_tx": "int[]",
    "execution_binding": "str[]",
    "public_mempool_admissible": "bool",
    "settlement_txs": "int",
    "settlement_gas": "int",
    "archive_bytes": "int",
    "da_bytes": "int",
    "blobs": "int",
    "blob_txs": "int",
    "usd": "dict",
}
_PROOF_TX_SCHEMA = {
    "proof_bytes": "int",
    "calldata_bytes": "int",
    "standard_gas": "int",
    "floor_gas": "int",
    "gas": "int",
    "binding": "str",
}
_USD_SCHEMA = {name: "number" for name in ("settlement", "data_availability", "prover", "total", "per_user")}


def _matches(value: object, kind: str) -> bool:
    if kind.endswith("[]"):
        return isinstance(value, list) and all(_matches(item, kind[:-2]) for item in value)
    checks = {
        "int": _is_int,
        "number": _is_number,
        "number|null": lambda item: item is None or _is_number(item),
        "str": lambda item: isinstance(item, str),
        "bool": lambda item: isinstance(item, bool),
        "dict": lambda item: isinstance(item, dict),
    }
    return checks[kind](value)


def _check_fields(obj: object, schema: dict[str, str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValueError(f"{where} must be an object")
    missing = sorted(set(schema) - set(obj))
    if missing:
        raise ValueError(f"{where} is missing required fields: {', '.join(missing)}")
    extra = sorted(set(obj) - set(schema))
    if extra:
        raise ValueError(f"{where} has unexpected fields: {', '.join(extra)}")
    for name, kind in schema.items():
        if not _matches(obj[name], kind):
            raise ValueError(f"{where}.{name} must be of type {kind}, got {obj[name]!r}")
    return obj


def _require_finite(value: object, where: str) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"{where} is not a finite number")
    if isinstance(value, dict):
        for key, item in value.items():
            _require_finite(item, f"{where}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _require_finite(item, f"{where}[{index}]")


def _params_from_report(raw: dict[str, Any]) -> ModelParams:
    names = {field.name for field in fields(ModelParams)}
    if set(raw) != names:
        raise ValueError("report params must list exactly the ModelParams fields")
    return validate_params(ModelParams(**raw))


def _scenario_from_report(raw: dict[str, Any]) -> Scenario:
    names = {field.name for field in fields(Scenario)}
    if set(raw) != names:
        raise ValueError("report scenarios must list exactly the Scenario fields")
    scenario = Scenario(**raw)
    _validate_scenario(scenario)
    return scenario


def _check_row_invariants(row: dict[str, Any], where: str, params: ModelParams) -> None:
    if row["tx_gas_cap"] != EIP7825_TX_GAS_CAP:
        raise ValueError(f"{where} tx_gas_cap must equal the EIP-7825 cap {EIP7825_TX_GAS_CAP}")
    limit = tx_gas_limit(params)
    if row["tx_gas_limit"] != limit:
        raise ValueError(f"{where} tx_gas_limit must equal {limit} for the reported headroom")
    if row["merkle_depth"] != merkle_depth(row["batch_size"]):
        raise ValueError(f"{where} merkle_depth does not match batch_size")

    proof = row["proof_tx"]
    if proof["gas"] != max(proof["standard_gas"], proof["floor_gas"]):
        raise ValueError(f"{where} proof gas must equal max(standard, floor)")
    if proof["binding"] != ("floor" if proof["floor_gas"] > proof["standard_gas"] else "standard"):
        raise ValueError(f"{where} proof binding does not match its gas components")
    if proof["calldata_bytes"] != submit_batch_calldata(proof["proof_bytes"]).size:
        raise ValueError(f"{where} proof calldata does not match the canonical submitBatch encoding")
    if proof["gas"] > limit:
        raise ValueError(f"{where} proof transaction exceeds the EIP-7825 planning limit")

    count = row["execution_txs"]
    columns = ("execution_group_sizes", "execution_calldata_bytes", "execution_gas_per_tx", "execution_binding")
    if count < 1 or any(len(row[column]) != count for column in columns):
        raise ValueError(f"{where} execution columns must each list execution_txs >= 1 entries")
    sizes = row["execution_group_sizes"]
    if sum(sizes) != row["batch_size"] or min(sizes) < 1 or max(sizes) - min(sizes) > 1:
        raise ValueError(f"{where} execution groups must be balanced and cover the batch")
    if row["group_capacity"] > row["max_ops_per_tx"] or max(sizes) > row["group_capacity"]:
        raise ValueError(f"{where} group sizes exceed the gas-feasible capacity")
    if any(gas > limit for gas in row["execution_gas_per_tx"]):
        raise ValueError(f"{where} execution group exceeds the EIP-7825 planning limit")
    if row["settlement_txs"] != 1 + count:
        raise ValueError(f"{where} settlement_txs must equal 1 + execution_txs")
    if row["settlement_gas"] != proof["gas"] + sum(row["execution_gas_per_tx"]):
        raise ValueError(f"{where} settlement_gas must equal proof gas plus execution gas")

    usd = row["usd"]
    if any(value < 0 for value in usd.values()):
        raise ValueError(f"{where} USD values must be non-negative")
    parts = usd["settlement"] + usd["data_availability"] + usd["prover"]
    if abs(usd["total"] - parts) > 1e-5 + 1e-12 * abs(usd["total"]):
        raise ValueError(f"{where} USD total must equal settlement + data availability + prover")
    per_user = usd["total"] / row["batch_size"]
    if abs(usd["per_user"] - per_user) > 1e-5 + 1e-12 * abs(per_user):
        raise ValueError(f"{where} USD per_user must equal total / batch_size")


def _exact_equal(left: object, right: object) -> bool:
    """Deep equality requiring identical Python types (rejects `True == 1` and `1.0 == 1`)."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict) and isinstance(right, dict):
        return len(left) == len(right) and all(
            key in right and _exact_equal(value, right[key]) for key, value in left.items()
        )
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_exact_equal(a, b) for a, b in zip(left, right, strict=True))
    return left == right


def validate_report(report: dict[str, Any]) -> dict[str, Any]:
    """Validate provenance, schema, finiteness, exact nested types, and grid completeness.

    Every row must also equal a fresh recomputation from the reported parameters, schemes and
    scenarios, so a report cannot carry figures this model version does not produce. Reports must
    cover the full Cartesian grid of declared `scenarios × schemes × batch_sizes`.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    if report.get("source") != SOURCE:
        raise ValueError(f"report source must be {SOURCE!r}, got {report.get('source')!r}")
    rows = report.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("report must contain at least one row")
    for index, row in enumerate(rows):
        source = row.get("source") if isinstance(row, dict) else None
        if source != SOURCE:
            raise ValueError(f"row {index} source must be {SOURCE!r}, got {source!r}")

    _check_fields(report, _REPORT_SCHEMA, "report")
    _require_finite(report, "report")
    if report["model"] != MODEL_ID:
        raise ValueError(f"report model must be {MODEL_ID!r}, got {report['model']!r}")
    if report["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema_version {report['schema_version']!r}; expected {SCHEMA_VERSION}")
    if not _exact_equal(report["constants"], report_constants()):
        raise ValueError("report constants do not match this model version")
    params = _params_from_report(report["params"])

    schemes: dict[str, WitnessScheme] = {}
    for raw in report["schemes"]:
        key = raw.get("key")
        if key not in SCHEMES or not _exact_equal(raw, asdict(SCHEMES[key])) or key in schemes:
            raise ValueError(f"report scheme {key!r} is unknown, altered or repeated")
        schemes[key] = SCHEMES[key]
    if not schemes:
        raise ValueError("report must list at least one witness scheme")
    scenarios: dict[str, Scenario] = {}
    for raw in report["scenarios"]:
        scenario = _scenario_from_report(raw)
        if scenario.key in scenarios:
            raise ValueError(f"report scenario {scenario.key!r} is repeated")
        scenarios[scenario.key] = scenario
    if not scenarios:
        raise ValueError("report must list at least one scenario")
    if not report["notes"]:
        raise ValueError("report must carry its notes")

    seen: set[tuple[str, str, int]] = set()
    batch_sizes: set[int] = set()
    for index, row in enumerate(rows):
        where = f"row {index}"
        _check_fields(row, _ROW_SCHEMA, where)
        _check_fields(row["proof_tx"], _PROOF_TX_SCHEMA, f"{where}.proof_tx")
        _check_fields(row["usd"], _USD_SCHEMA, f"{where}.usd")
        if row["scenario"] not in scenarios:
            raise ValueError(f"{where} references unknown scenario {row['scenario']!r}")
        if row["witness"] not in schemes:
            raise ValueError(f"{where} references unknown witness {row['witness']!r}")
        identity = (row["scenario"], row["witness"], row["batch_size"])
        if identity in seen:
            raise ValueError(f"{where} repeats scenario, witness and batch size {identity!r}")
        seen.add(identity)
        batch_sizes.add(row["batch_size"])
        _check_row_invariants(row, where, params)
        expected = model_batch(row["batch_size"], schemes[row["witness"]], scenarios[row["scenario"]], params)
        if not _exact_equal(row, expected):
            raise ValueError(f"{where} does not match the analytical model recomputation")

    if len(seen) != len(scenarios) * len(schemes) * len(batch_sizes):
        raise ValueError("report rows must cover the full scenarios x schemes x batch_sizes Cartesian grid")

    serialized = json.dumps(report, allow_nan=False)
    for label in sorted(FORBIDDEN_SOURCES):
        if label in serialized:
            raise ValueError(f"analytical output must not carry the {label!r} label")
    return report


def report_to_json(report: dict[str, Any]) -> str:
    """Serialize a validated report as standard JSON; non-finite numbers are rejected."""
    validate_report(report)
    return json.dumps(report, indent=2, allow_nan=False) + "\n"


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
        f"- Signers per operation: {params['signer_count']}; callData {params['op_payload_bytes']:,} B.",
        f"- Group split: {'gas and ERC-7562 bundle size' if params['public_mempool'] else 'gas only'}.",
        f"- Witness archive in blobs: {'on' if params['archive_witnesses'] else 'off'}.",
        "",
        "| Scenario | Witness | Signers | N | Execution txs | Group capacity | Op bytes | Public mempool "
        "| Proof tx binding | Blobs | Total USD | USD per user |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: |",
    ]
    for row in report["rows"]:
        lines.append(
            f"| {row['scenario']} | {row['witness']} | {row['signer_count']} | {row['batch_size']} "
            f"| {row['execution_txs']} | {row['group_capacity']} | {row['op_calldata_bytes']:,} "
            f"| {'yes' if row['public_mempool_admissible'] else 'no'} | {row['proof_tx']['binding']} "
            f"| {row['blobs']} | {_usd(row['usd']['total'])} | {_usd(row['usd']['per_user'])} |"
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
    parser.add_argument("--signers", type=int, choices=list(SIGNER_COUNTS), default=defaults.signer_count)
    parser.add_argument("--eth-usd", type=float, default=defaults.eth_usd)
    parser.add_argument("--l1-gas-gwei", type=float, default=defaults.l1_gas_gwei)
    parser.add_argument("--l2-gas-gwei", type=float, default=defaults.l2_gas_gwei)
    parser.add_argument("--proof-base-bytes", type=int, default=defaults.proof_base_bytes)
    parser.add_argument("--verifier-base-gas", type=int, default=defaults.verifier_base_gas)
    parser.add_argument("--account-exec-gas", type=int, default=defaults.account_exec_gas_per_op)
    parser.add_argument("--gas-headroom", type=float, default=defaults.gas_headroom)
    parser.add_argument("--public-mempool", action="store_true")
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
            signer_count=args.signers,
            public_mempool=args.public_mempool,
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
        json_text = report_to_json(report)
    except ValueError as error:
        print(f"pq_stark_batch_model: {error}", file=sys.stderr)
        return 2
    try:
        if args.json_out is not None:
            args.json_out.write_text(json_text, encoding="utf-8")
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
