# SPDX-License-Identifier: MIT
"""Canonical codec, Merkle tree and strict ABI framing for the STARK batch aggregator.

This module reproduces, byte for byte, the commitments and encodings of
``docs/pq-stark-aggregator-spec.md`` (sections 2 to 7): the operation, key-set, signature-digest and
batch-header commitments, the domain-separated binary Keccak-256 Merkle tree, and the canonical
Solidity ABI framing of the per-operation signature and of the aggregated signature.

The per-operation decoder is deliberately strict. Like ``_decode`` of ``StarkBatchAggregator``, it
skips ``SIG_PREFIX_LENGTH`` bytes of account envelope and then accepts exactly the bytes that
``abi.encode(bytes32, uint32, uint8, uint48, bytes32[], bytes32[])`` produces: a 192-byte static head,
the key array at offset 192, the path array directly after it, no trailing bytes and clean high bits
in every narrow integer word. Each aggregator pins SLH-DSA-SHA2-128s (1) or experimental P2SPX-C-GL8-128s (3).

The envelope is 0 bytes for a bare signature and 60 bytes for ``Glaux7579Adapter``
(``validator[20] || namespace[32] || generation[8]``). The aggregator never reads it.

The aggregator keeps no global batch sequence. A header is admissible with any ``batchSeq >= 1`` and
any 32-byte ``prevHeaderHash`` that the prover commits; a header hash that is already registered is
refused on chain with ``BatchAlreadySubmitted``. The proof binds
``publicInputsHash(header) = keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))))``.

Usage::

    python3 scripts/tools/pq_stark_batch_codec.py --self-test
    python3 scripts/tools/pq_stark_batch_codec.py --verify bundle.json --json
    python3 scripts/tools/pq_stark_batch_codec.py --verify bundle.json --sig-prefix-length 60

Exit codes: ``0`` success, ``1`` the bundle or the self-test is rejected, ``2`` unreadable input or
invalid command line.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

from eth_abi import decode, encode
from eth_utils import keccak

OP_TAG = keccak(b"glaux.stark.op.v1")
HEADER_TAG = keccak(b"glaux.stark.header.v1")
SIG_TAG = keccak(b"glaux.stark.sig.v1")

HEADER_VERSION = 1
MAX_BATCH_SIZE = 65_536
MAX_MERKLE_DEPTH = 16
MAX_BATCH_TTL = 7 * 86_400
#: SLH-DSA-SHA2-128s. `0x02` stays reserved for leanSPHINCS and is rejected.
SCHEME_SLH_DSA = 1
SCHEME_P2SPX = 3
ALLOWED_SCHEMES = frozenset({SCHEME_SLH_DSA, SCHEME_P2SPX})
#: The daily module policy fixes one or two signers per operation.
SIGNER_COUNTS = (1, 2)

ZERO32 = bytes(32)
ABI_WORD = 32
#: Static head of the per-operation signature: six words.
PER_OP_HEAD_BYTES = 192
#: `abi.encode(BatchHeader)`: eleven static words.
PUBLIC_VALUES_BYTES = 352
#: `SIG_PREFIX_LENGTH` for `Glaux7579Adapter`: validator (20), namespace (32), generation (8).
SIG_PREFIX_LENGTH_7579 = 60
#: Maximum account envelope length supported by this codec.
MAX_SIG_PREFIX_LENGTH = 65_535

HEADER_ABI_TYPE = "(uint32,uint64,address,address,uint64,bytes32,uint32,bytes32,uint48,bytes32,bytes32)"
PER_OP_ABI_TYPES = ("bytes32", "uint32", "uint8", "uint48", "bytes32[]", "bytes32[]")
HEADER_JSON_KEYS = (
    "version",
    "chainId",
    "entryPoint",
    "aggregator",
    "batchSeq",
    "prevHeaderHash",
    "opCount",
    "merkleBatchRoot",
    "validUntil",
    "programId",
    "daCommitment",
)

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


class CodecError(ValueError):
    """An input is not canonical, or a commitment, proof or bundle does not verify."""


class BundleInputError(Exception):
    """A bundle file cannot be read or is not strict JSON."""


# --------------------------------------------------------------------------------------------------
# Primitive validation


def _is_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _uint(value: object, bits: int, name: str) -> int:
    if not _is_int(value) or not 0 <= value < 1 << bits:
        raise CodecError(f"{name} must be an integer in [0, 2^{bits})")
    return value


def _raw_bytes(value: object, length: int | None, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise CodecError(f"{name} must be bytes, got {type(value).__name__}")
    if length is not None and len(value) != length:
        raise CodecError(f"{name} must be {length} bytes, got {len(value)}")
    return bytes(value)


def _bytes32(value: object, name: str) -> bytes:
    return _raw_bytes(value, ABI_WORD, name)


def _address(value: object, name: str) -> bytes:
    """Return 20 address bytes from raw bytes or a `0x` hex string (the checksum is not enforced)."""
    if isinstance(value, str):
        return _hex_bytes(value, 20, name)
    return _raw_bytes(value, 20, name)


def _abi_address(value: object, name: str) -> str:
    return "0x" + _address(value, name).hex()


def _hex_bytes(value: object, length: int | None, name: str) -> bytes:
    """Parse a `0x` prefixed hex string of an exact byte length (any length when `length` is None)."""
    if not isinstance(value, str) or not value.startswith("0x"):
        raise CodecError(f"{name} must be a 0x-prefixed hex string")
    body = value[2:]
    if len(body) % 2 != 0 or not set(body) <= _HEX_DIGITS:
        raise CodecError(f"{name} is not valid hex")
    if length is not None and len(body) != 2 * length:
        raise CodecError(f"{name} must be {length} bytes, got {len(body) // 2}")
    return bytes.fromhex(body)


def _hex(value: bytes) -> str:
    return "0x" + value.hex()


def _key_id_list(key_ids: object) -> tuple[bytes, ...]:
    """Validate a key-ID list: one or two nonzero 32-byte IDs, strictly ascending."""
    if isinstance(key_ids, (str, bytes, bytearray)) or not isinstance(key_ids, Sequence):
        raise CodecError("keyIds must be a sequence of 32-byte values")
    if len(key_ids) not in SIGNER_COUNTS:
        raise CodecError(f"keyIds must hold 1 or 2 entries, got {len(key_ids)}")
    ids = tuple(_bytes32(item, f"keyIds[{index}]") for index, item in enumerate(key_ids))
    if any(item == ZERO32 for item in ids):
        raise CodecError("keyIds must be nonzero")
    if len(ids) == 2 and not ids[0] < ids[1]:
        raise CodecError("keyIds must be distinct and strictly ascending")
    return ids


def _bytes32_list(values: object, name: str) -> tuple[bytes, ...]:
    if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Sequence):
        raise CodecError(f"{name} must be a sequence of 32-byte values")
    return tuple(_bytes32(item, f"{name}[{index}]") for index, item in enumerate(values))


def _check_scheme(scheme_id: object) -> int:
    if not _is_int(scheme_id) or scheme_id not in ALLOWED_SCHEMES:
        raise CodecError("schemeId must be 1 (SLH-DSA-SHA2-128s) or 3 (P2SPX-C-GL8-128s)")
    return scheme_id


def _prefix_length(value: object) -> int:
    """`SIG_PREFIX_LENGTH`: the `uint16` count of account-envelope bytes that precede the signature."""
    if not _is_int(value) or not 0 <= value <= MAX_SIG_PREFIX_LENGTH:
        raise CodecError(f"sig_prefix_length must be an integer in [0, {MAX_SIG_PREFIX_LENGTH}]")
    return value


def _check_batch_seq(batch_seq: int) -> int:
    """`_checkHeader` field 6: the aggregator refuses `batchSeq == 0` and constrains nothing else."""
    if _uint(batch_seq, 64, "batchSeq") < 1:
        raise CodecError("header.batchSeq must be at least 1")
    return batch_seq


# --------------------------------------------------------------------------------------------------
# Commitments


def key_id(pk: bytes) -> bytes:
    """`keccak256(pk)` over a raw 32-byte public key."""
    return keccak(_bytes32(pk, "public key"))


def key_set_hash(key_ids: Sequence[bytes]) -> bytes:
    """`keccak256(abi.encode(bytes32[] keyIds))` over one or two ascending, nonzero key IDs."""
    ids = _key_id_list(key_ids)
    return keccak(encode(["bytes32[]"], [list(ids)]))


def op_digest(user_op_hash: bytes, key_ids: Sequence[bytes]) -> bytes:
    """The 32-byte digest every signer signs: `keccak256(abi.encode(SIG_TAG, userOpHash, keySetHash))`."""
    op_hash = _bytes32(user_op_hash, "userOpHash")
    return keccak(encode(["bytes32", "bytes32", "bytes32"], [SIG_TAG, op_hash, key_set_hash(key_ids)]))


def op_leaf(
    user_op_hash: bytes,
    sender: bytes | str,
    nonce: int,
    scheme_id: int,
    key_ids: Sequence[bytes],
) -> bytes:
    """`keccak256(abi.encode(OP_TAG, userOpHash, sender, nonce, schemeId, signerCount, keySetHash))`."""
    op_hash = _bytes32(user_op_hash, "userOpHash")
    sender_arg = _abi_address(sender, "sender")
    nonce = _uint(nonce, 256, "nonce")
    scheme_id = _check_scheme(scheme_id)
    ids = _key_id_list(key_ids)
    types = ["bytes32", "bytes32", "address", "uint256", "uint8", "uint8", "bytes32"]
    values = [OP_TAG, op_hash, sender_arg, nonce, scheme_id, len(ids), key_set_hash(ids)]
    return keccak(encode(types, values))


def leaf_node(leaf: bytes) -> bytes:
    """`keccak256(0x00 || opLeaf)`, a 33-byte preimage."""
    return keccak(b"\x00" + _bytes32(leaf, "opLeaf"))


def inner_node(left: bytes, right: bytes) -> bytes:
    """`keccak256(0x01 || left || right)`, a 65-byte preimage."""
    return keccak(b"\x01" + _bytes32(left, "left") + _bytes32(right, "right"))


@dataclass(frozen=True)
class BatchHeader:
    """The `BatchHeader` struct in declaration order. Addresses are 20 raw bytes or `0x` hex strings.

    `batch_seq` must be at least 1 for the aggregator to register the header. `prev_header_hash` is
    any 32-byte value that the prover commits: the aggregator hashes it and compares it with nothing.
    """

    version: int
    chain_id: int
    entry_point: bytes | str
    aggregator: bytes | str
    batch_seq: int
    prev_header_hash: bytes
    op_count: int
    merkle_batch_root: bytes
    valid_until: int
    program_id: bytes
    da_commitment: bytes = ZERO32

    def abi_tuple(self) -> tuple[Any, ...]:
        """Range-checked values in ABI order, ready for `eth_abi.encode`."""
        return (
            _uint(self.version, 32, "version"),
            _uint(self.chain_id, 64, "chainId"),
            _abi_address(self.entry_point, "entryPoint"),
            _abi_address(self.aggregator, "aggregator"),
            _uint(self.batch_seq, 64, "batchSeq"),
            _bytes32(self.prev_header_hash, "prevHeaderHash"),
            _uint(self.op_count, 32, "opCount"),
            _bytes32(self.merkle_batch_root, "merkleBatchRoot"),
            _uint(self.valid_until, 48, "validUntil"),
            _bytes32(self.program_id, "programId"),
            _bytes32(self.da_commitment, "daCommitment"),
        )

    def to_json(self) -> dict[str, Any]:
        """JSON object using the Solidity field names; byte values are `0x` hex strings."""
        values = self.abi_tuple()
        return {
            key: _hex(value) if isinstance(value, bytes) else value
            for key, value in zip(HEADER_JSON_KEYS, values, strict=True)
        }

    @classmethod
    def from_json(cls, raw: object, where: str = "header") -> BatchHeader:
        """Parse the object produced by `to_json`; unknown or missing fields are rejected."""
        obj = _object(raw, where, HEADER_JSON_KEYS)
        return cls(
            version=_json_uint(obj["version"], 32, f"{where}.version"),
            chain_id=_json_uint(obj["chainId"], 64, f"{where}.chainId"),
            entry_point=_hex_bytes(obj["entryPoint"], 20, f"{where}.entryPoint"),
            aggregator=_hex_bytes(obj["aggregator"], 20, f"{where}.aggregator"),
            batch_seq=_json_uint(obj["batchSeq"], 64, f"{where}.batchSeq"),
            prev_header_hash=_hex_bytes(obj["prevHeaderHash"], 32, f"{where}.prevHeaderHash"),
            op_count=_json_uint(obj["opCount"], 32, f"{where}.opCount"),
            merkle_batch_root=_hex_bytes(obj["merkleBatchRoot"], 32, f"{where}.merkleBatchRoot"),
            valid_until=_json_uint(obj["validUntil"], 48, f"{where}.validUntil"),
            program_id=_hex_bytes(obj["programId"], 32, f"{where}.programId"),
            da_commitment=_hex_bytes(obj["daCommitment"], 32, f"{where}.daCommitment"),
        )


def header_hash(header: BatchHeader) -> bytes:
    """`keccak256(abi.encode(HEADER_TAG, header))`."""
    return keccak(encode(["bytes32", HEADER_ABI_TYPE], [HEADER_TAG, header.abi_tuple()]))


def encode_public_values(header: BatchHeader) -> bytes:
    """`abi.encode(header)`: eleven static words, the preimage that `publicInputsHash` hashes.

    The verifier does not receive these bytes. `submitBatch` passes it the single word
    `public_inputs_hash(PROGRAM_ID, header)`.
    """
    raw = encode([HEADER_ABI_TYPE], [header.abi_tuple()])
    if len(raw) != PUBLIC_VALUES_BYTES:
        raise CodecError(f"public values must be {PUBLIC_VALUES_BYTES} bytes, got {len(raw)}")
    return raw


def public_inputs_hash(program_id: bytes, header: BatchHeader) -> bytes:
    """The aggregator's `publicInputsHash(header)`: the single public input of the batch proof.

    `keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))))`, where `program_id` is the
    `PROGRAM_ID` pinned by the aggregator. `submitBatch` reaches the verifier only when it equals
    `header.program_id`.
    """
    program = _bytes32(program_id, "programId")
    if program == ZERO32:
        raise CodecError("programId must be nonzero")
    return keccak(encode(["bytes32", "bytes32"], [program, keccak(encode_public_values(header))]))


@dataclass(frozen=True)
class PackedUserOperation:
    """EntryPoint v0.7 `PackedUserOperation` without its signature, which `userOpHash` excludes."""

    sender: bytes | str
    nonce: int
    init_code: bytes
    call_data: bytes
    account_gas_limits: bytes
    pre_verification_gas: int
    gas_fees: bytes
    paymaster_and_data: bytes


def packed_user_op_hash(user_op: PackedUserOperation) -> bytes:
    """`UserOperationLib.hash`: the ABI encoding of the operation with its byte fields hashed."""
    types = ["address", "uint256", "bytes32", "bytes32", "bytes32", "uint256", "bytes32", "bytes32"]
    values = [
        _abi_address(user_op.sender, "sender"),
        _uint(user_op.nonce, 256, "nonce"),
        keccak(_raw_bytes(user_op.init_code, None, "initCode")),
        keccak(_raw_bytes(user_op.call_data, None, "callData")),
        _bytes32(user_op.account_gas_limits, "accountGasLimits"),
        _uint(user_op.pre_verification_gas, 256, "preVerificationGas"),
        _bytes32(user_op.gas_fees, "gasFees"),
        keccak(_raw_bytes(user_op.paymaster_and_data, None, "paymasterAndData")),
    ]
    return keccak(encode(types, values))


def user_op_hash(packed_hash: bytes, entry_point: bytes | str, chain_id: int) -> bytes:
    """`EntryPoint.getUserOpHash`: `keccak256(abi.encode(hash(op), entryPoint, chainId))`."""
    values = [
        _bytes32(packed_hash, "packed hash"),
        _abi_address(entry_point, "entryPoint"),
        _uint(chain_id, 256, "chainId"),
    ]
    return keccak(encode(["bytes32", "address", "uint256"], values))


# --------------------------------------------------------------------------------------------------
# Binary Keccak-256 Merkle tree


def ceil_log2(op_count: int) -> int:
    """Tree depth for `1 <= op_count <= 65,536`; a singleton has depth 0."""
    if not _is_int(op_count) or not 1 <= op_count <= MAX_BATCH_SIZE:
        raise CodecError(f"opCount must be an integer in [1, {MAX_BATCH_SIZE}], got {op_count!r}")
    return (op_count - 1).bit_length()


def build_merkle_tree(op_leaves: Sequence[bytes]) -> tuple[bytes, list[list[bytes]]]:
    """Return `(root, proofs)` where `proofs[i]` lists the siblings of leaf `i` from the bottom up.

    Each operation leaf must be unique, as in the SDK.
    Leaf nodes are `leaf_node(opLeaf)`. Indices `opCount .. 2^depth - 1` hold `bytes32(0)` as padding
    and every inner node, including one whose children are both padding, is `inner_node(left, right)`.
    """
    if isinstance(op_leaves, (str, bytes, bytearray)) or not isinstance(op_leaves, Sequence):
        raise CodecError("opLeaves must be a sequence of 32-byte values")
    count = len(op_leaves)
    depth = ceil_log2(count)
    level = [leaf_node(leaf) for leaf in op_leaves]
    if len(set(level)) != count:
        raise CodecError("opLeaves repeats an earlier operation")
    level.extend([ZERO32] * ((1 << depth) - count))
    proofs: list[list[bytes]] = [[] for _ in range(count)]
    for height in range(depth):
        for index in range(count):
            proofs[index].append(level[(index >> height) ^ 1])
        level = [inner_node(level[position], level[position + 1]) for position in range(0, len(level), 2)]
    return level[0], proofs


def verify_merkle_proof(
    op_leaf: bytes,
    leaf_index: int,
    op_count: int,
    path: Sequence[bytes],
    root: bytes,
) -> bool:
    """Check `path` for `op_leaf` at `leaf_index`. Any malformed or inconsistent input yields `False`."""
    if not _is_int(op_count) or not 1 <= op_count <= MAX_BATCH_SIZE:
        return False
    if not _is_int(leaf_index) or not 0 <= leaf_index < op_count:
        return False
    if isinstance(path, (str, bytes, bytearray)) or not isinstance(path, Sequence):
        return False
    if len(path) != ceil_log2(op_count):
        return False
    items = [op_leaf, root, *path]
    if any(not isinstance(item, (bytes, bytearray)) or len(item) != ABI_WORD for item in items):
        return False
    node = leaf_node(op_leaf)
    for height, sibling in enumerate(path):
        if (leaf_index >> height) & 1:
            node = inner_node(sibling, node)
        else:
            node = inner_node(node, sibling)
    return node == bytes(root)


# --------------------------------------------------------------------------------------------------
# Strict ABI codecs


@dataclass(frozen=True)
class PerOpSignature:
    """`userOp.signature`: `abi.encode(headerHash, leafIndex, schemeId, validUntil, keyIds, path)`."""

    header_hash: bytes
    leaf_index: int
    scheme_id: int
    valid_until: int
    key_ids: tuple[bytes, ...]
    path: tuple[bytes, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "key_ids", _bytes32_list(self.key_ids, "keyIds"))
        object.__setattr__(self, "path", _bytes32_list(self.path, "path"))


def per_op_signature_size(key_count: int, depth: int) -> int:
    """Canonical encoded length: the 192-byte head plus two length-prefixed `bytes32[]` tails."""
    if not _is_int(key_count) or key_count not in SIGNER_COUNTS:
        raise CodecError("keyIds length must be 1 or 2")
    if not _is_int(depth) or not 0 <= depth <= MAX_MERKLE_DEPTH:
        raise CodecError(f"path length must be in [0, {MAX_MERKLE_DEPTH}]")
    return PER_OP_HEAD_BYTES + ABI_WORD * (2 + key_count + depth)


def encode_per_op_signature(
    sig: PerOpSignature,
    sig_prefix_length: int = 0,
    *,
    envelope: bytes | None = None,
) -> bytes:
    """Encode the signature with `eth_abi` after validating the fields and scheme ID.

    `sig_prefix_length` is the aggregator's `SIG_PREFIX_LENGTH`: that many bytes of account envelope
    precede the ABI body (0 for a bare signature, 60 for `Glaux7579Adapter`). `envelope`, when given,
    must be exactly that long; otherwise the envelope is zero-filled, a placeholder that the account
    integration overwrites. The aggregator's `_decode` skips the envelope without reading it.
    """
    prefix = _prefix_length(sig_prefix_length)
    if envelope is None:
        head = bytes(prefix)
    else:
        head = _raw_bytes(envelope, None, "envelope")
        if len(head) != prefix:
            raise CodecError(f"envelope must be {prefix} bytes, got {len(head)}")
    per_op_signature_size(len(sig.key_ids), len(sig.path))
    values = [
        _bytes32(sig.header_hash, "headerHash"),
        _uint(sig.leaf_index, 32, "leafIndex"),
        _check_scheme(sig.scheme_id),
        _uint(sig.valid_until, 48, "validUntil"),
        _key_id_list(sig.key_ids),
        sig.path,
    ]
    return head + encode(list(PER_OP_ABI_TYPES), values)


def _word_at(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset : offset + ABI_WORD], "big")


def _words(raw: bytes, start: int, count: int) -> tuple[bytes, ...]:
    return tuple(raw[start + ABI_WORD * index : start + ABI_WORD * (index + 1)] for index in range(count))


def decode_per_op_signature(raw: bytes, sig_prefix_length: int = 0) -> PerOpSignature:
    """Strictly decode `userOp.signature`, mirroring the aggregator's `_decode`.

    The first `sig_prefix_length` bytes (the aggregator's `SIG_PREFIX_LENGTH`: 0 for a bare signature,
    60 for `Glaux7579Adapter`) are the account envelope and are skipped unread. The rest must be the
    canonical ABI body.

    Rejects: a body shorter than its 192-byte head, a `keyIds` offset other than 192, a `path` offset
    other than `224 + 32 * keyCount`, any length other than the exact canonical size, trailing bytes,
    and dirty high bits in the `uint32`, `uint8` and `uint48` words. Requires scheme ID 1 or 3, one or two
    nonzero, strictly ascending key IDs and at most 16 path entries. The key-set check comes
    from `_verifyPerOp` and needs no batch record.
    """
    full = _raw_bytes(raw, None, "signature")
    prefix = _prefix_length(sig_prefix_length)
    minimum = prefix + PER_OP_HEAD_BYTES + 2 * ABI_WORD
    if len(full) < minimum:
        raise CodecError(f"signature is {len(full)} bytes, shorter than the {minimum}-byte minimum")
    data = full[prefix:]
    leaf_index = _word_at(data, 32)
    scheme_id = _word_at(data, 64)
    valid_until = _word_at(data, 96)
    if leaf_index >= 1 << 32:
        raise CodecError("leafIndex has dirty high bits")
    if scheme_id >= 1 << 8:
        raise CodecError("schemeId has dirty high bits")
    if valid_until >= 1 << 48:
        raise CodecError("validUntil has dirty high bits")
    keys_offset = _word_at(data, 128)
    path_offset = _word_at(data, 160)
    if keys_offset != PER_OP_HEAD_BYTES:
        raise CodecError(f"keyIds offset must be {PER_OP_HEAD_BYTES}, got {keys_offset}")
    key_count = _word_at(data, keys_offset)
    if key_count not in SIGNER_COUNTS:
        raise CodecError(f"keyIds length must be 1 or 2, got {key_count}")
    expected_path_offset = PER_OP_HEAD_BYTES + ABI_WORD * (1 + key_count)
    if path_offset != expected_path_offset:
        raise CodecError(f"path offset must be {expected_path_offset}, got {path_offset}")
    path_count = _word_at(data, path_offset)
    expected_size = per_op_signature_size(key_count, path_count)
    if len(data) != expected_size:
        raise CodecError(f"signature must be exactly {expected_size} bytes, got {len(data)}")
    return PerOpSignature(
        header_hash=data[0:32],
        leaf_index=leaf_index,
        scheme_id=_check_scheme(scheme_id),
        valid_until=valid_until,
        key_ids=_key_id_list(_words(data, keys_offset + ABI_WORD, key_count)),
        path=_words(data, path_offset + ABI_WORD, path_count),
    )


def encode_aggregated_signature(header_hash: bytes) -> bytes:
    """`UserOpsPerAggregator.signature`: `abi.encode(bytes32 headerHash)`."""
    return encode(["bytes32"], [_bytes32(header_hash, "headerHash")])


def decode_aggregated_signature(raw: bytes) -> bytes:
    """Decode exactly 32 bytes into the header hash."""
    return _raw_bytes(raw, ABI_WORD, "aggregated signature")


def check_per_op_signature(sig: PerOpSignature, op_count: int, expected_scheme_id: int | None = None) -> None:
    """Semantic checks of the aggregator's `_verifyPerOp` that need no stored batch root.

    Requires a supported scheme, one or two strictly ascending `keyIds` with `keyIds[0] != 0`,
    `leafIndex < opCount` and a path of exactly `ceil(log2(opCount))` entries.

    These checks prove nothing about who owns the keys. The aggregator does not authenticate
    `keyIds` for `userOp.sender`; the account validator must compare them with its enrolled signers.
    """
    _check_scheme(sig.scheme_id)
    if expected_scheme_id is not None and sig.scheme_id != _check_scheme(expected_scheme_id):
        raise CodecError("schemeId does not match the pinned aggregator scheme")
    key_set_hash(sig.key_ids)
    depth = ceil_log2(op_count)
    if not _is_int(sig.leaf_index) or not 0 <= sig.leaf_index < op_count:
        raise CodecError(f"leafIndex {sig.leaf_index!r} must be below opCount {op_count}")
    if len(sig.path) != depth:
        raise CodecError(f"path must hold {depth} entries for opCount {op_count}, got {len(sig.path)}")


def verify_per_op_signature(
    sig: PerOpSignature,
    *,
    user_op_hash: bytes,
    sender: bytes | str,
    nonce: int,
    expected_header_hash: bytes,
    valid_until: int,
    op_count: int,
    merkle_batch_root: bytes,
    expected_scheme_id: int | None = None,
    expected_leaf_index: int | None = None,
) -> bytes:
    """Verify a decoded signature against a registered record and return its committed leaf.

    Pass the aggregator's SCHEME_ID to enforce its pin. Without a pin either supported scheme is valid.
    """
    if sig.header_hash != _bytes32(expected_header_hash, "headerHash"):
        raise CodecError("signature references a different headerHash")
    _uint(valid_until, 48, "registered validUntil")
    if valid_until == 0 or _uint(sig.valid_until, 48, "validUntil") != valid_until:
        raise CodecError("validUntil must equal the registered header.validUntil")
    check_per_op_signature(sig, op_count, expected_scheme_id)
    if expected_leaf_index is not None and sig.leaf_index != _uint(expected_leaf_index, 32, "leafIndex"):
        raise CodecError(f"leafIndex must equal its batch position {expected_leaf_index}")
    leaf = op_leaf(user_op_hash, sender, nonce, sig.scheme_id, sig.key_ids)
    if not verify_merkle_proof(leaf, sig.leaf_index, op_count, sig.path, merkle_batch_root):
        raise CodecError("Merkle proof does not match header.merkleBatchRoot")
    return leaf


# --------------------------------------------------------------------------------------------------
# Batch construction


@dataclass(frozen=True)
class BatchOp:
    """One operation of a batch: its hash, sender, nonce and signer key IDs."""

    user_op_hash: bytes
    sender: bytes | str
    nonce: int
    key_ids: tuple[bytes, ...]
    scheme_id: int = SCHEME_SLH_DSA


def build_batch(
    ops: Sequence[BatchOp],
    *,
    chain_id: int,
    entry_point: bytes | str,
    aggregator: bytes | str,
    program_id: bytes,
    batch_seq: int,
    valid_until: int,
    prev_header_hash: bytes = ZERO32,
    da_commitment: bytes = ZERO32,
    sig_prefix_length: int = 0,
) -> tuple[BatchHeader, list[bytes]]:
    """Build the header and the canonical per-operation signatures of a batch, in batch order.

    `batch_seq` must be at least 1; `prev_header_hash` is any 32-byte value. With a nonzero
    `sig_prefix_length`, every signature starts with a zero-filled envelope of that length.
    """
    _check_batch_seq(batch_seq)
    prefix = _prefix_length(sig_prefix_length)
    leaves = [op_leaf(op.user_op_hash, op.sender, op.nonce, op.scheme_id, op.key_ids) for op in ops]
    if any(op.scheme_id != ops[0].scheme_id for op in ops):
        raise CodecError("all operations must use the same schemeId")
    root, proofs = build_merkle_tree(leaves)
    header = BatchHeader(
        version=HEADER_VERSION,
        chain_id=chain_id,
        entry_point=entry_point,
        aggregator=aggregator,
        batch_seq=batch_seq,
        prev_header_hash=prev_header_hash,
        op_count=len(ops),
        merkle_batch_root=root,
        valid_until=valid_until,
        program_id=program_id,
        da_commitment=da_commitment,
    )
    digest = header_hash(header)
    signatures = []
    for index, op in enumerate(ops):
        sig = PerOpSignature(digest, index, op.scheme_id, valid_until, op.key_ids, tuple(proofs[index]))
        signatures.append(encode_per_op_signature(sig, prefix))
    return header, signatures


def make_bundle(
    header: BatchHeader,
    ops: Sequence[BatchOp],
    signatures: Sequence[bytes],
    *,
    block_timestamp: int,
) -> dict[str, Any]:
    """Assemble the JSON-serializable bundle accepted by `verify_batch_bundle`.

    The bundle carries no earlier batch: the aggregator keeps no sequence state to compare with.
    """
    if len(ops) != len(signatures):
        raise CodecError("every operation needs exactly one signature")
    return {
        "domain": {
            "chainId": header.chain_id,
            "entryPoint": _hex(_address(header.entry_point, "entryPoint")),
            "aggregator": _hex(_address(header.aggregator, "aggregator")),
            "programId": _hex(_bytes32(header.program_id, "programId")),
        },
        "blockTimestamp": block_timestamp,
        "header": header.to_json(),
        "headerHash": _hex(header_hash(header)),
        "ops": [
            {
                "userOpHash": _hex(_bytes32(op.user_op_hash, "userOpHash")),
                "sender": _hex(_address(op.sender, "sender")),
                "nonce": op.nonce,
                "signature": _hex(signature),
            }
            for op, signature in zip(ops, signatures, strict=True)
        ],
    }


# --------------------------------------------------------------------------------------------------
# Bundle verification

_BUNDLE_KEYS = ("domain", "blockTimestamp", "header", "ops")
_BUNDLE_OPTIONAL_KEYS = ("headerHash",)
_DOMAIN_KEYS = ("chainId", "entryPoint", "aggregator", "programId")
_OP_KEYS = ("userOpHash", "sender", "nonce", "signature")


def _object(raw: object, where: str, required: Sequence[str], optional: Sequence[str] = ()) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise CodecError(f"{where} must be an object")
    missing = [key for key in required if key not in raw]
    if missing:
        raise CodecError(f"{where} is missing fields: {', '.join(missing)}")
    extra = sorted(str(key) for key in raw if key not in required and key not in optional)
    if extra:
        raise CodecError(f"{where} has unexpected fields: {', '.join(extra)}")
    return raw


def _json_uint(value: object, bits: int, name: str) -> int:
    """An unsigned integer given as a JSON number or a `0x` hex string."""
    if isinstance(value, str):
        body = value[2:]
        if not value.startswith("0x") or not body or not set(body) <= _HEX_DIGITS:
            raise CodecError(f"{name} must be a 0x-prefixed hex integer")
        return _uint(int(body, 16), bits, name)
    return _uint(value, bits, name)


def verify_batch_bundle(
    bundle: Mapping[str, Any], sig_prefix_length: int = 0, expected_scheme_id: int | None = None
) -> dict[str, Any]:
    """Verify a whole batch against the aggregator rules and return a summary; raise `CodecError` otherwise.

    Bundle fields: ``domain`` (expected ``chainId``, ``entryPoint``, ``aggregator``, ``programId``),
    ``blockTimestamp``, ``header``, ``ops`` (``userOpHash``, ``sender``, ``nonce`` and the canonical
    ``signature`` of each operation in batch order) and optional ``headerHash`` (a claimed header hash
    that must agree).

    ``sig_prefix_length`` is the aggregator's ``SIG_PREFIX_LENGTH``: every ``signature`` starts with
    that many bytes of account envelope, skipped unread (0 for a bare signature, 60 for
    ``Glaux7579Adapter``).

    If ``expected_scheme_id`` is omitted, the first operation sets the scheme for the whole bundle.

    The header rules are those of ``_checkHeader``: ``batchSeq >= 1`` and any ``prevHeaderHash``. No
    earlier batch is consulted, since the aggregator keeps no sequence state. Whether the header hash
    is already registered (``BatchAlreadySubmitted``) is chain state and is not checked here.
    """
    prefix = _prefix_length(sig_prefix_length)
    top = _object(bundle, "bundle", _BUNDLE_KEYS, _BUNDLE_OPTIONAL_KEYS)
    domain = _object(top["domain"], "domain", _DOMAIN_KEYS)
    expected_chain = _json_uint(domain["chainId"], 64, "domain.chainId")
    expected_entry = _hex_bytes(domain["entryPoint"], 20, "domain.entryPoint")
    expected_aggregator = _hex_bytes(domain["aggregator"], 20, "domain.aggregator")
    expected_program = _hex_bytes(domain["programId"], 32, "domain.programId")
    for name, value in (
        ("entryPoint", expected_entry),
        ("aggregator", expected_aggregator),
        ("programId", expected_program),
    ):
        if not any(value):
            raise CodecError(f"domain.{name} must be nonzero")
    block_timestamp = _json_uint(top["blockTimestamp"], 48, "blockTimestamp")
    header = BatchHeader.from_json(top["header"])

    # Domain binding.
    if header.version != HEADER_VERSION:
        raise CodecError(f"header.version must be {HEADER_VERSION}, got {header.version}")
    if header.chain_id != expected_chain:
        raise CodecError("header.chainId does not match the domain")
    if _address(header.entry_point, "entryPoint") != expected_entry:
        raise CodecError("header.entryPoint does not match the domain")
    if _address(header.aggregator, "aggregator") != expected_aggregator:
        raise CodecError("header.aggregator does not match the domain")
    if header.program_id != expected_program:
        raise CodecError("header.programId does not match the domain")

    # The sequence number is at least 1. prevHeaderHash is any 32-byte value: it is bound into the
    # header hash and the public inputs and is compared with nothing.
    _check_batch_seq(header.batch_seq)

    # Registration window: block.timestamp < validUntil <= block.timestamp + MAX_BATCH_TTL.
    if not block_timestamp < header.valid_until <= block_timestamp + MAX_BATCH_TTL:
        raise CodecError(f"header.validUntil must lie in (blockTimestamp, blockTimestamp + {MAX_BATCH_TTL}]")

    depth = ceil_log2(header.op_count)
    ops = top["ops"]
    if not isinstance(ops, list):
        raise CodecError("ops must be an array")
    if len(ops) != header.op_count:
        raise CodecError(f"header.opCount is {header.op_count} but the bundle carries {len(ops)} operations")

    digest = header_hash(header)
    if "headerHash" in top and _hex_bytes(top["headerHash"], 32, "headerHash") != digest:
        raise CodecError("headerHash does not match the header")

    seen: set[tuple[bytes, int]] = set()
    leaves: list[bytes] = []
    for index, raw_op in enumerate(ops):
        where = f"ops[{index}]"
        op = _object(raw_op, where, _OP_KEYS)
        op_hash = _hex_bytes(op["userOpHash"], 32, f"{where}.userOpHash")
        sender = _hex_bytes(op["sender"], 20, f"{where}.sender")
        nonce = _json_uint(op["nonce"], 256, f"{where}.nonce")
        sig = decode_per_op_signature(_hex_bytes(op["signature"], None, f"{where}.signature"), prefix)
        if expected_scheme_id is None:
            expected_scheme_id = sig.scheme_id
        if (sender, nonce) in seen:
            raise CodecError(f"{where} repeats an earlier (sender, nonce) pair")
        seen.add((sender, nonce))
        try:
            leaf = verify_per_op_signature(
                sig,
                user_op_hash=op_hash,
                sender=sender,
                nonce=nonce,
                expected_header_hash=digest,
                valid_until=header.valid_until,
                op_count=header.op_count,
                merkle_batch_root=header.merkle_batch_root,
                expected_scheme_id=expected_scheme_id,
                expected_leaf_index=index,
            )
        except CodecError as exc:
            raise CodecError(f"{where}: {exc}") from exc
        leaves.append(leaf)

    root, _ = build_merkle_tree(leaves)
    if root != header.merkle_batch_root:
        raise CodecError("the recomputed Merkle root does not match header.merkleBatchRoot")
    return {
        "ok": True,
        "headerHash": _hex(digest),
        "merkleBatchRoot": _hex(root),
        "opCount": header.op_count,
        "merkleDepth": depth,
        "batchSeq": header.batch_seq,
    }


# --------------------------------------------------------------------------------------------------
# Self-test

#: Golden vectors of `docs/pq-stark-aggregator-spec.md` section 7.
GOLDEN_VECTORS = {
    "OP_TAG": "0x04ec13d38610de185d93c0cfbd7703ab6a4b33d4c0880dc57dd0bf893c74d556",
    "HEADER_TAG": "0xf27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244",
    "SIG_TAG": "0x5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1",
    "keyId(pk0)": "0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816",
    "keyId(pk1)": "0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59",
    "keySetHash": "0x"
    + bytes.fromhex("8c0b 79a1 edac bef7 a2b7 192b 469e 2ce0 291a 8e1e d64e dd24 7a9d 562c 7f87 8ea5").hex(),
    "opDigest": "0x0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a",
    "opLeaf": "0x138e9bf64ab59b1f0d4d55a9f0cd102c2735b598b52a98e8f52e78fc72267970",
    "leafNode(0)": "0x6bd9db1064af993415473d805c33368c82c543b4a8bf19a103159fbeac535591",
    "inner(leafNode(0), 0)": "0x5e27d689a5c6593cf22203967b518d86fc59d2f2d2c77acdc29398896f6b5652",
    "headerHash": "0x94ef47d81c3d07dff36c36f01abad3f00106b1318b6ed693ab498cd6fb8c8954",
}


def golden_values() -> dict[str, bytes]:
    """Recompute every golden vector from the section 7 inputs."""
    ids = [key_id(b"\x11" * 32), key_id(b"\x22" * 32)]
    op_hash = b"\xaa" * 32
    sender = "0x1000000000000000000000000000000000000001"
    leaf = op_leaf(op_hash, sender, 7, SCHEME_SLH_DSA, ids)
    node = leaf_node(leaf)
    header = BatchHeader(
        version=1,
        chain_id=1,
        entry_point="0x0000000071727De22E5E9d8BAf0edAc6f37da032",
        aggregator="0x2000000000000000000000000000000000000002",
        batch_seq=1,
        prev_header_hash=ZERO32,
        op_count=1,
        merkle_batch_root=node,
        valid_until=1_800_000_000,
        program_id=b"\xbb" * 32,
        da_commitment=ZERO32,
    )
    return {
        "OP_TAG": OP_TAG,
        "HEADER_TAG": HEADER_TAG,
        "SIG_TAG": SIG_TAG,
        "keyId(pk0)": ids[0],
        "keyId(pk1)": ids[1],
        "keySetHash": key_set_hash(ids),
        "opDigest": op_digest(op_hash, ids),
        "opLeaf": leaf,
        "leafNode(0)": node,
        "inner(leafNode(0), 0)": inner_node(node, ZERO32),
        "headerHash": header_hash(header),
    }


def self_test() -> list[str]:
    """Run the golden vectors and a round trip; return the names of the passed checks or raise."""
    passed: list[str] = []
    values = golden_values()
    for name, expected in GOLDEN_VECTORS.items():
        if _hex(values[name]) != expected:
            raise CodecError(f"golden vector {name} mismatch: got {_hex(values[name])}, expected {expected}")
        passed.append(f"golden:{name}")

    leaves = [keccak(b"self-test" + bytes([index])) for index in range(5)]
    root, proofs = build_merkle_tree(leaves)
    for index, leaf in enumerate(leaves):
        if not verify_merkle_proof(leaf, index, len(leaves), proofs[index], root):
            raise CodecError(f"Merkle proof {index} does not verify")
    passed.append("merkle:5-leaf proofs")

    key_ids = (values["keyId(pk0)"],)
    sig = PerOpSignature(values["headerHash"], 3, SCHEME_SLH_DSA, 1_800_000_000, key_ids, tuple(proofs[3]))
    raw = encode_per_op_signature(sig)
    if decode_per_op_signature(raw) != sig:
        raise CodecError("per-operation signature round trip failed")
    abi_values = decode(list(PER_OP_ABI_TYPES), raw)
    if (abi_values[0], abi_values[1], abi_values[2], abi_values[3]) != (sig.header_hash, 3, 1, 1_800_000_000):
        raise CodecError("per-operation signature disagrees with eth_abi.decode")
    if tuple(abi_values[4]) != sig.key_ids or tuple(abi_values[5]) != sig.path:
        raise CodecError("per-operation signature arrays disagree with eth_abi.decode")
    try:
        decode_per_op_signature(raw + b"\x00")
    except CodecError:
        pass
    else:
        raise CodecError("trailing bytes were accepted")
    envelope = bytes(range(SIG_PREFIX_LENGTH_7579))
    wrapped = encode_per_op_signature(sig, SIG_PREFIX_LENGTH_7579, envelope=envelope)
    if wrapped != envelope + raw or decode_per_op_signature(wrapped, SIG_PREFIX_LENGTH_7579) != sig:
        raise CodecError("per-operation signature round trip behind an account envelope failed")
    passed.append("abi:per-operation signature")

    if decode_aggregated_signature(encode_aggregated_signature(values["headerHash"])) != values["headerHash"]:
        raise CodecError("aggregated signature round trip failed")
    passed.append("abi:aggregated signature")
    return passed


# --------------------------------------------------------------------------------------------------
# CLI


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite JSON constant {name}")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number exceeds the finite floating-point range")
    return number


def load_bundle(path: Path) -> Any:
    """Read a bundle as strict JSON with unique keys and finite numbers."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise BundleInputError(f"cannot read bundle: {error}") from error
    try:
        return json.loads(
            text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant, parse_float=_finite_float
        )
    except (ValueError, RecursionError) as error:
        raise BundleInputError(f"bundle is not valid JSON: {error}") from error


class _JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise BundleInputError(message)


def _parser(as_json: bool) -> argparse.ArgumentParser:
    parser_type = _JsonArgumentParser if as_json else argparse.ArgumentParser
    parser = parser_type(
        description="Canonical STARK batch codec: run the golden-vector self-test or verify a batch bundle.",
        allow_abbrev=False,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test", action="store_true", help="recompute the specification golden vectors")
    group.add_argument("--verify", type=Path, metavar="BUNDLE", help="verify a JSON batch bundle")
    parser.add_argument("--json", action="store_true", help="print a JSON result")
    parser.add_argument(
        "--expected-scheme-id",
        type=int,
        choices=sorted(ALLOWED_SCHEMES),
        help="with --verify: require the SCHEME_ID pinned by the aggregator",
    )
    parser.add_argument(
        "--sig-prefix-length",
        type=int,
        default=0,
        metavar="BYTES",
        help=(
            "with --verify: SIG_PREFIX_LENGTH of the aggregator, the account-envelope bytes skipped before "
            f"every signature (0 by default, {SIG_PREFIX_LENGTH_7579} for Glaux7579Adapter)"
        ),
    )
    return parser


def _emit(result: dict[str, Any], as_json: bool, text: str, *, error: bool = False) -> None:
    if as_json:
        sys.stdout.write(json.dumps(result, indent=2, allow_nan=False) + "\n")
    else:
        print(text, file=sys.stderr if error else sys.stdout)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    as_json = "--json" in arguments
    try:
        args = _parser(as_json).parse_args(arguments)
        if not 0 <= args.sig_prefix_length <= MAX_SIG_PREFIX_LENGTH:
            raise BundleInputError(f"--sig-prefix-length must be in [0, {MAX_SIG_PREFIX_LENGTH}]")
        if args.self_test:
            passed = self_test()
            _emit({"ok": True, "checks": passed}, args.json, f"self-test passed: {len(passed)} checks")
        else:
            result = verify_batch_bundle(load_bundle(args.verify), args.sig_prefix_length, args.expected_scheme_id)
            summary = f"bundle verified: {result['opCount']} operations, headerHash {result['headerHash']}"
            _emit(result, args.json, summary)
    except BundleInputError as error:
        _emit({"ok": False, "error": str(error)}, as_json, f"pq_stark_batch_codec: {error}", error=True)
        return 2
    except CodecError as error:
        _emit({"ok": False, "error": str(error)}, as_json, f"pq_stark_batch_codec: {error}", error=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
