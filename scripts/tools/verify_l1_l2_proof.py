"""Offline verifier for L1->L2 keystore checkpoints and their Ethereum state proofs.

Implements the network-free checks of docs/l1-l2-keystore-proofs.md:

* section 2: account identity from the birth opening (pqRoot, X, c, INIT_HASH, CREATE2 via NICK);
* section 3: anchor domain, enrollment history, the C0/Ci commitment chain, votes, possession
  digests and the anchor head word W;
* section 4: acceptance of a proven head against an optional destination cursor;
* section 5: eth_getProof account and storage inclusion of W under the execution state root, with
  a strict canonical RLP decoder and a Keccak-256 Merkle Patricia trie verifier.

Trust boundary. The caller must match the bundle's deployment profile, account and cursor to
trusted local values and its execution block hash to a qualified finality verifier's output.
The RLP header binds that hash to the state root, number and timestamp. The bundle's finalized
flag is required metadata. With reorg-coupled oracles it attests to destination L2 finality.
Birth and enrollment history are checked as commitment preimages;
the pinned anchor attests to their validation. SLH-DSA signatures are checked for length, seat
and key binding. Cryptographic verification uses an optional slh_verify callback.

Usage:
    python -m scripts.tools.verify_l1_l2_proof --bundle checkpoint.json [--json]
    python -m scripts.tools.verify_l1_l2_proof --self-test [--json]

Exit codes: 0 accepted, 1 rejected, 2 usage error.
"""

import argparse
import json
import math
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple, NoReturn

from eth_abi import encode as abi_encode
from eth_utils import keccak as _eth_keccak

from scripts.tools import strict_json

SCHEMA = "glaux.l1-l2-checkpoint.v1"

ZERO20 = bytes(20)
ZERO32 = bytes(32)
# src/lib/GlauxConstants.sol: the CREATE2 deployer and the commitment tags.
NICK = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
TAG_C = 0x10
TAG_X = 0x11
TAG_PQ = 0x12
SLH_PK_LEN = 32
SLH_SIG_LEN = 7856
UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1
# The anchor keeps mapping(address => AnchorRecord) at slot zero, with W at offset zero.
ANCHOR_SLOT = 0

# Bounds that make oversized witnesses fail closed.
MAX_RLP_BYTES = 1 << 16
MAX_RLP_DEPTH = 16
MAX_PROOF_NODES = 65  # A branch per nibble of a 32-byte key, followed by a leaf.
MAX_NODE_BYTES = 1024
MAX_STEPS = 256
MAX_BUNDLE_BYTES = 1 << 26
FIXTURE_KEYS = 16

RlpItem = bytes | list
Policy = tuple[bytes, bytes, bytes]
SlhVerifier = Callable[[bytes, bytes, bytes], bool]
TrieFunction = Callable[[dict[bytes, bytes], bytes], tuple[bytes, list[bytes]]]
StepPlan = tuple[str, Sequence[int] | None]


class VerificationError(Exception):
    """A rejected input, identified by a stable dotted code such as `mpt.node_hash`."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message


def _require(condition: bool, code: str, message: str = "") -> None:
    if not condition:
        raise VerificationError(code, message)


def keccak(data: bytes) -> bytes:
    """Ethereum Keccak-256 (original padding, not FIPS SHA3-256)."""
    return bytes(_eth_keccak(data))


EMPTY_TRIE_ROOT = keccak(b"\x80")
EMPTY_CODE_HASH = keccak(b"")


def hx(data: bytes) -> str:
    return "0x" + data.hex()


def _is_bytes(value: Any, size: int) -> bool:
    return isinstance(value, bytes) and len(value) == size


def _is_uint(value: Any, bits: int) -> bool:
    return type(value) is int and 0 <= value < (1 << bits)


def _abi_value(kind: str, value: Any) -> Any:
    # Every supported eth_abi release accepts a lower-case hex string for an address.
    if kind == "address":
        _require(_is_bytes(value, 20), "abi.address", "an address has 20 bytes")
        return hx(value)
    return value


def abi_keccak(types: Sequence[str], values: Sequence[Any]) -> bytes:
    """keccak256(abi.encode(values...)) for static Solidity types."""
    _require(len(types) == len(values), "abi.arity")
    return keccak(abi_encode(list(types), [_abi_value(t, v) for t, v in zip(types, values, strict=True)]))


# ---------------------------------------------------------------------------------------------
# Section 2: deterministic account identity (src/lib/GlauxCommit.sol).


def key_id(pk: bytes) -> bytes:
    """GlauxCommit.keyId: keccak256 of a 32-byte SLH-DSA public key."""
    _require(_is_bytes(pk, SLH_PK_LEN), "key.length", "an SLH-DSA-SHA2-128s public key has 32 bytes")
    return keccak(pk)


def _key_vector(key_ids: Sequence[bytes]) -> tuple[bytes, ...]:
    _require(isinstance(key_ids, (list, tuple)) and len(key_ids) == 4, "reserve.positions", "four positions")
    _require(all(_is_bytes(k, 32) for k in key_ids), "reserve.key_id", "each key ID has 32 bytes")
    return tuple(key_ids)


def pq_root(pq_epoch: int, key_ids: Sequence[bytes]) -> bytes:
    """GlauxCommit.pqRoot: zero for four vacant positions, whatever the epoch."""
    ids = _key_vector(key_ids)
    _require(_is_uint(pq_epoch, 32), "reserve.epoch_range", "the PQ epoch is a uint32")
    if not any(any(k) for k in ids):
        return ZERO32
    return keccak(bytes([TAG_PQ]) + pq_epoch.to_bytes(4, "big") + b"".join(ids))


def commit_x(root: bytes, salt: bytes) -> bytes:
    """GlauxCommit.commitX: keccak256(abi.encodePacked(uint8(0x11), pqRoot, salt))."""
    _require(_is_bytes(root, 32) and _is_bytes(salt, 32), "commit.x")
    return keccak(bytes([TAG_X]) + root + salt)


def commit_c(n: int, slot_hashes: Sequence[bytes], x: bytes) -> bytes:
    """GlauxCommit.commitC over the first n slots of a compact or four-word vector."""
    _require(type(n) is int and n in (3, 4), "commit.n", "n must be 3 or 4")
    _require(isinstance(slot_hashes, (list, tuple)) and len(slot_hashes) in (n, 4), "commit.slot_hashes")
    _require(all(_is_bytes(s, 32) for s in slot_hashes) and _is_bytes(x, 32), "commit.c")
    return keccak(bytes([TAG_C, n]) + b"".join(slot_hashes[:n]) + x)


def commit_pq_birth(x: bytes, module: bytes, code_hash: bytes, init_policy_hash: bytes) -> bytes:
    """GlauxCommit.commitPqBirth: the native PQ birth commitment (n = 0)."""
    _require(_is_bytes(x, 32) and _is_bytes(module, 20), "commit.pq_birth")
    _require(_is_bytes(code_hash, 32) and _is_bytes(init_policy_hash, 32), "commit.pq_birth")
    return keccak(bytes([TAG_C, 0]) + module + code_hash + init_policy_hash + x)


# Init header, empty-calldata receive branch and delegatecall prefix; then the call tail and receive stop.
_CLONE_HEAD = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
_CLONE_TAIL = bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")


def clone_init_code(impl: bytes) -> bytes:
    """GlauxCommit.cloneInitCode: 62-byte creation code of the 52-byte clone runtime."""
    _require(_is_bytes(impl, 20), "commit.implementation", "an implementation address has 20 bytes")
    return _CLONE_HEAD + impl + _CLONE_TAIL


def init_hash(impl: bytes) -> bytes:
    """GlauxCommit.initHash: keccak256(cloneInitCode(impl))."""
    return keccak(clone_init_code(impl))


def create2_account(c: bytes, creation_hash: bytes) -> bytes:
    """GlauxCommit.create2Address: last 20 bytes of keccak256(0xff || NICK || c || creationHash)."""
    _require(_is_bytes(c, 32) and _is_bytes(creation_hash, 32), "commit.create2")
    return keccak(b"\xff" + NICK + c + creation_hash)[12:]


def valid_module_triple(module: bytes, code_hash: bytes, init_policy_hash: bytes) -> bool:
    """GlauxState.validModuleTriple."""
    if module == ZERO20:
        return code_hash == ZERO32 and init_policy_hash == ZERO32
    return code_hash not in (ZERO32, EMPTY_CODE_HASH)


# ---------------------------------------------------------------------------------------------
# Section 3: anchor domain and commitment chain. Each hash is keccak256(abi.encode(TAG, ...)).

DOMAIN = keccak(b"glaux.l1-anchor.v1.DOMAIN")
BIRTH = keccak(b"glaux.l1-anchor.v1.BIRTH")
HISTORY = keccak(b"glaux.l1-anchor.v1.HISTORY")
ENROLL = keccak(b"glaux.l1-anchor.v1.ENROLL")
CONSENT = keccak(b"glaux.l1-anchor.v1.CONSENT")
STEP = keccak(b"glaux.l1-anchor.v1.STEP")
AUTHORIZE = keccak(b"glaux.l1-anchor.v1.AUTHORIZE")
POSSESSION = keccak(b"glaux.l1-anchor.v1.POSSESSION")
LINK = keccak(b"glaux.l1-anchor.v1.LINK")
HEAD = keccak(b"glaux.l1-anchor.v1.HEAD")
POLICY = keccak(b"glaux.l1-anchor.v1.POLICY")
JOIN = keccak(b"glaux.l1-anchor.v1.JOIN")
HANDOVER = keccak(b"glaux.l1-anchor.v1.HANDOVER")
RECONCILE = keccak(b"glaux.l1-anchor.v1.RECONCILE")
TYPE_TAGS = {
    "DOMAIN": DOMAIN,
    "BIRTH": BIRTH,
    "HISTORY": HISTORY,
    "ENROLL": ENROLL,
    "CONSENT": CONSENT,
    "STEP": STEP,
    "AUTHORIZE": AUTHORIZE,
    "POSSESSION": POSSESSION,
    "LINK": LINK,
    "HEAD": HEAD,
    "POLICY": POLICY,
    "JOIN": JOIN,
    "HANDOVER": HANDOVER,
    "RECONCILE": RECONCILE,
}

ACTION_RESERVE_CERT = 1
ACTION_MIGRA = 2
ACTIONS = {"RESERVE_CERT": ACTION_RESERVE_CERT, "MIGRA": ACTION_MIGRA}
ZERO_POLICY = (ZERO20, ZERO32, ZERO32)
STATE_TYPES = ("bool", "uint32", "bytes32")


class State(NamedTuple):
    """The committed tuple S = (bool modePq, uint32 pqEpoch, bytes32 pqRoot)."""

    mode_pq: bool
    pq_epoch: int
    pq_root: bytes


@dataclass(frozen=True)
class Opening:
    """A mode and an exact four-position reserve opening."""

    mode_pq: bool
    pq_epoch: int
    key_ids: tuple[bytes, ...]

    def state(self) -> State:
        return State(self.mode_pq, self.pq_epoch, pq_root(self.pq_epoch, self.key_ids))


class HistoryStep(NamedTuple):
    """One verified semantic step folded into the enrollment history."""

    action: int
    prev_state: State
    next_state: State
    policy_hash: bytes


def _state_values(state: State) -> tuple[bool, int, bytes]:
    _require(isinstance(state, tuple) and len(state) == 3, "state.shape")
    mode, epoch, root = state
    _require(type(mode) is bool and _is_uint(epoch, 32) and _is_bytes(root, 32), "state.fields")
    return mode, epoch, root


def domain_hash(
    version: int,
    l1_chain_id: int,
    anchor: bytes,
    account: bytes,
    profile_hash: bytes,
    c: bytes,
    init_hash: bytes,
) -> bytes:
    """D = H(DOMAIN, uint32 version, uint256 l1ChainId, anchor, account, profileHash, c, INIT_HASH)."""
    _require(_is_uint(version, 32), "domain.version")
    _require(_is_uint(l1_chain_id, 256) and l1_chain_id > 0, "domain.chain")
    for value in (profile_hash, c, init_hash):
        _require(_is_bytes(value, 32), "domain.word")
    types = ("bytes32", "uint32", "uint256", "address", "address", "bytes32", "bytes32", "bytes32")
    return abi_keccak(types, (DOMAIN, version, l1_chain_id, anchor, account, profile_hash, c, init_hash))


def fold_history(domain: bytes, birth_state: State, steps: Sequence[HistoryStep]) -> bytes:
    """Fold H(BIRTH, D, S_birth) with H(HISTORY, prior, action, S_prev, S_next, policyHash) per step."""
    _require(_is_bytes(domain, 32), "history.domain")
    digest = abi_keccak(("bytes32", "bytes32", *STATE_TYPES), (BIRTH, domain, *_state_values(birth_state)))
    expected = tuple(birth_state)
    for step in steps:
        _require(tuple(step.prev_state) == expected, "history.discontinuous", "a step skips a state")
        _require(step.action in ACTIONS.values() and _is_bytes(step.policy_hash, 32), "history.step")
        types = ("bytes32", "bytes32", "uint8", *STATE_TYPES, *STATE_TYPES, "bytes32")
        values = (
            HISTORY,
            digest,
            step.action,
            *_state_values(step.prev_state),
            *_state_values(step.next_state),
            step.policy_hash,
        )
        digest = abi_keccak(types, values)
        expected = tuple(step.next_state)
    return digest


def commitment_c0(domain: bytes, history_hash: bytes, state0: State) -> bytes:
    """C0 = H(ENROLL, D, uint64(0), historyHash, S0)."""
    _require(_is_bytes(domain, 32) and _is_bytes(history_hash, 32), "commitment.c0")
    types = ("bytes32", "bytes32", "uint64", "bytes32", *STATE_TYPES)
    return abi_keccak(types, (ENROLL, domain, 0, history_hash, *_state_values(state0)))


def commitment_step(
    domain: bytes,
    seq: int,
    prev_c: bytes,
    prev_state: State,
    action: int,
    next_state: State,
    policy_hash: bytes,
) -> bytes:
    """Ci = H(STEP, D, uint64(i), Cprev, Sprev, uint8 action, Snext, policyHash)."""
    _require(_is_uint(seq, 64) and seq > 0, "commitment.sequence", "step sequences start at one")
    _require(action in ACTIONS.values(), "commitment.action")
    _require(_is_bytes(domain, 32) and _is_bytes(prev_c, 32) and _is_bytes(policy_hash, 32), "commitment.step")
    types = ("bytes32", "bytes32", "uint64", "bytes32", *STATE_TYPES, "uint8", *STATE_TYPES, "bytes32")
    values = (
        STEP,
        domain,
        seq,
        prev_c,
        *_state_values(prev_state),
        action,
        *_state_values(next_state),
        policy_hash,
    )
    return abi_keccak(types, values)


def _tagged_pair(tag: bytes, domain: bytes, commitment: bytes) -> bytes:
    _require(_is_bytes(domain, 32) and _is_bytes(commitment, 32), "digest.input")
    return abi_keccak(("bytes32", "bytes32", "bytes32"), (tag, domain, commitment))


def consent_digest(domain: bytes, c0: bytes) -> bytes:
    """Enrollment vote H(CONSENT, D, C0)."""
    return _tagged_pair(CONSENT, domain, c0)


def vote_digest(domain: bytes, ci: bytes) -> bytes:
    """Step vote H(AUTHORIZE, D, Ci)."""
    return _tagged_pair(AUTHORIZE, domain, ci)


def possession_digest(domain: bytes, ci: bytes, index: int, new_id: bytes) -> bytes:
    """incoming(j) = H(POSSESSION, D, Ci, uint8(j), newIds[j])."""
    _require(_is_uint(index, 8) and index < 4, "digest.index")
    _require(_is_bytes(domain, 32) and _is_bytes(ci, 32) and _is_bytes(new_id, 32), "digest.input")
    types = ("bytes32", "bytes32", "bytes32", "uint8", "bytes32")
    return abi_keccak(types, (POSSESSION, domain, ci, index, new_id))


def head_word(domain: bytes, commitment: bytes, written_at: int) -> bytes:
    """Anchor slot word W = H(HEAD, D, Ci, uint64(writtenAt)); zero is reserved for absence."""
    _require(_is_uint(written_at, 64), "head.written_at")
    _require(_is_bytes(domain, 32) and _is_bytes(commitment, 32), "head.input")
    return abi_keccak(("bytes32", "bytes32", "bytes32", "uint64"), (HEAD, domain, commitment, written_at))


def policy_hash(module: bytes, code_hash: bytes, init_policy_hash: bytes) -> bytes:
    """Commitment to the complete migration triple; a rotation uses zero instead."""
    _require(_is_bytes(code_hash, 32) and _is_bytes(init_policy_hash, 32), "policy.input")
    types = ("bytes32", "address", "bytes32", "bytes32")
    return abi_keccak(types, (POLICY, module, code_hash, init_policy_hash))


def link_digest(
    domain: bytes,
    old_head: bytes,
    agreed_head: bytes,
    agreed_state: State,
    prior_route_hash: bytes,
    new_route_hash: bytes,
    link_nonce: int,
) -> bytes:
    """Handover H(LINK, D, oldHead, agreedHead, agreedState, priorRouteHash, newRouteHash, linkNonce)."""
    for value in (domain, old_head, agreed_head, prior_route_hash, new_route_hash):
        _require(_is_bytes(value, 32), "link.input")
    _require(_is_uint(link_nonce, 64), "link.nonce")
    types = ("bytes32", "bytes32", "bytes32", "bytes32", *STATE_TYPES, "bytes32", "bytes32", "uint64")
    values = (
        LINK,
        domain,
        old_head,
        agreed_head,
        *_state_values(agreed_state),
        prior_route_hash,
        new_route_hash,
        link_nonce,
    )
    return abi_keccak(types, values)


def new_key_mask(old_ids: Sequence[bytes], new_ids: Sequence[bytes]) -> int:
    """GlauxCodec.newKeyMask: bit j for every nonzero new ID absent from all four old positions."""
    old = _key_vector(old_ids)
    mask = 0
    for index, kid in enumerate(_key_vector(new_ids)):
        if kid != ZERO32 and kid not in old:
            mask |= 1 << index
    return mask


def incoming_indices(old_ids: Sequence[bytes], new_ids: Sequence[bytes]) -> list[int]:
    """Ascending positions that need a possession proof, reintroduced IDs included."""
    mask = new_key_mask(old_ids, new_ids)
    return [j for j in range(4) if (mask >> j) & 1]


def check_reserve_vector(key_ids: Sequence[bytes], code: str) -> tuple[bytes, ...]:
    """Two to four distinct nonzero IDs among the four positions, vacancies allowed."""
    ids = _key_vector(key_ids)
    occupied = [k for k in ids if k != ZERO32]
    _require(len(set(occupied)) == len(occupied), code + ".duplicate_id", "a key ID occupies two positions")
    _require(len(occupied) >= 2, code + ".quorum", "a reserve needs at least two key IDs")
    return ids


def apply_transition(
    prev: Opening,
    action: int,
    nxt: Opening,
    policy: Policy | None,
    code: str,
) -> bytes:
    """Check one allowed step of section 3 and return its policy hash."""
    if action == ACTION_RESERVE_CERT:
        _require(policy is None, code + ".policy", "a reserve certificate carries no module triple")
        if prev.mode_pq:
            _require(nxt.mode_pq, code + ".mode_reversal", "no step clears MODE_PQ")
        else:
            _require(not nxt.mode_pq, code + ".mode_change", "only MIGRA sets MODE_PQ")
        _require(prev.pq_epoch < UINT32_MAX, code + ".epoch_overflow", "the 32-bit PQ epoch is exhausted")
        _require(nxt.pq_epoch == prev.pq_epoch + 1, code + ".epoch_skip", "the PQ epoch advances by one")
        check_reserve_vector(nxt.key_ids, code)
        return ZERO32
    if action == ACTION_MIGRA:
        _require(not prev.mode_pq, code + ".migra_mode", "MIGRA requires classical mode")
        _require(nxt.mode_pq, code + ".migra_target", "MIGRA sets MODE_PQ")
        same = nxt.pq_epoch == prev.pq_epoch and nxt.key_ids == prev.key_ids
        _require(same, code + ".migra_reserve", "MIGRA preserves the epoch and the reserve vector")
        _require(policy == ZERO_POLICY, code + ".migra_policy", "sync signs the all-zero module triple")
        return policy_hash(*ZERO_POLICY)
    raise VerificationError(code + ".action", f"unsupported action {action!r}")


# ---------------------------------------------------------------------------------------------
# Section 5: strict canonical RLP.


def encode_rlp(item: RlpItem) -> bytes:
    """Canonical RLP of a byte string or a nested list of them."""
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _rlp_prefix(len(item), 0x80) + item
    if isinstance(item, list):
        payload = b"".join(encode_rlp(child) for child in item)
        return _rlp_prefix(len(payload), 0xC0) + payload
    raise TypeError(f"cannot RLP-encode {type(item).__name__}")


def _rlp_prefix(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([offset + length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(encoded)]) + encoded


def rlp_uint(value: int) -> bytes:
    """Minimal big-endian bytes of an RLP integer; zero is the empty string."""
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def decode_rlp(data: bytes) -> RlpItem:
    """Decode exactly one canonical RLP item; every non-canonical form is an error."""
    _require(isinstance(data, bytes), "rlp.type", "RLP input is bytes")
    _require(len(data) <= MAX_RLP_BYTES, "rlp.size", "RLP input too large")
    item, end = _rlp_item(data, 0, len(data), 0)
    _require(end == len(data), "rlp.trailing", f"{len(data) - end} trailing bytes")
    return item


def _rlp_item(data: bytes, pos: int, limit: int, depth: int) -> tuple[RlpItem, int]:
    _require(pos < limit, "rlp.truncated", "missing item")
    prefix = data[pos]
    if prefix < 0x80:
        return data[pos : pos + 1], pos + 1
    if prefix < 0xC0:
        start, end = _rlp_span(data, pos, limit, prefix - 0x80)
        if end - start == 1:
            _require(data[start] >= 0x80, "rlp.noncanonical_byte", "a byte below 0x80 encodes as itself")
        return data[start:end], end
    _require(depth < MAX_RLP_DEPTH, "rlp.depth", "lists nested too deeply")
    start, end = _rlp_span(data, pos, limit, prefix - 0xC0)
    items: list[RlpItem] = []
    cursor = start
    while cursor < end:
        child, cursor = _rlp_item(data, cursor, end, depth + 1)
        items.append(child)
    return items, end


def _rlp_span(data: bytes, pos: int, limit: int, short: int) -> tuple[int, int]:
    """Payload bounds of the item at pos; short is its prefix minus the base (0x80 or 0xc0)."""
    if short <= 55:
        start, length = pos + 1, short
    else:
        start = pos + 1 + short - 55
        _require(start <= limit, "rlp.truncated", "length bytes run past the end")
        _require(data[pos + 1] != 0, "rlp.leading_zero_length", "length with a leading zero byte")
        length = int.from_bytes(data[pos + 1 : start], "big")
        _require(length >= 56, "rlp.non_minimal_length", "long form for a payload under 56 bytes")
    end = start + length
    _require(end <= limit, "rlp.truncated", "payload runs past the end")
    return start, end


def rlp_to_uint(item: RlpItem, code: str, max_bytes: int = 32) -> int:
    """Canonical RLP integer: a byte string of at most max_bytes without a leading zero."""
    _require(isinstance(item, bytes) and len(item) <= max_bytes, code, "not an integer of the expected width")
    _require(not item.startswith(b"\x00"), code, "integer with a leading zero byte")
    return int.from_bytes(item, "big")


def _scoped_decode(scope: str, data: bytes) -> RlpItem:
    try:
        return decode_rlp(data)
    except VerificationError as exc:
        raise VerificationError(f"{scope}.{exc.code}", exc.message) from exc


# ---------------------------------------------------------------------------------------------
# Section 5: Ethereum Keccak-256 Merkle Patricia trie, as served by eth_getProof.


def key_nibbles(key: bytes) -> list[int]:
    return [half for byte in key for half in (byte >> 4, byte & 0x0F)]


def encode_hex_prefix(nibbles: Sequence[int], leaf: bool) -> bytes:
    """Hex-prefix path: flag 0/1 extension, 2/3 leaf; an odd length carries its first nibble."""
    flag = 2 if leaf else 0
    if len(nibbles) % 2:
        head = bytes([((flag + 1) << 4) | nibbles[0]])
        rest = list(nibbles[1:])
    else:
        head = bytes([flag << 4])
        rest = list(nibbles)
    return head + bytes((rest[i] << 4) | rest[i + 1] for i in range(0, len(rest), 2))


def decode_hex_prefix(encoded: RlpItem) -> tuple[list[int], bool]:
    """Inverse of encode_hex_prefix; rejects unknown flags and a nonzero pad nibble."""
    _require(isinstance(encoded, bytes) and len(encoded) > 0, "mpt.path", "missing hex-prefix path")
    flag, low = encoded[0] >> 4, encoded[0] & 0x0F
    _require(flag <= 3, "mpt.path_flag", f"hex-prefix flag {flag}")
    if flag & 1:
        nibbles = [low]
    else:
        _require(low == 0, "mpt.path_padding", "even-length path with a nonzero pad nibble")
        nibbles = []
    nibbles.extend(key_nibbles(encoded[1:]))
    return nibbles, flag >= 2


def _check_reference(ref: RlpItem, remaining: int, *, after_extension: bool = False) -> None:
    if isinstance(ref, bytes):
        _require(len(ref) == 32, "mpt.reference", "a child is a 32-byte hash or an embedded node")
    else:
        _require(len(encode_rlp(ref)) < 32, "mpt.embedded_size", "nodes of 32 bytes or more are hashed")
        _check_node(ref, remaining, after_extension=after_extension)


def _check_node(node: list, remaining: int, *, after_extension: bool) -> tuple[list[int], bool] | None:
    """Validate the node and its embedded descendants. Return the path data for a short node."""
    if len(node) == 17:
        _require(remaining > 0, "mpt.branch_depth", "branch below the full key length")
        _require(node[16] == b"", "mpt.branch_value", "a secure-trie branch stores no value")
        children = [child for child in node[:16] if child != b""]
        _require(len(children) >= 2, "mpt.branch_arity", "a canonical branch has at least two children")
        for child in children:
            _check_reference(child, remaining - 1)
        return None

    _require(len(node) == 2, "mpt.node_shape", f"a trie node has 2 or 17 items, not {len(node)}")
    _require(not after_extension, "mpt.extension_child", "an extension must lead to a branch")
    nibbles, leaf = decode_hex_prefix(node[0])
    if leaf:
        _require(len(nibbles) == remaining, "mpt.leaf_path_length", "a leaf must consume the key")
        _require(isinstance(node[1], bytes) and len(node[1]) > 0, "mpt.leaf_value", "empty leaf value")
    else:
        _require(0 < len(nibbles) < remaining, "mpt.extension_path_length", "bad extension length")
        _check_reference(node[1], remaining - len(nibbles), after_extension=True)
    return nibbles, leaf


def verify_mpt_proof(root: bytes, key: bytes, proof_nodes: Sequence[bytes]) -> bytes | None:
    """Value under key in the secure trie with this root, or None for a proven absence.

    proof_nodes are the hashed nodes on the path from the root, in order, as eth_getProof returns
    them; each must be used exactly once. Nodes under 32 bytes are embedded in their parent.
    """
    _require(_is_bytes(root, 32), "mpt.root", "a trie root has 32 bytes")
    _require(_is_bytes(key, 32), "mpt.key", "secure-trie paths have 32 bytes")
    _require(isinstance(proof_nodes, (list, tuple)), "mpt.proof", "expected a list of nodes")
    _require(len(proof_nodes) <= MAX_PROOF_NODES, "mpt.proof_length", "too many proof nodes")
    for raw in proof_nodes:
        _require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_NODE_BYTES, "mpt.node_size", "bad node size")
    _require(len(set(proof_nodes)) == len(proof_nodes), "mpt.duplicate_node", "a proof node repeats")
    if not proof_nodes:
        _require(root == EMPTY_TRIE_ROOT, "mpt.missing_node", "empty proof for a nonempty trie")
        return None
    path = key_nibbles(key)
    pos = 0
    used = 0
    ref: RlpItem = root
    after_extension = False
    result: bytes | None = None
    while True:
        if isinstance(ref, bytes):
            _require(used < len(proof_nodes), "mpt.missing_node", "the proof ends before the path")
            raw = proof_nodes[used]
            _require(keccak(raw) == ref, "mpt.node_hash", f"proof node {used} does not match its reference")
            _require(used == 0 or len(raw) >= 32, "mpt.hashed_inline_node", "nodes under 32 bytes are embedded")
            used += 1
            node = decode_rlp(raw)
        else:
            node = ref
        if node == b"":
            _require(used == 1 and pos == 0, "mpt.empty_node", "only an empty trie has an empty node")
            break
        _require(isinstance(node, list), "mpt.node_shape", "a trie node is an RLP list")
        short = _check_node(node, len(path) - pos, after_extension=after_extension)
        if short is None:
            child = node[path[pos]]
            pos += 1
            after_extension = False
            if child == b"":
                break
            ref = child
            continue
        nibbles, leaf = short
        if leaf:
            if nibbles == path[pos:]:
                result = node[1]
            break
        shared = len(nibbles)
        if path[pos : pos + shared] != nibbles:
            break
        pos += shared
        ref = node[1]
        after_extension = True
    _require(used == len(proof_nodes), "mpt.unused_node", f"{len(proof_nodes) - used} proof nodes left over")
    return result


def _scoped_lookup(scope: str, root: bytes, key: bytes, proof: Sequence[bytes]) -> bytes | None:
    try:
        return verify_mpt_proof(root, key, proof)
    except VerificationError as exc:
        raise VerificationError(f"{scope}.{exc.code}", exc.message) from exc


def anchor_storage_key(account: bytes) -> bytes:
    """storageKey = keccak256(abi.encode(account, uint256(0))) for the anchors mapping at slot zero."""
    return abi_keccak(("address", "uint256"), (account, ANCHOR_SLOT))


@dataclass(frozen=True)
class AnchorProof:
    """Fields authenticated by the account and storage proofs of the anchor head."""

    nonce: int
    balance: int
    storage_root: bytes
    code_hash: bytes
    word: bytes


def verify_eth_account_and_storage_proof(
    *,
    state_root: bytes,
    anchor: bytes,
    expected_anchor_codehash: bytes,
    account: bytes,
    account_proof: Sequence[bytes],
    storage_proof: Sequence[bytes],
    expected_word: bytes,
    written_at: int,
    execution_timestamp: int,
) -> AnchorProof:
    """Prove the pinned anchor account under state_root and its slot for account against W."""
    _require(_is_bytes(anchor, 20) and _is_bytes(account, 20), "account.address", "addresses have 20 bytes")
    _require(_is_bytes(expected_word, 32) and expected_word != ZERO32, "storage.expected_word")
    _require(_is_uint(written_at, 64) and _is_uint(execution_timestamp, 64), "storage.timestamp")
    _require(written_at <= execution_timestamp, "storage.future_write", "writtenAt is after the block")
    pinned = expected_anchor_codehash
    pinned_ok = _is_bytes(pinned, 32) and pinned not in (ZERO32, EMPTY_CODE_HASH)
    _require(pinned_ok, "account.pinned_codehash", "the pinned anchor must have code")
    encoded = _scoped_lookup("account", state_root, keccak(anchor), account_proof)
    _require(encoded is not None, "account.absent", "the anchor account is not in the state trie")
    fields = _scoped_decode("account", encoded)
    _require(isinstance(fields, list) and len(fields) == 4, "account.fields", "expected four account fields")
    nonce = rlp_to_uint(fields[0], "account.nonce", 8)
    balance = rlp_to_uint(fields[1], "account.balance", 32)
    storage_root, code_hash = fields[2], fields[3]
    _require(_is_bytes(storage_root, 32) and _is_bytes(code_hash, 32), "account.fields", "roots have 32 bytes")
    _require(code_hash == pinned, "account.codehash", "the anchor code differs from the pinned code hash")
    storage_path = keccak(anchor_storage_key(account))
    value = _scoped_lookup("storage", storage_root, storage_path, storage_proof)
    _require(value is not None, "storage.absent", "the anchor slot of this account is empty")
    number = rlp_to_uint(_scoped_decode("storage", value), "storage.value", 32)
    _require(number != 0, "storage.value", "a stored zero is absence")
    word = number.to_bytes(32, "big")
    _require(word == expected_word, "storage.word", "the proven word differs from the recomputed head")
    return AnchorProof(nonce, balance, storage_root, code_hash, word)


@dataclass(frozen=True)
class ExecutionBlock:
    """The execution block whose state root the proofs use."""

    number: int
    block_hash: bytes
    timestamp: int
    state_root: bytes


MAX_HEADER_BYTES = 1024


def verify_l1_origin_header(header_rlp: bytes, trusted_hash: bytes) -> ExecutionBlock:
    """Open a trusted L1 hash with the same header rules as GlauxL1Header."""
    _require(isinstance(header_rlp, bytes), "execution.header")
    _require(259 <= len(header_rlp) <= MAX_HEADER_BYTES and header_rlp[0] == 0xF9, "execution.header")
    _require(keccak(header_rlp) == trusted_hash, "execution.block_hash")
    fields = _scoped_decode("execution", header_rlp)
    _require(isinstance(fields, list) and len(fields) >= 15, "execution.header", "not an execution header")
    _require(all(isinstance(f, bytes) for f in fields), "execution.header", "header fields are byte strings")
    root = fields[3]
    _require(_is_bytes(root, 32) and root != ZERO32, "execution.state_root", "invalid header state root")
    return ExecutionBlock(
        rlp_to_uint(fields[8], "execution.number", 8),
        trusted_hash,
        rlp_to_uint(fields[11], "execution.timestamp", 8),
        root,
    )


def verify_execution_header(header_rlp: bytes, block: ExecutionBlock) -> None:
    """Bind the block hash to its state root, block number and timestamp."""
    opened = verify_l1_origin_header(header_rlp, block.block_hash)
    _require(opened.state_root == block.state_root, "execution.state_root", "the header has another state root")
    _require(opened.number == block.number, "execution.number")
    _require(opened.timestamp == block.timestamp, "execution.timestamp")


# ---------------------------------------------------------------------------------------------
# Bundle decoding. Every object has an exact key set; hex is 0x-prefixed with an even length.

_HEX = re.compile(r"[0-9a-fA-F]*")
_BUNDLE_KEYS = ("schema", "profile", "identity", "enrollment", "steps", "head", "execution", "proof")
_PROFILE_KEYS = ("version", "l1ChainId", "anchor", "anchorCodeHash", "profileHash", "implementation")
_STEP_KEYS = ("sequence", "action", "next", "commitment", "pair", "possession")
_EXECUTION_KEYS = ("finalized", "blockNumber", "blockHash", "timestamp", "stateRoot", "header")
_CURSOR_KEYS = ("sequence", "commitment", "blockNumber", "blockHash", "state")


def _hex(value: Any, code: str, size: int | None = None, *, max_size: int = MAX_RLP_BYTES) -> bytes:
    has_hex_prefix = isinstance(value, str) and value.startswith("0x") and len(value) % 2 == 0
    _require(has_hex_prefix, code, "expected 0x-prefixed hex")
    length = (len(value) - 2) // 2
    if size is None:
        _require(length <= max_size, code, f"expected at most {max_size} bytes")
    else:
        _require(length == size, code, f"expected {size} bytes")
    _require(_HEX.fullmatch(value, 2) is not None, code, "expected 0x-prefixed hex")
    return bytes.fromhex(value[2:])


def _uint(value: Any, code: str, bits: int) -> int:
    _require(_is_uint(value, bits), code, f"expected an unsigned {bits}-bit integer")
    return value


def _fields(obj: Any, keys: Sequence[str], code: str, optional: Sequence[str] = ()) -> None:
    _require(isinstance(obj, dict), code, "expected an object")
    missing = [key for key in keys if key not in obj]
    _require(not missing, code + ".missing", ", ".join(missing))
    unknown = sorted(set(obj) - set(keys) - set(optional))
    _require(not unknown, code + ".unknown", ", ".join(unknown))


def _list(value: Any, code: str, limit: int) -> list:
    _require(isinstance(value, list) and len(value) <= limit, code, f"expected a list of at most {limit} items")
    return value


def _key_ids(value: Any, code: str) -> tuple[bytes, ...]:
    _require(isinstance(value, list) and len(value) == 4, code, "expected four key IDs")
    return tuple(_hex(item, code, 32) for item in value)


def _opening(obj: Any, code: str) -> Opening:
    _fields(obj, ("modePq", "pqEpoch", "keyIds"), code)
    _require(type(obj["modePq"]) is bool, code + ".modePq", "expected a boolean")
    epoch = _uint(obj["pqEpoch"], code + ".pqEpoch", 32)
    return Opening(obj["modePq"], epoch, _key_ids(obj["keyIds"], code + ".keyIds"))


def _action(value: Any, code: str) -> int:
    _require(isinstance(value, str) and value in ACTIONS, code, "expected RESERVE_CERT or MIGRA")
    return ACTIONS[value]


def _policy(entry: dict, code: str) -> Policy | None:
    if "policy" not in entry:
        return None
    obj = entry["policy"]
    _fields(obj, ("module", "codeHash", "initPolicyHash"), code)
    triple = (
        _hex(obj["module"], code + ".module", 20),
        _hex(obj["codeHash"], code + ".codeHash", 32),
        _hex(obj["initPolicyHash"], code + ".initPolicyHash", 32),
    )
    return triple


class Vote(NamedTuple):
    """An indexed SLH-DSA vote: reserve seat, 32-byte public key and 7,856-byte signature."""

    index: int
    pk: bytes
    sig: bytes


def _vote(obj: Any, code: str) -> Vote:
    _fields(obj, ("index", "pk", "sig"), code)
    index = _uint(obj["index"], code + ".index", 8)
    _require(index < 4, code + ".index", "a reserve has four positions")
    pk = _hex(obj["pk"], code + ".pk", SLH_PK_LEN)
    sig = _hex(obj["sig"], code + ".sig", SLH_SIG_LEN)
    return Vote(index, pk, sig)


def _check_signature(verifier: SlhVerifier | None, vote: Vote, digest: bytes, code: str) -> None:
    _require(any(vote.sig), code, "an all-zero signature is malformed")
    if verifier is not None:
        _require(verifier(vote.pk, digest, vote.sig) is True, code, "SLH-DSA verification failed")


def check_pair(
    pair: Any,
    reserve: Opening,
    digest: bytes,
    code: str,
    verifier: SlhVerifier | None = None,
) -> None:
    """Two current reserve votes: seats 0 <= a < b < 4, occupied, keccak256(pk) == keyIds[seat]."""
    _require(isinstance(pair, list) and len(pair) == 2, code + ".pair", "expected exactly two votes")
    votes = [_vote(item, code + ".pair") for item in pair]
    _require(votes[0].index < votes[1].index, code + ".pair_order", "votes use ascending distinct seats")
    for vote in votes:
        kid = reserve.key_ids[vote.index]
        _require(kid != ZERO32, code + ".pair_vacant", f"seat {vote.index} is vacant")
        _require(key_id(vote.pk) == kid, code + ".pair_key", f"key mismatch at seat {vote.index}")
        _check_signature(verifier, vote, digest, code + ".pair_signature")


def check_possession(
    entries: Any,
    prev: Opening,
    nxt: Opening,
    domain: bytes,
    ci: bytes,
    code: str,
    verifier: SlhVerifier | None = None,
) -> None:
    """Exactly one incoming(j) proof per position of new_key_mask, in ascending order."""
    required = incoming_indices(prev.key_ids, nxt.key_ids)
    _require(isinstance(entries, list), code + ".possession", "expected a list")
    _require(len(entries) == len(required), code + ".possession_count", f"expected proofs for seats {required}")
    for j, entry in zip(required, entries, strict=True):
        vote = _vote(entry, code + ".possession")
        _require(vote.index == j, code + ".possession_order", f"expected seat {j}, got {vote.index}")
        _require(key_id(vote.pk) == nxt.key_ids[j], code + ".possession_key", f"key mismatch at seat {j}")
        digest = possession_digest(domain, ci, j, nxt.key_ids[j])
        _check_signature(verifier, vote, digest, code + ".possession_signature")


@dataclass(frozen=True)
class Profile:
    """The pinned anchor deployment profile."""

    version: int
    l1_chain_id: int
    anchor: bytes
    anchor_code_hash: bytes
    profile_hash: bytes
    implementation: bytes


def _profile(obj: Any) -> Profile:
    _fields(obj, _PROFILE_KEYS, "profile")
    version = _uint(obj["version"], "profile.version", 32)
    chain_id = _uint(obj["l1ChainId"], "profile.l1ChainId", 256)
    _require(chain_id > 0, "profile.l1ChainId", "chain ID zero")
    anchor = _hex(obj["anchor"], "profile.anchor", 20)
    code_hash = _hex(obj["anchorCodeHash"], "profile.anchorCodeHash", 32)
    profile_hash = _hex(obj["profileHash"], "profile.profileHash", 32)
    implementation = _hex(obj["implementation"], "profile.implementation", 20)
    _require(anchor != ZERO20 and implementation != ZERO20, "profile.address", "zero address")
    _require(code_hash not in (ZERO32, EMPTY_CODE_HASH), "profile.anchorCodeHash", "the anchor must have code")
    _require(profile_hash != ZERO32, "profile.profileHash", "zero profile hash")
    return Profile(version, chain_id, anchor, code_hash, profile_hash, implementation)


class Identity(NamedTuple):
    """A reconstructed account: address, CREATE2 salt c, clone creation hash and birth opening."""

    account: bytes
    c: bytes
    init_hash: bytes
    birth: Opening


def verify_identity(obj: Any, profile: Profile) -> Identity:
    """Section 2: rebuild c from the birth opening and require the CREATE2 address through NICK."""
    _fields(obj, ("account", "c", "birth"), "identity")
    account = _hex(obj["account"], "identity.account", 20)
    claimed = _hex(obj["c"], "identity.c", 32)
    birth = obj["birth"]
    code = "identity.birth"
    _require(isinstance(birth, dict), code, "expected an object")
    kind = birth.get("kind")
    if kind == "hybrid":
        _fields(birth, ("kind", "n", "slotHashes", "pqEpoch", "keyIds"), code)
        n = birth["n"]
        _require(type(n) is int and n in (3, 4), code + ".n", "a hybrid birth has 3 or 4 curve slots")
        _require(isinstance(birth["slotHashes"], list), code + ".slotHashes", "expected a list")
        slots = [_hex(item, code + ".slotHashes", 32) for item in birth["slotHashes"]]
        _require(len(slots) == n, code + ".slotHashes", f"expected {n} slot hashes")
        distinct = len(set(slots)) == n and ZERO32 not in slots
        _require(distinct, code + ".slotHashes", "slot hashes are nonzero and distinct")
    elif kind == "native":
        _fields(birth, ("kind", "module", "codeHash", "initPolicyHash", "pqEpoch", "keyIds"), code)
        triple = (
            _hex(birth["module"], code + ".module", 20),
            _hex(birth["codeHash"], code + ".codeHash", 32),
            _hex(birth["initPolicyHash"], code + ".initPolicyHash", 32),
        )
        _require(valid_module_triple(*triple), code + ".module_triple", "invalid module triple")
    else:
        raise VerificationError(code + ".kind", "expected hybrid or native")
    epoch = _uint(birth["pqEpoch"], code + ".pqEpoch", 32)
    ids = _key_ids(birth["keyIds"], code + ".keyIds")
    occupied = [k for k in ids if k != ZERO32]
    _require(len(set(occupied)) == len(occupied), code + ".duplicate_id", "duplicate nonzero fingerprint")
    _require(len(occupied) >= 2, code + ".reserve", "this profile needs two fingerprints at birth")
    _require(epoch == 1, code + ".pqEpoch", "a nonempty birth reserve has epoch one")
    x = commit_x(pq_root(epoch, ids), ZERO32)
    if kind == "hybrid":
        c = commit_c(n, slots, x)
    else:
        c = commit_pq_birth(x, *triple)
    _require(c == claimed, "identity.c", "the birth opening does not reproduce c")
    creation = init_hash(profile.implementation)
    _require(create2_account(c, creation) == account, "identity.account", "CREATE2 address mismatch")
    return Identity(account, c, creation, Opening(kind == "native", epoch, ids))


def _replay_history(entries: Any, birth: Opening, domain: bytes) -> tuple[Opening, bytes]:
    current = birth
    steps = []
    for k, entry in enumerate(_list(entries, "enrollment.history", MAX_STEPS)):
        code = f"enrollment.history[{k}]"
        _fields(entry, ("action", "next"), code, ("policy",))
        action = _action(entry["action"], code + ".action")
        nxt = _opening(entry["next"], code + ".next")
        policy = apply_transition(current, action, nxt, _policy(entry, code + ".policy"), code)
        steps.append(HistoryStep(action, current.state(), nxt.state(), policy))
        current = nxt
    return current, fold_history(domain, birth.state(), steps)


def _verify_step(
    entry: Any,
    previous: tuple[bytes, Opening],
    seq: int,
    domain: bytes,
    code: str,
    verifier: SlhVerifier | None,
) -> tuple[bytes, Opening]:
    _fields(entry, _STEP_KEYS, code, ("policy",))
    _require(seq <= UINT64_MAX, code + ".sequence_overflow", "the 64-bit sequence is exhausted")
    claimed_seq = _uint(entry["sequence"], code + ".sequence", 64)
    if claimed_seq > seq:
        raise VerificationError(code + ".sequence_skip", f"expected sequence {seq}, got {claimed_seq}")
    _require(claimed_seq == seq, code + ".sequence_repeat", f"expected sequence {seq}, got {claimed_seq}")
    prev_c, prev = previous
    action = _action(entry["action"], code + ".action")
    nxt = _opening(entry["next"], code + ".next")
    policy = apply_transition(prev, action, nxt, _policy(entry, code + ".policy"), code)
    ci = commitment_step(domain, seq, prev_c, prev.state(), action, nxt.state(), policy)
    claimed = _hex(entry["commitment"], code + ".commitment", 32)
    _require(claimed == ci, code + ".commitment", "the step does not descend from its predecessor")
    check_pair(entry["pair"], prev, vote_digest(domain, ci), code, verifier)
    check_possession(entry["possession"], prev, nxt, domain, ci, code, verifier)
    return ci, nxt


def _execution(obj: Any) -> ExecutionBlock:
    _fields(obj, _EXECUTION_KEYS, "execution")
    _require(obj["finalized"] is True, "execution.not_finalized", "the consumer's finality requirement must be met")
    block = ExecutionBlock(
        _uint(obj["blockNumber"], "execution.blockNumber", 64),
        _hex(obj["blockHash"], "execution.blockHash", 32),
        _uint(obj["timestamp"], "execution.timestamp", 64),
        _hex(obj["stateRoot"], "execution.stateRoot", 32),
    )
    verify_execution_header(_hex(obj["header"], "execution.header", max_size=MAX_HEADER_BYTES), block)
    return block


def _proof_nodes(value: Any, code: str) -> list[bytes]:
    return [_hex(item, code, max_size=MAX_NODE_BYTES) for item in _list(value, code, MAX_PROOF_NODES)]


def reconcile_cursor(
    cursor: Any,
    chain: Sequence[tuple[bytes, Opening]],
    block: ExecutionBlock,
    word: bytes,
) -> tuple[str, list[int]]:
    """Section 4 acceptance against a destination cursor; returns (status, sequences to apply)."""
    _fields(cursor, _CURSOR_KEYS, "cursor", ("word",))
    seq = _uint(cursor["sequence"], "cursor.sequence", 64)
    commitment = _hex(cursor["commitment"], "cursor.commitment", 32)
    number = _uint(cursor["blockNumber"], "cursor.blockNumber", 64)
    block_hash = _hex(cursor["blockHash"], "cursor.blockHash", 32)
    local = _opening(cursor["state"], "cursor.state")
    cursor_word = _hex(cursor["word"], "cursor.word", 32) if "word" in cursor else None
    _require(cursor_word != ZERO32, "cursor.word", "zero is reserved for absence")
    _require(block.number >= number, "cursor.stale_block", "the execution block is older than the cursor")
    same_block = block.number == number
    conflict = same_block and block.block_hash != block_hash
    _require(not conflict, "cursor.block_conflict", "different block hash at equal height")
    head_seq = len(chain) - 1
    _require(seq <= head_seq, "cursor.sequence_regression", f"proven sequence {head_seq} is below {seq}")
    proven_c, proven_state = chain[seq]
    _require(proven_c == commitment, "cursor.fork", f"different commitments at sequence {seq}")
    _require(proven_state == local, "cursor.state", "the local mode or reserve differs from the proven path")
    if seq == head_seq:
        _require(cursor_word is not None, "cursor.word_missing", "a retry needs the previously proven word")
        _require(cursor_word == word, "cursor.word_conflict", "the word differs at the same sequence")
        return "noop", []
    _require(not same_block, "cursor.block_conflict", "one execution block cannot prove two heads")
    return "advance", list(range(seq + 1, head_seq + 1))


def verify_checkpoint_bundle(bundle: Any, *, slh_verify: SlhVerifier | None = None) -> dict[str, Any]:
    """Verify a checkpoint bundle end to end; return a deterministic report or raise VerificationError."""
    _fields(bundle, _BUNDLE_KEYS, "bundle", ("cursor",))
    _require(bundle["schema"] == SCHEMA, "bundle.schema", f"expected {SCHEMA}")
    profile = _profile(bundle["profile"])
    identity = verify_identity(bundle["identity"], profile)
    domain = domain_hash(
        profile.version,
        profile.l1_chain_id,
        profile.anchor,
        identity.account,
        profile.profile_hash,
        identity.c,
        identity.init_hash,
    )

    enrollment = bundle["enrollment"]
    _fields(enrollment, ("history", "commitment", "consent"), "enrollment")
    state0, history_hash = _replay_history(enrollment["history"], identity.birth, domain)
    c0 = commitment_c0(domain, history_hash, state0.state())
    claimed_c0 = _hex(enrollment["commitment"], "enrollment.commitment", 32)
    _require(claimed_c0 == c0, "enrollment.commitment", "the enrollment commitment C0 does not match")
    check_pair(enrollment["consent"], state0, consent_digest(domain, c0), "enrollment.consent", slh_verify)

    chain = [(c0, state0)]
    for k, entry in enumerate(_list(bundle["steps"], "steps", MAX_STEPS)):
        chain.append(_verify_step(entry, chain[-1], len(chain), domain, f"steps[{k}]", slh_verify))

    head = bundle["head"]
    _fields(head, ("sequence", "commitment", "writtenAt"), "head")
    head_seq = _uint(head["sequence"], "head.sequence", 64)
    _require(head_seq == len(chain) - 1, "head.sequence", "the head is not the last supplied step")
    head_c, head_state = chain[-1]
    _require(_hex(head["commitment"], "head.commitment", 32) == head_c, "head.commitment", "head mismatch")
    written_at = _uint(head["writtenAt"], "head.writtenAt", 64)
    word = head_word(domain, head_c, written_at)

    block = _execution(bundle["execution"])
    proof = bundle["proof"]
    _fields(proof, ("account", "storage"), "proof")
    anchor_proof = verify_eth_account_and_storage_proof(
        state_root=block.state_root,
        anchor=profile.anchor,
        expected_anchor_codehash=profile.anchor_code_hash,
        account=identity.account,
        account_proof=_proof_nodes(proof["account"], "proof.account"),
        storage_proof=_proof_nodes(proof["storage"], "proof.storage"),
        expected_word=word,
        written_at=written_at,
        execution_timestamp=block.timestamp,
    )
    if "cursor" in bundle:
        status, pending = reconcile_cursor(bundle["cursor"], chain, block, anchor_proof.word)
    else:
        status, pending = "fresh", []
    state = head_state.state()
    return {
        "ok": True,
        "schema": SCHEMA,
        "status": status,
        "account": hx(identity.account),
        "domain": hx(domain),
        "sequence": head_seq,
        "commitment": hx(head_c),
        "word": hx(word),
        "writtenAt": written_at,
        "state": {"modePq": state.mode_pq, "pqEpoch": state.pq_epoch, "pqRoot": hx(state.pq_root)},
        "execution": {
            "blockNumber": block.number,
            "blockHash": hx(block.block_hash),
            "timestamp": block.timestamp,
        },
        "storageRoot": hx(anchor_proof.storage_root),
        "apply": pending,
        "signatures": "deferred" if slh_verify is None else "verified",
    }


# ---------------------------------------------------------------------------------------------
# Synthetic fixtures for the self-test and the unit tests. The keys and "signatures" below are
# deterministic stand-ins: they bind the signed digest but provide no security.


def fixture_pk(n: int) -> bytes:
    """Stand-in for the n-th SLH-DSA public key of the synthetic bundles."""
    return keccak(b"glaux.l1-l2.fixture.pk" + n.to_bytes(2, "big"))


def fixture_signature(pk: bytes, digest: bytes) -> bytes:
    """Digest-bound filler of SLH-DSA signature length. It is not a signature."""
    block = keccak(b"glaux.l1-l2.fixture.sig" + pk + digest)
    return (block * (SLH_SIG_LEN // 32 + 1))[:SLH_SIG_LEN]


def fixture_slh_verify(pk: bytes, digest: bytes, sig: bytes) -> bool:
    """Verifier callback matching fixture_signature, for tests of digest binding."""
    return sig == fixture_signature(pk, digest)


def single_leaf_trie(items: dict[bytes, bytes], key: bytes) -> tuple[bytes, list[bytes]]:
    """Root and proof of a secure trie with one entry: a single hashed leaf."""
    _require(list(items) == [key], "fixture.single_leaf", "use a full trie builder for several entries")
    node = encode_rlp([encode_hex_prefix(key_nibbles(key), True), items[key]])
    return keccak(node), [node]


def _fixture_ids(seats: Sequence[int]) -> tuple[bytes, ...]:
    return tuple(ZERO32 if n == 0 else key_id(fixture_pk(n)) for n in seats)


def _fixture_vote(pk: bytes, index: int, digest: bytes) -> dict[str, Any]:
    return {"index": index, "pk": hx(pk), "sig": hx(fixture_signature(pk, digest))}


def _fixture_pair(reserve: Opening, digest: bytes, keys: dict[bytes, bytes]) -> list[dict[str, Any]]:
    seats = [j for j in range(4) if reserve.key_ids[j] != ZERO32][:2]
    return [_fixture_vote(keys[reserve.key_ids[j]], j, digest) for j in seats]


def _opening_json(opening: Opening) -> dict[str, Any]:
    return {"modePq": opening.mode_pq, "pqEpoch": opening.pq_epoch, "keyIds": [hx(k) for k in opening.key_ids]}


def _fixture_entry(name: str, nxt: Opening, policy: Policy | None) -> dict[str, Any]:
    entry: dict[str, Any] = {"action": name, "next": _opening_json(nxt)}
    if policy is not None:
        entry["policy"] = {"module": hx(policy[0]), "codeHash": hx(policy[1]), "initPolicyHash": hx(policy[2])}
    return entry


def _fixture_advance(prev: Opening, plan: StepPlan) -> tuple[int, Opening, Policy | None, bytes]:
    action = ACTIONS[plan[0]]
    if action == ACTION_MIGRA:
        nxt, policy = Opening(True, prev.pq_epoch, prev.key_ids), ZERO_POLICY
    else:
        nxt, policy = Opening(prev.mode_pq, prev.pq_epoch + 1, _fixture_ids(plan[1])), None
    return action, nxt, policy, apply_transition(prev, action, nxt, policy, "fixture")


DEFAULT_PLAN: tuple[StepPlan, ...] = (("RESERVE_CERT", (1, 2, 4, 0)), ("MIGRA", None))


def build_synthetic_bundle(
    *,
    steps: Sequence[StepPlan] = DEFAULT_PLAN,
    history: Sequence[StepPlan] = (),
    birth_seats: Sequence[int] = (1, 2, 3, 0),
    native: bool = False,
    trie: TrieFunction = single_leaf_trie,
    extra_accounts: dict[bytes, bytes] | None = None,
    extra_slots: dict[bytes, bytes] | None = None,
    written_at: int = 1_700_000_000,
    timestamp: int = 1_700_000_384,
    block_number: int = 21_000_000,
    cursor_sequence: int | None = None,
) -> dict[str, Any]:
    """A self-consistent bundle over fixture keys: seat value n means fixture_pk(n), 0 a vacancy."""
    keys = {key_id(fixture_pk(n)): fixture_pk(n) for n in range(1, FIXTURE_KEYS + 1)}
    implementation = keccak(b"glaux.l1-l2.fixture.implementation")[12:]
    anchor = keccak(b"glaux.l1-l2.fixture.anchor")[12:]
    anchor_code_hash = keccak(b"glaux.l1-l2.fixture.anchor-runtime")
    profile_hash = keccak(b"glaux.l1-l2.fixture.profile")
    birth_ids = _fixture_ids(birth_seats)
    x = commit_x(pq_root(1, birth_ids), ZERO32)
    if native:
        c = commit_pq_birth(x, *ZERO_POLICY)
        birth_json: dict[str, Any] = {
            "kind": "native",
            "module": hx(ZERO20),
            "codeHash": hx(ZERO32),
            "initPolicyHash": hx(ZERO32),
        }
    else:
        slots = [keccak(b"glaux.l1-l2.fixture.slot" + bytes([i])) for i in range(4)]
        c = commit_c(4, slots, x)
        birth_json = {"kind": "hybrid", "n": 4, "slotHashes": [hx(s) for s in slots]}
    birth_json["pqEpoch"] = 1
    birth_json["keyIds"] = [hx(k) for k in birth_ids]
    birth = Opening(native, 1, birth_ids)
    creation = init_hash(implementation)
    account = create2_account(c, creation)
    domain = domain_hash(1, 1, anchor, account, profile_hash, c, creation)

    current = birth
    history_json: list[dict[str, Any]] = []
    history_steps: list[HistoryStep] = []
    for plan in history:
        action, nxt, policy, ph = _fixture_advance(current, plan)
        history_steps.append(HistoryStep(action, current.state(), nxt.state(), ph))
        history_json.append(_fixture_entry(plan[0], nxt, policy))
        current = nxt
    c0 = commitment_c0(domain, fold_history(domain, birth.state(), history_steps), current.state())

    chain = [(c0, current)]
    steps_json = []
    for seq, plan in enumerate(steps, start=1):
        prev_c, prev = chain[-1]
        action, nxt, policy, ph = _fixture_advance(prev, plan)
        ci = commitment_step(domain, seq, prev_c, prev.state(), action, nxt.state(), ph)
        entry = _fixture_entry(plan[0], nxt, policy)
        entry["sequence"] = seq
        entry["commitment"] = hx(ci)
        entry["pair"] = _fixture_pair(prev, vote_digest(domain, ci), keys)
        entry["possession"] = [
            _fixture_vote(keys[nxt.key_ids[j]], j, possession_digest(domain, ci, j, nxt.key_ids[j]))
            for j in incoming_indices(prev.key_ids, nxt.key_ids)
        ]
        steps_json.append(entry)
        chain.append((ci, nxt))
    head_c = chain[-1][0]
    word = head_word(domain, head_c, written_at)

    slot_items = dict(extra_slots or {})
    slot_path = keccak(anchor_storage_key(account))
    slot_items[slot_path] = encode_rlp(word.lstrip(b"\x00"))
    storage_root, storage_proof = trie(slot_items, slot_path)
    account_items = dict(extra_accounts or {})
    account_path = keccak(anchor)
    account_items[account_path] = encode_rlp([rlp_uint(1), rlp_uint(0), storage_root, anchor_code_hash])
    state_root, account_proof = trie(account_items, account_path)
    header_fields: list[RlpItem] = [
        keccak(b"glaux.l1-l2.fixture.parent"),
        keccak(encode_rlp([])),
        ZERO20,
        state_root,
        EMPTY_TRIE_ROOT,
        EMPTY_TRIE_ROOT,
        bytes(256),
        rlp_uint(0),
        rlp_uint(block_number),
        rlp_uint(30_000_000),
        rlp_uint(0),
        rlp_uint(timestamp),
        b"",
        ZERO32,
        bytes(8),
        rlp_uint(7),
    ]
    header = encode_rlp(header_fields)

    bundle: dict[str, Any] = {
        "schema": SCHEMA,
        "profile": {
            "version": 1,
            "l1ChainId": 1,
            "anchor": hx(anchor),
            "anchorCodeHash": hx(anchor_code_hash),
            "profileHash": hx(profile_hash),
            "implementation": hx(implementation),
        },
        "identity": {"account": hx(account), "c": hx(c), "birth": birth_json},
        "enrollment": {
            "history": history_json,
            "commitment": hx(c0),
            "consent": _fixture_pair(current, consent_digest(domain, c0), keys),
        },
        "steps": steps_json,
        "head": {"sequence": len(chain) - 1, "commitment": hx(head_c), "writtenAt": written_at},
        "execution": {
            "finalized": True,
            "blockNumber": block_number,
            "blockHash": hx(keccak(header)),
            "timestamp": timestamp,
            "stateRoot": hx(state_root),
            "header": hx(header),
        },
        "proof": {"account": [hx(n) for n in account_proof], "storage": [hx(n) for n in storage_proof]},
    }
    if cursor_sequence is not None:
        cursor_c, cursor_state = chain[cursor_sequence]
        cursor_written_at = max(0, written_at - (len(chain) - 1 - cursor_sequence))
        bundle["cursor"] = {
            "sequence": cursor_sequence,
            "commitment": hx(cursor_c),
            "blockNumber": block_number - 1,
            "blockHash": hx(keccak(b"glaux.l1-l2.fixture.cursor-block")),
            "state": _opening_json(cursor_state),
            "word": hx(head_word(domain, cursor_c, cursor_written_at)),
        }
    return bundle


# ---------------------------------------------------------------------------------------------
# Self-test and command line.

_RLP_REJECTS = (
    (b"\x81\x05", "rlp.noncanonical_byte"),
    (b"\xb8\x01\xff", "rlp.non_minimal_length"),
    (b"\xb9\x00\x40" + bytes(64), "rlp.leading_zero_length"),
    (b"\x80\x00", "rlp.trailing"),
    (b"\xc2\x80", "rlp.truncated"),
)


def _expect_rejection(code: str, function: Callable[[], Any]) -> None:
    try:
        function()
    except VerificationError as exc:
        _require(exc.code == code, "selftest." + code, f"rejected with {exc.code}")
        return
    raise VerificationError("selftest." + code, "accepted a malformed input")


def self_test() -> list[str]:
    """Built-in checks that need no files; returns the names of the passed groups."""
    for data, code in _RLP_REJECTS:
        _expect_rejection(code, partial(decode_rlp, data))
    _require(encode_rlp([b"cat", b"dog"]).hex() == "c88363617483646f67", "selftest.rlp_encode")
    # Values pinned by test/vectors/commit and the Ethereum empty-code and empty-trie constants.
    known = (
        (EMPTY_CODE_HASH, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
        (EMPTY_TRIE_ROOT, "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"),
        (key_id(ZERO32), "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"),
        (init_hash(ZERO20), "58ec0fd402b18699e6b36778b3fd2cb7cc7f02a7c9afcd1fd0d844efa5ae25f4"),
        (create2_account(ZERO32, ZERO32), "778a4590f20db0c23cb7c1befc8da04549f2aa95"),
        (commit_x(ZERO32, ZERO32), "33a051fff235d7f24db7309d397672e50d50c8c8f3939d1fb5679feffdb1b688"),
        (commit_c(4, [ZERO32] * 4, ZERO32), "8590386edfeee30f152156714b180dc670951da412a47cd3533fdf39531c0541"),
    )
    for computed, expected in known:
        _require(computed.hex() == expected, "selftest.known_answer", expected)
    bundle = build_synthetic_bundle()
    report = verify_checkpoint_bundle(bundle, slh_verify=fixture_slh_verify)
    _require(report["status"] == "fresh" and report["state"]["modePq"] is True, "selftest.bundle")
    native = build_synthetic_bundle(native=True, steps=(("RESERVE_CERT", (1, 2, 4, 0)),))
    verify_checkpoint_bundle(native, slh_verify=fixture_slh_verify)
    bundle["head"]["writtenAt"] += 1
    _expect_rejection("storage.word", partial(verify_checkpoint_bundle, bundle))
    return ["rlp.canonical", "known_answers", "bundle.hybrid", "bundle.native", "bundle.tamper"]


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise VerificationError("args.usage", message)


def _check_json_floats(value: Any) -> None:
    if isinstance(value, float):
        _require(math.isfinite(value), "bundle.json", "non-finite number")
    elif isinstance(value, dict):
        for item in value.values():
            _check_json_floats(item)
    elif isinstance(value, list):
        for item in value:
            _check_json_floats(item)


def _load_bundle(path: Path) -> Any:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_BUNDLE_BYTES + 1)
    except OSError as exc:
        raise VerificationError("bundle.read", exc.strerror or type(exc).__name__) from exc
    _require(len(data) <= MAX_BUNDLE_BYTES, "bundle.size", "bundle file too large")
    try:
        bundle = strict_json.loads(data.decode("utf-8"))
        _check_json_floats(bundle)
        return bundle
    except (ValueError, RecursionError) as exc:
        raise VerificationError("bundle.json", str(exc)) from exc


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point; returns the process exit code."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in arguments
    parser = _Parser(
        prog="verify_l1_l2_proof",
        description="Verify an L1->L2 keystore checkpoint bundle offline.",
        allow_abbrev=False,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bundle", type=Path, help="checkpoint bundle (strict JSON)")
    mode.add_argument("--self-test", action="store_true", help="run the built-in checks")
    parser.add_argument("--json", action="store_true", help="print exactly one JSON object on stdout")
    try:
        args = parser.parse_args(arguments)
        if args.self_test:
            report: dict[str, Any] = {"ok": True, "selfTest": self_test()}
        else:
            report = verify_checkpoint_bundle(_load_bundle(args.bundle))
    except VerificationError as exc:
        message = exc.message or exc.code
        if as_json:
            print(json.dumps({"ok": False, "code": exc.code, "message": message}, sort_keys=True))
        else:
            print(f"REJECTED {exc.code}: {message}", file=sys.stderr)
        return 2 if exc.code.startswith("args.") else 1
    if as_json:
        print(json.dumps(report, sort_keys=True))
    elif args.self_test:
        print("OK self-test: " + ", ".join(report["selfTest"]))
    else:
        status = report["status"]
        details = " ".join(f"{key}={report[key]}" for key in ("account", "sequence", "commitment", "signatures"))
        print(f"OK {status} {details}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
