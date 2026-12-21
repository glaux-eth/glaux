"""Day-0 offline preparation for the same-address EIP-7851 migration on `hegota-devnet-1` (chain ID 705537178).

Every subcommand works offline using the standard library. The bundle contains signed PQ operations and an
unsigned Type-4 template. The operator signs and submits the transaction separately.

Day-0 scope. `Glaux8151VouchModule` vouches with `TSTORE`/`TLOAD`, not with the write-only `VOUCH` opcode (`0xa5`)
of draft EIP-8565, so Day-0 migrates with the empty module triple that `Glaux7851Migration._configure` accepts
(module, code hash and initial policy hash all zero). The run shows `SETSELFDELEGATE` (`0xA7`) turning the account
code into `0xef0101 || anchor`, `ecRecover` answering empty for the old key (EIP-8151), and a relayed `pqSpend`
after the migration. A vouch module built on `0xa5` is out of scope here.

Subcommands:

- `build`: fresh (`--seed-out`) or caller-supplied (`--seed-file`) SLH-DSA-SHA2-128s reserve seeds, never the fixed
  test seeds of `test/modules/eip7851/vectors.py` or `scripts/tools/gen_pq_spend.py`. Writes a bundle with the
  `migrate(bytes)` calldata, `0x01 || birthLen || birth || canary` where the birth is `n = 0`, `pqEpoch = 1`, a
  zero salt and the empty module triple and the canary a zero-call `pqSpend` at nonce 0 bound to `--chain-id`, the
  post-migration `pqSpend` at nonce 1 that pays `--value-wei` to `--recipient`, the EIP-7702 authorization
  template (self-sponsored: the authorization nonce is the account nonce plus one) and the expected code after
  migration. `--preflight-json` writes the `debug_traceCall` request whose `stateOverrides` sets the account code
  to `0xef0100 || shell`. Every output is parsed and verified again before it is written.
- `check-trace`: GO only when a saved `debug_traceCall` reply (call tracer) shows the shell finishing without error
  on this exact calldata after the migration logic returned its magic word. A node without `0xA7` reports an
  invalid opcode on the top frame: NO-GO. Never send the Type-4 transaction without a GO.
- `check-code`: classify an `eth_getCode` result and require `0xef0101 || anchor`.
- `check-shell`: compare an `eth_getCode` result with the `Glaux7851Shell` runtime for a logic and an anchor.
- `ecrecover-probe`: the `eth_call` request to the `ecRecover` precompile for a signature of the old key, and the
  classification of its reply (the account address before migration, empty after it under EIP-8151).
- `pins`: recompute the Nick CREATE2 address of `GlauxSlhVerifier` and optionally check its live code hash.

Usage::

    python -m scripts.testnet.hegota_devnet1_prep build --account ADDR --shell ADDR --anchor ADDR \\
        --recipient ADDR --value-wei INT (--seed-out FILE [--keys 2..4] | --seed-file FILE) \\
        [--chain-id 705537178] [--account-nonce INT] [--out FILE] [--preflight-json FILE]
    python -m scripts.testnet.hegota_devnet1_prep check-trace --bundle FILE --trace FILE
    python -m scripts.testnet.hegota_devnet1_prep check-code --anchor ADDR --code HEX
    python -m scripts.testnet.hegota_devnet1_prep check-shell --logic ADDR --anchor ADDR --code HEX
    python -m scripts.testnet.hegota_devnet1_prep ecrecover-probe --hash HEX32 --signature HEX65 \\
        [--account ADDR --result HEX]
    python -m scripts.testnet.hegota_devnet1_prep pins [--v-code HEX]

Exit codes: 0 success or GO, 1 a check failed (NO-GO), 2 invalid input.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

if not __package__:
    # Run as a file: make the repository root importable for the stdlib-only helpers below.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools import verify_address  # noqa: E402
from scripts.tools.verify_address import (  # noqa: E402
    K1,
    keccak256,
    manifest_address,
    slh_verify,
    verify_k1,
)

SCHEMA: Final = "glaux.hegota-devnet1.day0/1"
SEED_SCHEMA: Final = "glaux.hegota-devnet1.reserve-seeds/1"
HEGOTA_DEVNET1_CHAIN_ID: Final = 705537178
MAX_UINT256: Final = 2**256 - 1
# EIP-7702 requires the authorization nonce (the sender nonce plus one) to be below 2**64 - 1.
MAX_ACCOUNT_NONCE: Final = 2**64 - 3

# ---------------------------------------------------------------------------
# Pins of the deterministic deployment (deploy/glaux-k1-testnet-candidate.json, codehash.lock).
# ---------------------------------------------------------------------------

NICK: Final = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
SLH_VERIFIER: Final = "0x8E54Ce06A80620061bf0c54251F5F888b800CAf9"
SLH_VERIFIER_SALT: Final = bytes.fromhex("1aa2b000491f5f1013239542b3ca591eccc590984e1d545669a326a54828e3b3")
SLH_VERIFIER_INITCODE_KECCAK: Final = bytes.fromhex("5dd33a37df505e72331e54c5802107c09b5c865840d23e89fcf3ec75cd8b228c")
SLH_VERIFIER_CODEHASH: Final = bytes.fromhex("e12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039")

# ---------------------------------------------------------------------------
# Protocol constants (GlauxConstants.sol, Glaux7851Migration.sol).
# ---------------------------------------------------------------------------

WORD: Final = 32
PQ_SLOTS: Final = 4
SLH_PK_LEN: Final = 32
SLH_SIG_LEN: Final = 7856
SLH_SEED_LEN: Final = 48
PQ_OPENING_LEN: Final = 4 + PQ_SLOTS * WORD
PQ_SIG_LEN: Final = 1 + SLH_PK_LEN + SLH_SIG_LEN
PQ_PAIR_LEN: Final = 2 * PQ_SIG_LEN
MODULE_TRIPLE_LEN: Final = 20 + WORD + WORD
#: `Glaux7851Migration.CALLS_AT`: selector, uint40 validUntil, opening, pair; the call count byte follows.
CALLS_AT: Final = 4 + 5 + PQ_OPENING_LEN + PQ_PAIR_LEN
MIGRATE_PAYLOAD_VERSION: Final = 0x01

SEL_PQ_SPEND: Final = keccak256(b"glaux.pqSpend")[:4]
SEL_MIGRATE: Final = keccak256(b"migrate(bytes)")[:4]
MIGRATE_MAGIC: Final = keccak256(b"glaux.eip7851.migrate.ok.v1")
BIRTHPQ_TAG: Final = keccak256(b"GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
PQ_SPEND_TAG: Final = keccak256(
    b"GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
)
CALL_TAG: Final = keccak256(b"GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
EMPTY_KECCAK: Final = keccak256(b"")

EIP7702_PREFIX: Final = bytes.fromhex("ef0100")
EIP7851_PREFIX: Final = bytes.fromhex("ef0101")
DESIGNATOR_LEN: Final = 23
ECRECOVER: Final = "0x0000000000000000000000000000000000000001"

#: Same as `test/modules/eip7851/vectors.py`, a fixed public expiry (2033-05-18).
DEFAULT_VALID_UNTIL: Final = 2_000_000_000
DEFAULT_MIN_CALL_GAS: Final = 100_000
#: Gas of the preflight call: the EIP-7825 transaction cap. The two-key migration measured 4,112,212 gas locally.
PREFLIGHT_GAS: Final = 16_777_216
#: Offset of `SETSELFDELEGATE` in the 127-byte `Glaux7851Shell` runtime.
SHELL_A7_OFFSET: Final = 126


class PrepError(ValueError):
    """An input or a built artifact failed a check; the message starts with a stable code."""


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise PrepError(code)


def _u(value: int, size: int) -> bytes:
    return value.to_bytes(size, "big")


def hx(data: bytes) -> str:
    return "0x" + data.hex()


def parse_hex(value: str, size: int | None = None, label: str = "value") -> bytes:
    """Decode `0x` hex (empty `0x` allowed when no size is required)."""
    if not isinstance(value, str) or re.fullmatch(r"0[xX](?:[0-9a-fA-F]{2})*", value.strip()) is None:
        raise PrepError(f"BAD_HEX: {label} must be 0x-prefixed, even-length hex")
    raw = bytes.fromhex(value.strip()[2:])
    if size is not None and len(raw) != size:
        raise PrepError(f"BAD_HEX: {label} must be {size} bytes")
    return raw


def parse_address(value: str, label: str) -> bytes:
    """A 20-byte address, EIP-55 checked when mixed case, never zero."""
    try:
        raw = manifest_address(value, label)
    except ValueError as exc:
        raise PrepError(f"BAD_ADDRESS: {exc}") from None
    _require(raw != bytes(20), f"BAD_ADDRESS: {label} is the zero address")
    return raw


def require_chain_id(chain_id: object) -> int:
    if type(chain_id) is not int or not 0 < chain_id <= MAX_UINT256:
        raise PrepError("BAD_CHAIN_ID: the chain ID must be a positive uint256")
    return chain_id


def create2_address(deployer: bytes, salt: bytes, initcode_keccak: bytes) -> bytes:
    return keccak256(b"\xff" + deployer + salt + initcode_keccak)[12:]


def verify_slh_verifier_pin() -> bytes:
    """Recompute `V` from its Nick salt and initcode hash; raise when it differs from the pinned address."""
    derived = create2_address(NICK, SLH_VERIFIER_SALT, SLH_VERIFIER_INITCODE_KECCAK)
    _require(derived == bytes.fromhex(SLH_VERIFIER[2:]), "PIN_MISMATCH: CREATE2 address of GlauxSlhVerifier")
    return derived


# ---------------------------------------------------------------------------
# SLH-DSA-SHA2-128s key generation and deterministic signing (FIPS 205, pure mode, empty context).
# Verification is the independent `slh_verify` of scripts/tools/verify_address.py.
# ---------------------------------------------------------------------------

_N: Final = 16
_HP: Final = 9
_D: Final = 7
_A: Final = 12
_K: Final = 14
_W: Final = 16
_LEN1: Final = 32
_LEN2: Final = 3
_LEN: Final = _LEN1 + _LEN2
_MD_LEN: Final = 21
_TREE_LEN: Final = 7
_LEAF_LEN: Final = 2
_WOTS_HASH, _WOTS_PK, _TREE, _FORS_TREE, _FORS_ROOTS, _WOTS_PRF, _FORS_PRF = range(7)
_HASH_WORDS: Final = tuple(_u(j, 4) for j in range(_W))


def _adrs(layer: int, tree: int, kind: int, word1: int = 0, word2: int = 0, word3: int = 0) -> bytes:
    """Compressed address ADRSc: layer(1) || tree(8) || type(1) || three 4-byte words."""
    return bytes((layer,)) + _u(tree, 8) + bytes((kind,)) + _u(word1, 4) + _u(word2, 4) + _u(word3, 4)


def _base_2b(data: bytes, bits: int, count: int) -> list[int]:
    used = (bits * count + 7) // 8
    value = int.from_bytes(data[:used], "big") >> (8 * used - bits * count)
    mask = (1 << bits) - 1
    return [(value >> (bits * (count - 1 - position))) & mask for position in range(count)]


def _wots_digits(message: bytes) -> list[int]:
    digits = _base_2b(message, 4, _LEN1)
    checksum = sum(_W - 1 - digit for digit in digits) << 4
    return digits + _base_2b(_u(checksum, 2), 4, _LEN2)


class _Signer:
    """The tweakable hashes and trees of one key."""

    __slots__ = ("seeded", "sk_seed", "top")

    def __init__(self, sk_seed: bytes, pk_seed: bytes) -> None:
        self.seeded = hashlib.sha256(pk_seed + bytes(64 - _N))
        self.sk_seed = sk_seed
        self.top: list[list[bytes]] | None = None

    def tweak(self, adrs: bytes, data: bytes) -> bytes:
        state = self.seeded.copy()
        state.update(adrs + data)
        return state.digest()[:_N]

    def wots_chains(self, layer: int, tree: int, key_pair: int, steps: Sequence[int]) -> list[bytes]:
        """Each chain from its secret, advanced `steps[i]` times."""
        head = bytes((layer,)) + _u(tree, 8)
        prf_head = head + bytes((_WOTS_PRF,)) + _u(key_pair, 4)
        hash_head = head + bytes((_WOTS_HASH,)) + _u(key_pair, 4)
        seeded, ends = self.seeded, []
        for chain, count in enumerate(steps):
            chain_word = _u(chain, 4)
            node = self.tweak(prf_head + chain_word + bytes(4), self.sk_seed)
            prefix = hash_head + chain_word
            for j in range(count):
                state = seeded.copy()
                state.update(prefix + _HASH_WORDS[j] + node)
                node = state.digest()[:_N]
            ends.append(node)
        return ends

    def xmss_levels(self, layer: int, tree: int) -> list[list[bytes]]:
        """Every level of one XMSS tree, leaves first."""
        if layer == _D - 1 and tree == 0 and self.top is not None:
            return self.top
        leaves = []
        for key_pair in range(1 << _HP):
            ends = self.wots_chains(layer, tree, key_pair, (_W - 1,) * _LEN)
            leaves.append(self.tweak(_adrs(layer, tree, _WOTS_PK, key_pair), b"".join(ends)))
        levels = [leaves]
        for height in range(1, _HP + 1):
            below = levels[-1]
            levels.append(
                [
                    self.tweak(_adrs(layer, tree, _TREE, 0, height, i), below[2 * i] + below[2 * i + 1])
                    for i in range(len(below) // 2)
                ]
            )
        if layer == _D - 1 and tree == 0:
            self.top = levels
        return levels

    def fors(self, md: bytes, tree: int, key_pair: int) -> tuple[bytes, bytes]:
        """FORS signature and public key."""
        parts, roots = [], []
        prf_head = bytes((0,)) + _u(tree, 8) + bytes((_FORS_PRF,)) + _u(key_pair, 4) + bytes(4)
        for i, choice in enumerate(_base_2b(md, _A, _K)):
            base = i << _A
            level = []
            for t in range(1 << _A):
                secret = self.tweak(prf_head + _u(base + t, 4), self.sk_seed)
                if t == choice:
                    parts.append(secret)
                level.append(self.tweak(_adrs(0, tree, _FORS_TREE, key_pair, 0, base + t), secret))
            for height in range(1, _A + 1):
                parts.append(level[(choice >> (height - 1)) ^ 1])
                offset = i << (_A - height)
                level = [
                    self.tweak(
                        _adrs(0, tree, _FORS_TREE, key_pair, height, offset + j), level[2 * j] + level[2 * j + 1]
                    )
                    for j in range(len(level) // 2)
                ]
            roots.append(level[0])
        return b"".join(parts), self.tweak(_adrs(0, tree, _FORS_ROOTS, key_pair), b"".join(roots))

    def hypertree(self, message: bytes, tree: int, leaf: int) -> bytes:
        parts = []
        for layer in range(_D):
            levels = self.xmss_levels(layer, tree)
            parts.extend(self.wots_chains(layer, tree, leaf, _wots_digits(message)))
            parts.extend(levels[height][(leaf >> height) ^ 1] for height in range(_HP))
            message = levels[_HP][0]
            leaf = tree & ((1 << _HP) - 1)
            tree >>= _HP
        return b"".join(parts)


def _h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, message: bytes) -> bytes:
    seed = r + pk_seed + hashlib.sha256(r + pk_seed + pk_root + message).digest()
    return b"".join(hashlib.sha256(seed + _u(counter, 4)).digest() for counter in range(1))[:30]


@dataclass(frozen=True)
class ReserveKey:
    """One SLH-DSA-SHA2-128s reserve key; the seed is `skSeed || skPrf || pkSeed` (FIPS 205 order)."""

    seed: bytes = field(repr=False)
    pk: bytes
    signer: _Signer

    @classmethod
    def from_seed(cls, seed: bytes) -> ReserveKey:
        _require(type(seed) is bytes and len(seed) == SLH_SEED_LEN, "BAD_SEED: a seed has 48 bytes")
        signer = _Signer(seed[:_N], seed[2 * _N :])
        root = signer.xmss_levels(_D - 1, 0)[_HP][0]
        return cls(seed, seed[2 * _N :] + root, signer)

    @property
    def key_id(self) -> bytes:
        return keccak256(self.pk)

    def sign(self, message: bytes) -> bytes:
        """Deterministic pure signature (opt_rand = PK.seed), verified independently before it is returned."""
        pk_seed, pk_root = self.pk[:_N], self.pk[_N:]
        framed = b"\x00\x00" + message
        r = hmac.new(self.seed[_N : 2 * _N], pk_seed + framed, hashlib.sha256).digest()[:_N]
        digest = _h_msg(r, pk_seed, pk_root, framed)
        md = digest[:_MD_LEN]
        tree = int.from_bytes(digest[_MD_LEN : _MD_LEN + _TREE_LEN], "big") % (1 << (63 - _HP))
        leaf = int.from_bytes(digest[_MD_LEN + _TREE_LEN : _MD_LEN + _TREE_LEN + _LEAF_LEN], "big") % (1 << _HP)
        sig_fors, pk_fors = self.signer.fors(md, tree, leaf)
        signature = r + sig_fors + self.signer.hypertree(pk_fors, tree, leaf)
        _require(len(signature) == SLH_SIG_LEN and slh_verify(self.pk, message, signature), "SELF_CHECK: signature")
        return signature


# ---------------------------------------------------------------------------
# Reserve seeds.
# ---------------------------------------------------------------------------

#: The fixed seeds of `test/modules/eip7851/vectors.py` (1, 2) and `scripts/tools/gen_pq_spend.py` (1, 2, 3).
HARDCODED_TEST_SEEDS: Final = frozenset(bytes([i]) * SLH_SEED_LEN for i in (1, 2, 3))


def check_seeds(seeds: Sequence[bytes]) -> None:
    """Two to four distinct 48-byte seeds, none a fixed test seed or a single repeated byte."""
    _require(2 <= len(seeds) <= PQ_SLOTS, "BAD_SEED: two to four reserve seeds")
    for seed in seeds:
        _require(type(seed) is bytes and len(seed) == SLH_SEED_LEN, "BAD_SEED: a seed has 48 bytes")
        _require(seed not in HARDCODED_TEST_SEEDS, "HARDCODED_TEST_SEED: a public test seed is not a reserve key")
        _require(len(set(seed)) > 1, "HARDCODED_TEST_SEED: a single repeated byte is not a reserve seed")
        thirds = (seed[:_N], seed[_N : 2 * _N], seed[2 * _N :])
        _require(len(set(thirds)) == 3, "BAD_SEED: skSeed, skPrf and pkSeed must differ")
    _require(len(set(seeds)) == len(seeds), "BAD_SEED: duplicate reserve seed")
    # Each pkSeed is published verbatim, including in the migration calldata.
    public = {seed[2 * _N :] for seed in seeds}
    for seed in seeds:
        _require(seed[:_N] not in public and seed[_N : 2 * _N] not in public, "BAD_SEED: private part reused publicly")


def generate_seeds(count: int) -> list[bytes]:
    seeds = [secrets.token_bytes(SLH_SEED_LEN) for _ in range(count)]
    check_seeds(seeds)
    return seeds


def write_seed_file(path: Path, seeds: Sequence[bytes], chain_id: int, account: bytes) -> None:
    """Create `path` with mode 0600. An existing file is never overwritten."""
    check_seeds(seeds)
    document = {
        "schema": SEED_SCHEMA,
        "warning": "SECRET: the only authority of the account after migration. Back up offline.",
        "chainId": chain_id,
        "account": hx(account),
        "seeds": [hx(seed) for seed in seeds],
    }
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise PrepError(f"SEED_FILE_EXISTS: {path} already exists; refusing to overwrite reserve seeds") from None
    except OSError as exc:
        raise PrepError(f"SEED_FILE_UNWRITABLE: {type(exc).__name__}") from None
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        if os.name == "posix":
            os.fchmod(handle.fileno(), 0o600)
        handle.write(json.dumps(document, indent=2) + "\n")


def read_seed_file(path: Path) -> list[bytes]:
    try:
        with path.open("rb") as handle:
            mode = os.fstat(handle.fileno()).st_mode
            _require(stat.S_ISREG(mode), "BAD_SEED_FILE: expected a regular file")
            _require(os.name != "posix" or stat.S_IMODE(mode) == 0o600, "BAD_SEED_FILE: expected mode 0600")
            document = verify_address.document(handle.read())
    except PrepError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise PrepError(f"BAD_SEED_FILE: {type(exc).__name__}") from None
    _require(isinstance(document, dict) and document.get("schema") == SEED_SCHEMA, "BAD_SEED_FILE: schema")
    values = document.get("seeds")
    _require(isinstance(values, list), "BAD_SEED_FILE: seeds")
    seeds = [parse_hex(value, SLH_SEED_LEN, "seed") for value in values]
    check_seeds(seeds)
    return seeds


# ---------------------------------------------------------------------------
# Encodings (Glaux7851Migration.migrate, GlauxAccount built-in pqSpend).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Call:
    to: bytes
    value: int
    min_call_gas: int
    data: bytes = b""

    def __post_init__(self) -> None:
        _require(len(self.to) == 20, "BAD_CALL: to")
        _require(0 <= self.value <= MAX_UINT256, "BAD_CALL: value")
        _require(0 < self.min_call_gas < 2**32, "BAD_CALL: minCallGas")
        _require(len(self.data) < 2**24, "BAD_CALL: data")

    @property
    def hash(self) -> bytes:
        words = bytes(12) + self.to + _u(self.value, WORD) + _u(self.min_call_gas, WORD)
        return keccak256(CALL_TAG + words + keccak256(self.data))

    @property
    def wire(self) -> bytes:
        amount = _u(self.value, WORD).lstrip(b"\x00")
        return self.to + _u(len(amount), 1) + amount + _u(self.min_call_gas, 4) + _u(len(self.data), 3) + self.data


def opening_of(key_ids: Sequence[bytes]) -> bytes:
    return _u(1, 4) + b"".join(key_ids) + bytes(WORD * (PQ_SLOTS - len(key_ids)))


def pq_root(opening: bytes) -> bytes:
    return keccak256(b"\x12" + opening)


def eip191(account: bytes, struct: bytes) -> bytes:
    return keccak256(b"\x19\x00" + account + keccak256(struct))


def birth_commitment(root: bytes, policy: bytes) -> bytes:
    return keccak256(b"\x10\x00" + policy + keccak256(b"\x11" + root + bytes(WORD)))


def birth_digest(account: bytes, commitment: bytes, index: int, key_id: bytes) -> bytes:
    return eip191(account, BIRTHPQ_TAG + commitment + _u(index, WORD) + key_id)


def pq_spend_digest(
    account: bytes, root: bytes, chain_id: int, nonce: int, valid_until: int, calls: Sequence[Call]
) -> bytes:
    calls_hash = keccak256(b"".join(call.hash for call in calls))
    struct = PQ_SPEND_TAG + root + _u(chain_id, WORD) + _u(nonce, WORD) + _u(valid_until, WORD) + calls_hash
    return eip191(account, struct)


def build_pq_spend(
    keys: Sequence[ReserveKey],
    account: bytes,
    chain_id: int,
    nonce: int,
    valid_until: int,
    calls: Sequence[Call],
) -> bytes:
    """Compact `SEL_PQ_SPEND`: selector, uint40 validUntil, opening, pair of reserve keys 0 and 1, calls."""
    _require(len(calls) < 256, "BAD_CALL: at most 255 calls")
    opening = opening_of([key.key_id for key in keys])
    digest = pq_spend_digest(account, pq_root(opening), chain_id, nonce, valid_until, calls)
    pair = b"".join(_u(i, 1) + keys[i].pk + keys[i].sign(digest) for i in (0, 1))
    wire = b"".join(call.wire for call in calls)
    return SEL_PQ_SPEND + _u(valid_until, 5) + opening + pair + _u(len(calls), 1) + wire


def build_birth(keys: Sequence[ReserveKey], account: bytes) -> bytes:
    """`n = 0` birth segment: opening, zero salt, empty module triple, one possession proof per key."""
    opening = opening_of([key.key_id for key in keys])
    policy = bytes(MODULE_TRIPLE_LEN)
    commitment = birth_commitment(pq_root(opening), policy)
    proofs = b"".join(
        _u(i, 1) + key.pk + key.sign(birth_digest(account, commitment, i, key.key_id)) for i, key in enumerate(keys)
    )
    return b"\x00" + opening + bytes(WORD) + policy + proofs


def migrate_payload(birth: bytes, canary: bytes) -> bytes:
    _require(0 < len(birth) < 2**16, "BAD_PAYLOAD: birth length")
    return _u(MIGRATE_PAYLOAD_VERSION, 1) + _u(len(birth), 2) + birth + canary


def migrate_calldata(payload: bytes) -> bytes:
    padded = payload + bytes(-len(payload) % WORD)
    return SEL_MIGRATE + _u(WORD, WORD) + _u(len(payload), WORD) + padded


def shell_runtime(logic: bytes, anchor: bytes) -> bytes:
    """`Glaux7851ShellCode.runtime(logic, anchor)`: 127 bytes ending in `0xA7`."""
    return (
        bytes.fromhex("3615603557" "333018606457" "365f5f3760205f365f73")
        + logic
        + bytes.fromhex("5af4" "6037573d5f5f3e3d5ffd" "5b00" "5b3d6020145f517f")
        + MIGRATE_MAGIC
        + bytes.fromhex("1416606857" "5b5f5ffd" "5b73")
        + anchor
        + b"\xa7"
    )


# ---------------------------------------------------------------------------
# Offline validation, mirroring the encoding checks of Glaux7851Migration and of the built-in pqSpend.
# ---------------------------------------------------------------------------


class _Reader:
    def __init__(self, data: bytes, code: str) -> None:
        self.data, self.offset, self.code = data, 0, code

    def take(self, size: int) -> bytes:
        _require(self.offset + size <= len(self.data), f"{self.code}: truncated")
        chunk = self.data[self.offset : self.offset + size]
        self.offset += size
        return chunk

    def uint(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def done(self) -> bool:
        return self.offset == len(self.data)


def _parse_opening(opening: bytes, code: str) -> list[bytes]:
    _require(int.from_bytes(opening[:4], "big") == 1, f"{code}: pqEpoch must be 1")
    ids = [opening[4 + WORD * i : 4 + WORD * (i + 1)] for i in range(PQ_SLOTS)]
    occupied = [key_id for key_id in ids if key_id != bytes(WORD)]
    _require(len(occupied) >= 2, f"{code}: fewer than two reserve keys")
    _require(len(set(occupied)) == len(occupied), f"{code}: duplicate key ID")
    return ids


def validate_birth(birth: bytes, account: bytes) -> dict[str, Any]:
    """Parse and verify a Day-0 birth segment; raise `PrepError` on the first failure."""
    reader = _Reader(birth, "BAD_BIRTH")
    _require(reader.uint(1) == 0, "BAD_BIRTH: n must be 0")
    opening = reader.take(PQ_OPENING_LEN)
    ids = _parse_opening(opening, "BAD_BIRTH")
    _require(reader.take(WORD) == bytes(WORD), "BAD_BIRTH: salt must be zero")
    policy = reader.take(MODULE_TRIPLE_LEN)
    _require(policy == bytes(MODULE_TRIPLE_LEN), "MODULE_TRIPLE_NOT_EMPTY: Day-0 migrates with no module")
    root = pq_root(opening)
    commitment = birth_commitment(root, policy)
    public_keys = []
    for index, key_id in enumerate(ids):
        if key_id == bytes(WORD):
            continue
        _require(reader.uint(1) == index, "BAD_BIRTH: proof order")
        pk, signature = reader.take(SLH_PK_LEN), reader.take(SLH_SIG_LEN)
        public_keys.append(pk)
        _require(keccak256(pk) == key_id, f"BAD_BIRTH: key ID mismatch at {index}")
        digest = birth_digest(account, commitment, index, key_id)
        _require(slh_verify(pk, digest, signature), f"BAD_SIGNATURE: birth proof {index}")
    _require(reader.done(), "BAD_BIRTH: trailing bytes")
    return {"opening": opening, "pqRoot": root, "keyIds": ids, "commitment": commitment, "publicKeys": public_keys}


def validate_pq_spend(
    calldata: bytes, account: bytes, chain_id: int, nonce: int, opening: bytes | None = None
) -> dict[str, Any]:
    """Parse and verify a compact pqSpend for `account`, `chain_id` and `nonce`."""
    reader = _Reader(calldata, "BAD_PQ_SPEND")
    _require(reader.take(4) == SEL_PQ_SPEND, "BAD_PQ_SPEND: selector")
    valid_until = reader.uint(5)
    spend_opening = reader.take(PQ_OPENING_LEN)
    ids = _parse_opening(spend_opening, "BAD_PQ_SPEND")
    _require(opening is None or spend_opening == opening, "BAD_PQ_SPEND: opening differs from the birth")
    legs = []
    for _ in range(2):
        index, pk, signature = reader.uint(1), reader.take(SLH_PK_LEN), reader.take(SLH_SIG_LEN)
        legs.append((index, pk, signature))
    (a, _, _), (b, _, _) = legs
    _require(0 <= a < b < PQ_SLOTS, "BAD_PQ_SPEND: pair indices")
    count = reader.uint(1)
    calls = []
    for _ in range(count):
        to = reader.take(20)
        amount = reader.take(reader.uint(1))
        _require(len(amount) <= WORD and not amount.startswith(b"\x00"), "BAD_PQ_SPEND: noncanonical value")
        value = int.from_bytes(amount, "big")
        gas = reader.uint(4)
        data = reader.take(reader.uint(3))
        calls.append(Call(to, value, gas, data))
    _require(reader.done(), "BAD_PQ_SPEND: trailing bytes")
    root = pq_root(spend_opening)
    digest = pq_spend_digest(account, root, chain_id, nonce, valid_until, calls)
    for index, pk, signature in legs:
        _require(ids[index] != bytes(WORD) and keccak256(pk) == ids[index], f"BAD_PQ_SPEND: key ID at {index}")
        _require(slh_verify(pk, digest, signature), f"BAD_SIGNATURE: pqSpend leg {index}")
    return {"validUntil": valid_until, "calls": calls, "pqRoot": root}


def validate_payload(payload: bytes, account: bytes, chain_id: int) -> dict[str, Any]:
    """Every check `Glaux7851Migration.migrate` makes on its payload, plus the signatures, offline."""
    _require(len(payload) >= 3 and payload[0] == MIGRATE_PAYLOAD_VERSION, "BAD_PAYLOAD: version")
    end = 3 + int.from_bytes(payload[1:3], "big")
    _require(3 < end <= len(payload) and payload[3] == 0, "BAD_PAYLOAD: birth length")
    birth = validate_birth(payload[3:end], account)
    canary = payload[end:]
    _require(len(canary) == CALLS_AT + 1, "BAD_CANARY: length")
    _require(canary[:4] == SEL_PQ_SPEND and canary[CALLS_AT] == 0, "BAD_CANARY: selector or call count")
    spend = validate_pq_spend(canary, account, chain_id, 0, birth["opening"])
    return {**birth, "canaryValidUntil": spend["validUntil"], "birthLength": end - 3, "canaryLength": len(canary)}


def decode_migrate_calldata(calldata: bytes) -> bytes:
    _require(len(calldata) >= 68 and calldata[:4] == SEL_MIGRATE, "BAD_CALLDATA: selector")
    _require(int.from_bytes(calldata[4:36], "big") == WORD, "BAD_CALLDATA: offset")
    size = int.from_bytes(calldata[36:68], "big")
    _require(len(calldata) == 68 + size + (-size % WORD), "BAD_CALLDATA: length")
    _require(calldata[68 + size :] == bytes(-size % WORD), "BAD_CALLDATA: padding")
    return calldata[68 : 68 + size]


# ---------------------------------------------------------------------------
# Bundle, preflight and checks.
# ---------------------------------------------------------------------------


def preflight_request(account: bytes, shell: bytes, calldata: bytes) -> dict[str, Any]:
    """The `debug_traceCall` request that runs `migrate` as if the account carried `0xef0100 || shell`."""
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "debug_traceCall",
        "params": [
            {"from": hx(account), "to": hx(account), "data": hx(calldata), "gas": hex(PREFLIGHT_GAS)},
            "latest",
            {
                "tracer": "callTracer",
                "tracerConfig": {"onlyTopCall": False},
                "stateOverrides": {hx(account): {"code": hx(EIP7702_PREFIX + shell)}},
            },
        ],
    }


def check_build_inputs(
    account: bytes,
    shell: bytes,
    anchor: bytes,
    recipient: bytes,
    value_wei: int,
    chain_id: int,
    valid_until: int,
    account_nonce: int | None,
) -> None:
    """Every check on the public inputs of `build_day0`; cheap, so it runs before any seed is created."""
    require_chain_id(chain_id)
    for label, address in (("account", account), ("shell", shell), ("anchor", anchor), ("recipient", recipient)):
        _require(type(address) is bytes and len(address) == 20 and address != bytes(20), f"BAD_ADDRESS: {label}")
    _require(len({account, shell, anchor}) == 3, "BAD_ADDRESS: account, shell and anchor must differ")
    _require(recipient != account, "BAD_ADDRESS: the recipient must differ from the account")
    _require(type(value_wei) is int and 0 <= value_wei <= MAX_UINT256, "BAD_VALUE: value in wei")
    _require(type(valid_until) is int and 0 < valid_until < 2**40, "BAD_VALID_UNTIL: uint40")
    if account_nonce is not None:
        _require(type(account_nonce) is int and 0 <= account_nonce <= MAX_ACCOUNT_NONCE, "BAD_NONCE")


def build_day0(
    *,
    seeds: Sequence[bytes],
    account: bytes,
    shell: bytes,
    anchor: bytes,
    recipient: bytes,
    value_wei: int,
    chain_id: int = HEGOTA_DEVNET1_CHAIN_ID,
    valid_until: int = DEFAULT_VALID_UNTIL,
    min_call_gas: int = DEFAULT_MIN_CALL_GAS,
    account_nonce: int | None = None,
) -> dict[str, Any]:
    """Build, then re-verify, every Day-0 artifact. Secrets never enter the returned bundle."""
    check_seeds(seeds)
    check_build_inputs(account, shell, anchor, recipient, value_wei, chain_id, valid_until, account_nonce)
    verify_slh_verifier_pin()

    keys = [ReserveKey.from_seed(seed) for seed in seeds]
    ids = [key.key_id for key in keys]
    _require(len(set(ids)) == len(ids), "BAD_SEED: two seeds give the same key")
    birth = build_birth(keys, account)
    canary = build_pq_spend(keys, account, chain_id, 0, valid_until, [])
    payload = migrate_payload(birth, canary)
    calldata = migrate_calldata(payload)
    transfer = build_pq_spend(keys, account, chain_id, 1, valid_until, [Call(recipient, value_wei, min_call_gas)])

    bundle = _verified_bundle(account, shell, anchor, chain_id, account_nonce, calldata, transfer)
    _require(bundle["migrate"]["payload"] == hx(payload), "SELF_CHECK: calldata")
    _require(bundle["reserve"]["keyIds"] == [hx(key_id) for key_id in ids], "SELF_CHECK: keys")
    spend = bundle["postMigration"]["pqSpend"]
    _require(spend["recipient"] == hx(recipient) and spend["valueWei"] == str(value_wei), "SELF_CHECK: transfer")
    _require(spend["minCallGas"] == min_call_gas and spend["validUntil"] == valid_until, "SELF_CHECK: terms")
    return bundle


def _verified_bundle(
    account: bytes,
    shell: bytes,
    anchor: bytes,
    chain_id: int,
    account_nonce: int | None,
    calldata: bytes,
    transfer: bytes,
) -> dict[str, Any]:
    """Derive the public template from verified wire bytes, both at build time and before GO."""
    payload = decode_migrate_calldata(calldata)
    checked = validate_payload(payload, account, chain_id)
    spend = validate_pq_spend(transfer, account, chain_id, 1, checked["opening"])
    valid_until = checked["canaryValidUntil"]
    _require(spend["validUntil"] == valid_until and len(spend["calls"]) == 1, "BAD_BUNDLE: transfer")
    call = spend["calls"][0]
    _require(not call.data, "BAD_BUNDLE: transfer data")
    check_build_inputs(account, shell, anchor, call.to, call.value, chain_id, valid_until, account_nonce)
    auth_nonce = None if account_nonce is None else account_nonce + 1
    return {
        "schema": SCHEMA,
        "network": "hegota-devnet-1" if chain_id == HEGOTA_DEVNET1_CHAIN_ID else "custom",
        "chainId": chain_id,
        "account": hx(account),
        "shell": hx(shell),
        "anchor": hx(anchor),
        "reserve": {
            "pqEpoch": 1,
            "pqRoot": hx(checked["pqRoot"]),
            "keyIds": [hx(key_id) for key_id in checked["keyIds"] if key_id != bytes(WORD)],
            "publicKeys": [hx(pk) for pk in checked["publicKeys"]],
            "moduleTriple": "empty",
        },
        "migrate": {
            "payload": hx(payload),
            "calldata": hx(calldata),
            "lengths": {
                "birth": checked["birthLength"],
                "canary": checked["canaryLength"],
                "payload": len(payload),
                "calldata": len(calldata),
            },
            "canary": {"nonce": 0, "validUntil": valid_until},
        },
        "type4": {
            "from": hx(account),
            "to": hx(account),
            "data": hx(calldata),
            "txNonce": account_nonce,
            "authorizationList": [{"chainId": chain_id, "address": hx(shell), "nonce": auth_nonce}],
            "rule": "self-sponsored: authorization nonce = account nonce + 1; send only after check-trace says GO",
        },
        "preflight": preflight_request(account, shell, calldata),
        "postMigration": {
            "expectedCode": hx(EIP7851_PREFIX + anchor),
            "pqSpend": {
                "nonce": 1,
                "to": hx(account),
                "calldata": hx(transfer),
                "recipient": hx(call.to),
                "valueWei": str(call.value),
                "minCallGas": call.min_call_gas,
                "validUntil": valid_until,
            },
        },
        "pins": {
            "slhVerifier": SLH_VERIFIER,
            "slhVerifierCodehash": hx(SLH_VERIFIER_CODEHASH),
            "create2Verified": True,
        },
    }


def _frame_failed(frame: dict[str, Any]) -> bool:
    return (
        frame.get("error") is not None
        or frame.get("revertReason") is not None
        or frame.get("failed", False) is not False
        or frame.get("reverted", False) is not False
        or frame.get("success", True) is not True
        or frame.get("status", 1) not in (1, "0x1")
    )


def _clean_call_tree(root: dict[str, Any]) -> bool:
    pending = [root]
    while pending:
        frame = pending.pop()
        if not isinstance(frame, dict) or _frame_failed(frame):
            return False
        if str(frame.get("type")).upper() not in ("CALL", "STATICCALL", "DELEGATECALL"):
            return False
        for name in ("from", "to"):
            if not re.fullmatch(r"0x[0-9a-fA-F]{40}", str(frame.get(name))):
                return False
        children = frame.get("calls", [])
        if not isinstance(children, list):
            return False
        pending.extend(children)
    return True


def check_trace(trace: Any, account: bytes, calldata: bytes) -> list[str]:
    """Return the NO-GO reasons of a `debug_traceCall` reply with the call tracer; an empty list is GO."""
    if isinstance(trace, dict) and ("result" in trace or ("error" in trace and "type" not in trace)):
        if "type" in trace or _frame_failed(trace):
            return ["RPC_ERROR: the node refused debug_traceCall"]
        trace = trace.get("result")
    if not isinstance(trace, dict):
        return ["MALFORMED_TRACE"]
    reasons = []
    account_hex = hx(account)
    if str(trace.get("type", "")).upper() != "CALL":
        reasons.append("TOP_FRAME_NOT_CALL")
    if str(trace.get("from", "")).lower() != account_hex or str(trace.get("to", "")).lower() != account_hex:
        reasons.append("TOP_FRAME_NOT_SELF_CALL")
    if str(trace.get("input", "")).lower() != hx(calldata):
        reasons.append("INPUT_MISMATCH: the trace is not of this migrate calldata")
    if _frame_failed(trace):
        text = str(trace.get("error", "unsuccessful call"))[:200]
        if "invalid opcode" in text.lower() or "0xa7" in text.lower():
            reasons.append(f"SETSELFDELEGATE_NOT_LIVE: {text}")
        else:
            reasons.append(f"TOP_FRAME_ERROR: {text}")
    # callTracer can omit an empty output. SETSELFDELEGATE cannot return any data.
    if trace.get("output", "0x") != "0x":
        reasons.append("TOP_FRAME_OUTPUT")
    calls = trace.get("calls")
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
        return [*reasons, "NO_MIGRATE_MAGIC: expected exactly one shell delegatecall"]
    call = calls[0]
    if (
        str(call.get("type")).upper() != "DELEGATECALL"
        or _frame_failed(call)
        or str(call.get("from")).lower() != account_hex
        or str(call.get("output")).lower() != hx(MIGRATE_MAGIC)
    ):
        reasons.append("NO_MIGRATE_MAGIC: the migration logic did not return its magic word")
    if str(call.get("input")).lower() != hx(calldata):
        reasons.append("INPUT_MISMATCH: the shell did not forward the exact calldata")
    if not _clean_call_tree(call):
        reasons.append("INNER_FRAME_ERROR: failed or malformed call tree")
    return reasons


def classify_code(code: bytes) -> dict[str, Any]:
    if not code:
        kind = "empty"
    elif code[:2] == b"\xef\x01":
        if len(code) != DESIGNATOR_LEN:
            kind = "malformed-designator"
        else:
            kind = {0: "eip7702", 1: "eip7851"}.get(code[2], "unknown-designator")
    else:
        kind = "contract"
    delegate = hx(code[3:]) if kind in ("eip7702", "eip7851") else None
    return {"kind": kind, "delegate": delegate, "codeLength": len(code), "codehash": hx(keccak256(code))}


def classify_ecrecover(result: bytes, account: bytes) -> str:
    if result == b"":
        return "empty"
    if len(result) == WORD and result == bytes(12) + account:
        return "account"
    return "other"


def ecrecover_request(digest: bytes, signature: bytes) -> dict[str, Any]:
    _require(len(digest) == WORD and len(signature) == 65, "BAD_SIGNATURE: hash 32 bytes, signature r || s || v")
    v = signature[64]
    _require(v in (0, 1, 27, 28), "BAD_SIGNATURE: v")
    v = v + 27 if v < 27 else v
    data = digest + _u(v, WORD) + signature[:32] + signature[32:64]
    call = {"to": ECRECOVER, "data": hx(data)}
    return {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [call, "latest"]}


# ---------------------------------------------------------------------------
# Command line.
# ---------------------------------------------------------------------------


def _int_argument(low: int, high: int, name: str):
    def parse(text: str) -> int:
        try:
            value = int(text, 10)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{name} must be a decimal integer") from None
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"{name} must be between {low} and {high}")
        return value

    return parse


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Day-0 hegota-devnet-1 preparation (offline).", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)

    build = commands.add_parser("build", allow_abbrev=False, help="build the migration and post-migration calldata")
    build.add_argument(
        "--chain-id",
        type=_int_argument(1, MAX_UINT256, "--chain-id"),
        default=HEGOTA_DEVNET1_CHAIN_ID,
        help=f"chain bound into the canary and the pqSpend (default: {HEGOTA_DEVNET1_CHAIN_ID})",
    )
    for name, text in (
        ("--account", "the EOA that migrates"),
        ("--shell", "the deployed Glaux7851Shell"),
        ("--anchor", "the anchor clone, the permanent delegate"),
        ("--recipient", "recipient of the post-migration pqSpend"),
    ):
        build.add_argument(name, required=True, metavar="ADDR", help=text)
    build.add_argument("--value-wei", required=True, type=_int_argument(0, MAX_UINT256, "--value-wei"))
    build.add_argument(
        "--valid-until", type=_int_argument(1, 2**40 - 1, "--valid-until"), default=DEFAULT_VALID_UNTIL
    )
    build.add_argument(
        "--min-call-gas", type=_int_argument(1, 2**32 - 1, "--min-call-gas"), default=DEFAULT_MIN_CALL_GAS
    )
    build.add_argument("--account-nonce", type=_int_argument(0, MAX_ACCOUNT_NONCE, "--account-nonce"), default=None)
    seeds = build.add_mutually_exclusive_group(required=True)
    seeds.add_argument("--seed-out", type=Path, metavar="FILE", help="generate fresh seeds into a new 0600 file")
    seeds.add_argument("--seed-file", type=Path, metavar="FILE", help="read a private seed file (0600 on POSIX)")
    build.add_argument("--keys", type=_int_argument(2, PQ_SLOTS, "--keys"), default=2, help="fresh seeds (2..4)")
    build.add_argument("--out", type=Path, metavar="FILE", help="new bundle JSON file (default: standard output)")
    build.add_argument("--preflight-json", type=Path, metavar="FILE", help="new debug_traceCall request file")

    trace = commands.add_parser("check-trace", allow_abbrev=False, help="GO/NO-GO from a saved debug_traceCall")
    trace.add_argument("--bundle", type=Path, required=True, metavar="FILE")
    trace.add_argument("--trace", type=Path, required=True, metavar="FILE")

    code = commands.add_parser("check-code", allow_abbrev=False, help="require 0xef0101 || anchor")
    code.add_argument("--anchor", required=True, metavar="ADDR")
    code.add_argument("--code", required=True, metavar="HEX")

    shell = commands.add_parser("check-shell", allow_abbrev=False, help="compare live code with the shell runtime")
    shell.add_argument("--logic", required=True, metavar="ADDR")
    shell.add_argument("--anchor", required=True, metavar="ADDR")
    shell.add_argument("--code", required=True, metavar="HEX")

    probe = commands.add_parser("ecrecover-probe", allow_abbrev=False, help="EIP-8151 probe of the old key")
    probe.add_argument("--hash", required=True, metavar="HEX32")
    probe.add_argument("--signature", required=True, metavar="HEX65", help="r || s || v")
    probe.add_argument("--account", metavar="ADDR")
    probe.add_argument("--result", metavar="HEX", help="the eth_call result to classify")

    pins = commands.add_parser("pins", allow_abbrev=False, help="recompute the GlauxSlhVerifier CREATE2 pin")
    pins.add_argument("--v-code", metavar="HEX", help="eth_getCode of V, to check its code hash")
    return parser


def _emit(document: Any, path: Path | None = None) -> None:
    text = json.dumps(document, indent=2) + "\n"
    if path is None:
        sys.stdout.write(text)
    else:
        # Exclusive creation also protects seeds reached through links or a case-insensitive alias.
        with path.open("x", encoding="utf-8") as handle:
            handle.write(text)


def _run_build(args: argparse.Namespace) -> int:
    account = parse_address(args.account, "--account")
    shell = parse_address(args.shell, "--shell")
    anchor = parse_address(args.anchor, "--anchor")
    recipient = parse_address(args.recipient, "--recipient")
    outputs = [path for path in (args.out, args.preflight_json) if path is not None]
    for path in outputs:
        _require(not os.path.lexists(path), "BAD_OUTPUT: use a new file for each public output")
    paths = [path.resolve() for path in [args.seed_out or args.seed_file, *outputs]]
    _require(len(set(paths)) == len(paths), "BAD_OUTPUT: seed, bundle and preflight paths must differ")
    check_build_inputs(
        account, shell, anchor, recipient, args.value_wei, args.chain_id, args.valid_until, args.account_nonce
    )
    if args.seed_out is not None:
        seeds = generate_seeds(args.keys)
        write_seed_file(args.seed_out, seeds, args.chain_id, account)
        print(f"hegota_devnet1_prep: wrote {len(seeds)} fresh reserve seeds (mode 0600)", file=sys.stderr)
    else:
        seeds = read_seed_file(args.seed_file)
    bundle = build_day0(
        seeds=seeds,
        account=account,
        shell=shell,
        anchor=anchor,
        recipient=recipient,
        value_wei=args.value_wei,
        chain_id=args.chain_id,
        valid_until=args.valid_until,
        min_call_gas=args.min_call_gas,
        account_nonce=args.account_nonce,
    )
    if args.preflight_json is not None:
        _emit(bundle["preflight"], args.preflight_json)
    _emit(bundle, args.out)
    return 0


def _run_check_trace(args: argparse.Namespace) -> int:
    try:
        bundle = verify_address.document(args.bundle.read_bytes())
        trace = verify_address.document(args.trace.read_bytes())
    except (OSError, ValueError, RecursionError) as exc:
        raise PrepError(f"BAD_INPUT: {type(exc).__name__}") from None
    _require(bundle.get("schema") == SCHEMA, "BAD_BUNDLE: schema")
    try:
        account = parse_address(bundle["account"], "bundle.account")
        shell = parse_address(bundle["shell"], "bundle.shell")
        anchor = parse_address(bundle["anchor"], "bundle.anchor")
        chain_id = require_chain_id(bundle["chainId"])
        nonce = bundle["type4"]["txNonce"]
        calldata = parse_hex(bundle["migrate"]["calldata"], label="bundle.migrate.calldata")
        transfer = parse_hex(bundle["postMigration"]["pqSpend"]["calldata"], label="bundle.pqSpend.calldata")
    except (KeyError, TypeError):
        raise PrepError("BAD_BUNDLE: fields") from None
    expected = _verified_bundle(account, shell, anchor, chain_id, nonce, calldata, transfer)
    # Compare JSON types too (in Python, False == 0 and True == 1).
    _require(json.dumps(bundle, sort_keys=True) == json.dumps(expected, sort_keys=True), "BAD_BUNDLE: inconsistent")
    reasons = check_trace(trace, account, calldata)
    _emit({"verdict": "NO_GO" if reasons else "GO", "reasons": reasons})
    return 1 if reasons else 0


def _run_check_code(args: argparse.Namespace) -> int:
    anchor = parse_address(args.anchor, "--anchor")
    code = parse_hex(args.code, label="--code")
    result = classify_code(code)
    result["migrated"] = code == EIP7851_PREFIX + anchor
    _emit(result)
    return 0 if result["migrated"] else 1


def _run_check_shell(args: argparse.Namespace) -> int:
    expected = shell_runtime(parse_address(args.logic, "--logic"), parse_address(args.anchor, "--anchor"))
    code = parse_hex(args.code, label="--code")
    matches = code == expected
    _emit({"matches": matches, "expectedCodehash": hx(keccak256(expected)), "codehash": hx(keccak256(code))})
    return 0 if matches else 1


def _run_ecrecover(args: argparse.Namespace) -> int:
    digest = parse_hex(args.hash, WORD, "--hash")
    signature = parse_hex(args.signature, 65, "--signature")
    request = ecrecover_request(digest, signature)
    if args.account is not None:
        account = parse_address(args.account, "--account")
        # Invalid signatures also return empty. Verify the old signer locally before interpreting that result.
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:64], "big")
        parity = signature[64] if signature[64] < 2 else signature[64] - 27
        _require(0 < s < K1.order, "BAD_SIGNATURE: s")
        # verify_k1 takes low-s compact signatures. Keep the original tuple in the RPC request.
        if s > K1.order // 2:
            s, parity = K1.order - s, parity ^ 1
        _require(verify_k1(account, digest, r, (parity << 255) | s), "BAD_SIGNATURE: expected the old account")
    if args.result is None:
        _emit(request)
        return 0
    _require(args.account is not None, "BAD_INPUT: --result needs --account")
    verdict = classify_ecrecover(parse_hex(args.result, label="--result"), account)
    _emit({"request": request, "result": verdict, "eip8151Restricted": verdict == "empty"})
    return 0 if verdict == "empty" else 1


def _run_pins(args: argparse.Namespace) -> int:
    derived = verify_slh_verifier_pin()
    report: dict[str, Any] = {
        "slhVerifier": SLH_VERIFIER,
        "derived": hx(derived),
        "salt": hx(SLH_VERIFIER_SALT),
        "initcodeKeccak": hx(SLH_VERIFIER_INITCODE_KECCAK),
        "expectedCodehash": hx(SLH_VERIFIER_CODEHASH),
    }
    ok = True
    if args.v_code is not None:
        found = keccak256(parse_hex(args.v_code, label="--v-code"))
        report["codehash"] = hx(found)
        ok = found == SLH_VERIFIER_CODEHASH
    report["ok"] = ok
    _emit(report)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    handlers = {
        "build": _run_build,
        "check-trace": _run_check_trace,
        "check-code": _run_check_code,
        "check-shell": _run_check_shell,
        "ecrecover-probe": _run_ecrecover,
        "pins": _run_pins,
    }
    try:
        return handlers[args.command](args)
    except PrepError as exc:
        print(f"hegota_devnet1_prep: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"hegota_devnet1_prep: OUTPUT_FAILED: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
