"""Verify a glaux recovery demonstration with Python 3.11+ and the adjacent verify_address.py.

See docs/recovery-proof-runbook.md for the evidence format and trust boundaries.
Offline checks run before any RPC request. Only fixed check IDs enter diagnostics.
"""

import argparse
import base64
import hashlib
import http.client
import json
import re
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

if __package__:
    from . import verify_address
else:
    # Direct script invocation, including isolated Python (-I).
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import verify_address

SCHEMA = "glaux.recovery-proof.v1"
NETWORKS = (11155111, 421614)
ROLES = ("F", "V", "C", "R", "I", "Entry")
LIMITS = ("correlated_domains", "gas_required", "signed_history_required", "lagging_chain_race")
ORIGIN = ("birth", "initial_spend", "replace_a", "replace_b", "spend")
LAGGING = ("delivery",)
ZERO = bytes(32)
NICK = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
MAX_REPLY = 1_048_576


class Failure(Exception):
    """The first failed invariant, identified by a stable check ID."""


def require(condition: bool, check: str) -> None:
    if not condition:
        raise Failure(check)


def fields(obj: Any, keys: tuple[str, ...], check: str, optional: tuple[str, ...] = ()) -> None:
    require(isinstance(obj, dict), check)
    for key in keys:
        require(key in obj, f"{check}.{key}")
    require(set(obj) <= set(keys + optional), check + ".fields")


def strict_json(data: bytes, check: str) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict:
        result = dict(pairs)
        require(len(result) == len(pairs), check + ".duplicate")
        return result

    def reject(value: str) -> None:
        raise Failure(check + ".number")

    try:
        return json.loads(data.decode(), object_pairs_hook=unique, parse_constant=reject, parse_float=reject)
    except (ValueError, RecursionError) as exc:
        raise Failure(check) from exc


def hx(value: bytes) -> str:
    return "0x" + value.hex()


def raw(value: Any, check: str, size: int | None = None) -> bytes:
    # Lower-case only, as RPC replies encode bytes, so offline checks and RPC string comparisons agree.
    require(isinstance(value, str) and re.fullmatch(r"0x(?:[0-9a-f]{2})*", value) is not None, check)
    data = bytes.fromhex(value[2:])
    require(size is None or len(data) == size, check)
    return data


def quantity(value: Any, check: str) -> int:
    require(isinstance(value, str) and re.fullmatch("0x[1-9a-f][0-9a-f]{0,63}", value) is not None, check)
    return int(value, 16)


def word(number: int) -> bytes:
    return number.to_bytes(32, "big")


# Keccak-f[1600]. Ethereum uses suffix 0x01, unlike hashlib.sha3_256.
_ROUNDS = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_ROTATIONS = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)


def _rotate(value: int, n: int) -> int:
    return ((value << n) | (value >> (64 - n))) & ((1 << 64) - 1)


@lru_cache(maxsize=256)
def keccak(data: bytes) -> bytes:
    padded = bytearray(data + b"\x01" + bytes((-len(data) - 1) % 136))
    padded[-1] |= 0x80
    a = [0] * 25
    for start in range(0, len(padded), 136):
        for i in range(17):
            pos = start + i * 8
            a[i] ^= int.from_bytes(padded[pos : pos + 8], "little")
        for rc in _ROUNDS:
            c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
            b = [0] * 25
            for x in range(5):
                d = c[x - 1] ^ _rotate(c[(x + 1) % 5], 1)
                for y in range(5):
                    i = x + 5 * y
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotate(a[i] ^ d, _ROTATIONS[i])
            for i in range(0, 25, 5):
                for x in range(5):
                    a[i + x] = b[i + x] ^ (~b[i + (x + 1) % 5] & b[i + (x + 2) % 5])
            a[0] ^= rc
    return b"".join(v.to_bytes(8, "little") for v in a[:4])


def tag(name: str) -> bytes:
    return keccak(name.encode("ascii"))


def clone_init(implementation: bytes) -> bytes:
    head = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
    return head + implementation + bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")


# Words fixed by src/lib/GlauxConstants.sol. The tests pin each one to checked-in contract vectors.
ANCHORED = 1 << 60
ROTATED = 1 << 58
SEL_SPEND = tag("glaux.spend")[:4]
SEL_CONFIG = tag("glaux.config")[:4]
SEL_UPDATE_SPEND = tag("glaux.updateAndSpend")[:4]
VIEWS = {name: tag(name + "()")[:4] for name in ("state", "pqRoot")}
DOMAIN_TYPEHASH = tag("EIP712Domain(string name,string version,address verifyingContract)")
BIRTH_TYPEHASH = tag("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
VOTE_TYPEHASH = tag("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)")
CALL_TYPEHASH = tag("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
PARAMS = {
    "Config": "uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt",
    "Spend": "uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash",
}
TYPEHASHES = {family: tag(f"Glaux{family}({params})") for family, params in PARAMS.items()}
VOTE_TYPEHASHES = {
    family: tag(f"Glaux{family}Vote({params},uint8 voterIndex,bytes32 voterSlotHash)")
    for family, params in PARAMS.items()
}


def create2(salt: bytes, init_hash: bytes) -> bytes:
    return keccak(b"\xff" + NICK + salt + init_hash)[12:]


def pq_root(epoch: int, ids: list[bytes]) -> bytes:
    """Reserve root as GlauxCommit.pqRoot: zero for four zero fingerprints whatever the epoch."""
    return keccak(b"\x12" + epoch.to_bytes(4, "big") + b"".join(ids)) if any(map(any, ids)) else ZERO


def commit_x(root: bytes, salt: bytes) -> bytes:
    return keccak(b"\x11" + root + salt)


def commit_c(slots: bytes, x: bytes) -> bytes:
    return keccak(b"\x10\x04" + slots + x)


def state_word(commitment: bytes, update: int, nonce: int) -> bytes:
    """Packed `state()` of a classical account with a four-seat configuration.

    GlauxAccount._initialize (src/GlauxAccount.sol) stores `GlauxCommit.withCommitment(ANCHORED, c)` and
    withCommitment (src/lib/GlauxCommit.sol) also sets ROTATED. Both flags are therefore set from the birth
    receipt onward. Classical updates rewrite the commitment through the same helper and keep both flags. The
    word holds the high 192 commitment bits, the flags, the 16-bit update counter at bit 40 and the spend nonce.
    """
    low = ANCHORED | ROTATED | update << 40 | nonce
    return commitment[:24] + low.to_bytes(8, "big")


# Public-data ECDSA verification only. Affine points, with None for infinity.
Point = tuple[int, int] | None


@dataclass(frozen=True)
class Curve:
    p: int
    a: int
    b: int
    n: int
    generator: tuple[int, int]

    def add(self, left: Point, right: Point) -> Point:
        if left is None or right is None:
            return left or right
        x, y = left
        u, v = right
        if x == u:
            if y != v or y == 0:
                return None
            slope = (3 * x * x + self.a) * pow(2 * y, -1, self.p)
        else:
            slope = (v - y) * pow(u - x, -1, self.p)
        slope %= self.p
        z = (slope * slope - x - u) % self.p
        return z, (slope * (x - z) - y) % self.p

    def multiply(self, k: int, point: Point) -> Point:
        result = None
        for bit in bin(k % self.n)[2:]:
            result = self.add(result, result)
            if bit == "1":
                result = self.add(result, point)
        return result


K1 = Curve(
    2**256 - 2**32 - 977,
    0,
    7,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
)
P256 = Curve(
    2**256 - 2**224 + 2**192 + 2**96 - 1,
    -3,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    (
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
)


@lru_cache(maxsize=128)
def valid_signature(key: bytes, digest: bytes, signature: bytes) -> bool:
    z = int.from_bytes(digest)
    r, s = int.from_bytes(signature[:32]), int.from_bytes(signature[32:])
    if len(key) == 64:
        curve = P256
        x, y = int.from_bytes(key[:32]), int.from_bytes(key[32:])
        if not (0 < r < curve.n and 0 < s < curve.n and z % curve.n):
            return False
        if x >= curve.p or y >= curve.p or (y * y - x**3 - curve.a * x - curve.b) % curve.p:
            return False
        inv = pow(s, -1, curve.n)
        point = curve.add(curve.multiply(z * inv, curve.generator), curve.multiply(r * inv, (x, y)))
        return point is not None and point[0] % curve.n == r

    # EIP-2098 recovery Q = (sR - zG) / r.
    parity, s = divmod(s, 1 << 255)
    if not (0 < r < K1.n and 0 < s <= K1.n // 2 and z % K1.n):
        return False
    square = (r**3 + 7) % K1.p
    y = pow(square, (K1.p + 1) // 4, K1.p)
    if y * y % K1.p != square:
        return False
    if y % 2 != parity:
        y = K1.p - y
    inv = pow(r, -1, K1.n)
    point = K1.add(K1.multiply(s * inv, (r, y)), K1.multiply(-z * inv, K1.generator))
    return point is not None and keccak(word(point[0]) + word(point[1]))[12:] == key


class Cursor:
    """Bounded reader for the compact native encodings in specification 5.6."""

    def __init__(self, data: bytes, check: str):
        self.data = data
        self.check = check
        self.pos = 0

    def take(self, n: int) -> bytes:
        start = self.pos
        self.pos += n
        require(self.pos <= len(self.data), self.check + ".length")
        return self.data[start : self.pos]

    def expect(self, data: bytes, field: str) -> None:
        require(self.take(len(data)) == data, self.check + "." + field)

    def number(self, n: int) -> int:
        return int.from_bytes(self.take(n))

    def end(self) -> None:
        require(self.pos == len(self.data), self.check + ".trailing")

    def key(self) -> bytes:
        kind = self.number(1)
        require(1 <= kind <= 4, self.check + ".kind")
        key = self.take(64 if kind <= 2 else 20)
        require(any(key), self.check + ".key")
        return bytes([kind]) + key

    def signature(self, key: bytes) -> bytes:
        start = self.pos
        if key[0] == 2:
            auth = self.take(self.number(1))
            require(len(auth) >= 37 and auth[32] & 5 == 5, self.check + ".authenticator")
            length = self.number(2)
            require(length <= 1966, self.check + ".client")
            self.take(length)
        self.take(64)
        return self.data[start : self.pos]


def wrap(account: bytes, struct: bytes) -> bytes:
    return keccak(b"\x19\x00" + account + struct)


def authenticate(account: bytes, key: bytes, sig: bytes, digest: bytes, typed: bytes, check: str) -> None:
    if key[0] == 4:
        separator = keccak(DOMAIN_TYPEHASH + tag("Glaux") + tag("1") + account.rjust(32, b"\0"))
        digest = keccak(b"\x19\x01" + separator + typed)
    if key[0] == 2:
        auth = sig[1 : 1 + sig[0]]
        client_fields = sig[3 + sig[0] : -64]
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=")
        client = b'{"type":"webauthn.get","challenge":"' + challenge + b'",' + client_fields + b"}"
        digest = hashlib.sha256(auth + hashlib.sha256(client).digest()).digest()
    require(valid_signature(key[1:], digest, sig[-64:]), check + ".signature")


@dataclass(frozen=True)
class Config:
    keys: tuple[bytes, ...]
    root: bytes
    salt: bytes
    update: int

    def x(self) -> bytes:
        return commit_x(self.root, self.salt)

    def slots(self) -> bytes:
        return b"".join(map(keccak, self.keys))

    def commitment(self) -> bytes:
        return commit_c(self.slots(), self.x())


CONFIGURED = tag("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)")
CHANGED = tag("KeyChanged(uint16,uint8,uint8,bytes32,bytes32)")
DISCOVER = tag("Discover(bytes32)")
BAD_CONFIG = hx(tag("BadConfig()")[:4])
# Providers report an eth_call revert as code 3 or as a server error with revert data.
REVERT_ERROR_CODES = (3, -32000, -32015)
Event = tuple[list[bytes], bytes]


def birth(data: bytes, account: bytes) -> tuple[Config, list[Event]]:
    cur = Cursor(data, "birth")
    cur.expect(b"\x04", "seats")
    slots = cur.take(128)
    epoch = cur.number(4)
    ids = [cur.take(32) for _ in range(4)]
    fingerprints = [key for key in ids if key != ZERO]
    require(len(set(fingerprints)) == len(fingerprints) and epoch == int(bool(fingerprints)), "birth.reserve")
    root = pq_root(epoch, ids)
    cur.expect(ZERO, "salt")
    proofs = []
    for _ in range(4):
        key = cur.key()
        proofs.append((key, cur.signature(key)))
    config = Config(tuple(key for key, _ in proofs), root, ZERO, 0)
    require(config.slots() == slots, "birth.slots")
    commitment = config.commitment()
    for i, (key, sig) in enumerate(proofs):
        struct = keccak(BIRTH_TYPEHASH + commitment + word(i) + keccak(key))
        authenticate(account, key, sig, wrap(account, struct), struct, f"birth.slot{i}")
    # One proof per nonzero fingerprint in ascending seat order: index, public key, fixed-length signature.
    for i, fingerprint in enumerate(ids):
        if fingerprint != ZERO:
            require(cur.number(1) == i, "birth.fingerprint")
            public_key = cur.take(verify_address.PK_LEN)
            require(keccak(public_key) == fingerprint, "birth.fingerprint")
            signature = cur.take(verify_address.SIG_LEN)
            struct = keccak(verify_address.BIRTHPQ + commitment + word(i) + fingerprint)
            require(verify_address.slh_verify(public_key, wrap(account, struct), signature), "birth.reserve_proof")
    cur.end()
    events = [([CONFIGURED], word(4) + slots + word(epoch) + b"".join(ids) + ZERO)]
    events.extend(([DISCOVER, keccak(key)], b"") for key in config.keys)
    return config, events


def voters(cur: Cursor, config: Config, start: int) -> list[tuple[int, bytes, bytes]]:
    cur.expect(bytes([16 + start + 4 * (start + 1)]), "voters")
    seats = range(start, start + 2)
    for i, key in enumerate(config.keys):
        cur.expect(key if i in seats else keccak(key), "opening")
    cur.expect(config.x(), "opening")
    return [(i, config.keys[i], cur.signature(config.keys[i])) for i in seats]


def operation(account: bytes, family: str, args: bytes, votes: list, check: str) -> tuple[bytes, bytes]:
    struct = keccak(TYPEHASHES[family] + args)
    digest = wrap(account, struct)
    for i, key, sig in votes:
        seat = word(i) + keccak(key)
        vote = keccak(VOTE_TYPEHASH + digest + seat)
        typed = keccak(VOTE_TYPEHASHES[family] + args + seat)
        authenticate(account, key, sig, wrap(account, vote), typed, f"{check}.slot{i}")
    return digest, struct


def replace(cur: Cursor, account: bytes, config: Config) -> tuple[Config, list[Event]]:
    index = config.update
    votes = voters(cur, config, 2)
    cur.expect(bytes([1, index]) + config.root + config.salt, "replace")
    salt = cur.take(32)
    key = cur.key()
    sig = cur.signature(key)
    cur.end()
    subject = keccak(key)
    args = word(index + 1) + word(1) + word(index) + subject + salt
    digest, struct = operation(account, "Config", args, votes, cur.check)
    authenticate(account, key, sig, digest, struct, cur.check + ".possession")
    keys = list(config.keys)
    keys[index] = key
    return Config(tuple(keys), config.root, salt, index + 1), [([CHANGED], args), ([DISCOVER, subject], b"")]


def spend(cur: Cursor, account: bytes, config: Config, chain_id: int, nonce: int) -> Event:
    expiry = cur.number(5)
    require(expiry > 0, cur.check + ".expiry")
    votes = voters(cur, config, 0)
    calls = []
    for _ in range(cur.number(1)):
        to = cur.take(20)
        value = cur.take(cur.number(1))
        gas = cur.number(4)
        require(len(value) <= 32 and not value.startswith(b"\0") and gas > 0, cur.check + ".call")
        payload = cur.take(cur.number(3))
        calls.append(keccak(CALL_TYPEHASH + to.rjust(32, b"\0") + value.rjust(32, b"\0") + word(gas) + keccak(payload)))
    cur.end()
    require(bool(calls), cur.check + ".calls")
    args = word(chain_id) + word(nonce) + word(expiry) + keccak(b"".join(calls))
    digest, _ = operation(account, "Spend", args, votes, cur.check)
    return [digest], b""


def checksum(obj: Any) -> str:
    try:
        data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    except RecursionError as exc:
        raise Failure("bundle.depth") from exc
    return hashlib.sha256(data).hexdigest()


def logs(receipt: dict, check: str) -> list[tuple[bytes, list[bytes], bytes]]:
    items = receipt.get("logs")
    require(isinstance(items, list), check)
    result = []
    for log in items:
        require(isinstance(log, dict) and log.get("removed", False) is False, check)
        for key in ("transactionHash", "blockNumber", "blockHash"):
            require(key not in log or log[key] == receipt[key], check + "." + key)
        topics = log.get("topics")
        require(isinstance(topics, list) and len(topics) <= 4, check + ".topics")
        result.append(
            (raw(log.get("address"), check, 20), [raw(t, check, 32) for t in topics], raw(log.get("data"), check))
        )
    return result


def transaction(tx: dict, target: bytes, check: str, previous: int, seen: set[bytes]) -> int:
    fields(tx, ("input", "receipt", "sha256", "after"), check, ("trace",))
    receipt = tx["receipt"]
    require(isinstance(receipt, dict), check + ".receipt")
    require(receipt.get("status") == "0x1", check + ".status")
    require(raw(receipt.get("to"), check + ".to", 20) == target, check + ".to")
    for key in ("transactionHash", "blockHash"):
        digest = raw(receipt.get(key), check + "." + key, 32)
        require(digest != ZERO and digest not in seen, check + "." + key)
        seen.add(digest)
    block = quantity(receipt.get("blockNumber"), check + ".blockNumber")
    require(block > previous, check + ".order")
    if "trace" in tx:
        require(isinstance(tx["trace"], (dict, list)) and bool(tx["trace"]), check + ".trace")
    evidence = {k: tx[k] for k in ("input", "receipt", "trace") if k in tx}
    require(checksum(evidence) == tx["sha256"], check + ".sha256")
    return block


def declarations(bundle: dict) -> dict[str, bytes]:
    """Validate metadata and transaction envelopes before decoding any calldata."""
    fields(
        bundle,
        ("schema", "canonical", "signer_class", "limits", "manifest", "origin", "lagging"),
        "bundle",
        ("chain_pair",),
    )
    require(bundle["schema"] == SCHEMA, "schema")
    require(bundle["canonical"] is False, "canonical")
    require(bundle["signer_class"] in ("software", "hardware"), "signer_class")
    fields(bundle["limits"], LIMITS, "limits")
    for key in LIMITS:
        require(bundle["limits"][key] is True, "limits." + key)
    pair = bundle.get("chain_pair", list(NETWORKS))
    require(
        isinstance(pair, list)
        and len(pair) == 2
        and pair[0] != pair[1]
        and all(type(n) is int and 1 < n < 2**256 for n in pair),
        "chain_pair",
    )
    manifest = bundle["manifest"]
    fields(manifest, ROLES, "manifest")
    addresses = {}
    for role in ROLES:
        node = manifest[role]
        check = "manifest." + role
        fields(node, ("address", "runtime_codehash"), check)
        address = raw(node["address"], check + ".address", 20)
        require(any(address) and address not in addresses.values(), check + ".address")
        addresses[role] = address
        codehash = raw(node["runtime_codehash"], check + ".runtime_codehash", 32)
        require(codehash not in (ZERO, keccak(b"")), check + ".runtime_codehash")

    seen = set()
    for side, chain_id, steps in (("origin", pair[0], ORIGIN), ("lagging", pair[1], LAGGING)):
        chain = bundle[side]
        fields(chain, ("chainId", "account", "codehashes", "pre_delivery_code", "balance", "negative", *steps), side)
        require(type(chain["chainId"]) is int and chain["chainId"] == chain_id, side + ".chainId")
        account = raw(chain["account"], side + ".account", 20)
        require(account not in addresses.values() and any(account), side + ".create2")
        fields(chain["codehashes"], ROLES, side + ".codehashes")
        for role in ROLES:
            require(chain["codehashes"][role] == manifest[role]["runtime_codehash"], side + ".codehashes." + role)
        require(chain["pre_delivery_code"] == "0x", side + ".pre_delivery_code")
        quantity(chain["balance"], side + ".balance")
        previous = 0
        for step in steps:
            target = addresses["Entry"] if step in ("birth", "delivery") else account
            previous = transaction(chain[step], target, side + "." + step, previous, seen)

        negative = chain["negative"]
        fields(negative, ("blockNumber", "input", "revertData"), side + ".negative")
        require(negative["blockNumber"] == hex(previous), side + ".negative.blockNumber")
        require(negative["input"] == bundle["origin"]["initial_spend"]["input"], side + ".negative.input")
        require(negative["revertData"] == BAD_CONFIG, side + ".negative.revertData")
    return addresses


def check_manifest(path: Path, manifest: dict) -> None:
    """Pin all six roles to a release DAG or an independently supplied six-role map."""
    try:
        data = path.read_bytes()
    except (OSError, ValueError) as exc:
        raise Failure("manifest.read") from exc
    pins = strict_json(data, "manifest.json")
    require(isinstance(pins, dict), "manifest.pins")
    if "nick_dag" in pins or "schema" in pins:
        # Validate the full release, including repeated addresses and hashes, before projecting its nodes.
        require(pins.get("schema") == "create2-dag-manifest/1", "manifest.schema")
        try:
            verify_address.read_manifest(data, verify_address.Bindings(), allow_noncanonical=True)
        except (ValueError, KeyError, RecursionError) as exc:
            raise Failure("manifest.release") from exc
        pins = {verify_address.ADDRESS_ROLE[node["role"]]: node for node in pins["nick_dag"]["nodes"]}
    else:
        fields(pins, ROLES, "manifest.pins")
        for role in ROLES:
            fields(pins[role], ("address", "runtime_codehash"), "manifest.pins." + role)
    for role in ROLES:
        for field in ("address", "runtime_codehash"):
            value = pins[role][field]
            require(isinstance(value, str) and value.lower() == manifest[role][field], f"manifest.{role}.{field}")


def check_step(tx: dict, account: bytes, config: Config, nonce: int, events: list[Event], check: str) -> None:
    emitted = logs(tx["receipt"], check + ".logs")
    require([(topics, data) for addr, topics, data in emitted if addr == account] == events, check + ".events")
    after = tx["after"]
    fields(after, ("commitment", "pqRoot", "updateNonce", "nonce"), check + ".after")
    for key, value in (
        ("commitment", hx(config.commitment())),
        ("pqRoot", hx(config.root)),
        ("updateNonce", config.update),
        ("nonce", nonce),
    ):
        require(type(after[key]) is type(value) and after[key] == value, check + ".after." + key)


def verify(bundle: dict) -> None:
    """Authenticate origin operations once and require their exact replay in the delivery."""
    addresses = declarations(bundle)
    origin, lagging = bundle["origin"], bundle["lagging"]
    account = raw(origin["account"], "origin.account", 20)
    require(account == raw(lagging["account"], "lagging.account", 20), "lagging.create2")

    def read(side: str, step: str) -> Cursor:
        check = side + "." + step
        return Cursor(raw(bundle[side][step]["input"], check + ".input"), check)

    entry = read("origin", "birth")
    initial = entry.take(32)
    config, birth_events = birth(entry.take(entry.number(2)), account)
    entry.end()
    require(initial == config.commitment(), "origin.birth.commitment")
    require(account == create2(initial, keccak(clone_init(addresses["I"]))), "origin.create2")
    # Key material ignores the kind byte, as GlauxCodec.sameKey does.
    materials = {key[1:] for key in config.keys}
    require(len(materials) == 4, "birth.distinct")
    check_step(origin["birth"], account, config, 0, birth_events, entry.check)

    first = read("origin", "initial_spend")
    first.expect(SEL_SPEND, "selector")
    event = spend(first, account, config, origin["chainId"], 0)
    check_step(origin["initial_spend"], account, config, 1, [event], first.check)

    history = b""
    replay_events = birth_events.copy()
    for step in ("replace_a", "replace_b"):
        cur = read("origin", step)
        cur.expect(SEL_CONFIG, "selector")
        history += cur.data[4:]
        config, events = replace(cur, account, config)
        replay_events.extend(events)
        materials.update(key[1:] for key in config.keys)
        require(len(materials) == 4 + config.update, cur.check + ".distinct")
        check_step(origin[step], account, config, 1, events, cur.check)

    current = read("origin", "spend")
    current.expect(SEL_SPEND, "selector")
    event = spend(current, account, config, origin["chainId"], 1)
    check_step(origin["spend"], account, config, 2, [event], current.check)

    delivery = read("lagging", "delivery")
    delivery.expect(entry.data, "birth")
    delivery.expect(SEL_UPDATE_SPEND + b"\x02" + history, "history")
    event = spend(delivery, account, config, lagging["chainId"], 0)
    check_step(lagging["delivery"], account, config, 1, replay_events + [event], delivery.check)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any) -> None:
        return None


def rpc(url: str, method: str, params: list, check: str, *, replay: bool = False) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    try:
        request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        opener = urllib.request.build_opener(NoRedirect)
        with opener.open(request, timeout=20) as reply:
            require(reply.status == 200 and reply.geturl() == url, check + ".http")
            data = reply.read(MAX_REPLY + 1)
        require(len(data) <= MAX_REPLY, check + ".size")
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise Failure(check + ".http") from exc
    response = strict_json(data, check + ".json")
    require(
        isinstance(response, dict)
        and response.get("jsonrpc") == "2.0"
        and type(response.get("id")) is int
        and response["id"] == 1,
        check + ".rpc",
    )
    if replay:
        error = response.get("error")
        require(
            "result" not in response
            and isinstance(error, dict)
            and type(error.get("code")) is int
            and error["code"] in REVERT_ERROR_CODES
            and error.get("data") == BAD_CONFIG,
            check + ".revert",
        )
        return None
    require("result" in response and "error" not in response and response["result"] is not None, check + ".result")
    return response["result"]


def live(bundle: dict, side: str, url: str) -> None:
    """Reconcile the validated transcript against the operator-selected archive."""
    chain = bundle[side]
    account = chain["account"]
    manifest = bundle["manifest"]
    steps = ORIGIN if side == "origin" else LAGGING
    prefix = "rpc." + side + "."
    require(rpc(url, "eth_chainId", [], prefix + "chainId") == hex(chain["chainId"]), prefix + "chainId")
    parent = hex(int(chain[steps[0]]["receipt"]["blockNumber"], 16) - 1)
    code = rpc(url, "eth_getCode", [account, parent], prefix + "pre_delivery_code")
    require(code == "0x", prefix + "pre_delivery_code")
    balance = rpc(url, "eth_getBalance", [account, parent], prefix + "balance")
    require(balance == chain["balance"], prefix + "balance")
    runtime = clone_init(raw(manifest["I"]["address"], "manifest.I", 20))[10:]
    for step in steps:
        check = prefix + step
        tx = chain[step]
        receipt = tx["receipt"]
        tx_hash = receipt["transactionHash"]
        block = receipt["blockNumber"]
        actual = rpc(url, "eth_getTransactionReceipt", [tx_hash], check + ".receipt")
        require(isinstance(actual, dict), check + ".receipt")
        for key in ("status", "transactionHash", "blockNumber", "blockHash", "to"):
            require(actual.get(key) == receipt[key], check + "." + key)
        require(logs(actual, check + ".logs") == logs(receipt, check + ".logs"), check + ".logs")
        # A provider may add fields, but must corroborate every recorded receipt field.
        for key in receipt.keys() - {"logs"}:
            require(key in actual and actual[key] == receipt[key], check + ".receipt")
        for expected_log, actual_log in zip(receipt["logs"], actual["logs"], strict=True):
            require(all(k in actual_log and actual_log[k] == v for k, v in expected_log.items()), check + ".logs")
        transaction_data = rpc(url, "eth_getTransactionByHash", [tx_hash], check + ".transaction")
        require(isinstance(transaction_data, dict), check + ".transaction")
        for key, expected in (
            ("hash", tx_hash),
            ("to", receipt["to"]),
            ("blockHash", receipt["blockHash"]),
            ("blockNumber", block),
            ("input", tx["input"]),
        ):
            require(transaction_data.get(key) == expected, check + ".transaction." + key)

        for role in ROLES:
            node = manifest[role]
            pin = check + ".code." + role
            code = raw(rpc(url, "eth_getCode", [node["address"], block], pin), pin)
            require(bool(code) and keccak(code) == raw(node["runtime_codehash"], pin, 32), pin)
        require(rpc(url, "eth_getCode", [account, block], check + ".clone") == hx(runtime), check + ".clone")
        after = tx["after"]
        # ANCHORED and ROTATED hold from the birth receipt on; see state_word.
        commitment = raw(after["commitment"], check + ".commitment", 32)
        state = hx(state_word(commitment, after["updateNonce"], after["nonce"]))
        for name, expected in (("state", state), ("pqRoot", after["pqRoot"])):
            call = {"to": account, "data": hx(VIEWS[name])}
            require(rpc(url, "eth_call", [call, block], check + "." + name) == expected, check + "." + name)
    negative = chain["negative"]
    probe = {"to": account, "data": negative["input"]}
    rpc(url, "eth_call", [probe, negative["blockNumber"]], prefix + "negative", replay=True)


def validate_url(url: str) -> None:
    try:
        parsed = urllib.parse.urlsplit(url)
        local = parsed.hostname in ("127.0.0.1", "::1", "localhost")
        require(parsed.scheme == "https" or (local and parsed.scheme == "http"), "args.url")
        require(
            bool(parsed.hostname)
            and parsed.port != 0
            and parsed.username is None
            and not parsed.fragment
            and all(32 < ord(c) < 127 for c in url),
            "args.url",
        )
    except ValueError as exc:
        raise Failure("args.url") from exc


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise Failure("args.usage")


def main(argv: list[str] | None = None) -> int:
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument(
        "--manifest",
        type=Path,
        action=verify_address.Once,
        help="Pin addresses and runtime hashes to a trusted release manifest or six-role map.",
    )
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--rpc-origin")
    parser.add_argument("--rpc-lagging")
    try:
        args = parser.parse_args(argv)
        urls = (args.rpc_origin, args.rpc_lagging)
        if args.offline:
            require(urls == (None, None), "args.mode")
        else:
            require(all(urls), "args.mode")
            for url in urls:
                validate_url(url)
        try:
            bundle = strict_json(args.bundle.read_bytes(), "bundle.json")
        except (OSError, ValueError) as exc:
            raise Failure("bundle.read") from exc
        verify(bundle)
        if args.manifest is not None:
            check_manifest(args.manifest, bundle["manifest"])
        if not args.offline:
            live(bundle, "origin", urls[0])
            live(bundle, "lagging", urls[1])
    except Failure as exc:
        print(json.dumps({"ok": False, "check": str(exc)}), file=sys.stderr)
        return 2 if str(exc).startswith("args.") else 1
    print(
        json.dumps(
            {
                "ok": True,
                "mode": "offline" if args.offline else "rpc",
                "canonical": False,
                "manifest": bundle["manifest"],
                "deployment_pinned": args.manifest is not None,
                "signer_class": bundle["signer_class"],
                "account": bundle["origin"]["account"],
                "chain_pair": [bundle[s]["chainId"] for s in ("origin", "lagging")],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
