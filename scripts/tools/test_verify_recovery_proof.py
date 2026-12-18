"""Synthetic recovery transcripts, checked-in contract vectors and HTTP JSON-RPC tests.

No network or testnet artifacts. Contract vectors are read from test/vectors in this repository.
"""

import base64
import contextlib
import copy
import functools
import hashlib
import io
import json
import re
import socket
import tempfile
import threading
import unittest
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from scripts.oracle.glaux_oracle import slh as oracle_slh
from scripts.tools import verify_recovery_proof as proof
from scripts.tools.verify_recovery_proof import K1, P256, ZERO, hx, keccak, tag, word

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "test" / "vectors"
RUNTIMES = {role: bytes.fromhex("602a60005260206000f3") + role.encode() for role in proof.ROLES}
SLH_SIG_LEN = 7856

# Encodings are restated here rather than imported, so the fixture does not reuse the verifier's constants.
PARAMS = {
    "Config": "uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt",
    "Spend": "uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash",
}
BIRTH = tag("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
BIRTH_PQ = tag("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
VOTE = tag("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)")
CALL = tag("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
EIP712_DOMAIN = tag("EIP712Domain(string name,string version,address verifyingContract)")


def seal(tx):
    evidence = {k: v for k, v in tx.items() if k != "after" and k != "sha256"}
    tx["sha256"] = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def ephemeral(digest):
    # Small public nonces are only suitable for a deterministic test.
    return 10 + int.from_bytes(digest[:2])


def k1_sign(secret, digest):
    """EIP-2098 compact secp256k1 signature with low s."""
    k = ephemeral(digest)
    r, y = K1.multiply(k, K1.generator)
    s = (int.from_bytes(digest) + r * secret) * pow(k, -1, K1.n) % K1.n
    parity = y % 2
    if s > K1.n // 2:
        s = K1.n - s
        parity ^= 1
    return word(r) + word(s + (parity << 255))


def p256_sign(secret, digest):
    k = ephemeral(digest)
    r = P256.multiply(k, P256.generator)[0] % P256.n
    s = (int.from_bytes(digest) + r * secret) * pow(k, -1, P256.n) % P256.n
    return word(r) + word(s)


@dataclass(frozen=True)
class Signer:
    """Disposable signer of one key kind. A `fault` corrupts what it signs, only at the named `stage`.

    Stages are `birth`, `vote` and `possession`. Faults are `digest` (sign another digest), `challenge`
    (WebAuthn challenge over another digest), `domain` (EIP-712 domain of another account) and `signer`
    (another private key).
    """

    kind: int
    secret: int
    flags: int = 0x05
    fault: str | None = None
    stage: str = "birth"

    def key(self):
        if self.kind <= 2:
            x, y = P256.multiply(self.secret, P256.generator)
            return bytes([self.kind]) + word(x) + word(y)
        x, y = K1.multiply(self.secret, K1.generator)
        return bytes([self.kind]) + keccak(word(x) + word(y))[12:]

    def sign(self, account, digest, typed, stage):
        fault = self.fault if stage == self.stage else None
        secret = self.secret + 1 if fault == "signer" else self.secret
        if fault == "digest":
            digest = keccak(digest)
        if self.kind == 4:
            domain = tag("synthetic other account")[12:] if fault == "domain" else account
            separator = keccak(EIP712_DOMAIN + tag("Glaux") + tag("1") + bytes(12) + domain)
            return k1_sign(secret, keccak(b"\x19\x01" + separator + typed))
        if self.kind == 3:
            return k1_sign(secret, digest)
        if self.kind == 1:
            return p256_sign(secret, digest)
        auth = hashlib.sha256(b"example.invalid").digest() + bytes([self.flags]) + bytes(4)
        fields = b'"origin":"https://example.invalid"'
        challenge = base64.urlsafe_b64encode(keccak(digest) if fault == "challenge" else digest).rstrip(b"=")
        client = b'{"type":"webauthn.get","challenge":"' + challenge + b'",' + fields + b"}"
        message = hashlib.sha256(auth + hashlib.sha256(client).digest()).digest()
        return bytes([len(auth)]) + auth + len(fields).to_bytes(2, "big") + fields + p256_sign(secret, message)


def k1_signers():
    """Seats A to D are numbers 1 to 4, replacements E and F are 5 and 6."""
    return {n: Signer(3, n) for n in range(1, 7)}


def mixed_signers():
    """Every advertised kind signs a birth proof and votes. E (kind 4) and F (kind 2) also prove possession."""
    return {
        1: Signer(1, 101),
        2: Signer(2, 102),
        3: Signer(4, 103),
        4: Signer(3, 104),
        5: Signer(4, 105),
        6: Signer(2, 106),
    }


@functools.cache
def reserve_key(index):
    return oracle_slh.keypair(bytes([index + 1]) * 48)


@functools.cache
def reserve_proof(index, digest):
    secret, public = reserve_key(index)
    return bytes([index]) + public + oracle_slh.sign(secret, digest)


def fixture(signers=None, *, account=None, reserve=None, tail=None, epoch=None, manifest=None):
    """Build compact calldata and logs from disposable test keys.

    `account` replaces the CREATE2 address and every signature is made for it. `reserve` maps seat indices to
    reserve public keys. `tail` and `epoch` replace the encoded reserve proofs and reserve epoch.
    """
    signers = signers or k1_signers()
    reserve = reserve or {}
    manifest = manifest or {
        role: {"address": hx(tag("synthetic node " + role)[12:]), "runtime_codehash": hx(keccak(code))}
        for role, code in RUNTIMES.items()
    }
    keys = {n: signer.key() for n, signer in signers.items()}
    ids = [keccak(reserve[i]) if i in reserve else ZERO for i in range(4)]
    epoch = int(bool(reserve)) if epoch is None else epoch
    root = keccak(b"\x12" + epoch.to_bytes(4, "big") + b"".join(ids)) if reserve else ZERO

    def slots(seats):
        return b"".join(keccak(keys[n]) for n in seats)

    def opening_x(salt):
        return keccak(b"\x11" + root + salt)

    def commitment(seats, salt):
        return keccak(b"\x10\x04" + slots(seats) + opening_x(salt))

    seats = [1, 2, 3, 4]
    initial = commitment(seats, ZERO)
    if account is None:
        init = proof.clone_init(bytes.fromhex(manifest["I"]["address"][2:]))
        account = keccak(b"\xff" + proof.NICK + initial + keccak(init))[12:]

    def wrap(struct):
        return keccak(b"\x19\x00" + account + struct)

    def sign(n, digest, typed, stage):
        return signers[n].sign(account, digest, typed, stage)

    def pair(indices, family, args, salt):
        """Opening and two votes on one operation, with the operation digest and struct hash."""
        struct = keccak(tag(f"Glaux{family}({PARAMS[family]})") + args)
        message = wrap(struct)
        vote_type = tag(f"Glaux{family}Vote({PARAMS[family]},uint8 voterIndex,bytes32 voterSlotHash)")
        opening = bytes([0x14 if indices == (0, 1) else 0x1E])
        opening += b"".join(keys[n] if i in indices else keccak(keys[n]) for i, n in enumerate(seats))
        opening += opening_x(salt)
        for i in indices:
            seat = word(i) + keccak(keys[seats[i]])
            typed = keccak(vote_type + args + seat)
            opening += sign(seats[i], wrap(keccak(VOTE + message + seat)), typed, "vote")
        return opening, message, struct

    def log(topics, data=b""):
        return {"address": hx(account), "topics": list(map(hx, topics)), "data": hx(data), "removed": False}

    def discover(n):
        return log([tag("Discover(bytes32)"), keccak(keys[n])])

    def chain(chain_id):
        return {
            "chainId": chain_id,
            "account": hx(account),
            "pre_delivery_code": "0x",
            "balance": hex(10**15),
            "codehashes": {role: node["runtime_codehash"] for role, node in manifest.items()},
        }

    origin, lagging = map(chain, proof.NETWORKS)
    salt = ZERO

    def record(chain_data, name, block, data, events, update, nonce):
        label = "synthetic " + name
        target = manifest["Entry"]["address"] if name in ("birth", "delivery") else hx(account)
        receipt = {
            "blockNumber": hex(block),
            "blockHash": hx(tag(label + " block")),
            "transactionHash": hx(tag(label + " transaction")),
            "status": "0x1",
            "to": target,
            "logs": events,
        }
        after = {"commitment": hx(commitment(seats, salt)), "pqRoot": hx(root), "updateNonce": update, "nonce": nonce}
        tx = {"input": hx(data), "receipt": receipt, "after": after}
        seal(tx)
        chain_data[name] = tx

    def spend(chain_id, nonce):
        expiry = 2**40 - 1
        to = tag("synthetic recipient")[12:]
        calls_hash = keccak(keccak(CALL + bytes(12) + to + word(1) + word(50000) + keccak(b"")))
        args = word(chain_id) + word(nonce) + word(expiry) + calls_hash
        opening, message, _ = pair((0, 1), "Spend", args, salt)
        body = expiry.to_bytes(5, "big") + opening
        return body + b"\x01" + to + bytes.fromhex("01010000c350000000"), log([message])

    segment = b"\x04" + slots(seats) + epoch.to_bytes(4, "big") + b"".join(ids) + ZERO
    for i, n in enumerate(seats):
        struct = keccak(BIRTH + initial + word(i) + keccak(keys[n]))
        segment += keys[n] + sign(n, wrap(struct), struct, "birth")
    if tail is None:
        for i in sorted(reserve):
            segment += reserve_proof(i, wrap(keccak(BIRTH_PQ + initial + word(i) + ids[i])))
    else:
        segment += tail
    entry = initial + len(segment).to_bytes(2, "big") + segment
    configured = word(4) + slots(seats) + word(epoch) + b"".join(ids) + ZERO
    events = [log([proof.CONFIGURED], configured), *map(discover, seats)]
    record(origin, "birth", 101, entry, events.copy(), 0, 0)
    body, event = spend(11155111, 0)
    first = bytes.fromhex("d8e7e184") + body
    record(origin, "initial_spend", 102, first, [event], 0, 1)
    history = b""
    for i, name in enumerate(("replace_a", "replace_b")):
        n = 5 + i
        new_salt = word(n)
        args = word(i + 1) + word(1) + word(i) + keccak(keys[n]) + new_salt
        opening, message, struct = pair((2, 3), "Config", args, salt)
        update = opening + bytes([1, i]) + root + salt + new_salt + keys[n] + sign(n, message, struct, "possession")
        seats[i] = n
        salt = new_salt
        changes = [log([proof.CHANGED], args), discover(n)]
        record(origin, name, 103 + i, bytes.fromhex("7cee514a") + update, changes, i + 1, 1)
        history += update
        events.extend(changes)
    body, event = spend(11155111, 1)
    record(origin, "spend", 105, bytes.fromhex("d8e7e184") + body, [event], 2, 2)
    body, event = spend(421614, 0)
    record(lagging, "delivery", 201, entry + bytes.fromhex("d1f6a4a302") + history + body, events + [event], 2, 1)
    for item, block in ((origin, 105), (lagging, 201)):
        item["negative"] = {"blockNumber": hex(block), "input": hx(first), "revertData": "0x07cc321c"}
    return {
        "schema": "glaux.recovery-proof.v1",
        "canonical": False,
        "signer_class": "software",
        "limits": dict.fromkeys(proof.LIMITS, True),
        "manifest": manifest,
        "origin": origin,
        "lagging": lagging,
    }


class RpcHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        result = self.server.answer(self.path[1:], req["method"], req["params"])
        data = json.dumps({"id": req["id"], "jsonrpc": "2.0", **result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextlib.contextmanager
def mock_server(answer):
    """Run real HTTP over private socket pairs, including in sandboxes that deny TCP bind."""
    with HTTPServer(("127.0.0.1", 0), RpcHandler, bind_and_activate=False) as server:
        server.answer = answer
        threads = []

        def connect(connection):
            client, peer = socket.socketpair()
            client.settimeout(5)
            thread = threading.Thread(target=server.process_request, args=(peer, ("127.0.0.1", 0)))
            threads.append(thread)
            thread.start()
            connection.sock = client

        with patch("http.client.HTTPConnection.connect", connect), patch("urllib.request.getproxies", dict):
            yield
        for thread in threads:
            thread.join()


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.example = fixture()

    def setUp(self):
        self.use(copy.deepcopy(self.example))
        self.calls = []
        self.fault = None
        self.replay_error = None

    def use(self, bundle):
        self.bundle = bundle
        self.origin = bundle["origin"]
        self.lagging = bundle["lagging"]

    def check_cli(self, failure=None, *, live=False, data=None, manifest=None):
        args = ["--offline"]
        if live:
            args = ["--rpc-origin", "http://127.0.0.1/origin", "--rpc-lagging", "http://127.0.0.1/lagging"]
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.json"
            path.write_bytes(data if data is not None else json.dumps(self.bundle).encode())
            if manifest is not None:
                pins = Path(directory) / "manifest.json"
                pins.write_bytes(manifest if isinstance(manifest, bytes) else json.dumps(manifest).encode())
                args.extend(["--manifest", str(pins)])
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = proof.main(["--bundle", str(path), *args])
        if failure is None:
            self.assertEqual(status, 0, err.getvalue())
            result = json.loads(out.getvalue())
            self.assertTrue(result["ok"])
            self.assertEqual(result["mode"], "rpc" if live else "offline")
            self.assertEqual(result["manifest"], self.bundle["manifest"])
            self.assertIs(result["deployment_pinned"], manifest is not None)
        else:
            self.assertEqual(status, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(json.loads(err.getvalue()), {"ok": False, "check": failure})

    def test_offline(self):
        with patch("urllib.request.build_opener", side_effect=AssertionError):
            self.check_cli()

    def test_manifest_pins_every_address_and_hash_before_rpc(self):
        self.check_cli(manifest=self.bundle["manifest"])
        with patch("urllib.request.build_opener", side_effect=AssertionError):
            for role in proof.ROLES:
                for field, size in (("address", 20), ("runtime_codehash", 32)):
                    with self.subTest(role=role, field=field):
                        pins = copy.deepcopy(self.bundle["manifest"])
                        pins[role][field] = hx(tag("different pin")[:size])
                        self.check_cli(f"manifest.{role}.{field}", manifest=pins, live=True)

    def test_release_manifest(self):
        release = json.loads((ROOT / "deploy/glaux-k1-testnet-candidate.json").read_bytes())
        pins = {
            "Entry" if node["role"] == "E" else node["role"]: {
                "address": node["address"].lower(),
                "runtime_codehash": node["runtime_codehash"],
            }
            for node in release["nick_dag"]["nodes"]
        }
        self.use(fixture(manifest=pins))
        self.check_cli(manifest=release)
        release["addresses"]["Entry"] = hx(tag("other entry")[12:])
        self.check_cli("manifest.release", manifest=release)

    def test_invalid_manifest(self):
        pins = copy.deepcopy(self.bundle["manifest"])
        del pins["I"]["runtime_codehash"]
        self.check_cli("manifest.pins.I.runtime_codehash", manifest=pins)
        del pins["I"]
        self.check_cli("manifest.pins.I", manifest=pins)
        self.check_cli("manifest.json.duplicate", manifest=b'{"I":{},"I":{}}')
        self.check_cli("manifest.json", manifest=b"")

    def test_ethereum_hash_vectors(self):
        self.assertEqual(hx(keccak(b"")), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(
            hx(keccak(proof.clone_init(bytes(20)))),
            "0x58ec0fd402b18699e6b36778b3fd2cb7cc7f02a7c9afcd1fd0d844efa5ae25f4",
        )

    def test_origin_address_not_create2(self):
        # Every signature, event and state word is valid for this account. Only the CREATE2 derivation rejects it.
        self.use(fixture(account=tag("synthetic non-create2 account")[12:]))
        self.check_cli("origin.create2")

    def test_lagging_address_mismatch(self):
        # A distinct nonzero address passes the envelope checks and reaches the cross-chain address comparison.
        self.lagging["account"] = hx(tag("synthetic lagging account")[12:])
        self.check_cli("lagging.create2")

    def test_zero_lagging_address(self):
        self.lagging["account"] = hx(bytes(20))
        self.check_cli("lagging.create2")

    def test_birth_key_material_distinct(self):
        # Equal key material under different kinds: the slot hashes differ and every proof is valid.
        for changes in ({3: Signer(4, 4)}, {1: Signer(1, 7), 2: Signer(2, 7)}):
            with self.subTest(seats=sorted(changes)):
                self.use(fixture(k1_signers() | changes))
                self.check_cli("birth.distinct")

    def test_replacement_key_material_distinct(self):
        # E reuses retired A, or F reuses active C under another kind. Votes and possession proofs are valid.
        for changes, check in (
            ({5: Signer(3, 1)}, "origin.replace_a.distinct"),
            ({6: Signer(4, 3)}, "origin.replace_b.distinct"),
        ):
            with self.subTest(check=check):
                self.use(fixture(k1_signers() | changes))
                self.check_cli(check)

    def test_every_signer_kind(self):
        signers = mixed_signers()
        self.assertEqual({signer.kind for signer in signers.values()}, {1, 2, 3, 4})
        self.use(fixture(signers))
        self.check_cli()

    def test_p256_raw_rejections(self):
        for stage, check in (("birth", "birth.slot0.signature"), ("vote", "origin.initial_spend.slot0.signature")):
            with self.subTest(stage=stage):
                self.use(fixture(mixed_signers() | {1: Signer(1, 101, fault="digest", stage=stage)}))
                self.check_cli(check)

    def test_webauthn_rejections(self):
        for seat, signer, check in (
            (2, Signer(2, 102, flags=0x01), "birth.authenticator"),
            (2, Signer(2, 102, flags=0x04), "birth.authenticator"),
            (2, Signer(2, 102, fault="challenge"), "birth.slot1.signature"),
            (2, Signer(2, 102, fault="challenge", stage="vote"), "origin.initial_spend.slot1.signature"),
            (6, Signer(2, 106, fault="challenge", stage="possession"), "origin.replace_b.possession.signature"),
        ):
            with self.subTest(seat=seat, signer=signer):
                self.use(fixture(mixed_signers() | {seat: signer}))
                self.check_cli(check)

    def test_eip712_rejections(self):
        for seat, signer, check in (
            (3, Signer(4, 103, fault="domain"), "birth.slot2.signature"),
            (3, Signer(4, 103, fault="domain", stage="vote"), "origin.replace_a.slot2.signature"),
            (3, Signer(4, 103, fault="signer", stage="vote"), "origin.replace_a.slot2.signature"),
            (5, Signer(4, 105, fault="domain", stage="possession"), "origin.replace_a.possession.signature"),
            (5, Signer(4, 105, fault="signer", stage="vote"), "origin.spend.slot0.signature"),
        ):
            with self.subTest(seat=seat, signer=signer):
                self.use(fixture(mixed_signers() | {seat: signer}))
                self.check_cli(check)

    def test_reserve_birth(self):
        reserve = {i: reserve_key(i)[1] for i in (0, 2)}
        self.use(fixture(reserve=reserve))
        self.check_cli()
        ids = b"".join(keccak(reserve[i]) if i in reserve else ZERO for i in range(4))
        root = hx(keccak(b"\x12" + (1).to_bytes(4, "big") + ids))
        for side, step in (("origin", "birth"), ("origin", "spend"), ("lagging", "delivery")):
            self.assertEqual(self.bundle[side][step]["after"]["pqRoot"], root)

    def test_reserve_rejections(self):
        reserve = {i: reserve_key(i)[1] for i in (0, 2)}
        genuine = fixture(reserve=reserve)
        size = 1 + 32 + SLH_SIG_LEN
        tail = data(genuine["origin"]["birth"]["input"])[-2 * size :]
        first, second = tail[:size], tail[size:]
        forged = b"\x01" + bytes(SLH_SIG_LEN - 1)
        cases = (
            ({"tail": second + first}, "birth.fingerprint"),
            ({"tail": b"\0" + tag("unrelated reserve key") + tail[33:]}, "birth.fingerprint"),
            ({"tail": tail[:-1]}, "birth.length"),
            ({"tail": first}, "birth.length"),
            ({"tail": tail + b"\0"}, "birth.trailing"),
            ({"tail": first[:33] + bytes(SLH_SIG_LEN) + second}, "birth.reserve_proof"),
            ({"tail": first[:33] + forged + second}, "birth.reserve_proof"),
            ({"tail": first + second[:33] + forged}, "birth.reserve_proof"),
            ({"epoch": 2, "tail": tail}, "birth.reserve"),
        )
        for case, (changes, check) in enumerate(cases):
            with self.subTest(case=case, check=check):
                self.use(fixture(reserve=reserve, **changes))
                self.check_cli(check)
        self.use(fixture(reserve={0: reserve[0], 1: reserve[0]}, tail=tail))
        self.check_cli("birth.reserve")
        self.use(genuine)
        self.origin["birth"]["after"]["pqRoot"] = hx(ZERO)
        self.check_cli("origin.birth.after.pqRoot")

    def test_lowercase_hex(self):
        for path, check in (
            (("origin", "account"), "origin.account"),
            (("origin", "birth", "receipt", "transactionHash"), "origin.birth.transactionHash"),
            (("manifest", "I", "runtime_codehash"), "manifest.I.runtime_codehash"),
        ):
            with self.subTest(check=check):
                self.use(copy.deepcopy(self.example))
                node = self.bundle
                for key in path[:-1]:
                    node = node[key]
                upper = "0x" + node[path[-1]][2:].upper()
                self.assertNotEqual(upper, node[path[-1]])
                node[path[-1]] = upper
                self.check_cli(check)

    def test_nonce(self):
        after = self.origin["replace_b"]["after"]
        for value in (1, 0, True, 3):
            after["updateNonce"] = value
            self.check_cli("origin.replace_b.after.updateNonce")
        del after["updateNonce"]
        self.check_cli("origin.replace_b.after.updateNonce")

    def test_negative_required_on_both(self):
        for side in ("origin", "lagging"):
            chain = self.bundle[side]
            negative = chain.pop("negative")
            self.check_cli(side + ".negative")
            chain["negative"] = {**negative, "revertData": "0x"}
            self.check_cli(side + ".negative.revertData")
            chain["negative"] = {**negative, "input": self.origin["spend"]["input"]}
            self.check_cli(side + ".negative.input")
            chain["negative"] = negative

    def test_untouched(self):
        self.lagging["pre_delivery_code"] = "0x00"
        self.check_cli("lagging.pre_delivery_code")
        del self.lagging["pre_delivery_code"]
        self.check_cli("lagging.pre_delivery_code")

    def test_disclosures(self):
        for value in (True, 0, None):
            self.bundle["canonical"] = value
            self.check_cli("canonical")
        del self.bundle["canonical"]
        self.check_cli("bundle.canonical")
        self.bundle["canonical"] = False
        self.bundle["signer_class"] = "unknown"
        self.check_cli("signer_class")
        self.bundle["signer_class"] = "hardware"
        del self.bundle["limits"]["signed_history_required"]
        self.check_cli("limits.signed_history_required")

    def test_chain_and_manifest(self):
        self.lagging["chainId"] = 1
        self.check_cli("lagging.chainId")
        self.lagging["chainId"] = 421614
        self.lagging["codehashes"]["I"] = hx(ZERO)
        self.check_cli("lagging.codehashes.I")
        self.bundle["manifest"]["I"]["runtime_codehash"] = hx(ZERO)
        self.check_cli("manifest.I.runtime_codehash")

    def test_state_and_history(self):
        tx = self.lagging["delivery"]
        for key in ("pqRoot", "commitment"):
            old = tx["after"][key]
            tx["after"][key] = hx(word(99))
            self.check_cli("lagging.delivery.after." + key)
            tx["after"][key] = old
        orig = tx["input"]
        first = self.origin["replace_a"]["input"][10:]
        tx["input"] = orig.replace(first, "")
        seal(tx)
        self.check_cli("lagging.delivery.length")
        tx["input"] = orig.replace(first, self.origin["replace_b"]["input"][10:])
        seal(tx)
        self.check_cli("lagging.delivery.history")

    def test_evidence_and_events(self):
        tx = self.origin["replace_a"]
        tx["trace"] = {"type": "CALL", "input": tx["input"]}
        seal(tx)
        self.check_cli()
        tx["trace"]["type"] = "CREATE"
        self.check_cli("origin.replace_a.sha256")
        tx["receipt"]["logs"].reverse()
        seal(tx)
        self.check_cli("origin.replace_a.events")

    def test_signature_tampering_even_after_rehash(self):
        tx = self.origin["replace_b"]
        tx["input"] = tx["input"][:-128] + "00" * 64
        seal(tx)
        self.check_cli("origin.replace_b.possession.signature")

    def test_offline_receipts(self):
        tx = self.origin["initial_spend"]
        receipt = tx["receipt"]
        receipt["blockHash"] = hx(tag("changed block"))
        self.check_cli("origin.initial_spend.sha256")
        receipt["status"] = "0x0"
        seal(tx)
        self.check_cli("origin.initial_spend.status")
        receipt["status"] = "0x1"
        receipt["blockNumber"] = self.origin["birth"]["receipt"]["blockNumber"]
        seal(tx)
        self.check_cli("origin.initial_spend.order")

    def test_malformed_modes(self):
        for args in ([], ["--rpc-origin", "http://localhost"], ["--offline", "--rpc-lagging", "http://localhost"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(proof.main(["--bundle", "unused", *args]), 2)
            self.assertEqual(json.loads(err.getvalue())["check"], "args.mode")

    def test_duplicate_json_keys(self):
        self.check_cli("bundle.json.duplicate", data=b'{"canonical":true,"canonical":false}')

    def answer(self, side, method, params):
        self.calls.append((side, method, params))
        chain = self.example[side]
        steps = proof.ORIGIN if side == "origin" else proof.LAGGING
        transactions = [chain[step] for step in steps]
        parent = "0x64" if side == "origin" else "0xc8"
        if method == "eth_chainId":
            result = hex(chain["chainId"]) if self.fault != "chain" else "0x1"
        elif method == "eth_getBalance":
            result = chain["balance"] if params == [chain["account"], parent] else None
        elif method == "eth_getCode":
            address, block = params
            if address == chain["account"]:
                impl = bytes.fromhex(self.example["manifest"]["I"]["address"][2:])
                result = hx(proof.clone_init(impl)[10:])
                if block == parent and not (self.fault == "deployed" and side == "lagging"):
                    result = "0x"
            else:
                role = next(k for k, node in self.example["manifest"].items() if node["address"] == address)
                result = hx(RUNTIMES[role]) if self.fault != "code" else "0x01"
        elif method in ("eth_getTransactionReceipt", "eth_getTransactionByHash"):
            tx = next(t for t in transactions if t["receipt"]["transactionHash"] == params[0])
            result = copy.deepcopy(tx["receipt"])
            if method == "eth_getTransactionByHash":
                result["hash"] = params[0]
                result["input"] = tx["input"] if self.fault != "input" else "0x"
            elif self.fault == "missing":
                result = None
            elif self.fault == "reverted":
                result["status"] = "0x0"
            elif self.fault in ("blockHash", "transactionHash"):
                result[self.fault] = hx(word(3))
            elif self.fault == "topic":
                result["logs"][0]["topics"] = [hx(ZERO)]
            elif self.fault == "missing_delivery" and side == "lagging":
                result = None
        elif method == "eth_call":
            call, block = params
            row = next(t["after"] for t in transactions if t["receipt"]["blockNumber"] == block)
            if call["to"] != chain["account"]:
                return {"result": None}
            if call["data"] == "0xc19d93fb":
                state = int(row["commitment"], 16) >> 64 << 64
                state |= 0x1400000000000000 | row["updateNonce"] << 40 | row["nonce"]
                result = hx(word(state)) if self.fault != "state" else hx(ZERO)
            elif call["data"] == "0x229de4cf":
                result = row["pqRoot"] if self.fault != "root" else hx(word(1))
            elif call["data"] == chain["negative"]["input"] and block == chain["negative"]["blockNumber"]:
                if self.fault == "accepted" or (self.fault == "accepted_lagging" and side == "lagging"):
                    return {"result": "0x"}
                if self.replay_error is not None:
                    return {"error": self.replay_error}
                data = "0x07cc321c" if self.fault != "wrong_revert" else "0xdeadbeef"
                return {"error": {"code": 3, "message": "execution reverted", "data": data}}
            else:
                result = None
        else:
            result = None
        return {"result": result}

    def test_rpc(self):
        with mock_server(self.answer):
            self.check_cli(live=True)
        for side, steps in (("origin", proof.ORIGIN), ("lagging", proof.LAGGING)):
            methods = [method for name, method, _ in self.calls if name == side]
            self.assertIn("eth_chainId", methods)
            self.assertIn("eth_getCode", methods)
            self.assertEqual(methods.count("eth_getTransactionReceipt"), len(steps))
            self.assertEqual(methods.count("eth_getTransactionByHash"), len(steps))
            self.assertEqual(methods.count("eth_call"), 2 * len(steps) + 1)

    def test_rpc_mismatches(self):
        failures = {
            "missing": "origin.birth.receipt.result",
            "reverted": "origin.birth.status",
            "chain": "origin.chainId",
            "blockHash": "origin.birth.blockHash",
            "transactionHash": "origin.birth.transactionHash",
            "input": "origin.birth.transaction.input",
            "topic": "origin.birth.logs",
            "code": "origin.birth.code.F",
            "deployed": "lagging.pre_delivery_code",
            "accepted": "origin.negative.revert",
            "accepted_lagging": "lagging.negative.revert",
            "wrong_revert": "origin.negative.revert",
            "state": "origin.birth.state",
            "root": "origin.birth.pqRoot",
            "missing_delivery": "lagging.delivery.receipt.result",
        }
        with mock_server(self.answer):
            for fault, check in failures.items():
                with self.subTest(fault=fault):
                    self.fault = fault
                    self.check_cli("rpc." + check, live=True)

    def test_rpc_replay_error_codes_require_exact_bad_config_data(self):
        cases = (
            ({"code": -32000, "data": "0x07cc321c"}, True),
            ({"code": -32015, "data": "0x07cc321c"}, True),
            ({"code": -32000}, False),
            ({"code": -32000, "data": "0x"}, False),
            ({"code": -32000, "data": "0xdeadbeef"}, False),
            ({"code": -32015, "data": "0x07cc321c00"}, False),
            ({"code": -32001, "data": "0x07cc321c"}, False),
        )
        with mock_server(self.answer):
            for error, accepted in cases:
                with self.subTest(error=error):
                    self.replay_error = {"message": "execution reverted", **error}
                    self.check_cli(None if accepted else "rpc.origin.negative.revert", live=True)


@functools.cache
def vectors(name):
    return json.loads((VECTORS / name).read_bytes())["vectors"]


def number(value):
    return int(value, 16)


def data(value):
    return bytes.fromhex(value[2:])


def native_verdict(pre):
    """Run one sig.verify vector through the compact signature grammar and `authenticate`."""
    kind, key, sig = number(pre["kind"]), data(pre["key"]), pre["sig"]
    auth, fields = data(sig["authenticatorData"]), data(sig["clientDataFields"])
    body = data(sig["word0"]) + data(sig["word1"])
    # The contracts reject every input that the compact grammar cannot carry.
    if not 1 <= kind <= 4 or len(key) != (64 if kind <= 2 else 20) or len(auth) > 255:
        return False
    if kind == 2:
        body = bytes([len(auth)]) + auth + len(fields).to_bytes(2, "big") + fields + body
    elif auth or fields:
        return False
    cur = proof.Cursor(bytes([kind]) + key + body, "vector")
    try:
        parsed = cur.key()
        signature = cur.signature(parsed)
        cur.end()
        digest = data(pre["digest"])
        proof.authenticate(data(pre["account"]), parsed, signature, digest, digest, "vector")
    except proof.Failure:
        return False
    return True


class ContractVectorTests(unittest.TestCase):
    """Pin the verifier's encodings to vectors and constants checked in for the Solidity contracts."""

    def test_clone_and_create2(self):
        for v in vectors("commit/commit-initHash.json"):
            init = proof.clone_init(data(v["pre"]["impl"]))
            self.assertEqual(hx(init), v["expected"]["initCode"], v["id"])
            self.assertEqual(hx(keccak(init)), v["expected"]["value"], v["id"])
        for v in vectors("commit/commit-create2Address.json"):
            address = proof.create2(data(v["pre"]["salt"]), data(v["pre"]["initHash"]))
            self.assertEqual(hx(address), v["expected"]["value"], v["id"])

    def test_commitment(self):
        for v in vectors("commit/commit-slotHash.json"):
            key = bytes([number(v["pre"]["kind"])]) + data(v["pre"]["key"])
            self.assertEqual(hx(proof.Config((key,), ZERO, ZERO, 0).slots()), v["expected"]["value"], v["id"])
        for v in vectors("commit/commit-x.json"):
            config = proof.Config((), data(v["pre"]["pqRoot"]), data(v["pre"]["salt"]), 0)
            self.assertEqual(hx(config.x()), v["expected"]["value"], v["id"])
        four = [v for v in vectors("commit/commit-c.json") if number(v["pre"]["n"]) == 4]
        self.assertTrue(four)
        for v in four:
            slots = b"".join(map(data, v["pre"]["slotHashes"]))
            self.assertEqual(hx(proof.commit_c(slots, data(v["pre"]["x"]))), v["expected"]["value"], v["id"])
        for v in vectors("commit/commit-pqRoot.json"):
            root = proof.pq_root(number(v["pre"]["pqEpoch"]), list(map(data, v["pre"]["keyIds"])))
            self.assertEqual(hx(root), v["expected"]["value"], v["id"])

    def test_state_word(self):
        for v in vectors("state/state-decode.json"):
            st, expected = number(v["pre"]["st"]), v["expected"]
            self.assertEqual(bool(st & proof.ANCHORED), expected["anchored"], v["id"])
            self.assertEqual(bool(st & proof.ROTATED), expected["rotated"], v["id"])
            self.assertEqual(st >> 64, number(expected["commitmentHigh"]), v["id"])
            self.assertEqual(st >> 40 & 0xFFFF, number(expected["updateNonce"]), v["id"])
            self.assertEqual(st & 0xFFFFFFFFFF, number(expected["nonce"]), v["id"])
        # withCommitment(st | ANCHORED, c) for every vector whose low word holds only counters and ROTATED.
        checked = 0
        for v in vectors("commit/commit-withCommitment.json"):
            low = number(v["pre"]["st"]) & (2**64 - 1)
            if low & ~((1 << 56) - 1 | proof.ROTATED):
                continue
            packed = proof.state_word(data(v["pre"]["c"]), low >> 40 & 0xFFFF, low & 0xFFFFFFFFFF)
            self.assertEqual(int.from_bytes(packed), number(v["expected"]["value"]) | proof.ANCHORED, v["id"])
            checked += 1
        self.assertGreaterEqual(checked, 8)

    def test_classical_birth_state(self):
        views = {v["id"]: v for v in vectors("machine/machine-tx-4.json")}
        state, root = views["machine-tx/a-views/state"], views["machine-tx/a-views/pq-root"]
        self.assertEqual(state["calldata"], hx(proof.VIEWS["state"]))
        self.assertEqual(root["calldata"], hx(proof.VIEWS["pqRoot"]))
        self.assertEqual(state["expected"]["status"], "success")
        returned = data(state["expected"]["returndata"])
        # A freshly born classical account: ANCHORED | ROTATED with both counters at zero.
        self.assertEqual(proof.state_word(returned[:24] + bytes(8), 0, 0), returned)

    def test_signed_digests(self):
        for v in vectors("digest/digest-birth.json"):
            pre, expected = v["pre"], v["expected"]
            fields = data(pre["c"]) + word(number(pre["index"])) + data(pre["subject"])
            struct = keccak(proof.BIRTH_TYPEHASH + fields)
            self.assertEqual(hx(struct), expected["structHash"], v["id"])
            self.assertEqual(hx(proof.wrap(data(pre["account"]), struct)), expected["value"], v["id"])
        for family, name, names in (
            ("Config", "digest/digest-config.json", ("updateNonce", "op", "index", "subject", "newSalt")),
            ("Spend", "digest/digest-spend.json", ("chainId", "nonce", "validUntil", "callsHash")),
        ):
            for v in vectors(name):
                pre, expected = v["pre"], v["expected"]
                args = b"".join(word(number(pre[field])) for field in names)
                digest, struct = proof.operation(data(pre["account"]), family, args, [], "vector")
                self.assertEqual(hx(struct), expected["structHash"], v["id"])
                self.assertEqual(hx(digest), expected["value"], v["id"])

    def test_signature_vectors(self):
        seen = set()
        for v in vectors("sig/sig-verify.json"):
            valid = v["expected"]["valid"]
            with self.subTest(v["id"]):
                self.assertEqual(native_verdict(v["pre"]), valid)
            seen.add((number(v["pre"]["kind"]), valid))
        self.assertEqual(seen, {(kind, valid) for kind in range(1, 5) for valid in (True, False)})

    def test_typehashes_selectors_and_errors(self):
        pinned = json.loads((VECTORS / "birthpq" / "pqa-typehashes.json").read_bytes())["typehashes"]
        pinned = {item["name"]: item["typehash"] for item in pinned}
        for name, value in (
            ("BIRTH", proof.BIRTH_TYPEHASH),
            ("CALL", proof.CALL_TYPEHASH),
            ("CONFIG", proof.TYPEHASHES["Config"]),
            ("SPEND", proof.TYPEHASHES["Spend"]),
            ("CONFIG_VOTE", proof.VOTE_TYPEHASHES["Config"]),
            ("SPEND_VOTE", proof.VOTE_TYPEHASHES["Spend"]),
        ):
            self.assertEqual(hx(value), pinned[name], name)
        tests = (ROOT / "test" / "unit" / "GlauxConstants.t.sol").read_text()
        for name, value in (("VOTE_TYPEHASH", proof.VOTE_TYPEHASH), ("DOMAIN_TYPEHASH", proof.DOMAIN_TYPEHASH)):
            match = re.search(rf"assertEq\({name}, (0x[0-9a-fA-F]{{64}})\);", tests)
            self.assertIsNotNone(match, name)
            self.assertEqual(hx(value), match.group(1).lower(), name)
        constants = (ROOT / "src" / "lib" / "GlauxConstants.sol").read_text()
        nick = re.search(r"address constant NICK = (0x[0-9a-fA-F]{40});", constants)
        self.assertIsNotNone(nick)
        self.assertEqual(hx(proof.NICK), nick.group(1).lower())
        for name, value in (("ANCHORED", proof.ANCHORED), ("ROTATED", proof.ROTATED)):
            flag = re.search(rf"uint256 constant {name} = 1 << (\d+);", constants)
            self.assertIsNotNone(flag, name)
            self.assertEqual(value, 1 << int(flag.group(1)), name)

        selectors = {"SEL_SPEND": proof.SEL_SPEND, "SEL_CONFIG": proof.SEL_CONFIG}
        selectors["SEL_UPDATE_SPEND"] = proof.SEL_UPDATE_SPEND
        seen = {name: set() for name in selectors}
        for v in vectors("codec/codec-operation-3.json"):
            name = v.get("expected", {}).get("selector")
            if name in seen:
                seen[name].add(v["calldata"][:10])
        self.assertEqual(seen, {name: {hx(value)} for name, value in selectors.items()})
        reverts = {
            v["expected"].get("returndata")
            for v in vectors("machine/machine-tx-4.json")
            if v["expected"].get("error") == "BadConfig"
        }
        self.assertIn(proof.BAD_CONFIG, reverts)


if __name__ == "__main__":
    unittest.main()
