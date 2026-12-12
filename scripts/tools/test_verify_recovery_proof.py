"""Synthetic recovery transcript and HTTP JSON-RPC tests. No network or testnet artifacts."""

import contextlib
import copy
import hashlib
import io
import json
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from scripts.tools import verify_recovery_proof as proof
from scripts.tools.verify_recovery_proof import K1, ZERO, hx, keccak, tag, word

RUNTIMES = {role: bytes.fromhex("602a60005260206000f3") + role.encode() for role in proof.ROLES}


def seal(tx):
    evidence = {k: v for k, v in tx.items() if k != "after" and k != "sha256"}
    tx["sha256"] = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def fixture():
    """Build compact calldata and logs from disposable numbered test keys."""
    manifest = {
        role: {"address": hx(tag("synthetic node " + role)[12:]), "runtime_codehash": hx(keccak(code))}
        for role, code in RUNTIMES.items()
    }
    keys = {}
    for number in range(1, 7):
        x, y = K1.multiply(number, K1.generator)
        keys[number] = b"\x03" + keccak(word(x) + word(y))[12:]

    def slots(seats):
        return b"".join(keccak(keys[n]) for n in seats)

    def commitment(seats, salt):
        return keccak(b"\x10\x04" + slots(seats) + keccak(b"\x11" + ZERO + salt))

    seats = [1, 2, 3, 4]
    initial = commitment(seats, ZERO)
    init = proof.clone_init(bytes.fromhex(manifest["I"]["address"][2:]))
    account = keccak(b"\xff" + proof.NICK + initial + keccak(init))[12:]

    def digest(struct):
        return keccak(b"\x19\x00" + account + keccak(struct))

    def sign(n, message):
        # Small public scalars are only suitable for a deterministic test.
        k = 10 + int.from_bytes(message[:2])
        r, y = K1.multiply(k, K1.generator)
        s = (int.from_bytes(message) + r * n) * pow(k, -1, K1.n) % K1.n
        parity = y % 2
        if s > K1.n // 2:
            s = K1.n - s
            parity ^= 1
        return word(r) + word(s + (parity << 255))

    def pair(indices, message, salt):
        opening = bytes([0x14 if indices == (0, 1) else 0x1E])
        opening += b"".join(keys[n] if i in indices else keccak(keys[n]) for i, n in enumerate(seats))
        opening += keccak(b"\x11" + ZERO + salt)
        for i in indices:
            vote = tag("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)")
            opening += sign(seats[i], digest(vote + message + word(i) + keccak(keys[seats[i]])))
        return opening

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
        after = {"commitment": hx(commitment(seats, salt)), "pqRoot": hx(ZERO), "updateNonce": update, "nonce": nonce}
        tx = {"input": hx(data), "receipt": receipt, "after": after}
        seal(tx)
        chain_data[name] = tx

    def spend(chain_id, nonce):
        expiry = 2**40 - 1
        to = tag("synthetic recipient")[12:]
        call = tag("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
        calls_hash = keccak(keccak(call + bytes(12) + to + word(1) + word(50000) + keccak(b"")))
        spend_type = tag("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
        message = digest(spend_type + word(chain_id) + word(nonce) + word(expiry) + calls_hash)
        body = expiry.to_bytes(5, "big") + pair((0, 1), message, salt)
        return body + b"\x01" + to + bytes.fromhex("01010000c350000000"), log([message])

    segment = b"\x04" + slots(seats) + bytes(164)
    for i, n in enumerate(seats):
        birth_type = tag("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
        segment += keys[n] + sign(n, digest(birth_type + initial + word(i) + keccak(keys[n])))
    entry = initial + len(segment).to_bytes(2, "big") + segment
    events = [log([proof.CONFIGURED], word(4) + slots(seats) + bytes(192)), *map(discover, seats)]
    record(origin, "birth", 101, entry, events.copy(), 0, 0)
    body, event = spend(11155111, 0)
    first = bytes.fromhex("d8e7e184") + body
    record(origin, "initial_spend", 102, first, [event], 0, 1)
    history = b""
    for i, name in enumerate(("replace_a", "replace_b")):
        n = 5 + i
        new_salt = word(n)
        args = word(i + 1) + word(1) + word(i) + keccak(keys[n]) + new_salt
        config_type = tag("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)")
        message = digest(config_type + args)
        update = pair((2, 3), message, salt) + bytes([1, i]) + ZERO + salt + new_salt + keys[n] + sign(n, message)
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
        self.bundle = copy.deepcopy(self.example)
        self.origin = self.bundle["origin"]
        self.lagging = self.bundle["lagging"]
        self.calls = []
        self.fault = None

    def check_cli(self, failure=None, *, live=False, data=None):
        args = ["--offline"]
        if live:
            args = ["--rpc-origin", "http://127.0.0.1/origin", "--rpc-lagging", "http://127.0.0.1/lagging"]
        out, err = io.StringIO(), io.StringIO()
        with tempfile.NamedTemporaryFile(dir=Path(__file__).parent) as f:
            f.write(data if data is not None else json.dumps(self.bundle).encode())
            f.flush()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = proof.main(["--bundle", f.name, *args])
        if failure is None:
            self.assertEqual(status, 0, err.getvalue())
            self.assertTrue(json.loads(out.getvalue())["ok"])
            self.assertEqual(json.loads(out.getvalue())["mode"], "rpc" if live else "offline")
        else:
            self.assertEqual(status, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(json.loads(err.getvalue()), {"ok": False, "check": failure})

    def test_offline(self):
        with patch("urllib.request.build_opener", side_effect=AssertionError):
            self.check_cli()

    def test_ethereum_hash_vectors(self):
        self.assertEqual(hx(keccak(b"")), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(
            hx(keccak(proof.clone_init(bytes(20)))),
            "0x58ec0fd402b18699e6b36778b3fd2cb7cc7f02a7c9afcd1fd0d844efa5ae25f4",
        )

    def test_create2(self):
        self.lagging["account"] = hx(bytes(20))
        self.check_cli("lagging.create2")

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


if __name__ == "__main__":
    unittest.main()
