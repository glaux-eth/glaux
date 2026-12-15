"""Tests of the offline L1->L2 keystore checkpoint and state-proof verifier."""

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.tools import verify_l1_l2_proof as vp

VECTORS = Path(__file__).resolve().parents[2] / "test" / "vectors" / "commit"
CODE = vp.keccak(b"test anchor runtime")
OTHER = vp.keccak(b"test other branch")
ANCHOR = b"\x22" * 20
ACCOUNT = b"\x11" * 20
WORD = vp.keccak(b"test head word")
ACCOUNT_PATH = vp.keccak(ANCHOR)
SLOT_PATH = vp.keccak(vp.anchor_storage_key(ACCOUNT))
REQUIRED_TAGS = ("DOMAIN", "BIRTH", "HISTORY", "ENROLL", "CONSENT", "STEP", "AUTHORIZE", "POSSESSION", "LINK")
REINTRODUCE = (("RESERVE_CERT", (1, 2, 4, 0)), ("RESERVE_CERT", (1, 2, 3, 0)), ("MIGRA", None))
PQ_FIRST = (("MIGRA", None), ("RESERVE_CERT", (1, 2, 4, 0)))


def h(value: str) -> bytes:
    return bytes.fromhex(value[2:])


def hx(value: bytes) -> str:
    return "0x" + value.hex()


def word(number: int) -> bytes:
    return number.to_bytes(32, "big")


def pad(address: bytes) -> bytes:
    return bytes(12) + address


def ids(*seats: int) -> tuple[bytes, ...]:
    return tuple(bytes(32) if n == 0 else vp.key_id(vp.fixture_pk(n)) for n in seats)


def nibbles_of(path: bytes) -> list[int]:
    return [half for byte in path for half in (byte >> 4, byte & 0x0F)]


def path_of(nibbles: list[int]) -> bytes:
    return bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, len(nibbles), 2))


def flip(path: bytes, index: int, value: int | None = None) -> bytes:
    nibbles = nibbles_of(path)
    nibbles[index] = (nibbles[index] + 1) % 16 if value is None else value
    return path_of(nibbles)


def hex_prefix(nibbles: list[int], leaf: bool) -> bytes:
    """Yellow Paper appendix C, written independently of the module under test."""
    flag = 2 if leaf else 0
    if len(nibbles) % 2:
        return bytes([((flag + 1) << 4) | nibbles[0]]) + path_of(nibbles[1:])
    return bytes([flag << 4]) + path_of(nibbles)


class ReferenceTrie:
    """Canonical secure Merkle Patricia trie over chosen 32-byte paths, with eth_getProof proofs."""

    def __init__(self, items: dict[bytes, bytes]) -> None:
        self.nodes: dict[bytes, list] = {}
        self.encodings: dict[bytes, bytes] = {}
        entries = sorted((nibbles_of(path), value) for path, value in items.items())
        self.root_node = self._node(entries) if entries else b""
        encoded = vp.encode_rlp(self.root_node)
        self.root = vp.keccak(encoded)
        self.encodings[self.root] = encoded

    def _ref(self, node: list):
        encoded = vp.encode_rlp(node)
        if len(encoded) < 32:
            return node
        digest = vp.keccak(encoded)
        self.nodes[digest] = node
        self.encodings[digest] = encoded
        return digest

    def _node(self, entries: list) -> list:
        if len(entries) == 1:
            nibbles, value = entries[0]
            return [hex_prefix(nibbles, True), value]
        first = entries[0][0]
        shared = 0
        while all(nibbles[shared] == first[shared] for nibbles, _ in entries):
            shared += 1
        if shared:
            child = self._node([(nibbles[shared:], value) for nibbles, value in entries])
            return [hex_prefix(first[:shared], False), self._ref(child)]
        branch: list = [b""] * 17
        for nibble in range(16):
            group = [(nibbles[1:], value) for nibbles, value in entries if nibbles[0] == nibble]
            if group:
                branch[nibble] = self._ref(self._node(group))
        return branch

    def proof(self, path: bytes) -> list[bytes]:
        nibbles = nibbles_of(path)
        proof = [self.encodings[self.root]]
        node, pos = self.root_node, 0
        while isinstance(node, list):
            if len(node) == 17:
                child = node[nibbles[pos]]
                pos += 1
            else:
                encoded_path = nibbles_of(node[0])
                segment = encoded_path[1:] if encoded_path[0] & 1 else encoded_path[2:]
                if encoded_path[0] >= 2 or nibbles[pos : pos + len(segment)] != segment:
                    break
                pos += len(segment)
                child = node[1]
            if isinstance(child, bytes) and len(child) == 32:
                proof.append(self.encodings[child])
                node = self.nodes[child]
            else:
                node = child
        return proof


def full_trie(items: dict[bytes, bytes], key: bytes) -> tuple[bytes, list[bytes]]:
    trie = ReferenceTrie(items)
    return trie.root, trie.proof(key)


def neighbours(path: bytes) -> dict[bytes, bytes]:
    """Fillers giving the path a root branch, two extensions, a hashed leaf and an embedded sibling."""
    far = flip(path, 0)
    return {
        flip(path, 63): b"\x01",
        flip(path, 5): vp.encode_rlp(bytes(range(1, 34))),
        far: vp.encode_rlp(b"\x02" * 40),
        flip(far, 40): vp.encode_rlp(b"\x03" * 40),
        flip(path, 0, (nibbles_of(path)[0] + 2) % 16): vp.encode_rlp(b"\x04" * 8),
    }


def crowded_trie(items: dict[bytes, bytes], key: bytes) -> tuple[bytes, list[bytes]]:
    crowded = dict(items)
    for path, value in neighbours(key).items():
        crowded.setdefault(path, value)
    return full_trie(crowded, key)


def single_root(node: list) -> tuple[bytes, list[bytes]]:
    raw = vp.encode_rlp(node)
    return vp.keccak(raw), [raw]


def slot_value(head: bytes) -> bytes:
    return vp.encode_rlp(head.lstrip(b"\x00"))


def with_slot(value: bytes | None = None) -> dict[bytes, bytes]:
    slots = neighbours(SLOT_PATH)
    slots[SLOT_PATH] = slot_value(WORD) if value is None else value
    return slots


def anchor_world(slots: dict[bytes, bytes], code_hash: bytes = CODE, **overrides) -> dict:
    storage = ReferenceTrie(slots)
    accounts = neighbours(ACCOUNT_PATH)
    accounts[ACCOUNT_PATH] = vp.encode_rlp([b"\x01", b"\x0d\xe0", storage.root, code_hash])
    state = ReferenceTrie(accounts)
    world = {
        "state_root": state.root,
        "anchor": ANCHOR,
        "expected_anchor_codehash": CODE,
        "account": ACCOUNT,
        "account_proof": state.proof(ACCOUNT_PATH),
        "storage_proof": storage.proof(SLOT_PATH),
        "expected_word": WORD,
        "written_at": 100,
        "execution_timestamp": 200,
    }
    world.update(overrides)
    return world


def build(**kwargs) -> dict:
    kwargs.setdefault("trie", crowded_trie)
    return vp.build_synthetic_bundle(**kwargs)


def verify(bundle: dict) -> dict:
    return vp.verify_checkpoint_bundle(bundle, slh_verify=vp.fixture_slh_verify)


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = vp.main(argv)
    return code, out.getvalue(), err.getvalue()


class Case(unittest.TestCase):
    def assertRejects(self, code, function, *args, **kwargs):
        with self.assertRaises(vp.VerificationError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception.message)


class ExecutionHeaderTest(Case):
    def test_recorded_execution_headers(self):
        cases = {"mainnet-cancun": 20, "mainnet-osaka": 21, "sepolia": 20}
        for name, count in cases.items():
            with self.subTest(header=name):
                path = VECTORS.parent / "l1-headers" / f"{name}.json"
                vector = json.loads(path.read_text(encoding="utf-8"))
                raw = h(vector["rlp"])
                block_hash = h(vector["hash"])
                block = vp.verify_l1_origin_header(raw, block_hash)
                self.assertEqual(
                    block, vp.ExecutionBlock(vector["number"], block_hash, vector["timestamp"], h(vector["stateRoot"]))
                )
                fields = vp.decode_rlp(raw)
                self.assertEqual(len(fields), count)

                self.assertRejects("execution.block_hash", vp.verify_l1_origin_header, raw, vp.ZERO32)
                fields[11] = b"\x00"
                noncanonical = vp.encode_rlp(fields)
                self.assertRejects(
                    "execution.timestamp", vp.verify_l1_origin_header, noncanonical, vp.keccak(noncanonical)
                )


class RlpTest(Case):
    def test_known_encodings_round_trip(self):
        cases = [
            (b"", "80"),
            (b"\x0f", "0f"),
            (b"\x80", "8180"),
            (b"dog", "83646f67"),
            ([], "c0"),
            ([b"cat", b"dog"], "c88363617483646f67"),
            (b"a" * 56, "b838" + "61" * 56),
            (bytes(1024), "b90400" + "00" * 1024),
        ]
        for item, expected in cases:
            with self.subTest(expected=expected[:12]):
                self.assertEqual(vp.encode_rlp(item).hex(), expected)
                self.assertEqual(vp.decode_rlp(bytes.fromhex(expected)), item)

    def test_nested_items_round_trip(self):
        for item in ([b"", [b""], [[b"x"]]], [b"y" * 30, b"z" * 30], b"\x00", b"a" * 55, [b"\x7f"] * 60):
            with self.subTest(item=repr(item)[:40]):
                self.assertEqual(vp.decode_rlp(vp.encode_rlp(item)), item)

    def test_non_canonical_and_malformed_encodings_are_rejected(self):
        cases = [
            (b"", "rlp.truncated"),
            (b"\x81\x00", "rlp.noncanonical_byte"),
            (b"\x81\x7f", "rlp.noncanonical_byte"),
            (b"\xb8\x37" + b"a" * 55, "rlp.non_minimal_length"),
            (b"\xb8\x00", "rlp.leading_zero_length"),
            (b"\xb9\x00\x38" + b"a" * 56, "rlp.leading_zero_length"),
            (b"\xf8\x02\x80\x80", "rlp.non_minimal_length"),
            (b"\xf9\x00\x38" + b"\x80" * 56, "rlp.leading_zero_length"),
            (b"\x80\x80", "rlp.trailing"),
            (b"\xc0\x00", "rlp.trailing"),
            (b"\x83ab", "rlp.truncated"),
            (b"\xb8", "rlp.truncated"),
            (b"\xb9\x01", "rlp.truncated"),
            (b"\xc3\x80\x80", "rlp.truncated"),
            (b"\xc2\x83a", "rlp.truncated"),
        ]
        for data, code in cases:
            with self.subTest(data=data[:4].hex()):
                self.assertRejects(code, vp.decode_rlp, data)

    def test_depth_is_bounded(self):
        item: list = []
        for _ in range(20):
            item = [item]
        self.assertRejects("rlp.depth", vp.decode_rlp, vp.encode_rlp(item))

    def test_integers_are_canonical(self):
        self.assertEqual(vp.rlp_to_uint(b"", "x"), 0)
        self.assertEqual(vp.rlp_to_uint(b"\x01\x00", "x"), 256)
        self.assertEqual(vp.rlp_uint(0), b"")
        self.assertEqual(vp.rlp_uint(256), b"\x01\x00")
        for bad in (b"\x00", b"\x00\x01", bytes(33), [b""]):
            with self.subTest(bad=repr(bad)):
                self.assertRejects("x", vp.rlp_to_uint, bad, "x")


class HexPrefixTest(Case):
    def test_yellow_paper_examples(self):
        cases = [
            ([1, 2, 3, 4, 5], False, "112345"),
            ([0, 1, 2, 3, 4, 5], False, "00012345"),
            ([0, 15, 1, 12, 11, 8], True, "200f1cb8"),
            ([15, 1, 12, 11, 8], True, "3f1cb8"),
            ([], True, "20"),
        ]
        for nibbles, leaf, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(vp.encode_hex_prefix(nibbles, leaf).hex(), expected)
                self.assertEqual(hex_prefix(nibbles, leaf).hex(), expected)
                self.assertEqual(vp.decode_hex_prefix(bytes.fromhex(expected)), (nibbles, leaf))

    def test_bad_flags_and_padding(self):
        self.assertRejects("mpt.path_flag", vp.decode_hex_prefix, b"\x40")
        self.assertRejects("mpt.path_padding", vp.decode_hex_prefix, b"\x01")
        self.assertRejects("mpt.path_padding", vp.decode_hex_prefix, b"\x2f\x12")
        self.assertRejects("mpt.path", vp.decode_hex_prefix, b"")
        self.assertRejects("mpt.path", vp.decode_hex_prefix, [b"\x20"])


class MptTest(Case):
    @classmethod
    def setUpClass(cls):
        cls.path = vp.keccak(b"test target path")
        cls.value = vp.encode_rlp(b"\x05" * 32)
        cls.items = neighbours(cls.path)
        cls.items[cls.path] = cls.value
        cls.trie = ReferenceTrie(cls.items)

    def lookup(self, path, proof=None):
        return vp.verify_mpt_proof(self.trie.root, path, self.trie.proof(path) if proof is None else proof)

    def test_every_entry_is_proven(self):
        for path, value in self.items.items():
            with self.subTest(path=path.hex()[:8]):
                self.assertEqual(self.lookup(path), value)

    def test_multi_level_path_shape(self):
        shapes = [len(vp.decode_rlp(raw)) for raw in self.trie.proof(self.path)]
        self.assertEqual(shapes, [17, 2, 17, 2, 17, 2])

    def test_embedded_sibling_is_followed_inline(self):
        sibling = flip(self.path, 63)
        proof = self.trie.proof(sibling)
        self.assertEqual(len(proof), len(self.trie.proof(self.path)) - 1)
        branch = vp.decode_rlp(proof[-1])
        self.assertIsInstance(branch[nibbles_of(sibling)[63]], list)
        self.assertEqual(self.lookup(sibling), b"\x01")

    def test_non_inclusion_proofs(self):
        first, last = nibbles_of(self.path)[0], nibbles_of(self.path)[63]
        absent = {
            "empty root child": flip(self.path, 0, (first + 3) % 16),
            "extension divergence": flip(self.path, 2),
            "leaf divergence": flip(flip(self.path, 5), 60),
            "empty deep child": flip(self.path, 63, (last + 2) % 16),
            "second extension divergence": flip(flip(self.path, 0), 20),
        }
        for name, path in absent.items():
            with self.subTest(name):
                self.assertIsNone(self.lookup(path))

    def test_single_leaf_builder_matches_reference(self):
        items = {self.path: self.value}
        root, proof = full_trie(items, self.path)
        self.assertEqual(vp.single_leaf_trie(items, self.path), (root, proof))
        self.assertEqual(vp.verify_mpt_proof(root, self.path, proof), self.value)
        self.assertRejects("fixture.single_leaf", vp.single_leaf_trie, self.items, self.path)

    def test_empty_trie(self):
        empty = ReferenceTrie({})
        self.assertEqual(empty.root, vp.EMPTY_TRIE_ROOT)
        self.assertIsNone(vp.verify_mpt_proof(empty.root, self.path, []))
        self.assertIsNone(vp.verify_mpt_proof(empty.root, self.path, empty.proof(self.path)))
        self.assertRejects("mpt.missing_node", vp.verify_mpt_proof, self.trie.root, self.path, [])

    def test_tampered_node(self):
        proof = self.trie.proof(self.path)
        forged = bytearray(proof[2])
        forged[-1] ^= 1
        proof[2] = bytes(forged)
        self.assertRejects("mpt.node_hash", self.lookup, self.path, proof)

    def test_wrong_root(self):
        self.assertRejects("mpt.node_hash", vp.verify_mpt_proof, OTHER, self.path, self.trie.proof(self.path))

    def test_reordered_nodes(self):
        proof = self.trie.proof(self.path)
        proof[1], proof[2] = proof[2], proof[1]
        self.assertRejects("mpt.node_hash", self.lookup, self.path, proof)

    def test_missing_node(self):
        self.assertRejects("mpt.missing_node", self.lookup, self.path, self.trie.proof(self.path)[:-1])

    def test_unused_node(self):
        extra = self.trie.proof(flip(self.path, 0))[1]
        self.assertRejects("mpt.unused_node", self.lookup, self.path, self.trie.proof(self.path) + [extra])

    def test_duplicate_node(self):
        proof = self.trie.proof(self.path)
        self.assertRejects("mpt.duplicate_node", self.lookup, self.path, proof + [proof[0]])

    def test_bounded_proofs(self):
        self.assertRejects("mpt.proof_length", self.lookup, self.path, [bytes([i]) * 40 for i in range(66)])
        self.assertRejects("mpt.node_size", self.lookup, self.path, [bytes(2000)])
        self.assertRejects("mpt.node_size", self.lookup, self.path, ["0x80"])
        self.assertRejects("mpt.key", vp.verify_mpt_proof, self.trie.root, bytes(31), [])
        self.assertRejects("mpt.root", vp.verify_mpt_proof, bytes(31), self.path, [])

    def test_proof_can_contain_a_branch_at_each_nibble_and_a_leaf(self):
        items = {self.path: self.value}
        items.update({flip(self.path, i): self.value for i in range(64)})
        root, proof = full_trie(items, self.path)
        self.assertEqual(len(proof), 65)
        self.assertEqual(vp.verify_mpt_proof(root, self.path, proof), self.value)

    def test_non_minimal_root_node_encoding(self):
        proof = self.trie.proof(self.path)
        payload = b"".join(vp.encode_rlp(child) for child in vp.decode_rlp(proof[0]))
        self.assertLess(len(payload), 256)
        forged = bytes([0xF9]) + len(payload).to_bytes(2, "big") + payload
        root, forged_proof = vp.keccak(forged), [forged] + proof[1:]
        self.assertRejects("rlp.leading_zero_length", vp.verify_mpt_proof, root, self.path, forged_proof)
        short = b"\xf8\x02\x20\x01"
        self.assertRejects("rlp.non_minimal_length", vp.verify_mpt_proof, vp.keccak(short), self.path, [short])

    def test_trailing_bytes_after_node(self):
        proof = self.trie.proof(self.path)
        forged = proof[0] + b"\x00"
        root, forged_proof = vp.keccak(forged), [forged] + proof[1:]
        self.assertRejects("rlp.trailing", vp.verify_mpt_proof, root, self.path, forged_proof)

    def test_non_canonical_byte_inside_node(self):
        payload = vp.encode_rlp(hex_prefix(nibbles_of(self.path), True)) + b"\x81\x05"
        forged = bytes([0xC0 + len(payload)]) + payload
        self.assertRejects("rlp.noncanonical_byte", vp.verify_mpt_proof, vp.keccak(forged), self.path, [forged])

    def test_embedded_branch_under_extension(self):
        small, other = [hex_prefix([], True), b"\x01"], [hex_prefix([], True), b"\x02"]
        branch: list = [b""] * 17
        branch[5], branch[6] = small, other
        root, proof = single_root([hex_prefix([0] * 63, False), branch])
        self.assertEqual(vp.verify_mpt_proof(root, bytes(31) + b"\x05", proof), b"\x01")
        self.assertEqual(vp.verify_mpt_proof(root, bytes(31) + b"\x06", proof), b"\x02")
        self.assertIsNone(vp.verify_mpt_proof(root, bytes(31) + b"\x07", proof))
        self.assertIsNone(vp.verify_mpt_proof(root, b"\x10" + bytes(31), proof))

    def test_small_node_referenced_by_hash(self):
        small, other = [hex_prefix([], True), b"\x01"], [hex_prefix([], True), b"\x02"]
        branch: list = [b""] * 17
        branch[5], branch[6] = vp.keccak(vp.encode_rlp(small)), other
        extension = [hex_prefix([0] * 63, False), vp.keccak(vp.encode_rlp(branch))]
        proof = [vp.encode_rlp(extension), vp.encode_rlp(branch), vp.encode_rlp(small)]
        root = vp.keccak(proof[0])
        self.assertRejects("mpt.hashed_inline_node", vp.verify_mpt_proof, root, bytes(31) + b"\x05", proof)

    def test_large_node_embedded(self):
        branch: list = [b""] * 17
        branch[5], branch[6] = [hex_prefix([], True), bytes(40)], [hex_prefix([], True), b"\x02"]
        extension = [hex_prefix([0] * 63, False), vp.keccak(vp.encode_rlp(branch))]
        proof = [vp.encode_rlp(extension), vp.encode_rlp(branch)]
        root = vp.keccak(proof[0])
        self.assertRejects("mpt.embedded_size", vp.verify_mpt_proof, root, bytes(31) + b"\x05", proof)

    def test_exact_hash_reference_boundary(self):
        path = bytes(31) + b"\x05"
        for value_length in (28, 29):
            with self.subTest(value_length=value_length):
                value = b"\x01" * value_length
                trie = ReferenceTrie({path: value, flip(path, 63): b"\x02"})
                proof = trie.proof(path)
                branch = vp.decode_rlp(proof[1])
                raw_leaf = vp.encode_rlp([hex_prefix([], True), value])
                self.assertEqual(len(raw_leaf), value_length + 3)
                if len(raw_leaf) == 32:
                    self.assertEqual(branch[5], vp.keccak(raw_leaf))
                    self.assertEqual(proof[2:], [raw_leaf])
                else:
                    self.assertEqual(vp.encode_rlp(branch[5]), raw_leaf)
                    self.assertEqual(proof[2:], [])
                self.assertEqual(vp.verify_mpt_proof(trie.root, path, proof), value)

    def test_malformed_embedded_siblings_are_rejected(self):
        cases = [
            ([], "mpt.node_shape"),
            ([b"\x40", b"\x01"], "mpt.path_flag"),
            ([b"\x21", b"\x01"], "mpt.path_padding"),
            ([b"\x30", b"\x01"], "mpt.leaf_path_length"),
        ]
        for sibling, code in cases:
            with self.subTest(code=code):
                branch = [b""] * 17
                branch[5], branch[6] = [hex_prefix([], True), b"\x01"], sibling
                root, proof = single_root([hex_prefix([0] * 63, False), branch])
                self.assertRejects(code, vp.verify_mpt_proof, root, bytes(31) + b"\x05", proof)

    def test_malformed_nodes(self):
        cases = [
            ([b"\x40" + bytes(32), b"\x01"], "mpt.path_flag"),
            ([b"\x21" + bytes(32), b"\x01"], "mpt.path_padding"),
            ([hex_prefix([0] * 63, True), b"\x01"], "mpt.leaf_path_length"),
            ([hex_prefix([0] * 64, True), b""], "mpt.leaf_value"),
            ([hex_prefix([0] * 64, True), [b"\x01"]], "mpt.leaf_value"),
            ([b"\x20", b"\x01", b"\x02"], "mpt.node_shape"),
            ([OTHER, OTHER] + [b""] * 14 + [b"\x01"], "mpt.branch_value"),
            ([OTHER] + [b""] * 16, "mpt.branch_arity"),
            ([OTHER[:31], OTHER] + [b""] * 15, "mpt.reference"),
            ([hex_prefix([0] * 64, False), OTHER], "mpt.extension_path_length"),
            ([hex_prefix([], False), OTHER], "mpt.extension_path_length"),
            ([hex_prefix([0] * 4, False), OTHER[:20]], "mpt.reference"),
        ]
        for node, code in cases:
            with self.subTest(code=code):
                root, proof = single_root(node)
                self.assertRejects(code, vp.verify_mpt_proof, root, bytes(32), proof)
        raw = b"\x83abc"
        self.assertRejects("mpt.node_shape", vp.verify_mpt_proof, vp.keccak(raw), bytes(32), [raw])

    def test_extension_must_lead_to_branch(self):
        leaf = [hex_prefix([0] * 54, True), b"\x01" * 40]
        extension = [hex_prefix([0] * 10, False), vp.keccak(vp.encode_rlp(leaf))]
        proof = [vp.encode_rlp(extension), vp.encode_rlp(leaf)]
        root = vp.keccak(proof[0])
        self.assertRejects("mpt.extension_child", vp.verify_mpt_proof, root, bytes(32), proof)


class AnchorProofTest(Case):
    def check(self, world):
        return vp.verify_eth_account_and_storage_proof(**world)

    def test_inclusion_through_multi_level_tries(self):
        world = anchor_world(with_slot())
        result = self.check(world)
        self.assertEqual(result.word, WORD)
        self.assertEqual(result.code_hash, CODE)
        self.assertEqual((result.nonce, result.balance), (1, 0x0DE0))
        self.assertGreaterEqual(len(world["account_proof"]), 5)
        self.assertGreaterEqual(len(world["storage_proof"]), 5)

    def test_storage_key_derivation(self):
        self.assertEqual(vp.anchor_storage_key(ACCOUNT), vp.keccak(pad(ACCOUNT) + word(0)))

    def test_missing_slot(self):
        self.assertRejects("storage.absent", self.check, anchor_world(neighbours(SLOT_PATH)))

    def test_empty_storage_trie(self):
        self.assertRejects("storage.absent", self.check, anchor_world({}))
        self.assertRejects("storage.absent", self.check, anchor_world({}, storage_proof=[]))

    def test_wrong_code_hash(self):
        self.assertRejects("account.codehash", self.check, anchor_world(with_slot(), code_hash=OTHER))

    def test_pinned_code_hash_must_be_code(self):
        world = anchor_world(with_slot(), expected_anchor_codehash=vp.EMPTY_CODE_HASH)
        self.assertRejects("account.pinned_codehash", self.check, world)

    def test_future_write(self):
        self.assertRejects("storage.future_write", self.check, anchor_world(with_slot(), written_at=201))
        self.check(anchor_world(with_slot(), written_at=200))

    def test_word_mismatch(self):
        self.assertRejects("storage.word", self.check, anchor_world(with_slot(slot_value(OTHER))))
        world = anchor_world(with_slot(), expected_word=bytes(32))
        self.assertRejects("storage.expected_word", self.check, world)

    def test_stored_value_must_be_a_canonical_nonzero_integer(self):
        self.assertRejects("storage.value", self.check, anchor_world(with_slot(b"\x80")))
        leading_zero = vp.encode_rlp(b"\x00" + WORD.lstrip(b"\x00"))
        self.assertRejects("storage.value", self.check, anchor_world(with_slot(leading_zero)))
        trailing = slot_value(WORD) + b"\x00"
        self.assertRejects("storage.rlp.trailing", self.check, anchor_world(with_slot(trailing)))

    def test_account_must_have_four_fields(self):
        storage = ReferenceTrie(with_slot())
        state = ReferenceTrie({ACCOUNT_PATH: vp.encode_rlp([b"\x01", b"", storage.root, CODE, b""])})
        world = anchor_world(with_slot(), state_root=state.root, account_proof=state.proof(ACCOUNT_PATH))
        self.assertRejects("account.fields", self.check, world)

    def test_absent_account(self):
        state = ReferenceTrie(neighbours(ACCOUNT_PATH))
        world = anchor_world(with_slot(), state_root=state.root, account_proof=state.proof(ACCOUNT_PATH))
        self.assertRejects("account.absent", self.check, world)

    def test_tampered_and_padded_witnesses(self):
        world = anchor_world(with_slot())
        storage = list(world["storage_proof"])
        storage[-1] = storage[-1][:-1] + bytes([storage[-1][-1] ^ 1])
        self.assertRejects("storage.mpt.node_hash", self.check, dict(world, storage_proof=storage))
        padded = world["account_proof"] + [world["storage_proof"][0]]
        self.assertRejects("account.mpt.unused_node", self.check, dict(world, account_proof=padded))


class CommitVectorTest(Case):
    def vectors(self, name):
        vectors = json.loads((VECTORS / name).read_text())["vectors"]
        self.assertGreater(len(vectors), 0)
        return vectors

    def test_pq_root_matches_solidity_vectors(self):
        for vector in self.vectors("commit-pqRoot.json"):
            with self.subTest(vector["id"]):
                pre = vector["pre"]
                root = vp.pq_root(int(pre["pqEpoch"], 16), [h(k) for k in pre["keyIds"]])
                self.assertEqual(root, h(vector["expected"]["value"]))

    def test_commit_x_matches_solidity_vectors(self):
        for vector in self.vectors("commit-x.json"):
            with self.subTest(vector["id"]):
                pre = vector["pre"]
                self.assertEqual(vp.commit_x(h(pre["pqRoot"]), h(pre["salt"])), h(vector["expected"]["value"]))

    def test_commit_c_matches_solidity_vectors(self):
        for vector in self.vectors("commit-c.json"):
            with self.subTest(vector["id"]):
                pre = vector["pre"]
                c = vp.commit_c(int(pre["n"], 16), [h(s) for s in pre["slotHashes"]], h(pre["x"]))
                self.assertEqual(c, h(vector["expected"]["value"]))

    def test_init_hash_matches_solidity_vectors(self):
        for vector in self.vectors("commit-initHash.json"):
            with self.subTest(vector["id"]):
                impl = h(vector["pre"]["impl"])
                self.assertEqual(vp.clone_init_code(impl), h(vector["expected"]["initCode"]))
                self.assertEqual(vp.init_hash(impl), h(vector["expected"]["value"]))

    def test_create2_matches_solidity_vectors(self):
        for vector in self.vectors("commit-create2Address.json"):
            with self.subTest(vector["id"]):
                pre = vector["pre"]
                account = vp.create2_account(h(pre["salt"]), h(pre["initHash"]))
                self.assertEqual(account, h(vector["expected"]["value"]))

    def test_key_id_matches_solidity_vectors(self):
        for vector in self.vectors("commit-keyId.json"):
            with self.subTest(vector["id"]):
                self.assertEqual(vp.key_id(h(vector["pre"]["pk"])), h(vector["expected"]["value"]))

    def test_pinned_constants(self):
        self.assertEqual(vp.NICK.hex(), "4e59b44847b379578588920ca78fbf26c0b4956c")
        self.assertEqual((vp.TAG_C, vp.TAG_X, vp.TAG_PQ), (0x10, 0x11, 0x12))
        self.assertEqual(len(vp.clone_init_code(bytes(20))), 62)
        self.assertEqual(
            vp.init_hash(bytes(20)).hex(),
            "58ec0fd402b18699e6b36778b3fd2cb7cc7f02a7c9afcd1fd0d844efa5ae25f4",
        )
        account = vp.create2_account(bytes(32), bytes(32))
        self.assertEqual(account.hex(), "778a4590f20db0c23cb7c1befc8da04549f2aa95")
        self.assertEqual(vp.EMPTY_TRIE_ROOT.hex()[:8], "56e81f17")

    def test_pq_root_packed_layout_and_zero_vector(self):
        key_ids = ids(1, 0, 2, 3)
        packed = bytes([0x12]) + (7).to_bytes(4, "big") + b"".join(key_ids)
        self.assertEqual(len(packed), 133)
        self.assertEqual(vp.pq_root(7, key_ids), vp.keccak(packed))
        self.assertEqual(vp.pq_root(vp.UINT32_MAX, [bytes(32)] * 4), bytes(32))
        self.assertRejects("reserve.epoch_range", vp.pq_root, vp.UINT32_MAX + 1, key_ids)
        self.assertRejects("reserve.positions", vp.pq_root, 1, key_ids[:3])

    def test_commit_pq_birth_packed_layout(self):
        x, module = vp.keccak(b"x"), b"\x0c" * 20
        code, policy = vp.keccak(b"code"), vp.keccak(b"policy")
        fields = [(0x10, 1), (0, 1), (module, 20), (code, 32), (policy, 32), (x, 32)]
        packed = b"".join(v.to_bytes(n, "big") if isinstance(v, int) else v for v, n in fields)
        self.assertEqual(len(packed), 118)
        self.assertEqual(vp.commit_pq_birth(x, module, code, policy), vp.keccak(packed))

    def test_commit_c_rejects_bad_arity(self):
        self.assertRejects("commit.n", vp.commit_c, 2, [bytes(32)] * 2, bytes(32))
        self.assertRejects("commit.slot_hashes", vp.commit_c, 4, [bytes(32)] * 3, bytes(32))
        self.assertRejects("commit.slot_hashes", vp.commit_c, 3, [bytes(32)] * 5, bytes(32))
        self.assertRejects("key.length", vp.key_id, bytes(33))

    def test_three_slot_commitment_ignores_the_fourth_solidity_slot(self):
        slots = [word(i) for i in range(1, 4)]
        self.assertEqual(vp.commit_c(3, [*slots, OTHER], WORD), vp.commit_c(3, slots, WORD))

    def test_module_triple_rule(self):
        self.assertTrue(vp.valid_module_triple(bytes(20), bytes(32), bytes(32)))
        self.assertFalse(vp.valid_module_triple(bytes(20), CODE, bytes(32)))
        self.assertFalse(vp.valid_module_triple(bytes(20), bytes(32), CODE))
        self.assertTrue(vp.valid_module_triple(b"\x01" * 20, CODE, OTHER))
        self.assertFalse(vp.valid_module_triple(b"\x01" * 20, vp.EMPTY_CODE_HASH, bytes(32)))


class AnchorDomainTest(Case):
    def test_type_tags_are_distinct(self):
        tags = list(vp.TYPE_TAGS.values())
        self.assertEqual(len(set(tags)), len(tags))
        for name in REQUIRED_TAGS:
            self.assertEqual(vp.TYPE_TAGS[name], getattr(vp, name))

    def test_domain_hash_is_abi_encoded(self):
        anchor, account = b"\x0a" * 20, b"\x0b" * 20
        profile, c, creation = vp.keccak(b"p"), vp.keccak(b"c"), vp.keccak(b"i")
        manual = vp.DOMAIN + word(3) + word(1) + pad(anchor) + pad(account) + profile + c + creation
        self.assertEqual(vp.domain_hash(3, 1, anchor, account, profile, c, creation), vp.keccak(manual))
        self.assertNotEqual(vp.domain_hash(3, 10, anchor, account, profile, c, creation), vp.keccak(manual))
        self.assertRejects("domain.chain", vp.domain_hash, 3, 0, anchor, account, profile, c, creation)

    def test_commitments_are_abi_encoded(self):
        domain, prev_c, policy = vp.keccak(b"d"), vp.keccak(b"prev"), vp.keccak(b"policy")
        before, after = vp.State(False, 7, vp.keccak(b"r7")), vp.State(True, 7, vp.keccak(b"r7"))
        step = b"".join(
            [
                vp.STEP,
                domain,
                word(9),
                prev_c,
                word(0),
                word(7),
                before.pq_root,
                word(2),
                word(1),
                word(7),
                after.pq_root,
                policy,
            ]
        )
        self.assertEqual(vp.commitment_step(domain, 9, prev_c, before, 2, after, policy), vp.keccak(step))
        history = vp.keccak(b"history")
        c0 = vp.ENROLL + domain + word(0) + history + word(1) + word(7) + after.pq_root
        self.assertEqual(vp.commitment_c0(domain, history, after), vp.keccak(c0))
        head = vp.HEAD + domain + prev_c + word(1234)
        self.assertEqual(vp.head_word(domain, prev_c, 1234), vp.keccak(head))
        incoming = vp.POSSESSION + domain + prev_c + word(3) + OTHER
        self.assertEqual(vp.possession_digest(domain, prev_c, 3, OTHER), vp.keccak(incoming))
        self.assertEqual(vp.vote_digest(domain, prev_c), vp.keccak(vp.AUTHORIZE + domain + prev_c))
        self.assertEqual(vp.consent_digest(domain, prev_c), vp.keccak(vp.CONSENT + domain + prev_c))
        policy_word = vp.keccak(vp.POLICY + bytes(32) + bytes(32) + bytes(32))
        self.assertEqual(vp.policy_hash(*vp.ZERO_POLICY), policy_word)

    def test_link_digest_binds_routes_and_nonce(self):
        domain, state = vp.keccak(b"d"), vp.State(True, 2, vp.keccak(b"root"))
        base = vp.link_digest(domain, bytes(32), OTHER, state, bytes(32), CODE, 1)
        encoded = vp.LINK + domain + bytes(32) + OTHER + word(1) + word(2) + state.pq_root + bytes(32) + CODE + word(1)
        self.assertEqual(base, vp.keccak(encoded))
        self.assertNotEqual(base, vp.link_digest(domain, bytes(32), OTHER, state, bytes(32), CODE, 2))
        self.assertNotEqual(base, vp.link_digest(domain, bytes(32), OTHER, state, CODE, CODE, 1))

    def test_history_fold(self):
        domain = vp.keccak(b"d")
        birth = vp.State(False, 1, vp.keccak(b"r1"))
        rotated = vp.State(False, 2, vp.keccak(b"r2"))
        step = vp.HistoryStep(vp.ACTION_RESERVE_CERT, birth, rotated, bytes(32))
        start = vp.keccak(vp.BIRTH + domain + word(0) + word(1) + birth.pq_root)
        folded = b"".join(
            [
                vp.HISTORY,
                start,
                word(1),
                word(0),
                word(1),
                birth.pq_root,
                word(0),
                word(2),
                rotated.pq_root,
                bytes(32),
            ]
        )
        self.assertEqual(vp.fold_history(domain, birth, []), start)
        self.assertEqual(vp.fold_history(domain, birth, [step]), vp.keccak(folded))
        detached = vp.HistoryStep(vp.ACTION_RESERVE_CERT, rotated, rotated, bytes(32))
        self.assertRejects("history.discontinuous", vp.fold_history, domain, birth, [detached])

    def test_step_sequence_bounds(self):
        state = vp.State(False, 1, OTHER)
        for seq in (0, 1 << 64):
            with self.subTest(seq=seq):
                args = (OTHER, seq, OTHER, state, 1, state, OTHER)
                self.assertRejects("commitment.sequence", vp.commitment_step, *args)
        vp.commitment_step(OTHER, vp.UINT64_MAX, OTHER, state, 1, state, OTHER)

    def test_new_key_mask(self):
        a, b, c, d = ids(1, 2, 3, 4)
        zero = bytes(32)
        self.assertEqual(vp.new_key_mask([a, b, c, zero], [b, a, zero, d]), 0b1000)
        self.assertEqual(vp.new_key_mask([a, b, zero, zero], [c, a, b, d]), 0b1001)
        self.assertEqual(vp.new_key_mask([a, b, d, zero], [a, b, c, zero]), 0b0100)
        self.assertEqual(vp.new_key_mask([a, b, c, d], [d, c, b, a]), 0)
        self.assertEqual(vp.incoming_indices([a, b, zero, zero], [c, a, b, d]), [0, 3])

    def test_transition_rules(self):
        reserve, rotated = ids(1, 2, 3, 0), ids(1, 2, 4, 0)
        top = vp.Opening(False, vp.UINT32_MAX, reserve)
        for epoch in (0, vp.UINT32_MAX):
            nxt = vp.Opening(False, epoch, rotated)
            self.assertRejects("t.epoch_overflow", vp.apply_transition, top, 1, nxt, None, "t")
        prev = vp.Opening(False, 4, reserve)
        self.assertEqual(vp.apply_transition(prev, 1, vp.Opening(False, 5, rotated), None, "t"), bytes(32))
        skipped = vp.Opening(False, 6, rotated)
        self.assertRejects("t.epoch_skip", vp.apply_transition, prev, 1, skipped, None, "t")
        self.assertRejects("t.action", vp.apply_transition, prev, 3, prev, None, "t")
        migrated = vp.Opening(True, 4, reserve)
        self.assertEqual(
            vp.apply_transition(prev, 2, migrated, vp.ZERO_POLICY, "t"),
            vp.policy_hash(*vp.ZERO_POLICY),
        )
        self.assertRejects("t.migra_mode", vp.apply_transition, migrated, 2, migrated, vp.ZERO_POLICY, "t")
        self.assertRejects("t.migra_target", vp.apply_transition, prev, 2, prev, vp.ZERO_POLICY, "t")


class BundleAcceptanceTest(Case):
    @classmethod
    def setUpClass(cls):
        cls.base = build()

    def test_default_bundle_verifies(self):
        report = verify(copy.deepcopy(self.base))
        self.assertEqual(report["status"], "fresh")
        self.assertEqual(report["sequence"], 2)
        self.assertEqual(report["state"]["modePq"], True)
        self.assertEqual(report["state"]["pqEpoch"], 2)
        self.assertEqual(report["signatures"], "verified")
        self.assertEqual(report["apply"], [])
        self.assertEqual(report["account"], self.base["identity"]["account"])
        self.assertEqual(report["commitment"], self.base["head"]["commitment"])

    def test_report_is_deterministic(self):
        first = json.dumps(verify(copy.deepcopy(self.base)), sort_keys=True)
        self.assertEqual(first, json.dumps(verify(copy.deepcopy(self.base)), sort_keys=True))

    def test_signatures_deferred_without_verifier(self):
        report = vp.verify_checkpoint_bundle(copy.deepcopy(self.base))
        self.assertEqual(report["signatures"], "deferred")

    def test_native_birth(self):
        report = verify(build(native=True, steps=(("RESERVE_CERT", (1, 2, 4, 0)),)))
        self.assertEqual((report["sequence"], report["state"]["modePq"]), (1, True))

    def test_birth_with_vacant_seats(self):
        report = verify(build(birth_seats=(0, 1, 0, 2), steps=(("RESERVE_CERT", (3, 1, 0, 2)),)))
        self.assertEqual(report["state"]["pqEpoch"], 2)

    def test_enrollment_history_replayed(self):
        bundle = build(history=(("RESERVE_CERT", (1, 2, 4, 0)), ("MIGRA", None)), steps=())
        report = verify(bundle)
        self.assertEqual(report["sequence"], 0)
        self.assertEqual(report["commitment"], bundle["enrollment"]["commitment"])
        self.assertEqual((report["state"]["modePq"], report["state"]["pqEpoch"]), (True, 2))

    def test_reintroduced_key_with_possession(self):
        bundle = build(steps=REINTRODUCE)
        self.assertEqual([p["index"] for p in bundle["steps"][1]["possession"]], [2])
        self.assertEqual(verify(bundle)["sequence"], 3)

    def test_moved_ids_need_no_possession(self):
        bundle = build(steps=(("RESERVE_CERT", (2, 1, 0, 3)),))
        self.assertEqual(bundle["steps"][0]["possession"], [])
        verify(bundle)

    def test_cursor_noop_and_advance(self):
        self.assertEqual(verify(build(cursor_sequence=2))["status"], "noop")
        report = verify(build(cursor_sequence=0))
        self.assertEqual((report["status"], report["apply"]), ("advance", [1, 2]))

    def test_cursor_noop_in_same_block(self):
        bundle = build(cursor_sequence=2)
        bundle["cursor"]["blockNumber"] = bundle["execution"]["blockNumber"]
        bundle["cursor"]["blockHash"] = bundle["execution"]["blockHash"]
        self.assertEqual(verify(bundle)["status"], "noop")

    def test_single_leaf_self_test_bundle(self):
        self.assertEqual(verify(vp.build_synthetic_bundle())["status"], "fresh")
        self.assertIn("bundle.tamper", vp.self_test())


class BundleRejectionTest(Case):
    @classmethod
    def setUpClass(cls):
        cls.bundles = {
            "base": build(),
            "pq_first": build(steps=PQ_FIRST),
            "reintroduce": build(steps=REINTRODUCE),
            "two_new": build(steps=(("RESERVE_CERT", (1, 5, 6, 0)),)),
            "history": build(history=(("RESERVE_CERT", (1, 2, 4, 0)),), steps=()),
            "native": build(native=True, steps=(("RESERVE_CERT", (1, 2, 4, 0)),)),
            "at_head": build(cursor_sequence=2),
            "behind": build(cursor_sequence=1),
        }

    def fresh(self, name="base"):
        return copy.deepcopy(self.bundles[name])

    def reject(self, bundle, code):
        self.assertRejects(code, verify, bundle)

    def test_envelope(self):
        bundle = self.fresh()
        bundle["schema"] = "glaux.other"
        self.reject(bundle, "bundle.schema")
        bundle = self.fresh()
        bundle["extra"] = 1
        self.reject(bundle, "bundle.unknown")
        bundle = self.fresh()
        del bundle["proof"]
        self.reject(bundle, "bundle.missing")
        self.reject([], "bundle")

    def test_identity_commitment_and_address(self):
        bundle = self.fresh()
        bundle["identity"]["c"] = hx(OTHER)
        self.reject(bundle, "identity.c")
        bundle = self.fresh()
        bundle["identity"]["account"] = hx(b"\x01" * 20)
        self.reject(bundle, "identity.account")
        bundle = self.fresh()
        bundle["profile"]["implementation"] = hx(b"\x02" * 20)
        self.reject(bundle, "identity.account")

    def test_birth_reserve_rules(self):
        self.reject(build(birth_seats=(1, 1, 2, 0)), "identity.birth.duplicate_id")
        self.reject(build(birth_seats=(1, 0, 0, 0), steps=()), "identity.birth.reserve")
        bundle = self.fresh()
        bundle["identity"]["birth"]["pqEpoch"] = 2
        self.reject(bundle, "identity.birth.pqEpoch")
        bundle = self.fresh()
        bundle["identity"]["birth"]["n"] = 5
        self.reject(bundle, "identity.birth.n")
        bundle = self.fresh()
        slots = bundle["identity"]["birth"]["slotHashes"]
        slots[1] = slots[0]
        self.reject(bundle, "identity.birth.slotHashes")
        bundle = self.fresh()
        bundle["identity"]["birth"]["kind"] = "classic"
        self.reject(bundle, "identity.birth.kind")

    def test_native_module_triple(self):
        bundle = self.fresh("native")
        bundle["identity"]["birth"]["codeHash"] = hx(CODE)
        self.reject(bundle, "identity.birth.module_triple")

    def test_profile_binding(self):
        bundle = self.fresh()
        bundle["profile"]["anchorCodeHash"] = hx(vp.EMPTY_CODE_HASH)
        self.reject(bundle, "profile.anchorCodeHash")
        for key, value in (("l1ChainId", 10), ("anchor", hx(b"\x03" * 20)), ("profileHash", hx(OTHER))):
            with self.subTest(key):
                bundle = self.fresh()
                bundle["profile"][key] = value
                self.reject(bundle, "enrollment.commitment")

    def test_enrollment(self):
        bundle = self.fresh()
        bundle["enrollment"]["commitment"] = hx(OTHER)
        self.reject(bundle, "enrollment.commitment")
        bundle = self.fresh()
        bundle["enrollment"]["consent"][0]["pk"] = hx(vp.fixture_pk(9))
        self.reject(bundle, "enrollment.consent.pair_key")
        bundle = self.fresh()
        bundle["enrollment"]["consent"][1]["sig"] = bundle["enrollment"]["consent"][0]["sig"]
        self.reject(bundle, "enrollment.consent.pair_signature")
        bundle = self.fresh("history")
        bundle["enrollment"]["history"][0]["next"]["pqEpoch"] = 5
        self.reject(bundle, "enrollment.history[0].epoch_skip")

    def test_epoch_skip_and_range(self):
        cases = [
            (3, "steps[0].epoch_skip"),
            (1, "steps[0].epoch_skip"),
            (1 << 32, "steps[0].next.pqEpoch"),
        ]
        for epoch, code in cases:
            with self.subTest(epoch=epoch):
                bundle = self.fresh()
                bundle["steps"][0]["next"]["pqEpoch"] = epoch
                self.reject(bundle, code)

    def test_mode_reversal_after_migra(self):
        bundle = self.fresh("pq_first")
        verify(copy.deepcopy(bundle))
        bundle["steps"][1]["next"]["modePq"] = False
        self.reject(bundle, "steps[1].mode_reversal")

    def test_second_migra_in_pq_mode(self):
        bundle = self.fresh("pq_first")
        step, migra = bundle["steps"][1], bundle["steps"][0]
        step["action"] = "MIGRA"
        step["next"] = copy.deepcopy(migra["next"])
        step["policy"] = copy.deepcopy(migra["policy"])
        step["possession"] = []
        self.reject(bundle, "steps[1].migra_mode")

    def test_certificate_cannot_set_mode(self):
        bundle = self.fresh()
        bundle["steps"][0]["next"]["modePq"] = True
        self.reject(bundle, "steps[0].mode_change")

    def test_migra_rules(self):
        bundle = self.fresh()
        bundle["steps"][1]["policy"]["module"] = hx(b"\x01" * 20)
        self.reject(bundle, "steps[1].migra_policy")
        bundle = self.fresh()
        del bundle["steps"][1]["policy"]
        self.reject(bundle, "steps[1].migra_policy")
        bundle = self.fresh()
        bundle["steps"][1]["next"]["keyIds"][3] = hx(ids(9)[0])
        self.reject(bundle, "steps[1].migra_reserve")
        bundle = self.fresh()
        bundle["steps"][1]["next"]["pqEpoch"] = 3
        self.reject(bundle, "steps[1].migra_reserve")
        bundle = self.fresh()
        bundle["steps"][0]["policy"] = copy.deepcopy(bundle["steps"][1]["policy"])
        self.reject(bundle, "steps[0].policy")

    def test_reserve_vector_rules(self):
        bundle = self.fresh()
        key_ids = bundle["steps"][0]["next"]["keyIds"]
        key_ids[3] = key_ids[0]
        self.reject(bundle, "steps[0].duplicate_id")
        bundle = self.fresh()
        bundle["steps"][0]["next"]["keyIds"][1:] = [hx(bytes(32))] * 3
        self.reject(bundle, "steps[0].quorum")
        bundle = self.fresh()
        bundle["steps"][0]["action"] = "UPGRADE"
        self.reject(bundle, "steps[0].action")

    def test_sequence_skip_repeat_and_reorder(self):
        bundle = self.fresh()
        del bundle["steps"][0]
        self.reject(bundle, "steps[0].sequence_skip")
        bundle = self.fresh()
        bundle["steps"][1]["sequence"] = 1
        self.reject(bundle, "steps[1].sequence_repeat")
        bundle = self.fresh()
        bundle["steps"][1]["sequence"] = 3
        self.reject(bundle, "steps[1].sequence_skip")
        bundle = self.fresh()
        bundle["steps"].reverse()
        self.reject(bundle, "steps[0].sequence_skip")

    def test_fork_in_commitment_chain(self):
        bundle = self.fresh()
        bundle["steps"][1]["commitment"] = hx(OTHER)
        self.reject(bundle, "steps[1].commitment")
        bundle = self.fresh()
        bundle["steps"][0]["next"]["keyIds"][2] = hx(ids(5)[0])
        self.reject(bundle, "steps[0].commitment")

    def test_pair_rules(self):
        bundle = self.fresh()
        bundle["steps"][1]["pair"][0]["pk"] = hx(vp.fixture_pk(9))
        self.reject(bundle, "steps[1].pair_key")
        bundle = self.fresh()
        bundle["steps"][0]["pair"].reverse()
        self.reject(bundle, "steps[0].pair_order")
        bundle = self.fresh()
        bundle["steps"][0]["pair"][1]["index"] = 3
        self.reject(bundle, "steps[0].pair_vacant")
        bundle = self.fresh()
        del bundle["steps"][0]["pair"][1]
        self.reject(bundle, "steps[0].pair")
        bundle = self.fresh()
        bundle["steps"][0]["pair"][0]["sig"] = bundle["steps"][0]["pair"][0]["sig"][:-2]
        self.reject(bundle, "steps[0].pair.sig")
        bundle = self.fresh()
        bundle["steps"][0]["pair"][0]["sig"] = "0x" + "00" * vp.SLH_SIG_LEN
        self.reject(bundle, "steps[0].pair_signature")

    def test_signature_digest_binding(self):
        bundle = self.fresh()
        vote = bundle["steps"][0]["pair"][0]
        vote["sig"] = hx(vp.fixture_signature(h(vote["pk"]), OTHER))
        self.reject(bundle, "steps[0].pair_signature")
        self.assertEqual(vp.verify_checkpoint_bundle(bundle)["signatures"], "deferred")

    def test_unauthenticated_reintroduced_key(self):
        bundle = self.fresh("reintroduce")
        bundle["steps"][1]["possession"] = []
        self.reject(bundle, "steps[1].possession_count")
        bundle = self.fresh("reintroduce")
        bundle["steps"][1]["possession"][0]["pk"] = hx(vp.fixture_pk(4))
        self.reject(bundle, "steps[1].possession_key")
        bundle = self.fresh("reintroduce")
        proof = bundle["steps"][1]["possession"][0]
        proof["sig"] = hx(vp.fixture_signature(h(proof["pk"]), OTHER))
        self.reject(bundle, "steps[1].possession_signature")
        bundle = self.fresh("reintroduce")
        bundle["steps"][1]["possession"][0]["index"] = 3
        self.reject(bundle, "steps[1].possession_order")

    def test_possession_order_and_count(self):
        bundle = self.fresh("two_new")
        self.assertEqual([p["index"] for p in bundle["steps"][0]["possession"]], [1, 2])
        bundle["steps"][0]["possession"].reverse()
        self.reject(bundle, "steps[0].possession_order")
        bundle = self.fresh()
        bundle["steps"][1]["possession"] = copy.deepcopy(bundle["steps"][0]["possession"])
        self.reject(bundle, "steps[1].possession_count")

    def test_head_binding(self):
        bundle = self.fresh()
        bundle["head"]["sequence"] = 1
        self.reject(bundle, "head.sequence")
        bundle = self.fresh()
        bundle["head"]["commitment"] = hx(OTHER)
        self.reject(bundle, "head.commitment")
        bundle = self.fresh()
        bundle["head"]["writtenAt"] += 1
        self.reject(bundle, "storage.word")

    def test_future_write(self):
        self.reject(build(written_at=1_700_000_385), "storage.future_write")

    def test_execution_block_binding(self):
        cases = [
            ("finalized", False, "execution.not_finalized"),
            ("finalized", "true", "execution.not_finalized"),
            ("stateRoot", hx(OTHER), "execution.state_root"),
            ("blockHash", hx(OTHER), "execution.block_hash"),
            ("blockNumber", 20_999_999, "execution.number"),
            ("timestamp", 1_700_000_383, "execution.timestamp"),
        ]
        for key, value, code in cases:
            with self.subTest(key=key, code=code):
                bundle = self.fresh()
                bundle["execution"][key] = value
                self.reject(bundle, code)
        bundle = self.fresh()
        header = bundle["execution"]["header"] + "00"
        bundle["execution"]["header"] = header
        bundle["execution"]["blockHash"] = hx(vp.keccak(h(header)))
        self.reject(bundle, "execution.rlp.trailing")

    def test_wrong_anchor_code_hash(self):
        bundle = self.fresh()
        bundle["profile"]["anchorCodeHash"] = hx(CODE)
        self.reject(bundle, "account.codehash")

    def test_proof_witness_tampering(self):
        bundle = self.fresh()
        node = bytearray(h(bundle["proof"]["storage"][-1]))
        node[-1] ^= 1
        bundle["proof"]["storage"][-1] = hx(bytes(node))
        self.reject(bundle, "storage.mpt.node_hash")
        bundle = self.fresh()
        bundle["proof"]["storage"].pop()
        self.reject(bundle, "storage.mpt.missing_node")
        bundle = self.fresh()
        bundle["proof"]["account"].append(bundle["proof"]["storage"][0])
        self.reject(bundle, "account.mpt.unused_node")
        bundle = self.fresh()
        bundle["proof"]["account"].append(bundle["proof"]["account"][1])
        self.reject(bundle, "account.mpt.duplicate_node")
        bundle = self.fresh()
        proof = bundle["proof"]
        proof["account"], proof["storage"] = proof["storage"], proof["account"]
        self.reject(bundle, "account.mpt.node_hash")

    def test_oversized_hex_witness_fields(self):
        bundle = self.fresh()
        bundle["proof"]["storage"][0] = hx(bytes(vp.MAX_NODE_BYTES + 1))
        self.reject(bundle, "proof.storage")
        bundle = self.fresh()
        bundle["execution"]["header"] = hx(bytes(vp.MAX_RLP_BYTES + 1))
        self.reject(bundle, "execution.header")

    def test_fork_at_equal_sequence(self):
        bundle = self.fresh("at_head")
        bundle["cursor"]["commitment"] = hx(OTHER)
        self.reject(bundle, "cursor.fork")
        bundle = self.fresh("behind")
        bundle["cursor"]["commitment"] = hx(OTHER)
        self.reject(bundle, "cursor.fork")

    def test_stale_execution_block(self):
        bundle = self.fresh("at_head")
        bundle["cursor"]["blockNumber"] = bundle["execution"]["blockNumber"] + 1
        self.reject(bundle, "cursor.stale_block")

    def test_block_conflicts(self):
        bundle = self.fresh("at_head")
        bundle["cursor"]["blockNumber"] = bundle["execution"]["blockNumber"]
        self.reject(bundle, "cursor.block_conflict")
        bundle = self.fresh("behind")
        bundle["cursor"]["blockNumber"] = bundle["execution"]["blockNumber"]
        bundle["cursor"]["blockHash"] = bundle["execution"]["blockHash"]
        self.reject(bundle, "cursor.block_conflict")

    def test_cursor_conflicts_with_a_different_word_at_the_same_sequence(self):
        cursor_bundle = self.fresh("at_head")
        cursor = cursor_bundle.pop("cursor")
        cursor["word"] = verify(cursor_bundle)["word"]
        for same_block in (False, True):
            with self.subTest(same_block=same_block):
                bundle = build(written_at=cursor_bundle["head"]["writtenAt"] + 1)
                bundle["cursor"] = dict(cursor)
                if same_block:
                    bundle["cursor"]["blockNumber"] = bundle["execution"]["blockNumber"]
                    bundle["cursor"]["blockHash"] = bundle["execution"]["blockHash"]
                self.reject(bundle, "cursor.word_conflict")

    def test_cursor_without_a_word_can_only_advance(self):
        bundle = self.fresh("behind")
        bundle["cursor"].pop("word", None)
        self.assertEqual(verify(bundle)["status"], "advance")
        bundle = self.fresh("at_head")
        bundle["cursor"].pop("word", None)
        self.reject(bundle, "cursor.word_missing")

    def test_sequence_regression(self):
        bundle = build(steps=(("RESERVE_CERT", (1, 2, 4, 0)),))
        bundle["cursor"] = copy.deepcopy(self.bundles["at_head"]["cursor"])
        self.reject(bundle, "cursor.sequence_regression")

    def test_local_state_disagrees(self):
        bundle = self.fresh("at_head")
        bundle["cursor"]["state"]["modePq"] = False
        self.reject(bundle, "cursor.state")
        bundle = self.fresh("behind")
        bundle["cursor"]["state"]["keyIds"][2] = hx(ids(9)[0])
        self.reject(bundle, "cursor.state")


class CliTest(Case):
    @classmethod
    def setUpClass(cls):
        cls.bundle = build()

    def write(self, directory: str, text: str) -> str:
        path = Path(directory) / "bundle.json"
        path.write_text(text)
        return str(path)

    def test_valid_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, json.dumps(self.bundle))
            code, out, err = run_cli(["--bundle", path])
            self.assertEqual((code, err), (0, ""))
            self.assertTrue(out.startswith("OK fresh account=" + self.bundle["identity"]["account"]))
            code, out, _ = run_cli(["--bundle", path, "--json"])
            report = json.loads(out)
            self.assertEqual((code, report["ok"], report["signatures"]), (0, True, "deferred"))
            self.assertEqual(run_cli(["--bundle", path, "--json"]), (code, out, ""))

    def test_rejected_bundle(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["execution"]["finalized"] = False
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, json.dumps(bundle))
            code, out, _ = run_cli(["--bundle", path, "--json"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["code"], "execution.not_finalized")
            code, out, err = run_cli(["--bundle", path])
            self.assertEqual((code, out), (1, ""))
            self.assertTrue(err.startswith("REJECTED execution.not_finalized"))

    def test_strict_json_and_io_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, '{"schema": 1, "schema": 2}')
            code, out, _ = run_cli(["--bundle", path, "--json"])
            self.assertEqual((code, json.loads(out)["code"]), (1, "bundle.json"))
            missing = str(Path(directory) / "missing.json")
            code, out, _ = run_cli(["--bundle", missing, "--json"])
            self.assertEqual((code, json.loads(out)["code"]), (1, "bundle.read"))

    def test_nonfinite_json_numbers(self):
        with tempfile.TemporaryDirectory() as directory:
            for value in ("NaN", "Infinity", "-Infinity", "1e9999", "-1e9999"):
                with self.subTest(value=value):
                    path = self.write(directory, '{"extra": [{"value": ' + value + "}]}")
                    code, out, err = run_cli(["--bundle", path, "--json"])
                    self.assertEqual((code, json.loads(out)["code"], err), (1, "bundle.json", ""))

    def test_oversized_numeric_fields(self):
        bundle = copy.deepcopy(self.bundle)
        with tempfile.TemporaryDirectory() as directory:
            for value in (1 << 64, "0x" + "ff" * 1024):
                with self.subTest(type=type(value).__name__):
                    bundle["head"]["sequence"] = value
                    path = self.write(directory, json.dumps(bundle))
                    code, out, err = run_cli(["--bundle", path, "--json"])
                    self.assertEqual((code, json.loads(out)["code"], err), (1, "head.sequence", ""))

    def test_usage_errors(self):
        code, out, _ = run_cli(["--json"])
        self.assertEqual((code, json.loads(out)["code"]), (2, "args.usage"))
        code, _, err = run_cli(["--bundle", "a.json", "--self-test"])
        self.assertEqual(code, 2)
        self.assertIn("args.usage", err)

    def test_self_test(self):
        code, out, _ = run_cli(["--self-test", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["selfTest"], vp.self_test())
        code, out, _ = run_cli(["--self-test"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("OK self-test"))


if __name__ == "__main__":
    unittest.main()
