# SPDX-License-Identifier: MIT
"""Tests of the canonical STARK batch codec, Merkle tree and strict ABI framing."""

import contextlib
import copy
import dataclasses
import io
import json
import tempfile
import unittest
from pathlib import Path

from eth_abi import decode, encode
from eth_utils import keccak

from scripts.tools import pq_stark_batch_codec as codec
from scripts.tools import pq_stark_batch_model as model

ENTRY_POINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
AGGREGATOR = "0x2000000000000000000000000000000000000002"
SENDER = "0x1000000000000000000000000000000000000001"
PROGRAM_ID = b"\xbb" * 32
CHAIN_ID = 1
BLOCK_TS = 1_700_000_000
VALID_UNTIL = BLOCK_TS + 3_600
ZERO = bytes(32)

# Independent copies of the section 7 golden vectors of docs/pq-stark-aggregator-spec.md.
G_OP_TAG = "04ec13d38610de185d93c0cfbd7703ab6a4b33d4c0880dc57dd0bf893c74d556"
G_HEADER_TAG = "f27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244"
G_SIG_TAG = "5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1"
G_KEY_ID_0 = "b569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816"
G_KEY_ID_1 = "c4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59"
G_KEY_SET_HASH = bytes.fromhex("8c0b 79a1 edac bef7 a2b7 192b 469e 2ce0 291a 8e1e d64e dd24 7a9d 562c 7f87 8ea5").hex()
G_OP_DIGEST = "0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a"
G_OP_LEAF = "138e9bf64ab59b1f0d4d55a9f0cd102c2735b598b52a98e8f52e78fc72267970"
G_LEAF_NODE = "6bd9db1064af993415473d805c33368c82c543b4a8bf19a103159fbeac535591"
G_INNER_NODE = "5e27d689a5c6593cf22203967b518d86fc59d2f2d2c77acdc29398896f6b5652"
G_HEADER_HASH = "94ef47d81c3d07dff36c36f01abad3f00106b1318b6ed693ab498cd6fb8c8954"


def hx(value):
    return value.hex()


def flip(value, index=0):
    """Return `value` with the lowest bit of byte `index` flipped."""
    data = bytearray(value)
    data[index] ^= 1
    return bytes(data)


def word(value):
    return value.to_bytes(32, "big")


def with_word(raw, index, value):
    """Overwrite the 32-byte word `index` of `raw` with the integer `value`."""
    data = bytearray(raw)
    data[32 * index : 32 * index + 32] = word(value)
    return bytes(data)


def golden_ids():
    return [codec.key_id(b"\x11" * 32), codec.key_id(b"\x22" * 32)]


def golden_header():
    leaf = codec.op_leaf(b"\xaa" * 32, SENDER, 7, 1, golden_ids())
    return codec.BatchHeader(
        version=1,
        chain_id=1,
        entry_point=ENTRY_POINT,
        aggregator=AGGREGATOR,
        batch_seq=1,
        prev_header_hash=ZERO,
        op_count=1,
        merkle_batch_root=codec.leaf_node(leaf),
        valid_until=1_800_000_000,
        program_id=PROGRAM_ID,
        da_commitment=ZERO,
    )


def reference_root(leaves):
    """A straightforward second implementation of the padded Keccak-256 tree."""
    depth = (len(leaves) - 1).bit_length()
    level = [keccak(b"\x00" + leaf) for leaf in leaves] + [ZERO] * (2**depth - len(leaves))
    while len(level) > 1:
        level = [keccak(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def synthetic_leaves(count):
    return [keccak(b"leaf" + word(index)) for index in range(count)]


def make_ops(count, signers=2):
    ops = []
    for index in range(count):
        ids = sorted(codec.key_id(keccak(b"pk%d-%d" % (index, slot))) for slot in range(signers))
        sender = keccak(b"sender%d" % index)[:20]
        ops.append(codec.BatchOp(keccak(b"op%d" % index), sender, index + 1, tuple(ids)))
    return ops


def make_batch(
    count=3,
    signers=2,
    *,
    ops=None,
    batch_seq=1,
    prev=ZERO,
    valid_until=VALID_UNTIL,
    block_timestamp=BLOCK_TS,
    entry_point=ENTRY_POINT,
    aggregator=AGGREGATOR,
    program_id=PROGRAM_ID,
    sig_prefix_length=0,
):
    ops = make_ops(count, signers) if ops is None else ops
    header, signatures = codec.build_batch(
        ops,
        chain_id=CHAIN_ID,
        entry_point=entry_point,
        aggregator=aggregator,
        program_id=program_id,
        batch_seq=batch_seq,
        valid_until=valid_until,
        prev_header_hash=prev,
        sig_prefix_length=sig_prefix_length,
    )
    bundle = codec.make_bundle(header, ops, signatures, block_timestamp=block_timestamp)
    return header, ops, signatures, bundle


def sig_of(bundle, index, sig_prefix_length=0):
    raw = bytes.fromhex(bundle["ops"][index]["signature"][2:])
    return codec.decode_per_op_signature(raw, sig_prefix_length)


def mutated(bundle, index, **changes):
    """Copy `bundle` with the decoded signature of operation `index` changed and re-encoded."""
    clone = copy.deepcopy(bundle)
    changed = dataclasses.replace(sig_of(bundle, index), **changes)
    # Encode malformed test cases independently so rejection occurs inside bundle verification.
    raw = encode(list(codec.PER_OP_ABI_TYPES), dataclasses.astuple(changed))
    clone["ops"][index]["signature"] = "0x" + raw.hex()
    return clone


def sample_signature(key_count=2, depth=2):
    key_ids = tuple(sorted(keccak(b"key" + word(i)) for i in range(key_count)))
    path = tuple(keccak(b"sib" + word(i)) for i in range(depth))
    return codec.PerOpSignature(keccak(b"header"), 3, 1, 1_800_000_000, key_ids, path)


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = codec.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestConstants(unittest.TestCase):
    def test_limits(self):
        self.assertEqual(codec.HEADER_VERSION, 1)
        self.assertEqual(codec.MAX_BATCH_SIZE, 65_536)
        self.assertEqual(codec.MAX_MERKLE_DEPTH, 16)
        self.assertEqual(codec.MAX_BATCH_TTL, 604_800)
        self.assertEqual(codec.SCHEME_SLH_DSA, 1)
        self.assertEqual(codec.SCHEME_P2SPX, 3)
        self.assertEqual(codec.ALLOWED_SCHEMES, {1, 3})

    def test_tag_preimages(self):
        self.assertEqual(codec.OP_TAG, keccak(b"glaux.stark.op.v1"))
        self.assertEqual(codec.HEADER_TAG, keccak(b"glaux.stark.header.v1"))
        self.assertEqual(codec.SIG_TAG, keccak(b"glaux.stark.sig.v1"))


class TestGoldenVectors(unittest.TestCase):
    """All eleven deterministic vectors of specification section 7."""

    def test_op_tag(self):
        self.assertEqual(hx(codec.OP_TAG), G_OP_TAG)

    def test_header_tag(self):
        self.assertEqual(hx(codec.HEADER_TAG), G_HEADER_TAG)

    def test_sig_tag(self):
        self.assertEqual(hx(codec.SIG_TAG), G_SIG_TAG)

    def test_key_id_pk0(self):
        self.assertEqual(hx(codec.key_id(b"\x11" * 32)), G_KEY_ID_0)

    def test_key_id_pk1(self):
        self.assertEqual(hx(codec.key_id(b"\x22" * 32)), G_KEY_ID_1)

    def test_key_set_hash(self):
        self.assertEqual(hx(codec.key_set_hash(golden_ids())), G_KEY_SET_HASH)

    def test_op_digest(self):
        self.assertEqual(hx(codec.op_digest(b"\xaa" * 32, golden_ids())), G_OP_DIGEST)

    def test_op_leaf(self):
        self.assertEqual(hx(codec.op_leaf(b"\xaa" * 32, SENDER, 7, 1, golden_ids())), G_OP_LEAF)

    def test_leaf_node_zero(self):
        self.assertEqual(hx(codec.leaf_node(bytes.fromhex(G_OP_LEAF))), G_LEAF_NODE)

    def test_inner_of_leaf_node_and_zero(self):
        self.assertEqual(hx(codec.inner_node(bytes.fromhex(G_LEAF_NODE), ZERO)), G_INNER_NODE)

    def test_header_hash(self):
        self.assertEqual(hx(codec.header_hash(golden_header())), G_HEADER_HASH)

    def test_singleton_tree_root_is_leaf_node(self):
        root, proofs = codec.build_merkle_tree([bytes.fromhex(G_OP_LEAF)])
        self.assertEqual(hx(root), G_LEAF_NODE)
        self.assertEqual(proofs, [[]])
        self.assertEqual(root, golden_header().merkle_batch_root)

    def test_golden_values_helper_matches_spec(self):
        for name, expected in codec.GOLDEN_VECTORS.items():
            self.assertEqual("0x" + hx(codec.golden_values()[name]), expected, name)

    def test_checksummed_and_raw_addresses_agree(self):
        raw = dataclasses.replace(golden_header(), entry_point=bytes.fromhex(ENTRY_POINT[2:]))
        lower = dataclasses.replace(golden_header(), entry_point=ENTRY_POINT.lower())
        self.assertEqual(hx(codec.header_hash(raw)), G_HEADER_HASH)
        self.assertEqual(hx(codec.header_hash(lower)), G_HEADER_HASH)


class TestCommitments(unittest.TestCase):
    def test_key_set_hash_matches_manual_abi_layout(self):
        ids = golden_ids()
        manual = keccak(word(32) + word(2) + ids[0] + ids[1])
        self.assertEqual(codec.key_set_hash(ids), manual)
        self.assertEqual(codec.key_set_hash(tuple(ids)), manual)

    def test_single_key_set(self):
        ids = golden_ids()
        self.assertEqual(codec.key_set_hash([ids[0]]), keccak(word(32) + word(1) + ids[0]))

    def test_op_digest_matches_manual_layout(self):
        manual = keccak(codec.SIG_TAG + b"\xaa" * 32 + codec.key_set_hash(golden_ids()))
        self.assertEqual(codec.op_digest(b"\xaa" * 32, golden_ids()), manual)

    def test_op_leaf_matches_manual_layout(self):
        ids = golden_ids()
        manual = keccak(
            codec.OP_TAG
            + b"\xaa" * 32
            + bytes(12)
            + bytes.fromhex(SENDER[2:])
            + word(7)
            + word(1)
            + word(2)
            + codec.key_set_hash(ids)
        )
        self.assertEqual(codec.op_leaf(b"\xaa" * 32, SENDER, 7, 1, ids), manual)

    def test_op_leaf_binds_every_field(self):
        ids = golden_ids()
        base = codec.op_leaf(b"\xaa" * 32, SENDER, 7, 1, ids)
        variants = [
            codec.op_leaf(b"\xab" * 32, SENDER, 7, 1, ids),
            codec.op_leaf(b"\xaa" * 32, "0x1000000000000000000000000000000000000002", 7, 1, ids),
            codec.op_leaf(b"\xaa" * 32, SENDER, 8, 1, ids),
            codec.op_leaf(b"\xaa" * 32, SENDER, 7, 1, [ids[0]]),
            codec.op_leaf(b"\xaa" * 32, SENDER, 7, 1, [ids[0], flip(ids[1], 31)]),
        ]
        self.assertEqual(len({base, *variants}), len(variants) + 1)

    def test_node_prefixes(self):
        left, right = keccak(b"l"), keccak(b"r")
        self.assertEqual(codec.leaf_node(left), keccak(b"\x00" + left))
        self.assertEqual(codec.inner_node(left, right), keccak(b"\x01" + left + right))
        self.assertNotEqual(codec.inner_node(left, right), codec.inner_node(right, left))

    def test_key_id_rejects_wrong_width_and_type(self):
        for bad in (b"", b"\x11" * 31, b"\x11" * 33, "11" * 32, None, 7):
            with self.subTest(bad=bad), self.assertRaises(codec.CodecError):
                codec.key_id(bad)

    def test_key_set_hash_rejects_invalid_sets(self):
        a, b = sorted(golden_ids())
        cases = {
            "empty": [],
            "three keys": [a, b, keccak(b"third")],
            "zero id": [ZERO],
            "zero id second": [a, ZERO],
            "duplicate": [a, a],
            "descending": [b, a],
            "short id": [a[:31]],
            "long id": [a + b"\x00"],
            "string": "ab",
            "raw bytes": b"\x01" * 32,
            "none": None,
        }
        for name, bad in cases.items():
            with self.subTest(name), self.assertRaises(codec.CodecError):
                codec.key_set_hash(bad)

    def test_op_leaf_rejects_other_schemes_and_bad_fields(self):
        ids = golden_ids()
        for scheme in (0, 2, 4, 255, 256, True, "1", None):
            with self.subTest(scheme=scheme), self.assertRaisesRegex(codec.CodecError, "schemeId"):
                codec.op_leaf(b"\xaa" * 32, SENDER, 7, scheme, ids)
        bad_calls = [
            (b"\xaa" * 31, SENDER, 7),
            (b"\xaa" * 32, SENDER[:-2], 7),
            (b"\xaa" * 32, bytes(19), 7),
            (b"\xaa" * 32, SENDER, -1),
            (b"\xaa" * 32, SENDER, 2**256),
            (b"\xaa" * 32, SENDER, True),
        ]
        for op_hash, sender, nonce in bad_calls:
            with self.subTest(sender=sender, nonce=nonce), self.assertRaises(codec.CodecError):
                codec.op_leaf(op_hash, sender, nonce, 1, ids)

    def test_op_digest_rejects_bad_inputs(self):
        with self.assertRaises(codec.CodecError):
            codec.op_digest(b"\xaa" * 31, golden_ids())
        with self.assertRaises(codec.CodecError):
            codec.op_digest(b"\xaa" * 32, list(reversed(golden_ids())))

    def test_node_functions_reject_wrong_widths(self):
        with self.assertRaises(codec.CodecError):
            codec.leaf_node(b"\x00" * 31)
        with self.assertRaises(codec.CodecError):
            codec.inner_node(ZERO, b"\x00" * 33)
        with self.assertRaises(codec.CodecError):
            codec.inner_node("00" * 32, ZERO)


class TestHeader(unittest.TestCase):
    def test_public_values_are_352_bytes_in_field_order(self):
        values = codec.encode_public_values(golden_header())
        self.assertEqual(len(values), 352)
        self.assertEqual(values[0:32], word(1))
        self.assertEqual(values[32:64], word(1))
        self.assertEqual(values[64:96], bytes(12) + bytes.fromhex(ENTRY_POINT[2:]))
        self.assertEqual(values[96:128], bytes(12) + bytes.fromhex(AGGREGATOR[2:]))
        self.assertEqual(values[128:160], word(1))
        self.assertEqual(values[160:192], ZERO)
        self.assertEqual(values[192:224], word(1))
        self.assertEqual(values[224:256], bytes.fromhex(G_LEAF_NODE))
        self.assertEqual(values[256:288], word(1_800_000_000))
        self.assertEqual(values[288:320], PROGRAM_ID)
        self.assertEqual(values[320:352], ZERO)

    def test_header_hash_is_tag_prefixed_public_values(self):
        header = golden_header()
        preimage = codec.HEADER_TAG + codec.encode_public_values(header)
        self.assertEqual(len(preimage), 384)
        self.assertEqual(codec.header_hash(header), keccak(preimage))

    def test_header_hash_binds_every_field(self):
        base = golden_header()
        changes = {
            "version": 2,
            "chain_id": 2,
            "entry_point": "0x" + "11" * 20,
            "aggregator": "0x" + "22" * 20,
            "batch_seq": 2,
            "prev_header_hash": b"\x01" * 32,
            "op_count": 2,
            "merkle_batch_root": b"\x02" * 32,
            "valid_until": 1_800_000_001,
            "program_id": b"\xbc" * 32,
            "da_commitment": b"\x03" * 32,
        }
        hashes = {codec.header_hash(base)}
        for name, value in changes.items():
            hashes.add(codec.header_hash(dataclasses.replace(base, **{name: value})))
        self.assertEqual(len(hashes), len(changes) + 1)

    def test_out_of_range_fields_are_rejected(self):
        base = golden_header()
        bad = {
            "version": 2**32,
            "chain_id": 2**64,
            "batch_seq": 2**64,
            "op_count": 2**32,
            "valid_until": 2**48,
        }
        for name, value in bad.items():
            with self.subTest(name), self.assertRaises(codec.CodecError):
                codec.header_hash(dataclasses.replace(base, **{name: value}))
            with self.subTest(name, api="public values"), self.assertRaises(codec.CodecError):
                codec.encode_public_values(dataclasses.replace(base, **{name: value}))
        for name in ("version", "chain_id", "batch_seq", "op_count", "valid_until"):
            with self.subTest(name, negative=True), self.assertRaises(codec.CodecError):
                codec.header_hash(dataclasses.replace(base, **{name: -1}))

    def test_malformed_byte_fields_are_rejected(self):
        base = golden_header()
        bad = {
            "entry_point": bytes(19),
            "aggregator": "0x1234",
            "prev_header_hash": bytes(31),
            "merkle_batch_root": bytes(33),
            "program_id": "bb" * 32,
            "da_commitment": None,
        }
        for name, value in bad.items():
            with self.subTest(name), self.assertRaises(codec.CodecError):
                codec.header_hash(dataclasses.replace(base, **{name: value}))

    def test_header_json_round_trip(self):
        header = golden_header()
        raw = header.to_json()
        self.assertEqual(list(raw), list(codec.HEADER_JSON_KEYS))
        parsed = codec.BatchHeader.from_json(json.loads(json.dumps(raw)))
        self.assertEqual(codec.header_hash(parsed), codec.header_hash(header))

    def test_public_inputs_hash_is_the_program_and_the_hashed_public_values(self):
        header = golden_header()
        manual = keccak(PROGRAM_ID + keccak(codec.encode_public_values(header)))
        self.assertEqual(codec.public_inputs_hash(PROGRAM_ID, header), manual)
        public_values = encode([codec.HEADER_ABI_TYPE], [header.abi_tuple()])
        self.assertEqual(manual, keccak(encode(["bytes32", "bytes32"], [PROGRAM_ID, keccak(public_values)])))
        # The aggregator's program is bound, whatever the header's own programId, and so is every header field.
        other_program = b"\xbc" * 32
        self.assertNotEqual(codec.public_inputs_hash(other_program, header), manual)
        for changes in ({"batch_seq": 2}, {"prev_header_hash": b"\x01" * 32}, {"da_commitment": b"\x03" * 32}):
            with self.subTest(changes=list(changes)):
                changed = dataclasses.replace(header, **changes)
                self.assertNotEqual(codec.public_inputs_hash(PROGRAM_ID, changed), manual)
        for bad in (ZERO, bytes(31), "bb" * 32, None):
            with self.subTest(bad=bad), self.assertRaises(codec.CodecError):
                codec.public_inputs_hash(bad, header)

    def test_header_json_rejects_unknown_and_missing_fields(self):
        raw = golden_header().to_json()
        with self.assertRaisesRegex(codec.CodecError, "unexpected"):
            codec.BatchHeader.from_json({**raw, "extra": 1})
        missing = {key: value for key, value in raw.items() if key != "programId"}
        with self.assertRaisesRegex(codec.CodecError, "missing"):
            codec.BatchHeader.from_json(missing)


class TestUserOpHash(unittest.TestCase):
    def operation(self):
        return codec.PackedUserOperation(
            sender=bytes.fromhex(SENDER[2:]),
            nonce=5,
            init_code=b"",
            call_data=b"\x12\x34\x56",
            account_gas_limits=b"\x01" * 32,
            pre_verification_gas=50_000,
            gas_fees=b"\x02" * 32,
            paymaster_and_data=b"",
        )

    def test_packed_hash_matches_manual_word_layout(self):
        op = self.operation()
        manual = keccak(
            bytes(12)
            + op.sender
            + word(5)
            + keccak(b"")
            + keccak(b"\x12\x34\x56")
            + b"\x01" * 32
            + word(50_000)
            + b"\x02" * 32
            + keccak(b"")
        )
        self.assertEqual(codec.packed_user_op_hash(op), manual)

    def test_user_op_hash_matches_entry_point_formula(self):
        packed = codec.packed_user_op_hash(self.operation())
        manual = keccak(packed + bytes(12) + bytes.fromhex(ENTRY_POINT[2:]) + word(CHAIN_ID))
        self.assertEqual(codec.user_op_hash(packed, ENTRY_POINT, CHAIN_ID), manual)

    def test_user_op_hash_binds_chain_and_entry_point(self):
        packed = codec.packed_user_op_hash(self.operation())
        base = codec.user_op_hash(packed, ENTRY_POINT, 1)
        self.assertNotEqual(base, codec.user_op_hash(packed, ENTRY_POINT, 2))
        self.assertNotEqual(base, codec.user_op_hash(packed, "0x" + "11" * 20, 1))

    def test_user_op_hash_rejects_bad_inputs(self):
        with self.assertRaises(codec.CodecError):
            codec.user_op_hash(bytes(31), ENTRY_POINT, 1)
        with self.assertRaises(codec.CodecError):
            codec.user_op_hash(bytes(32), ENTRY_POINT, -1)
        with self.assertRaises(codec.CodecError):
            codec.packed_user_op_hash(dataclasses.replace(self.operation(), account_gas_limits=bytes(31)))
        with self.assertRaises(codec.CodecError):
            codec.packed_user_op_hash(dataclasses.replace(self.operation(), call_data="0x12"))


class TestMerkleTree(unittest.TestCase):
    SIZES = (1, 2, 3, 4, 5, 7, 8, 16, 17, 64)

    def test_ceil_log2(self):
        expected = {1: 0, 2: 1, 3: 2, 4: 2, 5: 3, 7: 3, 8: 3, 9: 4, 16: 4, 17: 5, 64: 6, 65_535: 16, 65_536: 16}
        for count, depth in expected.items():
            self.assertEqual(codec.ceil_log2(count), depth, count)

    def test_ceil_log2_rejects_out_of_range(self):
        for bad in (0, -1, 65_537, True, 2.0, "3", None):
            with self.subTest(bad=bad), self.assertRaises(codec.CodecError):
                codec.ceil_log2(bad)

    def test_every_leaf_of_every_size_verifies(self):
        for count in self.SIZES:
            leaves = synthetic_leaves(count)
            root, proofs = codec.build_merkle_tree(leaves)
            depth = codec.ceil_log2(count)
            self.assertEqual(root, reference_root(leaves), count)
            self.assertEqual(len(proofs), count)
            for index, leaf in enumerate(leaves):
                with self.subTest(count=count, index=index):
                    self.assertEqual(len(proofs[index]), depth)
                    self.assertTrue(codec.verify_merkle_proof(leaf, index, count, proofs[index], root))

    def test_singleton(self):
        leaf = keccak(b"only")
        root, proofs = codec.build_merkle_tree([leaf])
        self.assertEqual(root, codec.leaf_node(leaf))
        self.assertEqual(proofs, [[]])
        self.assertTrue(codec.verify_merkle_proof(leaf, 0, 1, [], root))
        self.assertFalse(codec.verify_merkle_proof(leaf, 0, 1, [ZERO], root))
        self.assertFalse(codec.verify_merkle_proof(leaf, 1, 1, [], root))
        self.assertFalse(codec.verify_merkle_proof(flip(leaf), 0, 1, [], root))

    def test_zero_padding_of_three_leaves(self):
        leaves = synthetic_leaves(3)
        nodes = [codec.leaf_node(leaf) for leaf in leaves]
        left = codec.inner_node(nodes[0], nodes[1])
        right = codec.inner_node(nodes[2], ZERO)
        root, proofs = codec.build_merkle_tree(leaves)
        self.assertEqual(root, codec.inner_node(left, right))
        self.assertEqual(proofs[2], [ZERO, left])
        self.assertEqual(proofs[0], [nodes[1], right])

    def test_padding_inner_nodes_are_hashed_not_zero(self):
        leaves = synthetic_leaves(5)
        nodes = [codec.leaf_node(leaf) for leaf in leaves]
        _, proofs = codec.build_merkle_tree(leaves)
        padded_pair = codec.inner_node(ZERO, ZERO)
        self.assertEqual(proofs[0][2], codec.inner_node(codec.inner_node(nodes[4], ZERO), padded_pair))

    def test_leaves_are_never_sorted(self):
        first, second = synthetic_leaves(2)
        self.assertNotEqual(codec.build_merkle_tree([first, second])[0], codec.build_merkle_tree([second, first])[0])

    def test_depth_16_with_synthetic_path(self):
        leaf = keccak(b"deep")
        index = 40_000
        path = [keccak(b"sibling" + word(level)) for level in range(16)]
        node = codec.leaf_node(leaf)
        for level, sibling in enumerate(path):
            node = keccak(b"\x01" + (sibling + node if (index >> level) & 1 else node + sibling))
        self.assertTrue(codec.verify_merkle_proof(leaf, index, 65_536, path, node))
        self.assertFalse(codec.verify_merkle_proof(leaf, index, 65_536, path[:-1], node))
        self.assertFalse(codec.verify_merkle_proof(leaf, index, 65_536, [*path, ZERO], node))
        self.assertFalse(codec.verify_merkle_proof(leaf, 65_536, 65_536, path, node))

    def test_rejects_leaf_index_at_or_above_op_count(self):
        leaves = synthetic_leaves(5)
        root, proofs = codec.build_merkle_tree(leaves)
        for bad in (5, 6, 7, 8, 2**32, -1, True):
            with self.subTest(index=bad):
                self.assertFalse(codec.verify_merkle_proof(leaves[0], bad, 5, proofs[0], root))
        for index in (5, 6, 7):
            # A padded slot has a path of the right length, but it is not a leaf.
            self.assertFalse(codec.verify_merkle_proof(ZERO, index, 5, proofs[0], root))

    def test_rejects_wrong_path_length(self):
        leaves = synthetic_leaves(5)
        root, proofs = codec.build_merkle_tree(leaves)
        path = proofs[2]
        for bad in (path[:-1], [], [*path, ZERO], path + path):
            with self.subTest(length=len(bad)):
                self.assertFalse(codec.verify_merkle_proof(leaves[2], 2, 5, bad, root))
        # The depth of a smaller tree is not accepted for a larger op count and vice versa.
        self.assertFalse(codec.verify_merkle_proof(leaves[2], 2, 4, path, root))
        self.assertFalse(codec.verify_merkle_proof(leaves[2], 2, 9, path, root))

    def test_rejects_tampered_leaf_inner_node_root_and_index(self):
        leaves = synthetic_leaves(5)
        root, proofs = codec.build_merkle_tree(leaves)
        path = proofs[2]
        self.assertTrue(codec.verify_merkle_proof(leaves[2], 2, 5, path, root))
        self.assertFalse(codec.verify_merkle_proof(flip(leaves[2]), 2, 5, path, root))
        self.assertFalse(codec.verify_merkle_proof(flip(leaves[2], 31), 2, 5, path, root))
        self.assertFalse(codec.verify_merkle_proof(leaves[2], 2, 5, path, flip(root)))
        for position in range(len(path)):
            tampered = list(path)
            tampered[position] = flip(path[position], 7)
            with self.subTest(position=position):
                self.assertFalse(codec.verify_merkle_proof(leaves[2], 2, 5, tampered, root))
        for other in (0, 1, 3, 4):
            with self.subTest(other=other):
                self.assertFalse(codec.verify_merkle_proof(leaves[2], other, 5, path, root))

    def test_rejects_malformed_arguments_without_raising(self):
        leaves = synthetic_leaves(2)
        root, proofs = codec.build_merkle_tree(leaves)
        cases = [
            (leaves[0], 0, 0, proofs[0], root),
            (leaves[0], 0, 65_537, proofs[0], root),
            (leaves[0][:31], 0, 2, proofs[0], root),
            (leaves[0], 0, 2, [proofs[0][0][:31]], root),
            (leaves[0], 0, 2, proofs[0], root[:31]),
            (leaves[0], 0, 2, "x", root),
            (leaves[0], 0, 2, None, root),
            (leaves[0], 0, 2.0, proofs[0], root),
            (leaves[0], 0.0, 2, proofs[0], root),
        ]
        for args in cases:
            with self.subTest(args=args[1:3]):
                self.assertFalse(codec.verify_merkle_proof(*args))

    def test_build_rejects_bad_inputs(self):
        cases = {
            "empty": [],
            "too many": [ZERO] * 65_537,
            "short leaf": [b"short"],
            "string": "ab",
            "none": None,
        }
        for name, bad in cases.items():
            with self.subTest(name), self.assertRaises(codec.CodecError):
                codec.build_merkle_tree(bad)


class TestPerOpSignature(unittest.TestCase):
    def test_canonical_sizes(self):
        self.assertEqual(len(codec.encode_per_op_signature(sample_signature(2, 16))), 832)
        self.assertEqual(len(codec.encode_per_op_signature(sample_signature(1, 16))), 800)
        for keys in (1, 2):
            for depth in range(17):
                size = len(codec.encode_per_op_signature(sample_signature(keys, depth)))
                self.assertEqual(size, 256 + 32 * (keys + depth), (keys, depth))
                self.assertEqual(size, codec.per_op_signature_size(keys, depth))
                self.assertEqual(size, model.user_op_signature(keys, depth).size)

    def test_size_rejects_noncanonical_arguments(self):
        for keys, depth in ((0, 0), (3, 0), (True, 0), (1.0, 0), (1, -1), (1, 17), (1, False), (1, 0.0)):
            with self.subTest(keys=keys, depth=depth), self.assertRaises(codec.CodecError):
                codec.per_op_signature_size(keys, depth)

    def test_head_layout(self):
        raw = codec.encode_per_op_signature(sample_signature(2, 3))
        sig = sample_signature(2, 3)
        self.assertEqual(raw[0:32], sig.header_hash)
        self.assertEqual(raw[32:64], word(3))
        self.assertEqual(raw[64:96], word(1))
        self.assertEqual(raw[96:128], word(1_800_000_000))
        self.assertEqual(raw[128:160], word(192))
        self.assertEqual(raw[160:192], word(224 + 32 * 2))
        self.assertEqual(raw[192:224], word(2))
        self.assertEqual(raw[224:288], b"".join(sig.key_ids))
        self.assertEqual(raw[288:320], word(3))
        self.assertEqual(raw[320:], b"".join(sig.path))

    def test_round_trip_and_eth_abi_agreement(self):
        for keys in (1, 2):
            for depth in (0, 1, 5, 16):
                sig = sample_signature(keys, depth)
                raw = codec.encode_per_op_signature(sig)
                self.assertEqual(codec.decode_per_op_signature(raw), sig)
                values = decode(list(codec.PER_OP_ABI_TYPES), raw)
                self.assertEqual(values[:4], (sig.header_hash, sig.leaf_index, sig.scheme_id, sig.valid_until))
                self.assertEqual(tuple(values[4]), sig.key_ids)
                self.assertEqual(tuple(values[5]), sig.path)

    def test_signature_codec_rejects_invalid_key_sets(self):
        base = sample_signature()
        a, b = base.key_ids
        for ids in ((ZERO,), (ZERO, b), (a, a), (b, a)):
            sig = dataclasses.replace(base, key_ids=ids)
            raw = encode(list(codec.PER_OP_ABI_TYPES), dataclasses.astuple(sig))
            with self.subTest(ids=ids):
                with self.assertRaisesRegex(codec.CodecError, "keyIds"):
                    codec.encode_per_op_signature(sig)
                with self.assertRaisesRegex(codec.CodecError, "keyIds"):
                    codec.decode_per_op_signature(raw)

    def test_encoder_matches_manual_layout(self):
        sig = sample_signature(1, 2)
        manual = (
            sig.header_hash
            + word(3)
            + word(1)
            + word(1_800_000_000)
            + word(192)
            + word(256)
            + word(1)
            + sig.key_ids[0]
            + word(2)
            + b"".join(sig.path)
        )
        self.assertEqual(codec.encode_per_op_signature(sig), manual)

    def test_list_inputs_are_normalised(self):
        sig = codec.PerOpSignature(keccak(b"h"), 0, 1, 5, [keccak(b"k")], [keccak(b"p")])
        self.assertIsInstance(sig.key_ids, tuple)
        self.assertEqual(codec.decode_per_op_signature(codec.encode_per_op_signature(sig)), sig)

    def test_arrays_reject_non_sequences(self):
        base = sample_signature(1, 1)
        for field in ("key_ids", "path"):
            (item,) = getattr(base, field)
            for bad in ({item: None}, {item}, item, None):
                with self.subTest(field=field, kind=type(bad)), self.assertRaises(codec.CodecError):
                    sig = dataclasses.replace(base, **{field: bad})
                    codec.encode_per_op_signature(sig)

    def test_encoder_rejects_invalid_fields(self):
        base = sample_signature(2, 2)
        bad = {
            "header_hash": bytes(31),
            "leaf_index": 2**32,
            "scheme_id": 256,
            "valid_until": 2**48,
            "key_ids": (),
            "path": tuple(bytes(32) for _ in range(17)),
        }
        for name, value in bad.items():
            with self.subTest(name), self.assertRaises(codec.CodecError):
                codec.encode_per_op_signature(dataclasses.replace(base, **{name: value}))
        extra_cases = [
            {"key_ids": tuple(bytes([i + 1]) * 32 for i in range(3))},
            {"leaf_index": -1},
            {"leaf_index": True},
            {"key_ids": (bytes(31),)},
            {"path": (bytes(33),)},
            {"path": ("00" * 32,)},
        ]
        for changes in extra_cases:
            with self.subTest(changes=list(changes)), self.assertRaises(codec.CodecError):
                codec.encode_per_op_signature(dataclasses.replace(base, **changes))

    def test_decoder_rejects_non_bytes_and_short_input(self):
        raw = codec.encode_per_op_signature(sample_signature(2, 2))
        for bad in ("00", None, 5, [1, 2]):
            with self.subTest(bad=bad), self.assertRaises(codec.CodecError):
                codec.decode_per_op_signature(bad)
        for length in (0, 31, 191, 192, 223, 255):
            with self.subTest(length=length), self.assertRaises(codec.CodecError):
                codec.decode_per_op_signature(raw[:length])
        self.assertEqual(codec.decode_per_op_signature(bytearray(raw)), sample_signature(2, 2))

    def test_decoder_rejects_dirty_high_bits(self):
        raw = codec.encode_per_op_signature(sample_signature(2, 2))
        cases = {
            "leafIndex bit 32": (1, 2**32 | 3),
            "leafIndex top bit": (1, 2**255 | 3),
            "leafIndex all ones": (1, 2**256 - 1),
            "schemeId bit 8": (2, 2**8 | 1),
            "schemeId top bit": (2, 2**255 | 1),
            "validUntil bit 48": (3, 2**48 | 1_800_000_000),
            "validUntil top bit": (3, 2**255 | 1_800_000_000),
        }
        for name, (index, value) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(codec.CodecError, "dirty"):
                codec.decode_per_op_signature(with_word(raw, index, value))
        dirty_byte = bytearray(raw)
        dirty_byte[32] = 0x01
        with self.assertRaisesRegex(codec.CodecError, "dirty"):
            codec.decode_per_op_signature(bytes(dirty_byte))

    def test_decoder_accepts_maximal_narrow_values(self):
        sig = dataclasses.replace(sample_signature(2, 2), leaf_index=2**32 - 1, valid_until=2**48 - 1)
        self.assertEqual(codec.decode_per_op_signature(codec.encode_per_op_signature(sig)), sig)

    def test_codec_rejects_unsupported_schemes(self):
        base = sample_signature(2, 2)
        raw = codec.encode_per_op_signature(base)
        for scheme in (0, 2, 4, 255, 256):
            with self.subTest(scheme=scheme), self.assertRaisesRegex(codec.CodecError, "schemeId"):
                codec.decode_per_op_signature(with_word(raw, 2, scheme))
        for scheme in (0, 2, 4, 255, 256, True, 1.0):
            with self.subTest(scheme=scheme, kind=type(scheme)), self.assertRaisesRegex(codec.CodecError, "schemeId"):
                codec.encode_per_op_signature(dataclasses.replace(base, scheme_id=scheme))

    def test_decoder_rejects_swapped_and_shifted_offsets(self):
        raw = codec.encode_per_op_signature(sample_signature(2, 2))
        swapped = raw[:128] + raw[160:192] + raw[128:160] + raw[192:]
        with self.assertRaisesRegex(codec.CodecError, "offset"):
            codec.decode_per_op_signature(swapped)
        for value in (0, 32, 160, 193, 224, 256, 2**64, 2**255):
            with self.subTest(keys_offset=value), self.assertRaisesRegex(codec.CodecError, "offset"):
                codec.decode_per_op_signature(with_word(raw, 4, value))
        canonical = 224 + 32 * 2
        self.assertEqual(raw[160:192], word(canonical))
        for delta in (-96, -64, -32, -1, 1, 32, 64):
            with self.subTest(path_offset=canonical + delta), self.assertRaisesRegex(codec.CodecError, "offset"):
                codec.decode_per_op_signature(with_word(raw, 5, canonical + delta))
        for value in (0, 192, 2**64, 2**255):
            with self.subTest(path_offset=value), self.assertRaisesRegex(codec.CodecError, "offset"):
                codec.decode_per_op_signature(with_word(raw, 5, value))

    def test_path_offset_tracks_key_count(self):
        one_key = codec.encode_per_op_signature(sample_signature(1, 2))
        self.assertEqual(one_key[160:192], word(224 + 32))
        with self.assertRaisesRegex(codec.CodecError, "offset"):
            codec.decode_per_op_signature(with_word(one_key, 5, 224 + 64))

    def test_decoder_rejects_trailing_and_missing_bytes(self):
        raw = codec.encode_per_op_signature(sample_signature(2, 2))
        for tail in (b"\x00", bytes(31), bytes(32), bytes(64), b"\x01"):
            with self.subTest(tail=tail), self.assertRaisesRegex(codec.CodecError, "exactly"):
                codec.decode_per_op_signature(raw + tail)
        for cut in (1, 31, 32):
            with self.subTest(cut=cut), self.assertRaisesRegex(codec.CodecError, "exactly"):
                codec.decode_per_op_signature(raw[:-cut])

    def test_decoder_rejects_array_length_manipulation(self):
        raw = codec.encode_per_op_signature(sample_signature(2, 2))
        for value in (0, 3, 2**64, 2**255):
            with self.subTest(key_count=value), self.assertRaises(codec.CodecError):
                codec.decode_per_op_signature(with_word(raw, 6, value))
        for value in (0, 1, 3, 17, 2**64, 2**255):
            with self.subTest(path_count=value), self.assertRaises(codec.CodecError):
                codec.decode_per_op_signature(with_word(raw, 9, value))

    def test_decoder_rejects_non_canonical_array_sizes_that_eth_abi_would_frame(self):
        base = [keccak(b"h"), 1, 1, 5]
        for keys, path in ((0, 1), (3, 1), (1, 17)):
            key_ids = [bytes([i + 1]) * 32 for i in range(keys)]
            path_items = [bytes([i + 1]) * 32 for i in range(path)]
            raw = encode(list(codec.PER_OP_ABI_TYPES), [*base, key_ids, path_items])
            with self.subTest(keys=keys, path=path), self.assertRaises(codec.CodecError):
                codec.decode_per_op_signature(raw)

    def test_decoder_is_exact_inverse_of_canonical_encoding_only(self):
        raw = codec.encode_per_op_signature(sample_signature(1, 4))
        for position in range(len(raw)):
            mutated_raw = flip(raw, position)
            try:
                sig = codec.decode_per_op_signature(mutated_raw)
            except codec.CodecError:
                continue
            # Whatever still decodes must re-encode to exactly the mutated bytes.
            self.assertEqual(codec.encode_per_op_signature(sig), mutated_raw, position)


class TestAccountEnvelope(unittest.TestCase):
    """`SIG_PREFIX_LENGTH`: the account envelope that `_decode` of the aggregator skips unread."""

    ENVELOPE = bytes(range(1, 61))

    def test_constants(self):
        self.assertEqual(codec.SIG_PREFIX_LENGTH_7579, 20 + 32 + 8)
        self.assertEqual(codec.MAX_SIG_PREFIX_LENGTH, 2**16 - 1)
        self.assertEqual(len(self.ENVELOPE), codec.SIG_PREFIX_LENGTH_7579)

    def test_zero_prefix_is_the_bare_signature(self):
        sig = sample_signature(2, 3)
        bare = codec.encode_per_op_signature(sig)
        self.assertEqual(codec.encode_per_op_signature(sig, 0), bare)
        self.assertEqual(codec.encode_per_op_signature(sig, 0, envelope=b""), bare)
        self.assertEqual(codec.decode_per_op_signature(bare, 0), sig)

    def test_envelope_is_prepended_and_skipped(self):
        for keys in (1, 2):
            for depth in (0, 1, 16):
                sig = sample_signature(keys, depth)
                bare = codec.encode_per_op_signature(sig)
                wrapped = codec.encode_per_op_signature(sig, 60, envelope=self.ENVELOPE)
                with self.subTest(keys=keys, depth=depth):
                    self.assertEqual(wrapped, self.ENVELOPE + bare)
                    self.assertEqual(len(wrapped), 60 + codec.per_op_signature_size(keys, depth))
                    self.assertEqual(codec.decode_per_op_signature(wrapped, 60), sig)
                    self.assertEqual(codec.decode_per_op_signature(wrapped, sig_prefix_length=60), sig)

    def test_envelope_defaults_to_a_zero_filled_placeholder(self):
        sig = sample_signature(1, 2)
        wrapped = codec.encode_per_op_signature(sig, 60)
        self.assertEqual(wrapped, bytes(60) + codec.encode_per_op_signature(sig))
        self.assertEqual(codec.decode_per_op_signature(wrapped, 60), sig)

    def test_envelope_content_is_never_interpreted(self):
        sig = sample_signature(2, 2)
        bare = codec.encode_per_op_signature(sig)
        for envelope in (bytes(60), b"\xff" * 60, bare[:60], self.ENVELOPE):
            with self.subTest(envelope=envelope[:4]):
                self.assertEqual(codec.decode_per_op_signature(envelope + bare, 60), sig)

    def test_other_prefix_lengths(self):
        sig = sample_signature(1, 0)
        bare = codec.encode_per_op_signature(sig)
        for length in (1, 31, 32, 61, codec.MAX_SIG_PREFIX_LENGTH):
            with self.subTest(length=length):
                wrapped = codec.encode_per_op_signature(sig, length)
                self.assertEqual(len(wrapped), length + len(bare))
                self.assertEqual(codec.decode_per_op_signature(wrapped, length), sig)

    def test_wrong_prefix_length_is_rejected(self):
        sig = sample_signature(2, 2)
        wrapped = codec.encode_per_op_signature(sig, 60, envelope=self.ENVELOPE)
        # Without the prefix length the envelope is read as the signature head.
        for length in (0, 28, 59, 61, 92):
            with self.subTest(length=length), self.assertRaises(codec.CodecError):
                codec.decode_per_op_signature(wrapped, length)
        # A bare signature is not accepted behind a prefix it does not carry.
        with self.assertRaises(codec.CodecError):
            codec.decode_per_op_signature(codec.encode_per_op_signature(sig), 60)

    def test_short_input_counts_the_envelope(self):
        wrapped = codec.encode_per_op_signature(sample_signature(1, 0), 60, envelope=self.ENVELOPE)
        self.assertEqual(len(wrapped), 60 + 288)
        for length in (0, 59, 60, 60 + 191, 60 + 255):
            with self.subTest(length=length), self.assertRaisesRegex(codec.CodecError, "shorter"):
                codec.decode_per_op_signature(wrapped[:length], 60)

    def test_strict_framing_still_applies_behind_the_envelope(self):
        sig = sample_signature(2, 2)
        wrapped = codec.encode_per_op_signature(sig, 60, envelope=self.ENVELOPE)
        with self.assertRaisesRegex(codec.CodecError, "exactly"):
            codec.decode_per_op_signature(wrapped + b"\x00", 60)
        dirty = bytearray(wrapped)
        dirty[60 + 32] = 0x01
        with self.assertRaisesRegex(codec.CodecError, "dirty"):
            codec.decode_per_op_signature(bytes(dirty), 60)
        shifted = wrapped[:60] + with_word(wrapped[60:], 4, 224)
        with self.assertRaisesRegex(codec.CodecError, "offset"):
            codec.decode_per_op_signature(shifted, 60)
        other_scheme = wrapped[:60] + with_word(wrapped[60:], 2, 2)
        with self.assertRaisesRegex(codec.CodecError, "schemeId"):
            codec.decode_per_op_signature(other_scheme, 60)

    def test_invalid_prefix_arguments(self):
        sig = sample_signature(1, 1)
        raw = codec.encode_per_op_signature(sig)
        for bad in (-1, 2**16, True, 60.0, "60", None):
            with self.subTest(bad=bad, api="encode"), self.assertRaisesRegex(codec.CodecError, "sig_prefix_length"):
                codec.encode_per_op_signature(sig, bad)
            with self.subTest(bad=bad, api="decode"), self.assertRaisesRegex(codec.CodecError, "sig_prefix_length"):
                codec.decode_per_op_signature(raw, bad)
        for envelope in (bytes(59), bytes(61), b""):
            with self.subTest(length=len(envelope)), self.assertRaisesRegex(codec.CodecError, "envelope"):
                codec.encode_per_op_signature(sig, 60, envelope=envelope)
        with self.assertRaisesRegex(codec.CodecError, "envelope"):
            codec.encode_per_op_signature(sig, 2, envelope="0x")
        with self.assertRaisesRegex(codec.CodecError, "envelope"):
            codec.encode_per_op_signature(sig, 0, envelope=b"\x00")


class TestPerOpChecks(unittest.TestCase):
    def test_accepts_canonical_signature(self):
        codec.check_per_op_signature(sample_signature(2, 3), 8)
        codec.check_per_op_signature(dataclasses.replace(sample_signature(1, 0), leaf_index=0), 1)

    def test_rejects_unsupported_scheme(self):
        for scheme in (0, 2, 4, 255, 256):
            with self.subTest(scheme=scheme), self.assertRaisesRegex(codec.CodecError, "schemeId"):
                codec.check_per_op_signature(dataclasses.replace(sample_signature(2, 3), scheme_id=scheme), 8)

    def test_rejects_invalid_key_ids(self):
        a, b = sorted((keccak(b"a"), keccak(b"b")))
        cases = {
            "descending": (b, a),
            "duplicate": (a, a),
            "zero": (ZERO,),
            "none": (),
            "three": (a, b, keccak(b"c")),
        }
        for name, ids in cases.items():
            with self.subTest(name), self.assertRaises(codec.CodecError):
                codec.check_per_op_signature(dataclasses.replace(sample_signature(2, 3), key_ids=ids), 8)

    def test_rejects_leaf_index_not_below_op_count(self):
        for index in (8, 9, 2**32 - 1):
            with self.subTest(index=index), self.assertRaisesRegex(codec.CodecError, "below opCount"):
                codec.check_per_op_signature(dataclasses.replace(sample_signature(2, 3), leaf_index=index), 8)

    def test_rejects_wrong_path_length(self):
        for depth in (0, 2, 4, 16):
            with self.subTest(depth=depth), self.assertRaisesRegex(codec.CodecError, "path must hold"):
                codec.check_per_op_signature(sample_signature(2, depth), 8)
        one_op = dataclasses.replace(sample_signature(1, 1), leaf_index=0)
        with self.assertRaisesRegex(codec.CodecError, "path must hold 0"):
            codec.check_per_op_signature(one_op, 1)


class TestAggregatedSignature(unittest.TestCase):
    def test_round_trip_is_the_bare_header_hash(self):
        digest = keccak(b"batch")
        raw = codec.encode_aggregated_signature(digest)
        self.assertEqual(raw, digest)
        self.assertEqual(len(raw), 32)
        self.assertEqual(codec.decode_aggregated_signature(raw), digest)
        self.assertEqual(decode(["bytes32"], raw), (digest,))

    def test_decoder_requires_exactly_32_bytes(self):
        for length in (0, 1, 31, 33, 64):
            with self.subTest(length=length), self.assertRaises(codec.CodecError):
                codec.decode_aggregated_signature(bytes(length))
        for bad in ("00" * 32, None, 32):
            with self.subTest(bad=bad), self.assertRaises(codec.CodecError):
                codec.decode_aggregated_signature(bad)

    def test_encoder_requires_bytes32(self):
        for bad in (bytes(31), bytes(33), "00" * 32, None):
            with self.subTest(bad=bad), self.assertRaises(codec.CodecError):
                codec.encode_aggregated_signature(bad)


class TestBundleVerification(unittest.TestCase):
    def test_p2spx_round_trip_and_scheme_binding(self):
        ops = [dataclasses.replace(op, scheme_id=codec.SCHEME_P2SPX) for op in make_ops(3)]
        header, _, signatures, bundle = make_batch(ops=ops)
        self.assertTrue(codec.verify_batch_bundle(bundle)["ok"])
        self.assertTrue(codec.verify_batch_bundle(bundle, expected_scheme_id=3)["ok"])
        for op, raw in zip(ops, signatures, strict=True):
            sig = codec.decode_per_op_signature(raw)
            self.assertEqual(sig.scheme_id, 3)
            self.assertEqual(codec.encode_per_op_signature(sig), raw)
            args = dict(
                user_op_hash=op.user_op_hash, sender=op.sender, nonce=op.nonce,
                expected_header_hash=codec.header_hash(header), valid_until=header.valid_until,
                op_count=header.op_count, merkle_batch_root=header.merkle_batch_root,
            )
            leaf = codec.op_leaf(op.user_op_hash, op.sender, op.nonce, 3, op.key_ids)
            self.assertNotEqual(leaf, codec.op_leaf(op.user_op_hash, op.sender, op.nonce, 1, op.key_ids))
            self.assertEqual(codec.verify_per_op_signature(sig, **args), leaf)
            self.assertEqual(codec.verify_per_op_signature(sig, expected_scheme_id=3, **args), leaf)
            with self.assertRaisesRegex(codec.CodecError, "schemeId"):
                codec.verify_per_op_signature(sig, expected_scheme_id=1, **args)
        with self.assertRaisesRegex(codec.CodecError, "schemeId"):
            codec.verify_batch_bundle(bundle, expected_scheme_id=1)
        slh = make_batch(2)[3]
        for scheme in (3, 0, 2, 4, 255, 256, True, False, 1.0):
            with self.subTest(scheme=scheme), self.assertRaisesRegex(codec.CodecError, "schemeId"):
                codec.verify_batch_bundle(slh, expected_scheme_id=scheme)
        with self.assertRaisesRegex(codec.CodecError, "schemeId"):
            make_batch(ops=[ops[0], dataclasses.replace(ops[1], scheme_id=1)])
        with self.assertRaisesRegex(codec.CodecError, "schemeId"):
            codec.verify_batch_bundle(mutated(bundle, 1, scheme_id=1))

    def test_valid_bundles_of_many_shapes(self):
        for count in (1, 2, 3, 5, 8, 17):
            for signers in (1, 2):
                _, _, _, bundle = make_batch(count, signers)
                with self.subTest(count=count, signers=signers):
                    result = codec.verify_batch_bundle(bundle)
                    self.assertTrue(result["ok"])
                    self.assertEqual(result["opCount"], count)
                    self.assertEqual(result["merkleDepth"], codec.ceil_log2(count))

    def test_summary_values(self):
        header, _, _, bundle = make_batch(5)
        result = codec.verify_batch_bundle(bundle)
        self.assertEqual(result["headerHash"], "0x" + hx(codec.header_hash(header)))
        self.assertEqual(result["merkleBatchRoot"], "0x" + hx(header.merkle_batch_root))
        self.assertEqual(result["batchSeq"], 1)

    def test_bundle_survives_a_json_round_trip(self):
        _, _, _, bundle = make_batch(4)
        self.assertTrue(codec.verify_batch_bundle(json.loads(json.dumps(bundle)))["ok"])

    def test_same_sender_with_distinct_nonces_is_allowed(self):
        ops = make_ops(3)
        ops[1] = dataclasses.replace(ops[1], sender=ops[0].sender)
        _, _, _, bundle = make_batch(ops=ops)
        self.assertTrue(codec.verify_batch_bundle(bundle)["ok"])

    def test_same_nonce_with_distinct_senders_is_allowed(self):
        ops = make_ops(3)
        ops[1] = dataclasses.replace(ops[1], nonce=ops[0].nonce)
        _, _, _, bundle = make_batch(ops=ops)
        self.assertTrue(codec.verify_batch_bundle(bundle)["ok"])

    def test_hex_numbers_are_accepted(self):
        _, _, _, bundle = make_batch(2)
        bundle["blockTimestamp"] = hex(BLOCK_TS)
        bundle["ops"][0]["nonce"] = hex(bundle["ops"][0]["nonce"])
        self.assertTrue(codec.verify_batch_bundle(bundle)["ok"])

    def test_batch_seq_and_prev_header_hash_are_independent(self):
        """The aggregator keeps no sequence state: any batchSeq >= 1 goes with any prevHeaderHash."""
        first, _, _, _ = make_batch(2)
        first_hash = codec.header_hash(first)
        cases = {
            "first batch, zero prev": dict(batch_seq=1, prev=ZERO),
            "first batch, nonzero prev": dict(batch_seq=1, prev=first_hash),
            "second batch, linked prev": dict(batch_seq=2, prev=first_hash),
            "second batch, zero prev": dict(batch_seq=2, prev=ZERO),
            "second batch, unrelated prev": dict(batch_seq=2, prev=keccak(b"x")),
            "skipped sequence": dict(batch_seq=7, prev=first_hash),
            "largest sequence": dict(batch_seq=2**64 - 1, prev=ZERO),
        }
        hashes = set()
        for name, kwargs in cases.items():
            header, _, _, bundle = make_batch(2, **kwargs)
            with self.subTest(name):
                result = codec.verify_batch_bundle(bundle)
                self.assertTrue(result["ok"])
                self.assertEqual(result["batchSeq"], kwargs["batch_seq"])
                self.assertEqual(header.prev_header_hash, kwargs["prev"])
                self.assertEqual(result["headerHash"], "0x" + hx(codec.header_hash(header)))
            hashes.add(codec.header_hash(header))
        # Both fields are bound into the header hash, so two submitters never collide on one record.
        self.assertEqual(len(hashes), len(cases))

    def test_rejects_batch_seq_zero(self):
        with self.assertRaisesRegex(codec.CodecError, "batchSeq must be at least 1"):
            make_batch(2, batch_seq=0)
        with self.assertRaisesRegex(codec.CodecError, "batchSeq must be at least 1"):
            make_batch(2, batch_seq=0, prev=keccak(b"x"))
        # A bundle whose header already carries batchSeq 0 is refused, whatever its prevHeaderHash.
        for prev in (ZERO, keccak(b"x")):
            _, _, _, bundle = make_batch(2, prev=prev)
            bundle["header"]["batchSeq"] = 0
            del bundle["headerHash"]
            with self.subTest(prev=prev[:2]), self.assertRaisesRegex(codec.CodecError, "batchSeq must be at least 1"):
                codec.verify_batch_bundle(bundle)
        for bad in (-1, 2**64, True, "1"):
            with self.subTest(bad=bad), self.assertRaisesRegex(codec.CodecError, "batchSeq"):
                make_batch(2, batch_seq=bad)

    def test_rejects_the_removed_previous_field(self):
        """There is no earlier batch to compare with: the field is an unknown key."""
        _, _, _, bundle = make_batch(2)
        self.assertNotIn("previous", bundle)
        bundle["previous"] = {"batchSeq": 0, "headerHash": "0x" + "00" * 32}
        with self.assertRaisesRegex(codec.CodecError, "unexpected fields: previous"):
            codec.verify_batch_bundle(bundle)

    def test_bundle_behind_an_account_envelope(self):
        for count in (1, 2, 5):
            header, _, bare, _ = make_batch(count)
            _, _, wrapped, bundle = make_batch(count, sig_prefix_length=60)
            with self.subTest(count=count):
                self.assertEqual(wrapped, [bytes(60) + signature for signature in bare])
                result = codec.verify_batch_bundle(bundle, sig_prefix_length=60)
                self.assertTrue(result["ok"])
                # The envelope is not part of any commitment.
                self.assertEqual(result["headerHash"], "0x" + hx(codec.header_hash(header)))
                self.assertEqual(sig_of(bundle, count - 1, 60).leaf_index, count - 1)
                # The prefix length must be the one the signatures carry.
                for length in (0, 59, 61):
                    with self.assertRaises(codec.CodecError):
                        codec.verify_batch_bundle(bundle, length)

    def test_envelope_bytes_are_opaque_to_bundle_verification(self):
        _, _, bare, bundle = make_batch(3)
        for index, signature in enumerate(bare):
            envelope = keccak(b"envelope%d" % index) + keccak(b"more%d" % index)[:28]
            bundle["ops"][index]["signature"] = "0x" + (envelope + signature).hex()
        self.assertTrue(codec.verify_batch_bundle(bundle, 60)["ok"])
        with self.assertRaises(codec.CodecError):
            codec.verify_batch_bundle(bundle)

    def test_rejects_invalid_prefix_length_argument(self):
        _, _, _, bundle = make_batch(2)
        for bad in (-1, 2**16, True, "60", None):
            with self.subTest(bad=bad), self.assertRaisesRegex(codec.CodecError, "sig_prefix_length"):
                codec.verify_batch_bundle(bundle, bad)

    def test_rejects_domain_mismatch(self):
        edits = {
            "chainId": 2,
            "entryPoint": "0x" + "11" * 20,
            "aggregator": "0x" + "22" * 20,
            "programId": "0x" + "cc" * 32,
        }
        for key, value in edits.items():
            _, _, _, bundle = make_batch(2)
            bundle["domain"][key] = value
            with self.subTest(key), self.assertRaisesRegex(codec.CodecError, "domain"):
                codec.verify_batch_bundle(bundle)

    def test_rejects_zero_domain_values_even_when_header_matches(self):
        cases = {
            "entry_point": (bytes(20), "entryPoint"),
            "aggregator": (bytes(20), "aggregator"),
            "program_id": (ZERO, "programId"),
        }
        for field, (zero, name) in cases.items():
            _, _, _, bundle = make_batch(1, **{field: zero})
            with self.subTest(field), self.assertRaisesRegex(codec.CodecError, name):
                codec.verify_batch_bundle(bundle)

    def test_rejects_other_header_versions(self):
        for version in (0, 2, 2**32 - 1):
            _, _, _, bundle = make_batch(2)
            bundle["header"]["version"] = version
            with self.subTest(version=version), self.assertRaisesRegex(codec.CodecError, "version"):
                codec.verify_batch_bundle(bundle)

    def test_valid_until_registration_window(self):
        ttl = codec.MAX_BATCH_TTL
        accepted = (BLOCK_TS + 1, BLOCK_TS + ttl)
        rejected = (0, 1, BLOCK_TS - 1, BLOCK_TS, BLOCK_TS + ttl + 1, 2**48 - 1)
        for valid_until in accepted:
            with self.subTest(valid_until=valid_until):
                self.assertTrue(codec.verify_batch_bundle(make_batch(2, valid_until=valid_until)[3])["ok"])
        for valid_until in rejected:
            with self.subTest(valid_until=valid_until), self.assertRaisesRegex(codec.CodecError, "validUntil"):
                codec.verify_batch_bundle(make_batch(2, valid_until=valid_until)[3])

    def test_rejects_per_op_valid_until_that_differs_from_the_header(self):
        _, _, _, bundle = make_batch(3)
        for valid_until in (VALID_UNTIL - 1, VALID_UNTIL + 1, 0):
            with self.subTest(valid_until=valid_until), self.assertRaisesRegex(codec.CodecError, "validUntil"):
                codec.verify_batch_bundle(mutated(bundle, 1, valid_until=valid_until))

    def test_rejects_duplicate_sender_nonce_pair(self):
        ops = make_ops(3)
        ops[2] = dataclasses.replace(ops[2], sender=ops[0].sender, nonce=ops[0].nonce)
        _, _, _, bundle = make_batch(ops=ops)
        with self.assertRaisesRegex(codec.CodecError, "repeats"):
            codec.verify_batch_bundle(bundle)

    def test_rejects_the_same_operation_twice(self):
        ops = make_ops(2)
        with self.assertRaisesRegex(codec.CodecError, "repeats"):
            make_batch(ops=[ops[0], ops[0]])

        # Build a duplicate pair independently to exercise the verifier as well.
        op = ops[0]
        header, _, _, _ = make_batch(ops=[op])
        sibling = header.merkle_batch_root
        header = dataclasses.replace(header, op_count=2, merkle_batch_root=codec.inner_node(sibling, sibling))
        signatures = [
            codec.encode_per_op_signature(
                codec.PerOpSignature(codec.header_hash(header), i, op.scheme_id, VALID_UNTIL, op.key_ids, (sibling,))
            )
            for i in range(2)
        ]
        bundle = codec.make_bundle(header, [op, op], signatures, block_timestamp=BLOCK_TS)
        with self.assertRaisesRegex(codec.CodecError, "repeats"):
            codec.verify_batch_bundle(bundle)

    def test_rejects_unsupported_scheme(self):
        _, _, signatures, bundle = make_batch(3)
        for scheme in (0, 2, 4, 255, 256):
            bundle["ops"][1]["signature"] = "0x" + with_word(signatures[1], 2, scheme).hex()
            with self.subTest(scheme=scheme), self.assertRaisesRegex(codec.CodecError, "schemeId"):
                codec.verify_batch_bundle(bundle)

    def test_rejects_unsorted_duplicate_and_zero_key_ids(self):
        _, ops, _, bundle = make_batch(3)
        ids = ops[1].key_ids
        cases = {
            "unsorted": tuple(reversed(ids)),
            "duplicate": (ids[0], ids[0]),
            "zero": (ZERO, ids[1]),
        }
        for name, key_ids in cases.items():
            with self.subTest(name), self.assertRaises(codec.CodecError):
                codec.verify_batch_bundle(mutated(bundle, 1, key_ids=key_ids))

    def test_rejects_swapped_keys_with_the_regex_for_ordering(self):
        _, ops, _, bundle = make_batch(3)
        with self.assertRaisesRegex(codec.CodecError, "ascending"):
            codec.verify_batch_bundle(mutated(bundle, 0, key_ids=tuple(reversed(ops[0].key_ids))))

    def test_rejects_substituted_key_ids(self):
        _, ops, _, bundle = make_batch(3)
        other = tuple(sorted((keccak(b"evil-a"), keccak(b"evil-b"))))
        with self.assertRaisesRegex(codec.CodecError, "Merkle proof"):
            codec.verify_batch_bundle(mutated(bundle, 0, key_ids=other))
        with self.assertRaisesRegex(codec.CodecError, "Merkle proof"):
            codec.verify_batch_bundle(mutated(bundle, 0, key_ids=ops[0].key_ids[:1]))

    def test_rejects_leaf_index_not_below_op_count(self):
        _, _, _, bundle = make_batch(3)
        for index in (3, 4, 2**32 - 1):
            with self.subTest(index=index), self.assertRaisesRegex(codec.CodecError, "opCount"):
                codec.verify_batch_bundle(mutated(bundle, 2, leaf_index=index))

    def test_rejects_leaf_index_that_is_not_the_batch_position(self):
        _, _, _, bundle = make_batch(4)
        with self.assertRaisesRegex(codec.CodecError, "position"):
            codec.verify_batch_bundle(mutated(bundle, 0, leaf_index=1))

    def test_rejects_swapped_operation_signatures(self):
        _, _, _, bundle = make_batch(4)
        first, second = bundle["ops"][0]["signature"], bundle["ops"][1]["signature"]
        bundle["ops"][0]["signature"] = second
        bundle["ops"][1]["signature"] = first
        with self.assertRaises(codec.CodecError):
            codec.verify_batch_bundle(bundle)

    def test_rejects_wrong_path_length(self):
        _, _, _, bundle = make_batch(5)
        path = sig_of(bundle, 2).path
        for changed in (path[:-1], (), (*path, ZERO)):
            with self.subTest(length=len(changed)), self.assertRaisesRegex(codec.CodecError, "path must hold"):
                codec.verify_batch_bundle(mutated(bundle, 2, path=changed))

    def test_rejects_tampered_leaf(self):
        _, _, _, bundle = make_batch(4)
        for field, size in (("userOpHash", 32), ("sender", 20)):
            tampered = copy.deepcopy(bundle)
            raw = bytes.fromhex(tampered["ops"][1][field][2:])
            tampered["ops"][1][field] = "0x" + flip(raw, size - 1).hex()
            with self.subTest(field), self.assertRaisesRegex(codec.CodecError, "Merkle proof"):
                codec.verify_batch_bundle(tampered)
        tampered = copy.deepcopy(bundle)
        tampered["ops"][1]["nonce"] += 1
        with self.assertRaisesRegex(codec.CodecError, "Merkle proof"):
            codec.verify_batch_bundle(tampered)

    def test_rejects_tampered_inner_node(self):
        _, _, _, bundle = make_batch(5)
        path = sig_of(bundle, 3).path
        for position in range(len(path)):
            changed = list(path)
            changed[position] = flip(path[position], 31)
            with self.subTest(position=position), self.assertRaisesRegex(codec.CodecError, "Merkle proof"):
                codec.verify_batch_bundle(mutated(bundle, 3, path=tuple(changed)))

    def test_rejects_header_hash_disagreement(self):
        _, _, _, bundle = make_batch(3)
        bundle["headerHash"] = "0x" + hx(keccak(b"other"))
        with self.assertRaisesRegex(codec.CodecError, "headerHash"):
            codec.verify_batch_bundle(bundle)

    def test_rejects_operation_from_a_different_header(self):
        _, _, _, bundle = make_batch(3)
        with self.assertRaisesRegex(codec.CodecError, "different headerHash"):
            codec.verify_batch_bundle(mutated(bundle, 1, header_hash=keccak(b"other header")))

    def test_rejects_mixed_header_bundles(self):
        _, _, _, first = make_batch(3)
        _, _, _, second = make_batch(3, valid_until=VALID_UNTIL + 10)
        first["ops"][2] = second["ops"][2]
        with self.assertRaises(codec.CodecError):
            codec.verify_batch_bundle(first)

    def test_rejects_tampered_header_fields(self):
        edits = {
            "merkleBatchRoot": "0x" + "ee" * 32,
            "daCommitment": "0x" + "ee" * 32,
            "validUntil": VALID_UNTIL + 1,
            "opCount": 4,
        }
        for key, value in edits.items():
            _, _, _, bundle = make_batch(3)
            bundle["header"][key] = value
            with self.subTest(key), self.assertRaises(codec.CodecError):
                codec.verify_batch_bundle(bundle)

    def test_rejects_op_count_that_differs_from_the_operation_list(self):
        _, _, _, bundle = make_batch(4)
        bundle["ops"].pop()
        with self.assertRaisesRegex(codec.CodecError, "opCount"):
            codec.verify_batch_bundle(bundle)

    def test_rejects_empty_batch(self):
        _, _, _, bundle = make_batch(2)
        bundle["ops"] = []
        bundle["header"]["opCount"] = 0
        with self.assertRaises(codec.CodecError):
            codec.verify_batch_bundle(bundle)

    def test_rejects_trailing_bytes_and_noncanonical_signature_in_a_bundle(self):
        _, _, _, bundle = make_batch(3)
        bundle["ops"][1]["signature"] += "00"
        with self.assertRaisesRegex(codec.CodecError, "exactly"):
            codec.verify_batch_bundle(bundle)

    def test_rejects_malformed_bundle_structure(self):
        _, _, _, good = make_batch(2)
        for name in ("domain", "blockTimestamp", "header", "ops"):
            broken = {key: value for key, value in good.items() if key != name}
            with self.subTest(missing=name), self.assertRaisesRegex(codec.CodecError, "missing"):
                codec.verify_batch_bundle(broken)
        with self.assertRaisesRegex(codec.CodecError, "unexpected"):
            codec.verify_batch_bundle({**good, "extra": 1})
        for bad in (None, [], "bundle", 3):
            with self.subTest(bad=bad), self.assertRaises(codec.CodecError):
                codec.verify_batch_bundle(bad)
        broken_op = copy.deepcopy(good)
        broken_op["ops"][0]["extra"] = 1
        with self.assertRaisesRegex(codec.CodecError, "unexpected"):
            codec.verify_batch_bundle(broken_op)
        bad_fields = [("userOpHash", "0x12"), ("sender", 5), ("nonce", -1), ("nonce", True), ("signature", "00")]
        for field, value in bad_fields:
            broken_field = copy.deepcopy(good)
            broken_field["ops"][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(codec.CodecError):
                codec.verify_batch_bundle(broken_field)
        not_a_list = copy.deepcopy(good)
        not_a_list["ops"] = {"0": good["ops"][0]}
        with self.assertRaises(codec.CodecError):
            codec.verify_batch_bundle(not_a_list)


class TestCli(unittest.TestCase):
    def write(self, directory, name, text):
        path = Path(directory) / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_self_test_passes(self):
        code, out, err = run_cli(["--self-test"])
        self.assertEqual(code, 0)
        self.assertIn("self-test passed", out)
        self.assertEqual(err, "")

    def test_self_test_json(self):
        code, out, _ = run_cli(["--self-test", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["checks"]), 14)
        self.assertIn("golden:headerHash", payload["checks"])

    def test_self_test_function_covers_every_golden_vector(self):
        passed = codec.self_test()
        for name in codec.GOLDEN_VECTORS:
            self.assertIn(f"golden:{name}", passed)

    def test_verify_valid_bundle(self):
        _, _, _, bundle = make_batch(5)
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "bundle.json", json.dumps(bundle))
            code, out, err = run_cli(["--verify", path])
            self.assertEqual((code, err), (0, ""))
            self.assertIn("bundle verified: 5 operations", out)
            code, out, _ = run_cli(["--verify", path, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), codec.verify_batch_bundle(bundle))

    def test_verify_with_expected_scheme_id(self):
        ops = [dataclasses.replace(op, scheme_id=3) for op in make_ops(2)]
        _, _, _, bundle = make_batch(ops=ops)
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "bundle.json", json.dumps(bundle))
            for scheme, expected in ((3, 0), (1, 1), (2, 2)):
                code, out, _ = run_cli(["--verify", path, "--expected-scheme-id", str(scheme), "--json"])
                self.assertEqual(code, expected)
                self.assertEqual(json.loads(out)["ok"], expected == 0)

    def test_verify_with_sig_prefix_length(self):
        _, _, _, bundle = make_batch(3, sig_prefix_length=60)
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "bundle.json", json.dumps(bundle))
            code, out, err = run_cli(["--verify", path, "--sig-prefix-length", "60"])
            self.assertEqual((code, err), (0, ""))
            self.assertIn("bundle verified: 3 operations", out)
            code, out, _ = run_cli(["--verify", path, "--sig-prefix-length=60", "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out), codec.verify_batch_bundle(bundle, 60))
            # Without the flag the envelope is read as the signature head.
            code, out, err = run_cli(["--verify", path])
            self.assertEqual((code, out), (1, ""))
            self.assertIn("pq_stark_batch_codec:", err)
            # The flag changes nothing for the self-test.
            self.assertEqual(run_cli(["--self-test", "--sig-prefix-length", "60"])[0], 0)

    def test_sig_prefix_length_usage_errors_exit_two(self):
        _, _, _, bundle = make_batch(2)
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "bundle.json", json.dumps(bundle))
            for value in ("-1", "65536"):
                with self.subTest(value=value):
                    code, out, err = run_cli(["--verify", path, f"--sig-prefix-length={value}"])
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("--sig-prefix-length", err)
                    code, out, err = run_cli(["--verify", path, f"--sig-prefix-length={value}", "--json"])
                    self.assertEqual((code, err), (2, ""))
                    self.assertFalse(json.loads(out)["ok"])
            code, out, err = run_cli(["--json", "--verify", path, "--sig-prefix-length", "sixty"])
            self.assertEqual((code, err), (2, ""))
            self.assertFalse(json.loads(out)["ok"])
            with self.assertRaises(SystemExit) as raised:
                run_cli(["--verify", path, "--sig-prefix-length", "sixty"])
            self.assertEqual(raised.exception.code, 2)

    def test_verify_rejected_bundle_exits_one(self):
        _, _, _, bundle = make_batch(3)
        bundle["ops"][0]["nonce"] += 1
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "bundle.json", json.dumps(bundle))
            code, out, err = run_cli(["--verify", path])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("pq_stark_batch_codec:", err)
            code, out, err = run_cli(["--verify", path, "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        self.assertIn("Merkle proof", payload["error"])

    def test_verify_unreadable_or_invalid_input_exits_two(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = {
                "missing": str(Path(directory) / "absent.json"),
                "directory": directory,
                "invalid json": self.write(directory, "bad.json", "{not json"),
                "empty": self.write(directory, "empty.json", ""),
                "nan": self.write(directory, "nan.json", '{"blockTimestamp": NaN}'),
                "overflow": self.write(directory, "overflow.json", '{"blockTimestamp": 1e9999}'),
                "duplicate keys": self.write(directory, "dup.json", '{"ops": [], "ops": []}'),
                "binary": str(Path(directory) / "binary.json"),
            }
            Path(cases["binary"]).write_bytes(b"\xff\xfe\x00")
            for name, path in cases.items():
                with self.subTest(name):
                    code, out, err = run_cli(["--verify", path])
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn("pq_stark_batch_codec:", err)
                    code, out, _ = run_cli(["--verify", path, "--json"])
                    self.assertEqual(code, 2)
                    self.assertFalse(json.loads(out)["ok"])

    def test_verify_structurally_wrong_json_is_a_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, text in {"array": "[]", "scalar": "7", "empty object": "{}"}.items():
                path = self.write(directory, "bundle.json", text)
                with self.subTest(name):
                    self.assertEqual(run_cli(["--verify", path])[0], 1)

    def test_usage_errors_exit_two(self):
        _, _, _, bundle = make_batch(2)
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "bundle.json", json.dumps(bundle))
            for argv in ([], ["--self-test", "--verify", path], ["--verify"], ["--unknown"]):
                with self.subTest(argv=argv), self.assertRaises(SystemExit) as raised:
                    run_cli(argv)
                self.assertEqual(raised.exception.code, 2)

    def test_json_usage_errors_emit_a_json_result(self):
        for args in ([], ["--verify"], ["--unknown"], ["--self-test", "--verify", "bundle.json"]):
            with self.subTest(args=args):
                code, out, err = run_cli(["--json", *args])
                self.assertEqual((code, err), (2, ""))
                self.assertFalse(json.loads(out)["ok"])

    def test_oversized_hex_uint_is_a_structured_rejection(self):
        _, _, _, bundle = make_batch(1)
        bundle["ops"][0]["nonce"] = "0x1" + "0" * 5_000
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "oversized-uint.json", json.dumps(bundle))
            code, out, err = run_cli(["--verify", path, "--json"])
        self.assertEqual((code, err), (1, ""))
        result = json.loads(out)
        self.assertFalse(result["ok"])
        self.assertIn("nonce", result["error"])


if __name__ == "__main__":
    unittest.main()
