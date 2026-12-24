// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Hex, type PackedUserOperation, CodecError, CommitmentError, bytesToHex, hexToBytes,
  hashStarkOpLeaf, hashStarkV2BatchHeader, starkBatchV2 as v2,
} from "../src/index.js";

const digits = (hex: string): string => hex.slice(2);
const word = (value: number | bigint): string => BigInt(value).toString(16).padStart(64, "0");
const addressWord = (address: string): string => digits(address).toLowerCase().padStart(64, "0");
const hash = (data: string): Hex => bytesToHex(keccak_256(hexToBytes(`0x${data}`)));
const tag = (text: string): Hex => bytesToHex(keccak_256(new TextEncoder().encode(text)));
const tail = (hex: Hex): string => {
  const data = digits(hex);
  return word(data.length / 2) + data.padEnd(Math.ceil(data.length / 64) * 64, "0");
};
const keyId = (value: number): Hex => `0x${word(value)}`;
const repeated = (hex: string): Hex => `0x${hex.repeat(32)}`;
const zero = repeated("00");
const userOpHash = repeated("aa");
const entryPoint = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const aggregator = "0x2000000000000000000000000000000000000002";
const until = 1_800_000_000;
const now = until - 86_400;
const program = tag("glaux.slh.sha2_128s.stark.v1.scheme1");
const opTag = tag("glaux.stark.op.v2");
const headerTag = "0xf27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244";
const sigTag = "0x5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1";
const signerSetHash = "0x8c0b79a1edacbef7a2b7192b469e2ce0291a8e1ed64edd247a9d562c7f878ea5";
const opDigest = "0x0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a";

// The Solidity test derives the signer ids from these two public keys.
const publicKeys = [repeated("11"), repeated("22")];
const ids = publicKeys.map((key) => hash(digits(key)));
const referenceLeaf = hash(digits(opTag) + digits(opDigest) + word(1) + word(2) + digits(signerSetHash));
const context = { chainId: 1, entryPoint, aggregator, now };
const header = {
  version: 2, chainId: 1, entryPoint, aggregator, batchSeq: 1, prevHeaderHash: zero,
  opCount: 1, merkleBatchRoot: keyId(1), validUntil: until, programId: program, daCommitment: zero,
};
const publicValues = word(2) + word(1) + addressWord(entryPoint) + addressWord(aggregator) + word(1) + digits(zero)
  + word(1) + word(1) + word(until) + digits(program) + digits(zero);
const headerHash = hash(digits(headerTag) + publicValues);
const baseOp: PackedUserOperation = {
  sender: "0x1000000000000000000000000000000000000001", nonce: 0n, initCode: "0xf1", callData: "0xaabbcc",
  accountGasLimits: repeated("22"), preVerificationGas: 21_123n, gasFees: repeated("33"),
  paymasterAndData: "0x1234", signature: "0x",
};
const sigFields = { headerHash, leafIndex: 0, schemeId: 1, validUntil: until, keyIds: ids, path: [] };

function rawSignature(sig: v2.StarkV2PerOpSignatureParams = sigFields): Hex {
  const hex = (item: v2.StarkV2PerOpSignatureParams["headerHash"]): string =>
    digits(typeof item === "string" ? item : bytesToHex(item));
  const head = hex(sig.headerHash) + word(BigInt(sig.leafIndex)) + word(BigInt(sig.schemeId)) + word(BigInt(sig.validUntil))
    + word(192) + word(224 + 32 * sig.keyIds.length);
  return `0x${head}${word(sig.keyIds.length)}${sig.keyIds.map(hex).join("")}${word(sig.path.length)}${sig.path.map(hex).join("")}`;
}

const editWord = (hex: Hex, byte: number, value: bigint | number): Hex =>
  `0x${digits(hex).slice(0, byte * 2)}${word(value)}${digits(hex).slice(byte * 2 + 64)}`;
const cut = (hex: Hex, bytes: number): Hex => `0x${digits(hex).slice(0, bytes * 2)}`;
const inner = (left: Hex, right: Hex): Hex => hash("01" + digits(left) + digits(right));
const leafNode = (leaf: Hex): Hex => hash("00" + digits(leaf));

function referenceUserOpHash(op: PackedUserOperation, chain = 1n, ep = entryPoint): Hex {
  const packed = hash(addressWord(op.sender) + word(op.nonce) + digits(hash(digits(op.initCode)))
    + digits(hash(digits(op.callData))) + digits(op.accountGasLimits) + word(op.preVerificationGas)
    + digits(op.gasFees) + digits(hash(digits(op.paymasterAndData))));
  return hash(digits(packed) + addressWord(ep) + word(chain));
}

function referenceTuple(op: PackedUserOperation): string {
  const [init, call, paymaster, sig] = [tail(op.initCode), tail(op.callData), tail(op.paymasterAndData), tail(op.signature)];
  return addressWord(op.sender) + word(op.nonce) + word(288) + word(288 + init.length / 2)
    + digits(op.accountGasLimits) + word(op.preVerificationGas) + digits(op.gasFees)
    + word(288 + (init.length + call.length) / 2) + word(288 + (init.length + call.length + paymaster.length) / 2)
    + init + call + paymaster + sig;
}

function fixture(count = 1, prefixLength = 0) {
  const ops = Array.from({ length: count }, (_, nonce) => ({ ...baseOp, nonce: BigInt(nonce) }));
  const leaves = ops.map((userOp) => v2.buildStarkV2OpLeaf({ userOp, chainId: 1, keyIds: ids }));
  const tree = v2.buildStarkV2MerkleTree(leaves.map((leaf) => leaf.opLeaf));
  const body = { ...header, opCount: count, merkleBatchRoot: tree.root };
  const batchHash = v2.hashStarkV2BatchHeader(body);
  const record = { merkleBatchRoot: tree.root, opCount: count, validUntil: until };
  const envelope = new Uint8Array(prefixLength).fill(0xa5);
  const boundOps = ops.map((op, leafIndex) => ({
    ...op,
    signature: v2.encodeStarkV2UserOpSignature(envelope, {
      ...sigFields, headerHash: batchHash, leafIndex, path: tree.paths[leafIndex]!,
    }),
  }));
  return { boundOps, record, batchHash, tree };
}

test("all selectors and the event topic match solc 0.8.28 --hashes", () => {
  assert.deepEqual(v2.STARK_V2_GETTER_SELECTORS, {
    OP_TAG_V2: "0x1baa5f28", HEADER_TAG: "0xd74e6e37", SIG_TAG: "0xed8ae591", HEADER_VERSION: "0x072e6d6d",
    MAX_BATCH_SIZE: "0xcfdbf254", MAX_BATCH_TTL: "0x7cdbbb97", SCHEME_ID: "0x8a1f165a", PROGRAM_ID: "0x2f021764",
    ENTRY_POINT: "0x94430fa5", VERIFIER: "0x08c84e70", VERIFIER_HASH: "0x2a510436", SIG_PREFIX_LENGTH: "0x12aeaf90",
  });
  assert.equal(v2.STARK_V2_SIG_PREFIX_LENGTH_SELECTOR, "0x12aeaf90");
  assert.deepEqual([
    v2.STARK_V2_AGGREGATE_SIGNATURES_SELECTOR, v2.STARK_V2_BATCHES_SELECTOR, v2.STARK_V2_HASH_HEADER_SELECTOR,
    v2.STARK_V2_PUBLIC_INPUTS_HASH_SELECTOR, v2.STARK_V2_SUBMIT_BATCH_SELECTOR, v2.STARK_V2_USER_OP_HASH_SELECTOR,
    v2.STARK_V2_VALIDATE_SIGNATURES_SELECTOR, v2.STARK_V2_VALIDATE_USER_OP_SIGNATURE_SELECTOR, v2.STARK_V2_VERIFY_PROOF_SELECTOR,
  ], ["0xae574a43", "0xc81e25ab", "0x1118c2e3", "0x5d6b1045", "0x3ea6d2c7", "0x0f3a4ba0", "0x2dd81133", "0x062a422b", "0x48203b07"]);
  assert.deepEqual(v2.STARK_V2_ERROR_SELECTORS, {
    BatchAlreadySubmitted: "0x3102f10c", EmptyUserOps: "0x9df09d72", HeaderHashMismatch: "0x7b612202",
    InvalidAggregatedSignature: "0xabed928c", InvalidBatchProof: "0x20257c92", InvalidConfiguration: "0xc52a9bd3",
    InvalidHeader: "0xb5bc558b", InvalidKeySet: "0x0c388c07", InvalidPathLength: "0xcd608bfe",
    LeafIndexOutOfRange: "0x118f6218", MalformedSignature: "0xee588ce7", MerkleRootMismatch: "0x0432f01c",
    UnknownBatch: "0x877402b0", UnsupportedScheme: "0x40a1f927", ValidUntilMismatch: "0xdaa2ad6e",
    VerifierUnavailable: "0x4286f1fe",
  });
  for (const [name, signature] of Object.entries(v2.STARK_V2_ERROR_SIGNATURES)) {
    assert.equal(`${name}(`, signature.slice(0, name.length + 1));
    assert.equal(tag(signature).slice(0, 10), v2.STARK_V2_ERROR_SELECTORS[name as keyof typeof v2.STARK_V2_ERROR_SELECTORS]);
  }
  assert.equal(v2.STARK_V2_BATCH_SUBMITTED_TOPIC, "0xb1ca80cb25bacd78456fcfc7f45c7d1039ded55fae872ae962db16abc4162028");
});

test("domain tags, limits and pinned program match Solidity", () => {
  assert.deepEqual([v2.STARK_V2_OP_TAG, v2.STARK_V2_HEADER_TAG, v2.STARK_V2_SIG_TAG, v2.STARK_V2_PROGRAM_ID],
    [opTag, headerTag, sigTag, program]);
  assert.deepEqual([
    v2.STARK_V2_HEADER_VERSION, v2.STARK_V2_SCHEME_ID, v2.STARK_V2_MAX_BATCH_SIZE, v2.STARK_V2_MAX_TREE_DEPTH,
    v2.STARK_V2_MAX_BATCH_TTL, v2.STARK_V2_SIGNATURE_HEAD_LENGTH, v2.STARK_V2_PUBLIC_VALUES_LENGTH,
    v2.STARK_V2_MAX_SIGNERS, v2.STARK_V2_SIG_PREFIX_LENGTH_7579, v2.STARK_V2_MAX_SIG_PREFIX_LENGTH,
  ], [2, 1, 128, 7, 604_800, 192, 352, 2, 60, 65_535]);
  assert.equal(v2.STARK_V2_BATCH_HEADER_ABI, "(uint32,uint64,address,address,uint64,bytes32,uint32,bytes32,uint48,bytes32,bytes32)");
});

test("matches the Solidity leaf vector for one and two signers and separates V2 from V1", () => {
  assert.deepEqual(publicKeys.map(v2.hashStarkV2KeyId), ids);
  assert.equal(v2.hashStarkV2KeySet(ids), signerSetHash);
  assert.equal(v2.hashStarkV2OpDigest(userOpHash, signerSetHash), opDigest);
  assert.equal(v2.hashStarkV2OpLeaf({ userOpHash, signerCount: 2, keySetHash: signerSetHash }), referenceLeaf);
  for (const count of [1, 2]) {
    const keys = ids.slice(0, count);
    const set = hash(word(32) + word(count) + keys.map(digits).join(""));
    const digest = hash(digits(sigTag) + digits(userOpHash) + digits(set));
    const expected = hash(digits(opTag) + digits(digest) + word(1) + word(count) + digits(set));
    const actual = v2.hashStarkV2OpLeaf({ userOpHash, signerCount: count, keySetHash: set });
    assert.equal(actual, expected);
    assert.equal(v2.starkV2LeafNode(actual), leafNode(expected));
    assert.notEqual(actual, hashStarkOpLeaf({ userOpHash, sender: baseOp.sender, nonce: 0n, schemeId: 1, signerCount: count, keySetHash: set }));
  }
  assert.equal(v2.starkV2InnerNode(zero, referenceLeaf), inner(zero, referenceLeaf));
});

test("rejects malformed or unordered key material and invalid commitment fields", () => {
  for (const keys of [[], [zero], [ids[0]!, ids[0]!], [...ids].reverse(), [...ids, keyId(3)]]) {
    assert.throws(() => v2.hashStarkV2KeySet(keys), CommitmentError);
  }
  assert.throws(() => v2.hashStarkV2KeyId("0x"), CodecError);
  assert.throws(() => v2.hashStarkV2KeySet(["0x01"]), CodecError);
  assert.throws(() => v2.hashStarkV2KeySet(Array<Hex>(1)), CodecError);
  for (const count of [0, 3]) {
    assert.throws(() => v2.hashStarkV2OpLeaf({ userOpHash, signerCount: count, keySetHash: signerSetHash }), CommitmentError);
  }
  assert.throws(() => v2.hashStarkV2OpLeaf({ userOpHash, signerCount: 256, keySetHash: signerSetHash }), CodecError);
  assert.throws(() => v2.hashStarkV2OpLeaf({ userOpHash: "0x00", signerCount: 1, keySetHash: signerSetHash }), CodecError);
});

test("hashes the packed v0.7 operation and excludes its signature", () => {
  const built = v2.buildStarkV2OpLeaf({ chainId: 1, userOp: baseOp, keyIds: ids });
  assert.equal(built.userOpHash, referenceUserOpHash(baseOp));
  assert.equal(built.keySetHash, signerSetHash);
  assert.equal(built.opDigest, hash(digits(sigTag) + digits(built.userOpHash) + digits(signerSetHash)));
  assert.equal(built.opLeaf, hash(digits(opTag) + digits(built.opDigest) + word(1) + word(2) + digits(signerSetHash)));
  assert.equal(built.leafNode, leafNode(built.opLeaf));
  assert.deepEqual(built.keyIds, ids);
  assert.equal(v2.hashStarkV2UserOp({ ...baseOp, signature: "0xaa" }, 1), built.userOpHash);
  assert.equal(v2.hashStarkV2UserOp(baseOp, 2, aggregator), referenceUserOpHash(baseOp, 2n, aggregator));
  assert.notEqual(v2.hashStarkV2UserOp(baseOp, 2, aggregator), built.userOpHash);
  assert.throws(() => v2.hashStarkV2UserOp(baseOp, 0), CodecError);
});

test("encodes the header and derives both exact contract digests", () => {
  const encoded = v2.encodeStarkV2BatchHeader(header);
  assert.equal(encoded, `0x${publicValues}`);
  const normalized = v2.validateStarkV2BatchHeader(header);
  assert.deepEqual(v2.decodeStarkV2BatchHeader(hexToBytes(encoded)), normalized);
  assert.equal(normalized.entryPoint, entryPoint.toLowerCase());
  assert.equal(v2.hashStarkV2BatchHeader(header), headerHash);
  assert.equal(hashStarkV2BatchHeader, v2.hashStarkV2BatchHeader);
  const publicInput = hash(publicValues);
  assert.equal(v2.hashStarkV2PublicInputs(header), publicInput);
  assert.notEqual(publicInput, hash(digits(program) + digits(publicInput)));
  assert.equal(v2.encodeStarkV2HashHeaderCalldata(header), `0x1118c2e3${publicValues}`);
  assert.equal(v2.encodeStarkV2PublicInputsHashCalldata(header), `0x5d6b1045${publicValues}`);

  // Both Solidity views accept every ABI-encodable tuple.
  const otherProgram = { ...header, programId: zero };
  assert.notEqual(v2.hashStarkV2PublicInputs(otherProgram), publicInput);
  assert.notEqual(v2.hashStarkV2BatchHeader(otherProgram), headerHash);
  assert.deepEqual(v2.decodeStarkV2BatchHeader(v2.encodeStarkV2BatchHeader(otherProgram)).programId, zero);
});

test("binds every header word and enforces exact ABI widths and clean padding", () => {
  const alternates = {
    version: 1, chainId: 2n ** 64n - 1n, entryPoint: aggregator, aggregator: entryPoint, batchSeq: 2n ** 64n - 1n,
    prevHeaderHash: repeated("45"), opCount: 128, merkleBatchRoot: repeated("12"), validUntil: 2n ** 48n - 1n,
    programId: repeated("23"), daCommitment: repeated("24"),
  };
  for (const [field, value] of Object.entries(alternates)) {
    const changed = { ...header, [field]: value };
    assert.notEqual(v2.hashStarkV2BatchHeader(changed), headerHash, field);
    assert.notEqual(v2.hashStarkV2PublicInputs(changed), hash(publicValues), field);
  }
  const encoded = v2.encodeStarkV2BatchHeader(header);
  for (const [index, bits] of [[0, 32], [1, 64], [2, 160], [3, 160], [4, 64], [6, 32], [8, 48]] as const) {
    assert.throws(() => v2.decodeStarkV2BatchHeader(editWord(encoded, index * 32, 1n << BigInt(bits))), CodecError);
  }
  assert.throws(() => v2.decodeStarkV2BatchHeader(cut(encoded, 351)), CodecError);
  assert.throws(() => v2.decodeStarkV2BatchHeader(`${encoded}00`), CodecError);
  assert.throws(() => v2.encodeStarkV2BatchHeader({ ...header, chainId: 2n ** 64n }), CodecError);
  assert.throws(() => v2.encodeStarkV2BatchHeader({ ...header, validUntil: 2n ** 48n }), CodecError);
  assert.throws(() => v2.encodeStarkV2BatchHeader({ ...header, opCount: -1 }), CodecError);
  const max = { ...header, chainId: 2n ** 64n - 1n, batchSeq: 2n ** 64n - 1n, validUntil: 2n ** 48n - 1n, opCount: 128 };
  assert.deepEqual(v2.decodeStarkV2BatchHeader(v2.encodeStarkV2BatchHeader(max)), v2.validateStarkV2BatchHeader(max));
  const extra = { ...header, extra: undefined };
  assert.throws(() => v2.encodeStarkV2BatchHeader(extra), CodecError);
});

test("reports every InvalidHeader field in order at registration", () => {
  const invalidHeaders = [
    [1, { version: 1, opCount: 0 }], [2, { chainId: 2, entryPoint: aggregator }],
    [3, { entryPoint: aggregator, aggregator: entryPoint }], [4, { aggregator: entryPoint, programId: zero }],
    [5, { programId: repeated("bb"), batchSeq: 0 }], [6, { batchSeq: 0, opCount: 0 }],
    [8, { opCount: 0, merkleBatchRoot: zero }], [8, { opCount: 129 }], [9, { merkleBatchRoot: zero, validUntil: 0 }],
    [10, { validUntil: now }], [10, { validUntil: now - 1 }], [10, { validUntil: now + 604_801 }],
  ] as const;
  for (const [field, patch] of invalidHeaders) {
    assert.equal(v2.starkV2HeaderRejection({ ...header, ...patch }, context), field);
  }
  assert.equal(v2.starkV2HeaderRejection(header, { ...context, chainId: 2n ** 64n }), 2);
  assert.deepEqual(v2.STARK_V2_INVALID_HEADER_FIELDS, {
    1: "version", 2: "chainId", 3: "entryPoint", 4: "aggregator", 5: "programId",
    6: "batchSeq", 8: "opCount", 9: "merkleBatchRoot", 10: "validUntil",
  });
  for (const validUntil of [now + 1, now + 604_800]) {
    assert.equal(v2.starkV2HeaderRejection({ ...header, validUntil, opCount: 128, prevHeaderHash: repeated("77") }, context), undefined);
  }
  assert.equal(v2.starkV2HeaderRejection({ ...header, batchSeq: 1 }, context), undefined);
  assert.throws(() => v2.starkV2HeaderRejection(header, { ...context, now: -1 }), CodecError);
  assert.throws(() => v2.validateStarkV2BatchHeader({ ...header, validUntil: 0 }), /InvalidHeader\(10\)/);
  assert.throws(() => v2.validateStarkV2BatchHeader({ ...header, programId: zero }), /InvalidHeader\(5\)/);
});

test("checks every tree depth, binds every full-batch index and rejects the phantom padded leaf", () => {
  for (let count = 1; count <= 128; count++) {
    assert.equal(v2.starkV2TreeDepth(count), Math.ceil(Math.log2(count)));
  }
  const leaves = [keyId(1), keyId(2), keyId(3)];
  const [first, second, third] = [leafNode(leaves[0]!), leafNode(leaves[1]!), leafNode(leaves[2]!)];
  const tree = v2.buildStarkV2MerkleTree(leaves);
  assert.deepEqual(tree, {
    depth: 2, opCount: 3, root: inner(inner(first, second), inner(third, zero)), leafNodes: [first, second, third],
    paths: [[second, inner(third, zero)], [first, inner(third, zero)], [zero, inner(first, second)]],
  });
  const proof = { opLeaf: leaves[2]!, leafIndex: 2, path: tree.paths[2]!, opCount: 3, root: tree.root };
  assert.equal(v2.verifyStarkV2MerkleProof(proof), true);
  assert.equal(v2.verifyStarkV2MerkleProof({ ...proof, leafIndex: 3 }), false);
  assert.equal(v2.verifyStarkV2MerkleProof({ ...proof, path: [zero] }), false);
  assert.throws(() => v2.verifyStarkV2MerkleProof({ ...proof, opCount: 129 }), CommitmentError);
  const full = fixture(128);
  for (let index = 0; index < 128; index++) {
    const userOp = full.boundOps[index]!;
    const params = { userOp, chainId: 1, record: full.record };
    assert.equal(v2.verifyStarkV2PerOp(params).ok, true, String(index));
    const changed = editWord(userOp.signature, 32, index ^ (1 << (index % 7)));
    assert.deepEqual(v2.verifyStarkV2PerOp({ ...params, userOp: { ...userOp, signature: changed } }),
      { ok: false, error: "MerkleRootMismatch" });
  }
  assert.throws(() => v2.starkV2TreeDepth(0), CommitmentError);
  assert.throws(() => v2.starkV2TreeDepth(129), CommitmentError);
  assert.throws(() => v2.buildStarkV2MerkleTree([]), CommitmentError);
  assert.throws(() => v2.buildStarkV2MerkleTree(Array.from({ length: 129 }, (_, index) => keyId(index))), CodecError);
  assert.throws(() => v2.buildStarkV2MerkleTree([zero, zero]), CommitmentError);
});

test("encodes both signature tails, supports the uint48 maximum and preserves opaque envelopes", () => {
  const bodies = [
    { ...sigFields, keyIds: ids.slice(0, 1) },
    { ...sigFields, leafIndex: 127, path: Array<Hex>(7).fill(zero), validUntil: 2n ** 48n - 1n },
  ];
  for (const body of bodies) {
    const encoded = v2.encodeStarkV2PerOpSignature(body);
    assert.equal(encoded, rawSignature(body));
    assert.equal(digits(encoded).length / 2, 256 + 32 * (body.keyIds.length + body.path.length));
    for (const length of [0, 60, 65_535]) {
      const prefix = new Uint8Array(length).fill(0xff);
      const full = v2.encodeStarkV2UserOpSignature(prefix, body);
      assert.equal(full, `0x${"ff".repeat(length)}${digits(encoded)}`);
      assert.deepEqual(v2.decodeStarkV2PerOpSignature(full, { sigPrefixLength: length }), v2.validateStarkV2PerOpSignature(body));
    }
  }
  assert.throws(() => v2.encodeStarkV2UserOpSignature(new Uint8Array(65_536), sigFields), CodecError);
  assert.throws(() => v2.decodeStarkV2PerOpSignature(rawSignature(), { sigPrefixLength: 65_536 }), CodecError);
  assert.throws(() => v2.decodeStarkV2PerOpSignature(rawSignature(), { sigPrefixLength: 65_535 }), /MalformedSignature\(1\)/);
  assert.throws(() => v2.decodeStarkV2PerOpSignature(rawSignature(), { sigPrefixLength: 60 }), CodecError);
});

test("matches every MalformedSignature reason, in order, for bare and enveloped bodies", () => {
  const good = rawSignature();
  const max = 2n ** 256n - 1n;
  const cases: ReadonlyArray<readonly [number, Hex]> = [
    [1, cut(good, 191)], [2, editWord(good, 128, max)], [3, cut(good, 192)], [3, editWord(good, 192, max)],
    [4, editWord(good, 160, 256)], [5, cut(good, 288)], [5, editWord(good, 288, max)], [6, `${good}00`],
    [7, editWord(good, 32, 2n ** 32n)], [7, editWord(good, 64, 256)], [7, editWord(good, 96, 2n ** 48n)],
    [2, editWord(editWord(good, 128, 0), 96, max)], [6, `${editWord(good, 96, max)}00`],
  ];
  for (const prefix of ["", "aa".repeat(60)]) {
    const sigPrefixLength = prefix.length / 2;
    for (const [reason, malformed] of cases) {
      const signature: Hex = `0x${prefix}${digits(malformed)}`;
      assert.throws(() => v2.decodeStarkV2PerOpSignature(signature, { sigPrefixLength }), {
        name: "CodecError", message: new RegExp(`MalformedSignature\\(${reason}\\)`),
      });
      assert.deepEqual(v2.verifyStarkV2PerOp({
        userOp: { ...baseOp, signature }, chainId: 1, record: { merkleBatchRoot: zero, opCount: 0, validUntil: 0 },
        expectedHeaderHash: zero, sigPrefixLength,
      }), { ok: false, error: "MalformedSignature", reason });
    }
  }
});

test("rejects impossible signature width, scheme, key-set and path values", () => {
  for (const patch of [
    { validUntil: 0 }, { schemeId: 3 }, { keyIds: [] }, { keyIds: [zero] }, { keyIds: [...ids].reverse() },
    { keyIds: [ids[0]!, ids[0]!] }, { keyIds: [...ids, keyId(3)] }, { path: Array<Hex>(8).fill(zero) }, { leafIndex: 1 },
  ]) {
    const sig = { ...sigFields, ...patch };
    assert.throws(() => v2.encodeStarkV2PerOpSignature(sig), CommitmentError);
    assert.throws(() => v2.decodeStarkV2PerOpSignature(rawSignature(sig)), CommitmentError);
  }
  for (const patch of [{ leafIndex: 2n ** 32n }, { schemeId: 256 }, { validUntil: 2n ** 48n }]) {
    assert.throws(() => v2.encodeStarkV2PerOpSignature({ ...sigFields, ...patch }), CodecError);
  }
});

test("verifies bare and adapter signatures at every depth and returns the original envelope", () => {
  for (const count of [1, 2, 3, 5, 9, 17, 33, 65]) {
    for (const sigPrefixLength of [0, 60]) {
      const { boundOps, record, batchHash } = fixture(count, sigPrefixLength);
      const userOp = boundOps[count - 1]!;
      const result = v2.verifyStarkV2PerOp({ userOp, chainId: 1, record, expectedHeaderHash: batchHash, sigPrefixLength });
      assert.equal(result.ok, true);
      if (result.ok) {
        assert.equal(result.replacementSignature, userOp.signature);
        assert.equal(result.userOpHash, referenceUserOpHash(userOp));
        assert.equal(result.opLeaf, v2.buildStarkV2OpLeaf({ userOp, chainId: 1, keyIds: ids }).opLeaf);
        assert.equal(result.signature.validUntil, BigInt(until));
        assert.equal(result.signature.leafIndex, count - 1);
      }
    }
  }
});

test("returns the first contract rejection for membership and refuses impossible records", () => {
  const { boundOps, batchHash, record, tree } = fixture(3);
  const sig = { ...sigFields, headerHash: batchHash, path: tree.paths[0]! };
  const verify = (fields: v2.StarkV2PerOpSignatureParams, stored: v2.StarkV2BatchRecordParams = record, expected = batchHash) =>
    v2.verifyStarkV2PerOp({
      userOp: { ...boundOps[0]!, signature: rawSignature(fields) }, chainId: 1, record: stored, expectedHeaderHash: expected,
    });
  const missing = { merkleBatchRoot: zero, opCount: 0, validUntil: 0 };
  assert.deepEqual(verify({ ...sig, keyIds: [], path: Array<Hex>(8).fill(zero) }, missing, zero), { ok: false, error: "InvalidKeySet" });
  assert.deepEqual(verify({ ...sig, path: Array<Hex>(8).fill(zero) }, missing, zero), { ok: false, error: "InvalidPathLength" });
  assert.deepEqual(verify(sig, missing, zero), { ok: false, error: "HeaderHashMismatch" });
  assert.deepEqual(verify({ ...sig, validUntil: 0 }, missing), { ok: false, error: "UnknownBatch" });
  assert.deepEqual(verify({ ...sig, validUntil: 0, leafIndex: 3 }), { ok: false, error: "ValidUntilMismatch" });
  assert.deepEqual(verify({ ...sig, leafIndex: 3, schemeId: 3 }), { ok: false, error: "LeafIndexOutOfRange" });
  assert.deepEqual(verify({ ...sig, schemeId: 3, keyIds: [zero] }), { ok: false, error: "UnsupportedScheme" });
  assert.deepEqual(verify({ ...sig, keyIds: [zero], path: [] }), { ok: false, error: "InvalidKeySet" });
  assert.deepEqual(verify({ ...sig, path: [] }), { ok: false, error: "InvalidPathLength" });
  assert.deepEqual(verify({ ...sig, path: [zero, zero] }), { ok: false, error: "MerkleRootMismatch" });
  assert.deepEqual(verify(sig, { ...record, merkleBatchRoot: repeated("77") }), { ok: false, error: "MerkleRootMismatch" });
  assert.equal(verify({ ...sig, validUntil: 1 }, { ...record, validUntil: 1 }).ok, true);
  for (const stored of [{ ...record, opCount: 0 }, { ...record, opCount: 129 }, { ...record, validUntil: 0 }, { ...record, merkleBatchRoot: zero }]) {
    assert.throws(() => verify(sig, stored), CommitmentError);
  }
});

test("each hashed user operation field, chain and EntryPoint is bound in preflight", () => {
  const { boundOps: [userOp], record } = fixture();
  const variants = {
    sender: aggregator, nonce: 1n, initCode: "0x02", callData: "0x03", accountGasLimits: zero,
    preVerificationGas: 0n, gasFees: zero, paymasterAndData: "0x04",
  };
  for (const [field, value] of Object.entries(variants)) {
    assert.deepEqual(v2.verifyStarkV2PerOp({ userOp: { ...userOp!, [field]: value }, chainId: 1, record }),
      { ok: false, error: "MerkleRootMismatch" }, field);
  }
  assert.deepEqual(v2.verifyStarkV2PerOp({ userOp: userOp!, chainId: 2, record }), { ok: false, error: "MerkleRootMismatch" });
  assert.deepEqual(v2.verifyStarkV2PerOp({ userOp: userOp!, chainId: 1, entryPoint: aggregator, record }), { ok: false, error: "MerkleRootMismatch" });
  const v1Root = leafNode(hashStarkOpLeaf({
    userOpHash: referenceUserOpHash(userOp!), sender: userOp!.sender, nonce: userOp!.nonce, schemeId: 1,
    signerCount: ids.length, keySetHash: signerSetHash,
  }));
  assert.deepEqual(v2.verifyStarkV2PerOp({ userOp: userOp!, chainId: 1, record: { ...record, merkleBatchRoot: v1Root } }),
    { ok: false, error: "MerkleRootMismatch" });
});

test("encodes submitBatch, verifyProof and batches exactly, including empty and unaligned proof bytes", () => {
  for (const proof of ["0x", "0x0102aa", repeated("33"), `${repeated("55")}42`] as const) {
    const submit = v2.encodeStarkV2SubmitBatchCalldata({ header, proof });
    const verify = v2.encodeStarkV2VerifyProofCalldata({ header, proof });
    const publicInputsHash = hash(publicValues);
    assert.equal(submit, `0x3ea6d2c7${publicValues}${word(384)}${tail(proof)}`);
    assert.equal(verify, `0x48203b07${digits(publicInputsHash)}${word(64)}${tail(proof)}`);
    assert.deepEqual(v2.decodeStarkV2SubmitBatchCalldata(submit), { header: v2.validateStarkV2BatchHeader(header), proof });
    assert.deepEqual(v2.decodeStarkV2VerifyProofCalldata(verify), { publicInputsHash, proof });
  }
  assert.equal(v2.encodeStarkV2BatchesCalldata(headerHash), `0xc81e25ab${digits(headerHash)}`);
  const answer: Hex = `0x${word(1)}${word(128)}${word(until)}`;
  assert.deepEqual(v2.decodeStarkV2BatchRecord(answer), { merkleBatchRoot: keyId(1), opCount: 128, validUntil: BigInt(until) });
  assert.deepEqual(v2.decodeStarkV2BatchRecord(`0x${"00".repeat(96)}`), { merkleBatchRoot: zero, opCount: 0, validUntil: 0n });
  for (const invalid of [cut(answer, 95), editWord(answer, 32, 2n ** 32n), editWord(answer, 64, 2n ** 48n), `${answer}00`] as const) {
    assert.throws(() => v2.decodeStarkV2BatchRecord(invalid), CodecError);
  }
});

test("rejects malformed proof calldata and accepts only exact ABI true from a successful verifier call", () => {
  const proof = "0x0102aa";
  const submit = v2.encodeStarkV2SubmitBatchCalldata({ header, proof });
  const verify = v2.encodeStarkV2VerifyProofCalldata({ header, proof });
  for (const [call, offset, decode] of [
    [submit, 356, v2.decodeStarkV2SubmitBatchCalldata], [verify, 36, v2.decodeStarkV2VerifyProofCalldata],
  ] as const) {
    for (const invalid of [
      `0x00000000${digits(call).slice(8)}`, editWord(call, offset, 0), `${call}00`,
      `0x${digits(call).slice(0, -2)}01`, `0x${digits(call).slice(0, -2)}`,
    ] as const) {
      assert.throws(() => decode(invalid), CodecError);
    }
  }
  assert.throws(() => v2.encodeStarkV2SubmitBatchCalldata({ header: { ...header, version: 1 }, proof }), /InvalidHeader\(1\)/);
  assert.throws(() => v2.encodeStarkV2VerifyProofCalldata({ header: { ...header, programId: zero }, proof }), /InvalidHeader\(5\)/);
  assert.equal(v2.isStarkV2VerifierAcceptance(keyId(1)), true);
  for (const answer of ["0x", "0x01", zero, keyId(2), cut(keyId(1), 31), `${keyId(1)}00`] as const) {
    assert.equal(v2.isStarkV2VerifierAcceptance(answer), false);
  }
});

test("encodes each ERC-7766 hook and the packed-operation hash call word for word", () => {
  const { boundOps, batchHash } = fixture(2, 60);
  const [first, second] = [referenceTuple(boundOps[0]!), referenceTuple(boundOps[1]!)];
  const array = word(2) + word(64) + word(64 + first.length / 2) + first + second;
  const options = { sigPrefixLength: 60 };
  assert.equal(v2.encodeStarkV2UserOpHashCalldata(baseOp), `0x0f3a4ba0${word(32)}${referenceTuple(baseOp)}`);
  assert.equal(v2.encodeStarkV2ValidateUserOpSignatureCalldata(boundOps[0]!, options), `0x062a422b${word(32)}${first}`);
  assert.equal(v2.encodeStarkV2AggregateSignaturesCalldata(boundOps, options), `0xae574a43${word(32)}${array}`);
  assert.equal(v2.encodeStarkV2ValidateSignaturesCalldata(boundOps, options),
    `0x2dd81133${word(64)}${word(64 + array.length / 2)}${array}${tail(batchHash)}`);
  assert.equal(v2.buildStarkV2AggregatedSignature(boundOps, options), batchHash);
  assert.equal(v2.encodeStarkV2AggregatedSignature(batchHash), batchHash);
  assert.equal(v2.decodeStarkV2AggregatedSignature(hexToBytes(batchHash)), batchHash);
  assert.equal(v2.decodeStarkV2AggregatedSignature(zero), zero);
  assert.throws(() => v2.decodeStarkV2AggregatedSignature(cut(batchHash, 31)), /InvalidAggregatedSignature/);
  assert.throws(() => v2.decodeStarkV2AggregatedSignature(`${batchHash}00`), /InvalidAggregatedSignature/);
  assert.throws(() => v2.encodeStarkV2ValidateUserOpSignatureCalldata(boundOps[0]!), CodecError);
});

test("execution-group preflight rejects mixed batches, duplicate positions and discontinuous nonces", () => {
  const { boundOps: [first, second] } = fixture(2);
  const sig = v2.decodeStarkV2PerOpSignature(second!.signature);
  const update = (patch: Partial<v2.StarkV2PerOpSignatureParams>): PackedUserOperation =>
    ({ ...second!, signature: rawSignature({ ...sig, ...patch }) });
  assert.throws(() => v2.checkStarkV2ExecutionGroup([]), /EmptyUserOps/);
  assert.throws(() => v2.encodeStarkV2AggregateSignaturesCalldata([first!, update({ headerHash: zero })]), /HeaderHashMismatch/);
  assert.throws(() => v2.encodeStarkV2ValidateSignaturesCalldata([first!, update({ validUntil: until + 1 })]), /ValidUntilMismatch/);
  assert.throws(() => v2.checkStarkV2ExecutionGroup([first!, update({ schemeId: 3 })]), /UnsupportedScheme/);
  assert.throws(() => v2.checkStarkV2ExecutionGroup([first!, update({ leafIndex: 0, path: [] })]), /InvalidPathLength/);
  assert.throws(() => v2.checkStarkV2ExecutionGroup([first!, update({ leafIndex: 0 })]), /repeats leaf index/);
  assert.throws(() => v2.checkStarkV2ExecutionGroup([first!, { ...second!, nonce: 0n }]), /repeats the \(sender, nonce\)/);
  assert.throws(() => v2.checkStarkV2ExecutionGroup([first!, { ...second!, nonce: 2n }]), /out of nonce order/);
  assert.throws(() => v2.checkStarkV2ExecutionGroup(Array<PackedUserOperation>(129).fill(first!)), CodecError);
  assert.doesNotThrow(() => v2.checkStarkV2ExecutionGroup([first!, { ...second!, nonce: 2n ** 64n }]));
});

test("rejects zero chainId in header validation, checks ABI framing before header rules, and enforces V2 bounds cleanly", () => {
  const zeroChainHeader = { ...header, chainId: 0 };
  assert.throws(() => v2.validateStarkV2BatchHeader(zeroChainHeader), { name: "CommitmentError", message: /InvalidHeader\(2\)/ });
  assert.throws(() => v2.encodeStarkV2SubmitBatchCalldata({ header: zeroChainHeader, proof: "0x" }), {
    name: "CommitmentError", message: /InvalidHeader\(2\)/,
  });
  assert.throws(() => v2.encodeStarkV2VerifyProofCalldata({ header: zeroChainHeader, proof: "0x" }), {
    name: "CommitmentError", message: /InvalidHeader\(2\)/,
  });
  assert.equal(v2.starkV2HeaderRejection(zeroChainHeader, { ...context, chainId: 0 }), 2);

  const validSubmit = v2.encodeStarkV2SubmitBatchCalldata({ header, proof: "0x0102" });
  assert.throws(() => v2.decodeStarkV2SubmitBatchCalldata(editWord(validSubmit, 4 + 32, 0)), {
    name: "CommitmentError", message: /InvalidHeader\(2\)/,
  });
  // Framing errors (truncated proof tail / trailing bytes) must report CodecError even when the header is semantically invalid.
  const badHeaderSubmit = editWord(validSubmit, 4, 1);
  assert.throws(() => v2.decodeStarkV2SubmitBatchCalldata(cut(badHeaderSubmit, 356)), CodecError);
  assert.throws(() => v2.decodeStarkV2SubmitBatchCalldata(`${badHeaderSubmit}00`), CodecError);

  assert.throws(() => v2.buildStarkV2MerkleTree([]), { name: "CommitmentError", message: /1 to 128/ });
  assert.throws(() => v2.verifyStarkV2MerkleProof({ opLeaf: "0x12", leafIndex: 0, path: [], opCount: 129, root: zero }), CodecError);
  assert.throws(() => v2.verifyStarkV2MerkleProof({ opLeaf: "0x12", leafIndex: 0, path: [], opCount: 0, root: zero }), CodecError);
  assert.throws(() => v2.verifyStarkV2MerkleProof({ opLeaf: keyId(1), leafIndex: 0, path: [], opCount: 129, root: zero }), {
    name: "CommitmentError", message: /proof\.opCount must be 1 to 128/,
  });
});
