// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  CodecError,
  CommitmentError,
  ENTRYPOINT,
  GlauxError,
  STARK_AGGREGATE_SIGNATURES_SELECTOR,
  STARK_BATCHES_SELECTOR,
  STARK_BATCH_HEADER_ABI,
  STARK_BATCH_SUBMITTED_TOPIC,
  STARK_ERROR_SELECTORS,
  STARK_ERROR_SIGNATURES,
  STARK_HASH_HEADER_SELECTOR,
  STARK_HEADER_TAG,
  STARK_HEADER_VERSION,
  STARK_INVALID_HEADER_FIELDS,
  STARK_MAX_BATCH_SIZE,
  STARK_MAX_BATCH_TTL,
  STARK_MAX_SIGNERS,
  STARK_MAX_SIG_PREFIX_LENGTH,
  STARK_MAX_TREE_DEPTH,
  STARK_OP_TAG,
  STARK_PUBLIC_INPUTS_HASH_SELECTOR,
  STARK_PUBLIC_VALUES_LENGTH,
  STARK_SCHEME_SLH_DSA_SHA2_128S,
  STARK_SCHEME_P2SPX_C_GL8_128S,
  STARK_SIGNATURE_HEAD_LENGTH,
  STARK_SIG_PREFIX_LENGTH_7579,
  STARK_SIG_PREFIX_LENGTH_SELECTOR,
  STARK_SIG_TAG,
  STARK_SUBMIT_BATCH_SELECTOR,
  STARK_USER_OP_HASH_SELECTOR,
  STARK_VALIDATE_SIGNATURES_SELECTOR,
  STARK_VALIDATE_USER_OP_SIGNATURE_SELECTOR,
  STARK_VERIFY_PROOF_SELECTOR,
  buildStarkAggregatedSignature,
  buildStarkMerkleTree,
  buildStarkOpLeaf,
  bytesToHex,
  checkStarkExecutionGroup,
  computeUserOpHash,
  decodeStarkAggregatedSignature,
  decodeStarkBatchHeader,
  decodeStarkBatchRecord,
  decodeStarkPerOpSignature,
  decodeStarkSubmitBatchCalldata,
  decodeStarkVerifyProofCalldata,
  encodeStarkAggregateSignaturesCalldata,
  encodeStarkAggregatedSignature,
  encodeStarkBatchHeader,
  encodeStarkBatchesCalldata,
  encodeStarkPerOpSignature,
  encodeStarkSubmitBatchCalldata,
  encodeStarkUserOpSignature,
  encodeStarkValidateSignaturesCalldata,
  encodeStarkValidateUserOpSignatureCalldata,
  encodeStarkVerifyProofCalldata,
  hashStarkBatchHeader,
  hashStarkKeyId,
  hashStarkKeySet,
  hashStarkOpDigest,
  hashStarkOpLeaf,
  hashStarkPublicInputs,
  hexToBytes,
  isStarkVerifierAcceptance,
  packAccountGasLimits,
  packGasFees,
  starkHeaderRejection,
  starkInnerNode,
  starkLeafNode,
  starkTreeDepth,
  utf8ToBytes,
  validateStarkBatchHeader,
  validateStarkPerOpSignature,
  verifyStarkMerkleProof,
  verifyStarkPerOp,
  verifyStarkPerOpSignature,
  type Address,
  type Hex,
  type PackedUserOperation,
  type StarkBatchHeaderParams,
  type StarkPerOpSignatureParams,
  type StarkRegistrationContext,
  type VerifyStarkPerOpParams,
} from "../src/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Golden vectors of docs/pq-stark-aggregator-spec.md and test/pq-daily/StarkBatchAggregator.t.sol.
// ---------------------------------------------------------------------------------------------------------------

const OP_TAG_V = "0x04ec13d38610de185d93c0cfbd7703ab6a4b33d4c0880dc57dd0bf893c74d556";
const HEADER_TAG_V = "0xf27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244";
const SIG_TAG_V = "0x5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1";
const SIGNER_ID_0: Hex = "0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816";
const SIGNER_ID_1: Hex = "0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59";
const SIGNER_SET_HASH: Hex = "0x8c0b79a1edacbef7a2b7192b469e2ce0291a8e1ed64edd247a9d562c7f878ea5";
const OP_DIGEST_V = "0x0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a";
const OP_LEAF_V: Hex = "0x138e9bf64ab59b1f0d4d55a9f0cd102c2735b598b52a98e8f52e78fc72267970";
const LEAF_NODE_V: Hex = "0x6bd9db1064af993415473d805c33368c82c543b4a8bf19a103159fbeac535591";
const INNER_ZERO_V = "0x5e27d689a5c6593cf22203967b518d86fc59d2f2d2c77acdc29398896f6b5652";
const HEADER_HASH_V: Hex = "0x94ef47d81c3d07dff36c36f01abad3f00106b1318b6ed693ab498cd6fb8c8954";

const ZERO32: Hex = `0x${"00".repeat(32)}`;
const REPEAT_AA: Hex = `0x${"aa".repeat(32)}`;
const PROGRAM_ID: Hex = `0x${"bb".repeat(32)}`;
const G_SENDER = "0x1000000000000000000000000000000000000001";
const ENTRY_POINT_CHECKSUMMED = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const AGG = "0x2000000000000000000000000000000000000002";
const VALID_UNTIL = 1_800_000_000;
const NOW = VALID_UNTIL - 86_400;

const golden: StarkBatchHeaderParams = {
  version: 1,
  chainId: 1,
  entryPoint: ENTRY_POINT_CHECKSUMMED,
  aggregator: AGG,
  batchSeq: 1,
  prevHeaderHash: ZERO32,
  opCount: 1,
  merkleBatchRoot: LEAF_NODE_V,
  validUntil: VALID_UNTIL,
  programId: PROGRAM_ID,
  daCommitment: ZERO32,
};

// ---------------------------------------------------------------------------------------------------------------
// Independent ABI helpers.
// ---------------------------------------------------------------------------------------------------------------

/** One ABI word as 64 hex digits. */
const W = (value: bigint | number): string => BigInt(value).toString(16).padStart(64, "0");
/** An address as one left-padded word. */
const A = (address: string): string => address.slice(2).toLowerCase().padStart(64, "0");
/** Hex digits padded on the right to a whole number of words. */
const R = (digits: string): string => digits.padEnd(Math.ceil(digits.length / 64) * 64, "0");
/** The digits of hex text. */
const D = (hex: string): string => hex.slice(2);
const keccakHex = (digits: string): Hex => bytesToHex(keccak_256(hexToBytes(`0x${digits}`)));
const selector = (signature: string): Hex => bytesToHex(keccak_256(utf8ToBytes(signature)).subarray(0, 4));
const xorLast = (hex: Hex): Hex => {
  const bytes = hexToBytes(hex);
  bytes[31] = (bytes[31] as number) ^ 1;
  return bytesToHex(bytes);
};
const withWord = (hex: Hex, offset: number, value: bigint): Hex => {
  const bytes = hexToBytes(hex);
  bytes.set(hexToBytes(`0x${W(value)}`), offset);
  return bytesToHex(bytes);
};
const withByte = (hex: Hex, index: number, value: number): Hex => {
  const bytes = hexToBytes(hex);
  bytes[index] = value;
  return bytesToHex(bytes);
};
const truncate = (hex: Hex, length: number): Hex => bytesToHex(hexToBytes(hex).subarray(0, length));
const bytesTailHex = (hex: string): string => W(D(hex).length / 2) + R(D(hex));

/** The per-operation signature, written word by word. */
function rawSig(
  headerHash: string,
  leafIndex: bigint | number,
  schemeId: bigint | number,
  validUntil: bigint | number,
  ids: readonly string[],
  path: readonly string[],
): Hex {
  const pathOffset = 224 + 32 * ids.length;
  return `0x${D(headerHash)}${W(leafIndex)}${W(schemeId)}${W(validUntil)}${W(192)}${W(pathOffset)}${W(ids.length)}${ids
    .map(D)
    .join("")}${W(path.length)}${path.map(D).join("")}`;
}

function senderOf(n: number): Address {
  return `0x${n.toString(16).padStart(40, "0")}`;
}

function op(sender: Address, nonce: bigint, signature: Hex = "0x"): PackedUserOperation {
  return {
    sender,
    nonce,
    initCode: "0x",
    callData: `0xb61d27f6${W(nonce)}`,
    accountGasLimits: packAccountGasLimits(150_000, 100_000),
    preVerificationGas: 60_000n,
    gasFees: packGasFees(1_000_000_000, 2_000_000_000),
    paymasterAndData: "0x",
    signature,
  };
}

/** Builds the tree of `n` operations, its header and each canonical signature. Even leaves use one key, odd two. */
function registerBatch(n: number, salt = 0, header: Partial<StarkBatchHeaderParams> = {}) {
  const ops = Array.from({ length: n }, (_, i) => op(senderOf(0x1000 + salt + i), 7n + BigInt(i)));
  return batchFor(ops, header);
}

function batchFor(ops: readonly PackedUserOperation[], header: Partial<StarkBatchHeaderParams> = {}, schemeId = 1) {
  const n = ops.length;
  const keySets: Hex[][] = ops.map((_, i) => (i % 2 === 0 ? [SIGNER_ID_0] : [SIGNER_ID_0, SIGNER_ID_1]));
  const leaves = ops.map((o, i) => buildStarkOpLeaf({ userOp: o, chainId: 1, keyIds: keySets[i]!, schemeId }));
  const tree = buildStarkMerkleTree(leaves.map((leaf) => leaf.opLeaf));
  const fullHeader: StarkBatchHeaderParams = { ...golden, opCount: n, merkleBatchRoot: tree.root, ...header };
  const headerHash = hashStarkBatchHeader(fullHeader);
  const signed = ops.map((o, i) => ({
    ...o,
    signature: encodeStarkPerOpSignature({
      headerHash,
      leafIndex: i,
      schemeId,
      validUntil: fullHeader.validUntil,
      keyIds: keySets[i]!,
      path: tree.paths[i]!,
    }),
  }));
  const record = { merkleBatchRoot: tree.root, opCount: n, validUntil: fullHeader.validUntil };
  return { ops: signed, tree, header: fullHeader, headerHash, keySets, leaves, record };
}

// ---------------------------------------------------------------------------------------------------------------
// Golden vectors.
// ---------------------------------------------------------------------------------------------------------------

test("the three type tags match the specification", () => {
  assert.equal(STARK_OP_TAG, OP_TAG_V);
  assert.equal(STARK_HEADER_TAG, HEADER_TAG_V);
  assert.equal(STARK_SIG_TAG, SIG_TAG_V);
  assert.equal(STARK_OP_TAG, bytesToHex(keccak_256(utf8ToBytes("glaux.stark.op.v1"))));
  assert.equal(STARK_HEADER_TAG, bytesToHex(keccak_256(utf8ToBytes("glaux.stark.header.v1"))));
  assert.equal(STARK_SIG_TAG, bytesToHex(keccak_256(utf8ToBytes("glaux.stark.sig.v1"))));
});

test("the constants mirror the aggregator", () => {
  assert.equal(STARK_HEADER_VERSION, 1);
  assert.equal(STARK_MAX_BATCH_SIZE, 65_536);
  assert.equal(STARK_MAX_TREE_DEPTH, 16);
  assert.equal(STARK_MAX_BATCH_TTL, 7 * 24 * 3600);
  assert.equal(STARK_SCHEME_SLH_DSA_SHA2_128S, 1);
  assert.equal(STARK_SCHEME_P2SPX_C_GL8_128S, 3);
  assert.equal(STARK_MAX_SIGNERS, 2);
  assert.equal(STARK_PUBLIC_VALUES_LENGTH, 352);
  assert.equal(STARK_SIGNATURE_HEAD_LENGTH, 192);
  // InvalidHeader(7) is not raised: the aggregator keeps no sequence state and never compares prevHeaderHash.
  assert.deepEqual({ ...STARK_INVALID_HEADER_FIELDS }, {
    1: "version", 2: "chainId", 3: "entryPoint", 4: "aggregator", 5: "programId", 6: "batchSeq", 8: "opCount",
    9: "merkleBatchRoot", 10: "validUntil",
  });
  assert.equal(7 in STARK_INVALID_HEADER_FIELDS, false);
});

test("the selectors are the keccak of their canonical signatures", () => {
  const userOp = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";
  const header = "(uint32,uint64,address,address,uint64,bytes32,uint32,bytes32,uint48,bytes32,bytes32)";
  assert.equal(STARK_BATCH_HEADER_ABI, header);
  assert.equal(STARK_SUBMIT_BATCH_SELECTOR, selector(`submitBatch(${header},bytes)`));
  assert.equal(STARK_VERIFY_PROOF_SELECTOR, selector("verifyProof(bytes32,bytes)"));
  assert.equal(STARK_HASH_HEADER_SELECTOR, selector(`hashHeader(${header})`));
  assert.equal(STARK_PUBLIC_INPUTS_HASH_SELECTOR, selector(`publicInputsHash(${header})`));
  assert.equal(STARK_USER_OP_HASH_SELECTOR, selector(`userOpHash(${userOp})`));
  assert.equal(STARK_SIG_PREFIX_LENGTH_SELECTOR, selector("SIG_PREFIX_LENGTH()"));
  assert.equal(STARK_VALIDATE_USER_OP_SIGNATURE_SELECTOR, selector(`validateUserOpSignature(${userOp})`));
  assert.equal(STARK_VALIDATE_SIGNATURES_SELECTOR, selector(`validateSignatures(${userOp}[],bytes)`));
  assert.equal(STARK_AGGREGATE_SIGNATURES_SELECTOR, selector(`aggregateSignatures(${userOp}[])`));
  assert.equal(STARK_BATCHES_SELECTOR, selector("batches(bytes32)"));
  assert.equal(STARK_BATCH_SUBMITTED_TOPIC, bytesToHex(keccak_256(utf8ToBytes(`BatchSubmitted(bytes32,${header})`))));
  assert.equal(STARK_SIG_PREFIX_LENGTH_7579, 20 + 32 + 8);
  assert.equal(STARK_MAX_SIG_PREFIX_LENGTH, 2 ** 16 - 1);
});

test("the error selectors are the aggregator's custom errors", () => {
  assert.deepEqual({ ...STARK_ERROR_SIGNATURES }, {
    InvalidConfiguration: "InvalidConfiguration()",
    BatchAlreadySubmitted: "BatchAlreadySubmitted(bytes32)",
    InvalidHeader: "InvalidHeader(uint8)",
    VerifierUnavailable: "VerifierUnavailable()",
    InvalidBatchProof: "InvalidBatchProof()",
    MalformedSignature: "MalformedSignature(uint8)",
    HeaderHashMismatch: "HeaderHashMismatch()",
    UnknownBatch: "UnknownBatch(bytes32)",
    ValidUntilMismatch: "ValidUntilMismatch()",
    LeafIndexOutOfRange: "LeafIndexOutOfRange()",
    UnsupportedScheme: "UnsupportedScheme(uint8)",
    InvalidKeySet: "InvalidKeySet()",
    InvalidPathLength: "InvalidPathLength()",
    MerkleRootMismatch: "MerkleRootMismatch()",
    EmptyUserOps: "EmptyUserOps()",
    InvalidAggregatedSignature: "InvalidAggregatedSignature()",
  });
  for (const [name, signature] of Object.entries(STARK_ERROR_SIGNATURES)) {
    assert.equal(STARK_ERROR_SELECTORS[name as keyof typeof STARK_ERROR_SELECTORS], selector(signature), name);
  }
  assert.ok(Object.isFrozen(STARK_ERROR_SELECTORS));
});

test("signer ids, the signer set, the digest, the leaf and the inner node match the golden vectors", () => {
  const pk0 = hexToBytes(`0x${"11".repeat(32)}`);
  const pk1 = `0x${"22".repeat(32)}` as const;
  assert.equal(hashStarkKeyId(pk0), SIGNER_ID_0);
  assert.equal(hashStarkKeyId(pk1), SIGNER_ID_1);
  assert.ok(SIGNER_ID_0 < SIGNER_ID_1);
  assert.equal(hashStarkKeySet([SIGNER_ID_0, SIGNER_ID_1]), SIGNER_SET_HASH);
  assert.equal(hashStarkKeySet([SIGNER_ID_0, SIGNER_ID_1]), keccakHex(W(0x20) + W(2) + D(SIGNER_ID_0) + D(SIGNER_ID_1)));
  assert.equal(hashStarkOpDigest(REPEAT_AA, SIGNER_SET_HASH), OP_DIGEST_V);
  assert.equal(hashStarkOpDigest(REPEAT_AA, SIGNER_SET_HASH), keccakHex(D(SIG_TAG_V) + D(REPEAT_AA) + D(SIGNER_SET_HASH)));

  const commitment = { userOpHash: REPEAT_AA, sender: G_SENDER, nonce: 7, schemeId: 1, signerCount: 2, keySetHash: SIGNER_SET_HASH };
  assert.equal(hashStarkOpLeaf(commitment), OP_LEAF_V);
  assert.equal(
    hashStarkOpLeaf(commitment),
    keccakHex(D(OP_TAG_V) + D(REPEAT_AA) + A(G_SENDER) + W(7) + W(1) + W(2) + D(SIGNER_SET_HASH)),
  );
  assert.equal(starkLeafNode(OP_LEAF_V), LEAF_NODE_V);
  assert.equal(starkLeafNode(OP_LEAF_V), keccakHex(`00${D(OP_LEAF_V)}`));
  assert.equal(starkInnerNode(LEAF_NODE_V, ZERO32), INNER_ZERO_V);
  assert.equal(starkInnerNode(LEAF_NODE_V, ZERO32), keccakHex(`01${D(LEAF_NODE_V)}${D(ZERO32)}`));
});

test("the golden header encodes to 352 bytes of public values and hashes to the golden header hash", () => {
  const expected =
    W(1) + W(1) + A(ENTRY_POINT_CHECKSUMMED) + A(AGG) + W(1) + D(ZERO32) + W(1) + D(LEAF_NODE_V) + W(VALID_UNTIL) +
    D(PROGRAM_ID) + D(ZERO32);
  const encoded = encodeStarkBatchHeader(golden);
  assert.equal(encoded, `0x${expected}`);
  assert.equal(hexToBytes(encoded).length, 352);
  assert.equal(hashStarkBatchHeader(golden), HEADER_HASH_V);
  assert.equal(hashStarkBatchHeader(golden), keccakHex(D(HEADER_TAG_V) + expected));

  // A singleton batch has depth 0, so its root is its leaf node.
  const tree = buildStarkMerkleTree([OP_LEAF_V]);
  assert.equal(tree.root, LEAF_NODE_V);
  assert.equal(tree.depth, 0);
  assert.deepEqual(tree.paths, [[]]);
  assert.equal(verifyStarkMerkleProof({ opLeaf: OP_LEAF_V, leafIndex: 0, path: [], opCount: 1, root: LEAF_NODE_V }), true);
});

test("the canonical header round-trips through its decoder and every spelling gives one hash", () => {
  const canonical = validateStarkBatchHeader(golden);
  assert.deepEqual(canonical, {
    version: 1,
    chainId: 1n,
    entryPoint: ENTRYPOINT,
    aggregator: AGG,
    batchSeq: 1n,
    prevHeaderHash: ZERO32,
    opCount: 1,
    merkleBatchRoot: LEAF_NODE_V,
    validUntil: BigInt(VALID_UNTIL),
    programId: PROGRAM_ID,
    daCommitment: ZERO32,
  });
  assert.deepEqual(decodeStarkBatchHeader(encodeStarkBatchHeader(golden)), canonical);
  assert.deepEqual(decodeStarkBatchHeader(hexToBytes(encodeStarkBatchHeader(golden))), canonical);
  assert.equal(hashStarkBatchHeader(canonical), HEADER_HASH_V);
  const spelled: StarkBatchHeaderParams = {
    ...golden,
    version: 1n,
    chainId: 1n,
    entryPoint: ENTRYPOINT,
    merkleBatchRoot: hexToBytes(LEAF_NODE_V),
    entryPoint_: undefined,
  } as unknown as StarkBatchHeaderParams;
  assert.throws(() => hashStarkBatchHeader(spelled), CodecError, "an unknown key is refused even when undefined");
  const { entryPoint_: _unused, ...clean } = spelled as unknown as Record<string, unknown>;
  assert.equal(hashStarkBatchHeader(clean as unknown as StarkBatchHeaderParams), HEADER_HASH_V);
});

// ---------------------------------------------------------------------------------------------------------------
// Header validation and registration.
// ---------------------------------------------------------------------------------------------------------------

test("header fields out of width or malformed are CodecError", () => {
  const bad: Array<[string, unknown]> = [
    ["version", 2n ** 32n],
    ["version", -1],
    ["chainId", 2n ** 64n],
    ["chainId", "1"],
    ["batchSeq", 2n ** 64n],
    ["opCount", 2n ** 32n],
    ["opCount", 1.5],
    ["validUntil", 2n ** 48n],
    ["validUntil", Number.MAX_SAFE_INTEGER + 1],
    ["entryPoint", "0x1234"],
    ["entryPoint", ENTRY_POINT_CHECKSUMMED.replace("De", "de")],
    ["aggregator", hexToBytes(AGG)],
    ["prevHeaderHash", `0x${"AA".repeat(32)}`],
    ["merkleBatchRoot", `0x${"11".repeat(31)}`],
    ["programId", new Uint8Array(33)],
    ["daCommitment", undefined],
    ["daCommitment", null],
  ];
  for (const [field, value] of bad) {
    const header = { ...golden, [field]: value } as unknown as StarkBatchHeaderParams;
    assert.throws(() => encodeStarkBatchHeader(header), CodecError, `${field}=${String(value)}`);
    assert.throws(() => hashStarkBatchHeader(header), CodecError, `${field}=${String(value)}`);
  }
});

test("headers that the aggregator always refuses are CommitmentError", () => {
  const bad: Array<[string, Partial<Record<keyof StarkBatchHeaderParams, unknown>>]> = [
    ["version 2", { version: 2 }],
    ["version 0", { version: 0 }],
    ["chainId 0", { chainId: 0 }],
    ["zero entryPoint", { entryPoint: `0x${"00".repeat(20)}` }],
    ["zero aggregator", { aggregator: `0x${"00".repeat(20)}` }],
    ["batchSeq 0", { batchSeq: 0 }],
    ["batchSeq 0 with a previous header", { batchSeq: 0, prevHeaderHash: REPEAT_AA }],
    ["empty batch", { opCount: 0 }],
    ["oversized batch", { opCount: 65_537 }],
    ["zero root", { merkleBatchRoot: ZERO32 }],
    ["zero expiry", { validUntil: 0 }],
    ["zero program", { programId: ZERO32 }],
  ];
  for (const [label, patch] of bad) {
    const header = { ...golden, ...patch } as unknown as StarkBatchHeaderParams;
    assert.throws(() => validateStarkBatchHeader(header), CommitmentError, label);
    assert.throws(() => encodeStarkBatchHeader(header), CommitmentError, label);
  }
  // The bounds themselves are accepted.
  assert.doesNotThrow(() => validateStarkBatchHeader({ ...golden, opCount: 65_536 }));
  assert.doesNotThrow(() => validateStarkBatchHeader({ ...golden, batchSeq: 2n ** 64n - 1n, prevHeaderHash: REPEAT_AA }));
  assert.doesNotThrow(() => validateStarkBatchHeader({ ...golden, validUntil: 2n ** 48n - 1n }));
});

test("prevHeaderHash is any 32-byte value, whatever batchSeq is", () => {
  // The aggregator keeps no sequence state: it binds prevHeaderHash into the header hash and compares it with nothing.
  const variants: StarkBatchHeaderParams[] = [
    { ...golden, batchSeq: 1, prevHeaderHash: ZERO32 },
    { ...golden, batchSeq: 1, prevHeaderHash: REPEAT_AA },
    { ...golden, batchSeq: 2, prevHeaderHash: ZERO32 },
    { ...golden, batchSeq: 2, prevHeaderHash: REPEAT_AA },
    { ...golden, batchSeq: 2n ** 64n - 1n, prevHeaderHash: ZERO32 },
  ];
  const hashes = new Set<string>();
  for (const header of variants) {
    const canonical = validateStarkBatchHeader(header);
    assert.equal(canonical.prevHeaderHash, header.prevHeaderHash);
    assert.deepEqual(decodeStarkBatchHeader(encodeStarkBatchHeader(header)), canonical);
    const words =
      W(1) + W(1) + A(ENTRY_POINT_CHECKSUMMED) + A(AGG) + W(canonical.batchSeq) + D(canonical.prevHeaderHash) + W(1) +
      D(LEAF_NODE_V) + W(VALID_UNTIL) + D(PROGRAM_ID) + D(ZERO32);
    assert.equal(hashStarkBatchHeader(header), keccakHex(D(HEADER_TAG_V) + words));
    assert.equal(hashStarkPublicInputs({ programId: PROGRAM_ID, header }), keccakHex(D(PROGRAM_ID) + D(keccakHex(words))));
    hashes.add(hashStarkBatchHeader(header));
  }
  assert.equal(hashes.size, variants.length, "batchSeq and prevHeaderHash are both bound into the header hash");
});

test("the header decoder refuses wrong lengths and dirty high bits", () => {
  const encoded = encodeStarkBatchHeader(golden);
  assert.throws(() => decodeStarkBatchHeader(truncate(encoded, 351)), CodecError);
  assert.throws(() => decodeStarkBatchHeader(`${encoded}00` as Hex), CodecError);
  // version (word 0) is a uint32; chainId (word 1) a uint64; entryPoint (word 2) an address; validUntil (word 8) a uint48.
  assert.throws(() => decodeStarkBatchHeader(withByte(encoded, 27, 1)), CodecError);
  assert.throws(() => decodeStarkBatchHeader(withByte(encoded, 32 + 23, 1)), CodecError);
  assert.throws(() => decodeStarkBatchHeader(withByte(encoded, 64 + 11, 1)), CodecError);
  assert.throws(() => decodeStarkBatchHeader(withByte(encoded, 8 * 32 + 25, 1)), CodecError);
  // A well-framed header that breaks a rule is a CommitmentError.
  assert.throws(() => decodeStarkBatchHeader(withWord(encoded, 0, 2n)), CommitmentError);
  assert.throws(() => decodeStarkBatchHeader(withWord(encoded, 6 * 32, 0n)), CommitmentError);
});

test("header input must be a plain object with only data properties", () => {
  let invoked = false;
  const withGetter = { ...golden };
  Object.defineProperty(withGetter, "opCount", {
    enumerable: true,
    get() {
      invoked = true;
      return 1;
    },
  });
  class HeaderBox {
    constructor() {
      Object.assign(this, golden);
    }
  }
  const inputs: Array<[string, unknown]> = [
    ["getter", withGetter],
    ["class instance", new HeaderBox()],
    ["inherited fields", Object.assign(Object.create({ daCommitment: ZERO32 }) as object, { ...golden, daCommitment: undefined })],
    ["own __proto__ key", JSON.parse(`{"__proto__": {"x": 1}, "version": 1}`)],
    ["symbol key", { ...golden, [Symbol("x")]: 1 }],
    ["unknown key", { ...golden, extra: 1 }],
    ["array", [golden]],
    ["Uint8Array", new Uint8Array(352)],
    ["null", null],
    ["string", "header"],
  ];
  for (const [label, value] of inputs) {
    assert.throws(() => hashStarkBatchHeader(value as StarkBatchHeaderParams), CodecError, label);
  }
  assert.equal(invoked, false, "an accessor is never invoked");
  // A null-prototype object is plain.
  const bare = Object.assign(Object.create(null) as object, golden) as StarkBatchHeaderParams;
  assert.equal(hashStarkBatchHeader(bare), HEADER_HASH_V);
});

test("strict readers use canonical bytes and dense arrays of data properties", () => {
  for (const text of ["0X00", "0xa", "0xAA", "0x00\n", "0x 0", "00"]) {
    assert.throws(() => hashStarkKeyId(text as Hex), CodecError);
  }
  const bytes = new Uint8Array(32).fill(0x11);
  Object.defineProperty(bytes, "length", { get: () => assert.fail("read own length") });
  Object.defineProperty(bytes, Symbol.iterator, { get: () => assert.fail("read own iterator") });
  assert.equal(hashStarkKeyId(bytes), SIGNER_ID_0);
  const wrongKind = new Uint16Array(16);
  Object.defineProperty(wrongKind, Symbol.toStringTag, { value: "Uint8Array" });
  assert.throws(() => hashStarkKeyId(wrongKind as never), CodecError);
  const ids = [SIGNER_ID_0];
  Object.defineProperty(ids, "0", { get: () => assert.fail("read accessor") });
  assert.throws(() => hashStarkKeySet(ids), CodecError);
});

test("strict readers report inaccessible objects and arrays as codec errors", () => {
  const header = Proxy.revocable(golden, {});
  const keys = Proxy.revocable([SIGNER_ID_0], {});
  header.revoke();
  keys.revoke();
  assert.throws(() => validateStarkBatchHeader(header.proxy), CodecError);
  assert.throws(() => hashStarkKeySet(keys.proxy), CodecError);
  const view = Object.assign(Object.setPrototypeOf(new Uint8Array(0), null), golden);
  assert.throws(() => validateStarkBatchHeader(view), CodecError);
});

test("a field polluted onto Object.prototype is never read", () => {
  const { daCommitment: _omitted, ...partial } = golden;
  let invoked = false;
  Object.defineProperty(Object.prototype, "daCommitment", {
    configurable: true,
    get() {
      invoked = true;
      return ZERO32;
    },
  });
  try {
    assert.throws(() => hashStarkBatchHeader(partial as StarkBatchHeaderParams), CodecError);
  } finally {
    Reflect.deleteProperty(Object.prototype, "daCommitment");
  }
  assert.equal(invoked, false);
});

const context: StarkRegistrationContext = {
  chainId: 1,
  entryPoint: ENTRYPOINT,
  aggregator: AGG,
  programId: PROGRAM_ID,
  now: NOW,
};

test("starkHeaderRejection reports the field of InvalidHeader in the aggregator's order", () => {
  const base: StarkBatchHeaderParams = { ...golden, merkleBatchRoot: `0x${W(1)}` };
  assert.equal(starkHeaderRejection(base, context), undefined);
  const cases: Array<[number, Partial<Record<keyof StarkBatchHeaderParams, unknown>>]> = [
    [1, { version: 2 }],
    [2, { chainId: 5 }],
    [3, { entryPoint: senderOf(0xe4337) }],
    [4, { aggregator: senderOf(0xaa) }],
    [5, { programId: xorLast(PROGRAM_ID) }],
    [6, { batchSeq: 0 }],
    [6, { batchSeq: 0, prevHeaderHash: `0x${W(1)}` }],
    [8, { opCount: 0 }],
    [8, { opCount: 65_537 }],
    [9, { merkleBatchRoot: ZERO32 }],
    [10, { validUntil: NOW }],
    [10, { validUntil: NOW - 1 }],
    [10, { validUntil: NOW + STARK_MAX_BATCH_TTL + 1 }],
    // The first failing check wins: version before chainId.
    [1, { version: 2, chainId: 5 }],
  ];
  for (const [field, patch] of cases) {
    assert.equal(starkHeaderRejection({ ...base, ...patch } as unknown as StarkBatchHeaderParams, context), field, JSON.stringify(patch));
  }
  // The window excludes now and includes now + MAX_BATCH_TTL.
  assert.equal(starkHeaderRejection({ ...base, validUntil: NOW + STARK_MAX_BATCH_TTL }, context), undefined);
  assert.equal(starkHeaderRejection({ ...base, validUntil: NOW + 1 }, context), undefined);
  // At validUntil itself registration is closed.
  assert.equal(starkHeaderRejection(base, { ...context, now: VALID_UNTIL }), 10);
});

test("starkHeaderRejection couples a header to no global sequence", () => {
  const h1: StarkBatchHeaderParams = { ...golden, merkleBatchRoot: `0x${W(1)}` };
  const hash1 = hashStarkBatchHeader(h1);
  const next = (seq: number | bigint, prev: Hex): StarkBatchHeaderParams => ({
    ...h1,
    batchSeq: seq,
    prevHeaderHash: prev,
    merkleBatchRoot: `0x${W(2)}`,
  });
  // Any batchSeq of at least 1 passes with any prevHeaderHash: InvalidHeader(7) does not exist.
  for (const header of [h1, next(1, hash1), next(2, hash1), next(2, ZERO32), next(3, xorLast(hash1)), next(2n ** 64n - 1n, ZERO32)]) {
    assert.equal(starkHeaderRejection(header, context), undefined);
  }
  assert.equal(starkHeaderRejection(next(0, hash1), context), 6);
  // Two submitters with the same batchSeq register distinct header hashes: neither blocks the other. A replay of one
  // header is refused by BatchAlreadySubmitted(headerHash), which is read from batches(headerHash), not from here.
  assert.notEqual(hashStarkBatchHeader(next(2, hash1)), hashStarkBatchHeader(next(2, ZERO32)));
  assert.notEqual(hashStarkBatchHeader(next(2, hash1)), hash1);
  assert.equal(STARK_ERROR_SELECTORS.BatchAlreadySubmitted, selector("BatchAlreadySubmitted(bytes32)"));
});

test("starkHeaderRejection refuses a malformed context", () => {
  assert.throws(() => starkHeaderRejection(golden, { ...context, extra: 1 } as unknown as StarkRegistrationContext), CodecError);
  // The fields of the removed global sequence are unknown keys now.
  assert.throws(() => starkHeaderRejection(golden, { ...context, lastBatchSeq: 0 } as unknown as StarkRegistrationContext), CodecError);
  assert.throws(
    () => starkHeaderRejection(golden, { ...context, lastHeaderHash: ZERO32 } as unknown as StarkRegistrationContext),
    CodecError,
  );
  assert.throws(() => starkHeaderRejection(golden, { ...context, programId: "0x01" as Hex }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// Merkle tree.
// ---------------------------------------------------------------------------------------------------------------

test("the tree depth is ceil(log2(opCount)) within 1..65,536", () => {
  const n = [1, 2, 3, 4, 5, 8, 9, 32_768, 32_769, 65_536];
  const d = [0, 1, 2, 2, 3, 3, 4, 15, 16, 16];
  n.forEach((count, index) => assert.equal(starkTreeDepth(count), d[index], String(count)));
  assert.throws(() => starkTreeDepth(0), CommitmentError);
  assert.throws(() => starkTreeDepth(65_537), CommitmentError);
  assert.throws(() => starkTreeDepth(-1), CodecError);
});

const leafOf = (n: number): Hex => keccakHex(W(n) + "ff");

test("a three-leaf tree pads the unpaired leaf with a zero sibling and every path verifies", () => {
  const leaves = [leafOf(1), leafOf(2), leafOf(3)];
  const tree = buildStarkMerkleTree(leaves);
  const [l0, l1, l2] = leaves.map(starkLeafNode) as [Hex, Hex, Hex];
  const left = starkInnerNode(l0, l1);
  const right = starkInnerNode(l2, ZERO32);
  assert.equal(tree.depth, 2);
  assert.equal(tree.opCount, 3);
  assert.deepEqual(tree.leafNodes, [l0, l1, l2]);
  assert.equal(tree.root, starkInnerNode(left, right));
  assert.deepEqual(tree.paths, [
    [l1, right],
    [l0, right],
    [ZERO32, left],
  ]);
  leaves.forEach((opLeaf, leafIndex) => {
    assert.equal(verifyStarkMerkleProof({ opLeaf, leafIndex, path: tree.paths[leafIndex]!, opCount: 3, root: tree.root }), true);
  });
  // The phantom fourth position is outside opCount even though the padded tree has room for it.
  assert.equal(verifyStarkMerkleProof({ opLeaf: ZERO32, leafIndex: 3, path: [l2, left], opCount: 3, root: tree.root }), false);
  // Wrong index, wrong length, tampered sibling, wrong root, leaf node passed as leaf.
  assert.equal(verifyStarkMerkleProof({ opLeaf: leaves[0]!, leafIndex: 1, path: tree.paths[0]!, opCount: 3, root: tree.root }), false);
  assert.equal(verifyStarkMerkleProof({ opLeaf: leaves[0]!, leafIndex: 0, path: [l1], opCount: 3, root: tree.root }), false);
  assert.equal(verifyStarkMerkleProof({ opLeaf: leaves[0]!, leafIndex: 0, path: [l1, right, ZERO32], opCount: 3, root: tree.root }), false);
  assert.equal(verifyStarkMerkleProof({ opLeaf: leaves[0]!, leafIndex: 0, path: [xorLast(l1), right], opCount: 3, root: tree.root }), false);
  assert.equal(verifyStarkMerkleProof({ opLeaf: leaves[0]!, leafIndex: 0, path: tree.paths[0]!, opCount: 3, root: xorLast(tree.root) }), false);
  assert.equal(verifyStarkMerkleProof({ opLeaf: l0, leafIndex: 0, path: tree.paths[0]!, opCount: 3, root: tree.root }), false);
});

test("a five-leaf tree pads the leaf level to eight and hashes the empty pair like any other", () => {
  const leaves = [1, 2, 3, 4, 5].map(leafOf);
  const nodes = leaves.map(starkLeafNode);
  const a = starkInnerNode(nodes[0]!, nodes[1]!);
  const b = starkInnerNode(nodes[2]!, nodes[3]!);
  const c = starkInnerNode(nodes[4]!, ZERO32);
  // Leaves 6 and 7 are both padding: their parent is inner(0, 0), a hash, not a zero word.
  const d = starkInnerNode(ZERO32, ZERO32);
  assert.notEqual(d, ZERO32);
  assert.equal(d, keccakHex(`01${D(ZERO32)}${D(ZERO32)}`));
  const ab = starkInnerNode(a, b);
  const cd = starkInnerNode(c, d);
  const tree = buildStarkMerkleTree(leaves);
  assert.equal(tree.depth, 3);
  assert.equal(tree.root, starkInnerNode(ab, cd));
  assert.notEqual(tree.root, starkInnerNode(ab, starkInnerNode(c, ZERO32)), "a zero word above the leaf level is another tree");
  assert.deepEqual(tree.paths, [
    [nodes[1], b, cd],
    [nodes[0], b, cd],
    [nodes[3], a, cd],
    [nodes[2], a, cd],
    [ZERO32, d, ab],
  ]);
  leaves.forEach((opLeaf, leafIndex) => {
    assert.equal(verifyStarkMerkleProof({ opLeaf, leafIndex, path: tree.paths[leafIndex]!, opCount: 5, root: tree.root }), true);
  });
});

/** The padded tree, level by level, written without the builder: every pair of every level is hashed. */
function referenceTree(leafNodes: readonly Hex[]): { root: Hex; depth: number; paths: Hex[][] } {
  let depth = 0;
  while (2 ** depth < leafNodes.length) depth++;
  let level: Hex[] = [...leafNodes, ...Array.from({ length: 2 ** depth - leafNodes.length }, () => ZERO32)];
  const paths: Hex[][] = leafNodes.map(() => []);
  for (let height = 0; height < depth; height++) {
    leafNodes.forEach((_, index) => paths[index]!.push(level[(index >> height) ^ 1]!));
    level = Array.from({ length: level.length / 2 }, (_, pair) =>
      keccakHex(`01${D(level[2 * pair]!)}${D(level[2 * pair + 1]!)}`),
    );
  }
  return { root: level[0]!, depth, paths };
}

test("the tree builder agrees with the padded reference at every size around a power of two", () => {
  for (const opCount of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 16, 17, 31, 33, 50]) {
    const leaves = Array.from({ length: opCount }, (_, index) => leafOf(1_000 * opCount + index));
    const tree = buildStarkMerkleTree(leaves);
    const reference = referenceTree(leaves.map(starkLeafNode));
    assert.equal(tree.depth, reference.depth, `depth of ${opCount}`);
    assert.equal(tree.root, reference.root, `root of ${opCount}`);
    assert.deepEqual(tree.paths, reference.paths, `paths of ${opCount}`);
    leaves.forEach((opLeaf, leafIndex) => {
      assert.equal(
        verifyStarkMerkleProof({ opLeaf, leafIndex, path: tree.paths[leafIndex]!, opCount, root: tree.root }),
        true,
        `leaf ${leafIndex} of ${opCount}`,
      );
    });
  }
});

test("leaves are never sorted: order is part of the root", () => {
  const forward = buildStarkMerkleTree([leafOf(2), leafOf(1)]);
  const backward = buildStarkMerkleTree([leafOf(1), leafOf(2)]);
  assert.notEqual(forward.root, backward.root);
  assert.equal(forward.root, starkInnerNode(starkLeafNode(leafOf(2)), starkLeafNode(leafOf(1))));
});

test("the tree builder refuses an empty, duplicated or malformed batch", () => {
  assert.throws(() => buildStarkMerkleTree([]), CommitmentError);
  assert.throws(() => buildStarkMerkleTree([leafOf(1), leafOf(2), leafOf(1)]), CommitmentError);
  assert.throws(() => buildStarkMerkleTree([leafOf(1), "0x1234" as Hex]), CodecError);
  assert.throws(() => buildStarkMerkleTree("nope" as unknown as Hex[]), CodecError);
  const sparse = new Array<Hex>(2);
  sparse[1] = leafOf(1);
  assert.throws(() => buildStarkMerkleTree(sparse), CodecError);
  const extra = [leafOf(1)];
  Object.defineProperty(extra, "extra", { value: 1, enumerable: false });
  assert.throws(() => buildStarkMerkleTree(extra), CodecError);
});

test("a depth-16 path at the largest batch verifies and each index bit selects the fold order", () => {
  const opLeaf = leafOf(42);
  const leafIndex = 0xa5c3;
  const path = Array.from({ length: 16 }, (_, level) => keccakHex(W(level) + "5151"));
  let node = starkLeafNode(opLeaf);
  path.forEach((sibling, level) => {
    node = ((leafIndex >> level) & 1) === 0 ? starkInnerNode(node, sibling) : starkInnerNode(sibling, node);
  });
  const proof = { opLeaf, leafIndex, path, opCount: STARK_MAX_BATCH_SIZE, root: node };
  assert.equal(verifyStarkMerkleProof(proof), true);
  assert.equal(verifyStarkMerkleProof({ ...proof, leafIndex: leafIndex ^ 1 }), false);
  assert.equal(verifyStarkMerkleProof({ ...proof, leafIndex: leafIndex ^ 0x8000 }), false);
  assert.equal(verifyStarkMerkleProof({ ...proof, leafIndex: STARK_MAX_BATCH_SIZE }), false);
  assert.equal(verifyStarkMerkleProof({ ...proof, path: path.slice(0, 15) }), false);
  assert.throws(() => verifyStarkMerkleProof({ ...proof, leafIndex: 2 ** 32 }), CodecError);
  assert.throws(() => verifyStarkMerkleProof({ ...proof, opCount: 65_537 }), CommitmentError);
});

// ---------------------------------------------------------------------------------------------------------------
// Per-operation signature.
// ---------------------------------------------------------------------------------------------------------------

test("the per-operation signature encodes word by word and round-trips", () => {
  const params: StarkPerOpSignatureParams = {
    headerHash: HEADER_HASH_V,
    leafIndex: 1,
    schemeId: 1,
    validUntil: VALID_UNTIL,
    keyIds: [SIGNER_ID_0],
    path: [REPEAT_AA],
  };
  const encoded = encodeStarkPerOpSignature(params);
  assert.equal(encoded, rawSig(HEADER_HASH_V, 1, 1, VALID_UNTIL, [SIGNER_ID_0], [REPEAT_AA]));
  assert.equal(hexToBytes(encoded).length, 320);
  assert.deepEqual(decodeStarkPerOpSignature(encoded), {
    headerHash: HEADER_HASH_V,
    leafIndex: 1,
    schemeId: 1,
    validUntil: BigInt(VALID_UNTIL),
    keyIds: [SIGNER_ID_0],
    path: [REPEAT_AA],
  });
  assert.deepEqual(validateStarkPerOpSignature(params), decodeStarkPerOpSignature(encoded));
});

test("a depth-16 signature is 832 bytes with two keys and 800 bytes with one", () => {
  const path = Array.from({ length: 16 }, (_, level) => keccakHex(W(level)));
  const base = { headerHash: HEADER_HASH_V, leafIndex: 0xa5c3, schemeId: 1, validUntil: VALID_UNTIL, path };
  assert.equal(hexToBytes(encodeStarkPerOpSignature({ ...base, keyIds: [SIGNER_ID_0, SIGNER_ID_1] })).length, 832);
  assert.equal(hexToBytes(encodeStarkPerOpSignature({ ...base, keyIds: [SIGNER_ID_1] })).length, 800);
  // A singleton batch carries an empty path.
  assert.equal(hexToBytes(encodeStarkPerOpSignature({ ...base, leafIndex: 0, path: [], keyIds: [SIGNER_ID_0] })).length, 288);
});

test("the encoder refuses every signature that the aggregator rejects", () => {
  const base: StarkPerOpSignatureParams = {
    headerHash: HEADER_HASH_V,
    leafIndex: 2,
    schemeId: 1,
    validUntil: VALID_UNTIL,
    keyIds: [SIGNER_ID_0, SIGNER_ID_1],
    path: [ZERO32, REPEAT_AA],
  };
  const commitment: Array<[string, Partial<Record<keyof StarkPerOpSignatureParams, unknown>>]> = [
    ["zero header", { headerHash: ZERO32 }],
    ["scheme 0", { schemeId: 0 }],
    ["reserved scheme 2", { schemeId: 2 }],
    ["zero expiry", { validUntil: 0 }],
    ["no keys", { keyIds: [] }],
    ["three keys", { keyIds: [SIGNER_ID_0, SIGNER_ID_1, `0x${"ff".repeat(32)}`] }],
    ["unsorted keys", { keyIds: [SIGNER_ID_1, SIGNER_ID_0] }],
    ["duplicate keys", { keyIds: [SIGNER_ID_0, SIGNER_ID_0] }],
    ["zero key", { keyIds: [ZERO32] }],
    ["zero first key of two", { keyIds: [ZERO32, SIGNER_ID_0] }],
    ["path above 16", { path: Array.from({ length: 17 }, () => ZERO32) }],
    ["index outside depth 2", { leafIndex: 4 }],
    ["index with an empty path", { leafIndex: 1, path: [] }],
  ];
  for (const [label, patch] of commitment) {
    const params = { ...base, ...patch } as unknown as StarkPerOpSignatureParams;
    assert.throws(() => encodeStarkPerOpSignature(params), CommitmentError, label);
  }
  const codec: Array<[string, Record<string, unknown>]> = [
    ["leafIndex above uint32", { leafIndex: 2 ** 32 }],
    ["schemeId above uint8", { schemeId: 256 }],
    ["validUntil above uint48", { validUntil: 2n ** 48n }],
    ["short key", { keyIds: ["0x1234"] }],
    ["uppercase path", { path: [`0x${"AB".repeat(32)}`, ZERO32] }],
    ["unknown field", { extra: 1 } as Record<string, unknown>],
    ["keyIds not an array", { keyIds: SIGNER_ID_0 }],
  ];
  for (const [label, patch] of codec) {
    const params = { ...base, ...patch } as unknown as StarkPerOpSignatureParams;
    assert.throws(() => encodeStarkPerOpSignature(params), CodecError, label);
  }
});

const malformed = (reason: number) => (error: unknown): boolean =>
  error instanceof CodecError && error.message.includes(`MalformedSignature(${reason})`);

test("the decoder accepts only the canonical framing, with the aggregator's reason codes", () => {
  const good = rawSig(HEADER_HASH_V, 0, 1, VALID_UNTIL, [SIGNER_ID_0], [REPEAT_AA]);
  assert.equal(hexToBytes(good).length, 320);
  const cases: Array<[number, Hex]> = [
    [1, "0x"],
    [1, truncate(good, 191)],
    [2, withWord(good, 128, 193n)],
    [2, withWord(good, 128, 0n)],
    [2, withWord(good, 128, 224n)],
    [3, truncate(good, 223)],
    [3, withWord(good, 192, 4n)],
    [3, withWord(good, 192, 1n << 255n)],
    [3, withWord(good, 192, (1n << 256n) - 1n)],
    [4, withWord(good, 160, 288n)],
    [4, withWord(good, 160, 224n)],
    [4, withWord(good, 192, 2n)],
    [4, withWord(good, 192, 0n)],
    [5, truncate(good, 319)],
    [5, truncate(good, 288)],
    [5, truncate(good, 287)],
    [5, withWord(good, 256, 2n)],
    [5, withWord(good, 256, (1n << 256n) - 1n)],
    [6, `${good}00` as Hex],
    [6, `${good}${D(ZERO32)}` as Hex],
    [6, withWord(good, 256, 0n)],
    [7, withByte(good, 32, 0x01)],
    [7, withByte(good, 59, 0x01)],
    [7, withByte(good, 64, 0x80)],
    [7, withByte(good, 94, 0x01)],
    [7, withByte(good, 96, 0x01)],
    [7, withByte(good, 101, 0x01)],
  ];
  for (const [reason, signature] of cases) {
    assert.throws(() => decodeStarkPerOpSignature(signature), malformed(reason), `reason ${reason}: ${signature.length}`);
  }
  // A packed (non-ABI) encoding of the same fields is refused.
  const packed = `0x${D(HEADER_HASH_V)}00000000016b49d200${D(SIGNER_ID_0)}${D(ZERO32)}` as Hex;
  assert.throws(() => decodeStarkPerOpSignature(packed), CodecError);
  // A well-framed signature that breaks a rule is a CommitmentError, not a CodecError.
  assert.throws(() => decodeStarkPerOpSignature(rawSig(HEADER_HASH_V, 0, 2, VALID_UNTIL, [SIGNER_ID_0], [REPEAT_AA])), CommitmentError);
  assert.throws(() => decodeStarkPerOpSignature(rawSig(HEADER_HASH_V, 0, 1, VALID_UNTIL, [SIGNER_ID_1, SIGNER_ID_0], [REPEAT_AA])), CommitmentError);
  assert.throws(() => decodeStarkPerOpSignature(rawSig(HEADER_HASH_V, 0, 1, VALID_UNTIL, [], [REPEAT_AA])), CommitmentError);
  // A zero first key id is well framed and refused by the key set rule.
  const zeroKey = (error: unknown): boolean => error instanceof CommitmentError && error.message.includes("InvalidKeySet");
  assert.throws(() => decodeStarkPerOpSignature(rawSig(HEADER_HASH_V, 0, 1, VALID_UNTIL, [ZERO32], [REPEAT_AA])), zeroKey);
  assert.throws(() => decodeStarkPerOpSignature(rawSig(HEADER_HASH_V, 0, 1, VALID_UNTIL, [ZERO32, SIGNER_ID_0], [REPEAT_AA])), zeroKey);
  assert.throws(
    () => decodeStarkPerOpSignature(`0x${"7e".repeat(60)}${D(rawSig(HEADER_HASH_V, 0, 1, VALID_UNTIL, [ZERO32], [REPEAT_AA]))}`, { sigPrefixLength: 60 }),
    zeroKey,
  );
});

// ---------------------------------------------------------------------------------------------------------------
// Off-chain replay of _verifyPerOp and ERC-7766 parity.
// ---------------------------------------------------------------------------------------------------------------

test("buildStarkOpLeaf recomputes the EntryPoint v0.7 hash and every commitment", () => {
  const o = op(G_SENDER, 7n);
  const built = buildStarkOpLeaf({ userOp: o, chainId: 1, keyIds: [SIGNER_ID_0, SIGNER_ID_1] });
  const userOpHash = computeUserOpHash(o, 1, ENTRYPOINT);
  assert.equal(built.userOpHash, userOpHash);
  assert.equal(built.keySetHash, SIGNER_SET_HASH);
  assert.equal(built.opDigest, hashStarkOpDigest(userOpHash, SIGNER_SET_HASH));
  assert.equal(
    built.opLeaf,
    hashStarkOpLeaf({ userOpHash, sender: G_SENDER, nonce: 7n, schemeId: 1, signerCount: 2, keySetHash: SIGNER_SET_HASH }),
  );
  assert.equal(built.leafNode, starkLeafNode(built.opLeaf));
  // The signature is not hashed; the chain and the EntryPoint are.
  assert.equal(buildStarkOpLeaf({ userOp: { ...o, signature: "0xc0ffee" }, chainId: 1, keyIds: [SIGNER_ID_0, SIGNER_ID_1] }).opLeaf, built.opLeaf);
  assert.notEqual(buildStarkOpLeaf({ userOp: o, chainId: 5, keyIds: [SIGNER_ID_0, SIGNER_ID_1] }).opLeaf, built.opLeaf);
  assert.notEqual(
    buildStarkOpLeaf({ userOp: o, chainId: 1, entryPoint: AGG, keyIds: [SIGNER_ID_0, SIGNER_ID_1] }).opLeaf,
    built.opLeaf,
  );
  assert.throws(() => buildStarkOpLeaf({ userOp: o, chainId: 1, keyIds: [SIGNER_ID_0], schemeId: 2 }), CommitmentError);
  assert.throws(() => buildStarkOpLeaf({ userOp: { ...o, extra: 1 } as unknown as PackedUserOperation, chainId: 1, keyIds: [SIGNER_ID_0] }), CodecError);
  assert.throws(() => buildStarkOpLeaf({ userOp: o, chainId: 0, keyIds: [SIGNER_ID_0] }), CodecError);
});

test("userOpHash follows the eight v0.7 ABI words with nonempty dynamic fields and full-width integers", () => {
  const max = (1n << 256n) - 1n;
  const userOp: PackedUserOperation = {
    ...op(G_SENDER, max),
    initCode: "0x0102",
    paymasterAndData: "0xabcd",
    preVerificationGas: max - 1n,
    signature: "0x3344",
  };
  const packed = keccakHex(
    A(G_SENDER) + W(max) + D(keccakHex("0102")) + D(keccakHex(D(userOp.callData))) +
    D(userOp.accountGasLimits) + W(max - 1n) + D(userOp.gasFees) + D(keccakHex("abcd")),
  );
  const chainId = (1n << 64n) - 1n;
  const built = buildStarkOpLeaf({ userOp, chainId, entryPoint: AGG, keyIds: [SIGNER_ID_0] });
  assert.equal(built.userOpHash, keccakHex(D(packed) + A(AGG) + W(chainId)));
});

test("the operation commitment refuses an unsupported scheme or signer count", () => {
  const commitment = { userOpHash: REPEAT_AA, sender: G_SENDER, nonce: 7, schemeId: 1, signerCount: 2, keySetHash: SIGNER_SET_HASH };
  assert.throws(() => hashStarkOpLeaf({ ...commitment, schemeId: 2 }), CommitmentError);
  assert.throws(() => hashStarkOpLeaf({ ...commitment, signerCount: 0 }), CommitmentError);
  assert.throws(() => hashStarkOpLeaf({ ...commitment, signerCount: 3 }), CommitmentError);
  assert.throws(() => hashStarkOpLeaf({ ...commitment, nonce: -1 }), CodecError);
  assert.throws(() => hashStarkKeySet([]), CommitmentError);
  assert.throws(() => hashStarkKeySet([SIGNER_ID_1, SIGNER_ID_0]), CommitmentError);
  assert.throws(() => hashStarkKeyId("0x"), CodecError);
});

test("a zero first key id is refused wherever a key set is read", () => {
  const zeroKey = (error: unknown): boolean => error instanceof CommitmentError && error.message.includes("InvalidKeySet");
  const o = op(G_SENDER, 7n);
  for (const keyIds of [[ZERO32], [ZERO32, SIGNER_ID_0], [new Uint8Array(32)], [new Uint8Array(32), hexToBytes(SIGNER_ID_1)]]) {
    assert.throws(() => hashStarkKeySet(keyIds), zeroKey);
    assert.throws(() => buildStarkOpLeaf({ userOp: o, chainId: 1, keyIds }), zeroKey);
    const signature = { headerHash: HEADER_HASH_V, leafIndex: 0, schemeId: 1, validUntil: VALID_UNTIL, keyIds, path: [] };
    assert.throws(() => validateStarkPerOpSignature(signature), zeroKey);
    assert.throws(() => encodeStarkPerOpSignature(signature), zeroKey);
    assert.throws(() => encodeStarkUserOpSignature(`0x${"7e".repeat(60)}`, signature), zeroKey);
  }
  // Zero in second place is already excluded by the strict order.
  assert.throws(() => hashStarkKeySet([SIGNER_ID_0, ZERO32]), zeroKey);
  // The smallest nonzero id is a valid first key.
  assert.equal(hashStarkKeySet([`0x${W(1)}`]), keccakHex(W(0x20) + W(1) + W(1)));
});

for (const [n, depth] of [
  [1, 0],
  [2, 1],
  [3, 2],
] as const) {
  test(`a registered batch of ${n} verifies every operation offline (depth ${depth})`, () => {
    const batch = registerBatch(n);
    assert.equal(batch.tree.depth, depth);
    batch.ops.forEach((signed, i) => {
      const keyCount = 1 + (i % 2);
      assert.equal(hexToBytes(signed.signature).length, 192 + 32 + 32 * keyCount + 32 + 32 * depth);
      const result = verifyStarkPerOp({ userOp: signed, chainId: 1, record: batch.record, expectedHeaderHash: batch.headerHash });
      assert.equal(result.ok, true, `op ${i}`);
      if (result.ok) {
        assert.equal(result.replacementSignature, signed.signature);
        assert.equal(result.signature.leafIndex, i);
        assert.equal(result.opLeaf, batch.leaves[i]!.opLeaf);
      }
    });
    assert.equal(buildStarkAggregatedSignature(batch.ops), batch.headerHash);
  });
}

test("P2SPX binds leaves, signatures and execution groups to the pinned scheme", () => {
  const ops = [op(G_SENDER, 7n), op(G_SENDER, 8n)];
  const slh = batchFor(ops);
  const spx = batchFor(ops, {}, STARK_SCHEME_P2SPX_C_GL8_128S);
  assert.notEqual(spx.leaves[0]!.opLeaf, slh.leaves[0]!.opLeaf);
  assert.equal(buildStarkAggregatedSignature(spx.ops), spx.headerHash);
  const mismatch = { ok: false, error: "UnsupportedScheme" };
  for (const userOp of spx.ops) {
    const sig = decodeStarkPerOpSignature(userOp.signature);
    assert.equal(sig.schemeId, 3);
    assert.equal(encodeStarkPerOpSignature(sig), userOp.signature);
    const params = { userOp, chainId: 1, record: spx.record };
    assert.equal(verifyStarkPerOpSignature({ ...params, expectedSchemeId: 3n }).ok, true);
    assert.deepEqual(verifyStarkPerOp(params), mismatch);
    assert.deepEqual(verifyStarkPerOp({ ...params, expectedSchemeId: 1 }), mismatch);
    for (const schemeId of [0, 2, 4, 255, 256]) {
      assert.throws(() => verifyStarkPerOp({ ...params, expectedSchemeId: schemeId }));
      assert.throws(() => encodeStarkPerOpSignature({ ...sig, schemeId }));
    }
  }
  assert.deepEqual(verifyStarkPerOp({ userOp: slh.ops[0]!, chainId: 1, record: slh.record, expectedSchemeId: 3 }), mismatch);
  const mixed = { ...spx.ops[1]!, signature: withByte(spx.ops[1]!.signature, 95, 1) };
  assert.throws(() => buildStarkAggregatedSignature([spx.ops[0]!, mixed]), /UnsupportedScheme/);
});

test("verifyStarkPerOp reports the aggregator's errors in its order", () => {
  const batch = registerBatch(3);
  const signed = batch.ops[0]!;
  const ids = [SIGNER_ID_0];
  const path = batch.tree.paths[0]!;
  const h = batch.headerHash;
  const run = (signature: Hex, overrides: Partial<VerifyStarkPerOpParams> = {}) =>
    verifyStarkPerOp({ userOp: { ...signed, signature }, chainId: 1, record: batch.record, ...overrides });
  const expectError = (result: ReturnType<typeof run>, error: string, label: string): void => {
    assert.equal(result.ok, false, label);
    if (!result.ok) assert.equal(result.error, error, label);
  };
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, ids, path), { expectedHeaderHash: xorLast(h) }), "HeaderHashMismatch", "expected header");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, ids, path), { record: { merkleBatchRoot: ZERO32, opCount: 0, validUntil: 0 } }), "UnknownBatch", "unknown");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL - 1, ids, path)), "ValidUntilMismatch", "expiry -1");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL + 1, ids, path)), "ValidUntilMismatch", "expiry +1");
  expectError(run(rawSig(h, 3, 1, VALID_UNTIL, ids, path)), "LeafIndexOutOfRange", "index 3");
  expectError(run(rawSig(h, 2 ** 32 - 1, 1, VALID_UNTIL, ids, path)), "LeafIndexOutOfRange", "index max");
  expectError(run(rawSig(h, 0, 0, VALID_UNTIL, ids, path)), "UnsupportedScheme", "scheme 0");
  expectError(run(rawSig(h, 0, 2, VALID_UNTIL, ids, path)), "UnsupportedScheme", "scheme 2");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [], path)), "InvalidKeySet", "no keys");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [SIGNER_ID_0, SIGNER_ID_1, `0x${"ff".repeat(32)}`], path)), "InvalidKeySet", "three keys");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [SIGNER_ID_1, SIGNER_ID_0], path)), "InvalidKeySet", "unsorted");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [SIGNER_ID_0, SIGNER_ID_0], path)), "InvalidKeySet", "duplicate");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [ZERO32], path)), "InvalidKeySet", "zero key");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [ZERO32, SIGNER_ID_0], path)), "InvalidKeySet", "zero first key of two");
  // The zero key is judged after the scheme and before the path length.
  expectError(run(rawSig(h, 0, 2, VALID_UNTIL, [ZERO32], path)), "UnsupportedScheme", "scheme before zero key");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [ZERO32], [])), "InvalidKeySet", "zero key before path length");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, ids, path.slice(0, 1))), "InvalidPathLength", "short path");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, ids, [])), "InvalidPathLength", "empty path");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, ids, [ZERO32, ZERO32, ZERO32])), "InvalidPathLength", "long path");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, ids, [xorLast(path[0]!), path[1]!])), "MerkleRootMismatch", "tampered path");
  expectError(run(rawSig(h, 1, 1, VALID_UNTIL, ids, path)), "MerkleRootMismatch", "wrong index");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [SIGNER_ID_1], path)), "MerkleRootMismatch", "other key");
  expectError(run(rawSig(h, 0, 1, VALID_UNTIL, [SIGNER_ID_0, SIGNER_ID_1], path)), "MerkleRootMismatch", "extra key");
  // Order: an expiry mismatch is reported before a bad index, and a bad index before a bad scheme.
  expectError(run(rawSig(h, 3, 2, VALID_UNTIL + 1, ids, path)), "ValidUntilMismatch", "order 1");
  expectError(run(rawSig(h, 3, 2, VALID_UNTIL, ids, path)), "LeafIndexOutOfRange", "order 2");
  // Malformed framing is reported with its reason.
  const bad = verifyStarkPerOp({ userOp: { ...signed, signature: withByte(signed.signature, 64, 0x80) }, chainId: 1, record: batch.record });
  assert.deepEqual(bad, { ok: false, error: "MalformedSignature", reason: 7 });
});

test("_decode bounds the key set and the path before the header binding and the record", () => {
  const batch = registerBatch(3);
  const signed = batch.ops[0]!;
  const path = batch.tree.paths[0]!;
  const h = batch.headerHash;
  const missing = { merkleBatchRoot: ZERO32, opCount: 0, validUntil: 0 };
  const run = (signature: Hex) =>
    verifyStarkPerOp({ userOp: { ...signed, signature }, chainId: 1, record: missing, expectedHeaderHash: xorLast(h) });
  const three = [SIGNER_ID_0, SIGNER_ID_1, `0x${"ff".repeat(32)}`];
  assert.deepEqual(run(rawSig(h, 0, 1, VALID_UNTIL, [], path)), { ok: false, error: "InvalidKeySet" });
  assert.deepEqual(run(rawSig(h, 0, 1, VALID_UNTIL, three, path)), { ok: false, error: "InvalidKeySet" });
  const deep = Array.from({ length: 17 }, () => ZERO32);
  assert.deepEqual(run(rawSig(h, 0, 1, VALID_UNTIL, [SIGNER_ID_0], deep)), { ok: false, error: "InvalidPathLength" });
  const badKeys = rawSig(ZERO32, 0, 2, 0, three, deep);
  const badPath = rawSig(ZERO32, 0, 2, 0, [SIGNER_ID_0], deep);
  assert.throws(() => decodeStarkPerOpSignature(badKeys), /InvalidKeySet/);
  assert.throws(() => decodeStarkPerOpSignature(badPath), /InvalidPathLength/);
  assert.throws(() => decodeStarkPerOpSignature(withByte(badKeys, 32, 1)), malformed(7));
  assert.throws(() => decodeStarkPerOpSignature(`${badPath}00`), malformed(6));
  // Unsorted keys are judged after the record, so the header binding wins.
  assert.deepEqual(run(rawSig(h, 0, 1, VALID_UNTIL, [SIGNER_ID_1, SIGNER_ID_0], path)), { ok: false, error: "HeaderHashMismatch" });
  // So is a zero first key id.
  assert.deepEqual(run(rawSig(h, 0, 1, VALID_UNTIL, [ZERO32], path)), { ok: false, error: "HeaderHashMismatch" });
  // The record is unknown exactly when opCount is zero; a record that submitBatch cannot store is refused.
  assert.throws(
    () => verifyStarkPerOp({ userOp: signed, chainId: 1, record: { ...batch.record, validUntil: 0 } }),
    CommitmentError,
  );
  for (const record of [
    { ...batch.record, merkleBatchRoot: ZERO32 },
    { ...batch.record, opCount: STARK_MAX_BATCH_SIZE + 1 },
  ]) {
    assert.throws(() => verifyStarkPerOp({ userOp: signed, chainId: 1, record }), CommitmentError);
  }
});

test("an account envelope of SIG_PREFIX_LENGTH bytes is skipped, kept in the returned signature and never hashed", () => {
  const batch = registerBatch(2);
  const envelope: Hex = `0x${"7e".repeat(STARK_SIG_PREFIX_LENGTH_7579)}`;
  const options = { sigPrefixLength: STARK_SIG_PREFIX_LENGTH_7579 };
  const wrapped = batch.ops.map((o, i) => ({
    ...o,
    signature: encodeStarkUserOpSignature(envelope, decodeStarkPerOpSignature(batch.ops[i]!.signature)),
  }));
  assert.equal(wrapped[0]!.signature, `0x${"7e".repeat(60)}${D(batch.ops[0]!.signature)}`);
  wrapped.forEach((o, i) => {
    const result = verifyStarkPerOp({ userOp: o, chainId: 1, record: batch.record, sigPrefixLength: 60 });
    assert.equal(result.ok, true, `op ${i}`);
    if (result.ok) {
      assert.equal(result.replacementSignature, o.signature, "validateUserOpSignature returns the signature unchanged");
      assert.equal(result.opLeaf, batch.leaves[i]!.opLeaf, "the envelope is not part of the leaf");
    }
    assert.deepEqual(decodeStarkPerOpSignature(o.signature, options), decodeStarkPerOpSignature(batch.ops[i]!.signature));
  });
  // Without the prefix length the envelope is read as the signature head.
  assert.equal(verifyStarkPerOp({ userOp: wrapped[0]!, chainId: 1, record: batch.record }).ok, false);
  assert.throws(() => decodeStarkPerOpSignature(wrapped[0]!.signature), CodecError);
  // Reason 1 covers the envelope and the static head together.
  assert.deepEqual(
    verifyStarkPerOp({ userOp: { ...wrapped[0]!, signature: truncate(wrapped[0]!.signature, 60 + 191) }, chainId: 1, record: batch.record, sigPrefixLength: 60 }),
    { ok: false, error: "MalformedSignature", reason: 1 },
  );
  assert.equal(checkStarkExecutionGroup(wrapped, options), batch.headerHash);
  assert.equal(buildStarkAggregatedSignature(wrapped, options), batch.headerHash);
  assert.throws(() => checkStarkExecutionGroup(wrapped), CodecError);
  assert.doesNotThrow(() => encodeStarkValidateUserOpSignatureCalldata(wrapped[0]!, options));
  assert.doesNotThrow(() => encodeStarkAggregateSignaturesCalldata(wrapped, options));
  assert.doesNotThrow(() => encodeStarkValidateSignaturesCalldata(wrapped, options));
  assert.throws(() => decodeStarkPerOpSignature(wrapped[0]!.signature, { sigPrefixLength: 2 ** 16 }), CodecError);
  assert.throws(() => decodeStarkPerOpSignature(wrapped[0]!.signature, { prefix: 60 } as never), CodecError);
});

test("the envelope length supports the complete uint16 range", () => {
  const batch = registerBatch(1);
  const signed = batch.ops[0]!;
  const inner = decodeStarkPerOpSignature(signed.signature);
  const sigPrefixLength = STARK_MAX_SIG_PREFIX_LENGTH;
  const signature = encodeStarkUserOpSignature(new Uint8Array(sigPrefixLength), inner);
  assert.deepEqual(decodeStarkPerOpSignature(signature, { sigPrefixLength }), inner);
  assert.throws(() => encodeStarkUserOpSignature(new Uint8Array(sigPrefixLength + 1), inner), CodecError);
  const result = verifyStarkPerOp({ userOp: { ...signed, signature }, chainId: 1, record: batch.record, sigPrefixLength });
  assert.ok(result.ok && result.replacementSignature === signature);
});

test("verifyStarkPerOp binds every hashed field of the operation and the chain", () => {
  const batch = registerBatch(3);
  const signed = batch.ops[0]!;
  const mutations: Array<Partial<PackedUserOperation>> = [
    { sender: senderOf(0x1000 ^ 1) },
    { nonce: signed.nonce + 1n },
    { initCode: "0x00" },
    { callData: `${signed.callData}00` as Hex },
    { accountGasLimits: packAccountGasLimits(150_000, 100_001) },
    { preVerificationGas: signed.preVerificationGas + 1n },
    { gasFees: packGasFees(1_000_000_000, 2_000_000_001) },
    { paymasterAndData: "0x00" },
  ];
  for (const mutation of mutations) {
    const result = verifyStarkPerOp({ userOp: { ...signed, ...mutation }, chainId: 1, record: batch.record });
    assert.deepEqual(result, { ok: false, error: "MerkleRootMismatch" }, JSON.stringify(mutation, (_, v) => (typeof v === "bigint" ? `${v}n` : v)));
  }
  assert.deepEqual(verifyStarkPerOp({ userOp: signed, chainId: 5, record: batch.record }), { ok: false, error: "MerkleRootMismatch" });
  assert.deepEqual(verifyStarkPerOp({ userOp: signed, chainId: 1, entryPoint: AGG, record: batch.record }), { ok: false, error: "MerkleRootMismatch" });
  // A leaf of one batch does not verify against another batch's root.
  const other = registerBatch(3, 0x100);
  assert.deepEqual(verifyStarkPerOp({ userOp: signed, chainId: 1, record: other.record }), { ok: false, error: "MerkleRootMismatch" });
  assert.throws(() => verifyStarkPerOp({ userOp: signed, chainId: 0, record: batch.record }), CodecError);
  assert.throws(() => verifyStarkPerOp({ userOp: signed, chainId: 1, record: { ...batch.record, opCount: 2 ** 32 } }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// ERC-7766 execution groups.
// ---------------------------------------------------------------------------------------------------------------

test("an execution group shares one header; subsets and reorderings of independent operations pass", () => {
  const batch = registerBatch(3);
  const [o0, o1, o2] = batch.ops as [PackedUserOperation, PackedUserOperation, PackedUserOperation];
  assert.equal(checkStarkExecutionGroup([o0, o1, o2]), batch.headerHash);
  assert.equal(checkStarkExecutionGroup([o2, o0]), batch.headerHash);
  assert.equal(encodeStarkAggregatedSignature(batch.headerHash), batch.headerHash);
  assert.equal(decodeStarkAggregatedSignature(batch.headerHash), batch.headerHash);

  const other = registerBatch(1, 0x200, { batchSeq: 2, prevHeaderHash: batch.headerHash });
  assert.throws(() => checkStarkExecutionGroup([o0, other.ops[0]!]), CommitmentError);
  assert.throws(() => buildStarkAggregatedSignature([o0, other.ops[0]!]), CommitmentError);
  assert.throws(() => checkStarkExecutionGroup([]), CommitmentError);
  assert.throws(() => checkStarkExecutionGroup([{ ...o0, signature: withByte(o0.signature, 64, 0x80) }]), CodecError);
});

test("a group needs distinct positions, one expiry and one depth even with a common header hash", () => {
  const batch = registerBatch(3);
  const a = batch.ops[0]!;
  const b = batch.ops[1]!;
  const sig = decodeStarkPerOpSignature(b.signature);
  for (const [patch, reason] of [
    [{ leafIndex: 0 }, /leaf index/],
    [{ validUntil: sig.validUntil - 1n }, /ValidUntilMismatch/],
    [{ path: sig.path.slice(0, 1) }, /InvalidPathLength/],
  ] as const) {
    const group = [a, { ...b, signature: encodeStarkPerOpSignature({ ...sig, ...patch }) }];
    assert.throws(() => checkStarkExecutionGroup(group), reason);
    assert.throws(() => encodeStarkAggregateSignaturesCalldata(group), reason);
    assert.throws(() => encodeStarkValidateSignaturesCalldata(group), reason);
  }
});

test("an execution group refuses duplicate and out-of-order nonces of one sender and nonce key", () => {
  const key = 42n << 64n;
  const batch = batchFor([op(G_SENDER, 7n), op(G_SENDER, 8n), op(G_SENDER, 9n),
    op(G_SENDER, key | 3n), op(G_SENDER, key | 4n), op(AGG, 8n)]);
  const group = (...indices: number[]) => checkStarkExecutionGroup(indices.map((i) => batch.ops[i]!));
  assert.equal(group(0, 1, 2), batch.headerHash);
  assert.equal(group(0, 3, 1, 4), batch.headerHash);
  assert.equal(group(5, 0), batch.headerHash);
  assert.throws(() => group(0, 0), /repeats the \(sender, nonce\)/);
  assert.throws(() => group(1, 0), /nonce order/);
  assert.throws(() => group(0, 2), /nonce order/);
  assert.throws(() => group(0, 1, 0), /nonce order/);
});

test("the aggregated signature is exactly one non-zero word", () => {
  assert.throws(() => decodeStarkAggregatedSignature(truncate(HEADER_HASH_V, 31)), CodecError);
  assert.throws(() => decodeStarkAggregatedSignature(`${HEADER_HASH_V}00` as Hex), CodecError);
  assert.throws(() => decodeStarkAggregatedSignature("0x"), CodecError);
  assert.throws(() => encodeStarkAggregatedSignature(ZERO32), CommitmentError);
});

// ---------------------------------------------------------------------------------------------------------------
// Calldata.
// ---------------------------------------------------------------------------------------------------------------

/** The proof that MockStarkVerifier accepts: keccak256(abi.encode(programId, keccak256(publicValues))). */
function mockProof(header: StarkBatchHeaderParams): Hex {
  return keccakHex(D(PROGRAM_ID) + D(keccakHex(D(encodeStarkBatchHeader(header)))));
}

test("submitBatch calldata lays out the static header, the proof offset and the proof", () => {
  const proof = mockProof(golden);
  const calldata = encodeStarkSubmitBatchCalldata({ header: golden, proof });
  const expected = D(STARK_SUBMIT_BATCH_SELECTOR) + D(encodeStarkBatchHeader(golden)) + W(384) + bytesTailHex(proof);
  assert.equal(calldata, `0x${expected}`);
  assert.deepEqual(decodeStarkSubmitBatchCalldata(calldata), { header: validateStarkBatchHeader(golden), proof });

  // An unaligned proof is zero-padded and round-trips.
  const odd = encodeStarkSubmitBatchCalldata({ header: golden, proof: "0x0102030405" });
  assert.equal(odd, `0x${D(STARK_SUBMIT_BATCH_SELECTOR)}${D(encodeStarkBatchHeader(golden))}${W(384)}${W(5)}${R("0102030405")}`);
  assert.equal(decodeStarkSubmitBatchCalldata(odd).proof, "0x0102030405");

  assert.throws(() => encodeStarkSubmitBatchCalldata({ header: golden, proof: "0x" }), CommitmentError);
  assert.throws(() => encodeStarkSubmitBatchCalldata({ header: { ...golden, version: 2 }, proof }), CommitmentError);
  assert.throws(() => decodeStarkSubmitBatchCalldata(withWord(odd, 4 + 352, 416n)), CodecError, "offset");
  assert.throws(() => decodeStarkSubmitBatchCalldata(`${odd}00` as Hex), CodecError, "trailing");
  assert.throws(() => decodeStarkSubmitBatchCalldata(withByte(odd, hexToBytes(odd).length - 1, 1)), CodecError, "padding");
  assert.throws(() => decodeStarkSubmitBatchCalldata(withByte(odd, 0, hexToBytes(odd)[0]! ^ 0xff)), CodecError, "selector");
  assert.throws(() => decodeStarkSubmitBatchCalldata(withWord(odd, 4 + 384, 1000n)), CodecError, "length");
  assert.throws(() => decodeStarkSubmitBatchCalldata(withWord(odd, 4, 2n)), CommitmentError, "header rule");
});

test("publicInputsHash is keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))))", () => {
  const expected = keccakHex(D(PROGRAM_ID) + D(keccakHex(D(encodeStarkBatchHeader(golden)))));
  assert.equal(hashStarkPublicInputs({ programId: PROGRAM_ID, header: golden }), expected);
  assert.equal(mockProof(golden), expected);
  // Like the view, the hash uses the aggregator's program whatever the header names.
  const other = xorLast(PROGRAM_ID);
  assert.equal(
    hashStarkPublicInputs({ programId: other, header: golden }),
    keccakHex(D(other) + D(keccakHex(D(encodeStarkBatchHeader(golden))))),
  );
  assert.throws(() => hashStarkPublicInputs({ programId: ZERO32, header: golden }), CommitmentError);
  assert.throws(() => hashStarkPublicInputs({ programId: PROGRAM_ID, header: { ...golden, version: 2 } }), CommitmentError);
  assert.throws(() => hashStarkPublicInputs({ programId: "0x01" as Hex, header: golden }), CodecError);
});

test("verifyProof calldata carries the public inputs hash and the proof", () => {
  const proof: Hex = `0x${"ab".repeat(40)}`;
  const inputs = hashStarkPublicInputs({ programId: PROGRAM_ID, header: golden });
  const calldata = encodeStarkVerifyProofCalldata({ programId: PROGRAM_ID, header: golden, proof });
  assert.equal(calldata, `0x${D(STARK_VERIFY_PROOF_SELECTOR)}${D(inputs)}${W(64)}${bytesTailHex(proof)}`);
  assert.deepEqual(decodeStarkVerifyProofCalldata(calldata), { publicInputsHash: inputs, proof });
  assert.throws(() => encodeStarkVerifyProofCalldata({ programId: xorLast(PROGRAM_ID), header: golden, proof }), CommitmentError, "program mismatch");
  assert.throws(() => encodeStarkVerifyProofCalldata({ programId: PROGRAM_ID, header: golden, proof: "0x" }), CommitmentError, "empty proof");
  assert.throws(() => decodeStarkVerifyProofCalldata(withWord(calldata, 4 + 32, 96n)), CodecError, "offset");
  assert.throws(() => decodeStarkVerifyProofCalldata(`${calldata}00` as Hex), CodecError, "trailing");
  assert.throws(() => decodeStarkVerifyProofCalldata(withByte(calldata, hexToBytes(calldata).length - 1, 1)), CodecError, "padding");
  assert.throws(() => decodeStarkVerifyProofCalldata(withByte(calldata, 0, 0)), CodecError, "selector");
});

test("submitBatch accepts only exactly one ABI word of true from the verifier", () => {
  assert.equal(isStarkVerifierAcceptance(`0x${W(1)}`), true);
  assert.equal(isStarkVerifierAcceptance(`0x${W(0)}`), false);
  assert.equal(isStarkVerifierAcceptance(`0x${W(2)}`), false);
  assert.equal(isStarkVerifierAcceptance(`0x${W(1)}00`), false);
  assert.equal(isStarkVerifierAcceptance(`0x${W(1)}${W(0)}`), false);
  assert.equal(isStarkVerifierAcceptance("0x01"), false);
  assert.equal(isStarkVerifierAcceptance("0x"), false);
});

test("batches calldata and its stored record decode canonically", () => {
  assert.equal(encodeStarkBatchesCalldata(HEADER_HASH_V), `0x${D(STARK_BATCHES_SELECTOR)}${D(HEADER_HASH_V)}`);
  const answer = `0x${D(LEAF_NODE_V)}${W(1)}${W(VALID_UNTIL)}` as Hex;
  assert.deepEqual(decodeStarkBatchRecord(answer), { merkleBatchRoot: LEAF_NODE_V, opCount: 1, validUntil: BigInt(VALID_UNTIL) });
  assert.deepEqual(decodeStarkBatchRecord(`0x${"00".repeat(96)}`), { merkleBatchRoot: ZERO32, opCount: 0, validUntil: 0n });
  assert.throws(() => decodeStarkBatchRecord(withByte(answer, 32 + 27, 1)), CodecError);
  assert.throws(() => decodeStarkBatchRecord(withByte(answer, 64 + 25, 1)), CodecError);
  assert.throws(() => decodeStarkBatchRecord(truncate(answer, 95)), CodecError);
});

/** The ABI tuple of a packed user operation, written by hand. */
function tupleHex(o: PackedUserOperation): string {
  const tails = [o.initCode, o.callData, o.paymasterAndData, o.signature].map(bytesTailHex);
  let offset = 9 * 32;
  const offsets = tails.map((tail) => {
    const at = offset;
    offset += tail.length / 2;
    return at;
  });
  return (
    A(o.sender) + W(o.nonce) + W(offsets[0]!) + W(offsets[1]!) + D(o.accountGasLimits) + W(o.preVerificationGas) +
    D(o.gasFees) + W(offsets[2]!) + W(offsets[3]!) + tails.join("")
  );
}

test("group calldata reads the caller's operations once", () => {
  const batch = registerBatch(2);
  for (const encode of [encodeStarkAggregateSignaturesCalldata, encodeStarkValidateSignaturesCalldata]) {
    let reads = 0;
    const ops = new Proxy(batch.ops, {
      getOwnPropertyDescriptor(target, key) {
        if (key === "0") reads++;
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
    });
    assert.equal(encode(ops), encode(batch.ops));
    assert.equal(reads, 1);
  }
});

test("IAggregator calldata encodes the packed user operations as ABI tuples", () => {
  const batch = registerBatch(2);
  const [o0, o1] = batch.ops as [PackedUserOperation, PackedUserOperation];

  const single = encodeStarkValidateUserOpSignatureCalldata(o0);
  assert.equal(single, `0x${D(STARK_VALIDATE_USER_OP_SIGNATURE_SELECTOR)}${W(0x20)}${tupleHex(o0)}`);
  // initCode tail 32 bytes, callData (36 bytes) tail 96, paymasterAndData tail 32: offsets 288, 320, 416, 448.
  const bytes = hexToBytes(single);
  const tupleWord = (index: number): string => bytesToHex(bytes.subarray(36 + 32 * index, 68 + 32 * index)).slice(2);
  assert.deepEqual([tupleWord(2), tupleWord(3), tupleWord(7), tupleWord(8)], [W(288), W(320), W(416), W(448)]);

  const array = W(2) + W(64) + W(64 + tupleHex(o0).length / 2) + tupleHex(o0) + tupleHex(o1);
  assert.equal(encodeStarkAggregateSignaturesCalldata([o0, o1]), `0x${D(STARK_AGGREGATE_SIGNATURES_SELECTOR)}${W(0x20)}${array}`);
  assert.equal(
    encodeStarkValidateSignaturesCalldata([o0, o1]),
    `0x${D(STARK_VALIDATE_SIGNATURES_SELECTOR)}${W(0x40)}${W(0x40 + array.length / 2)}${array}${W(32)}${D(batch.headerHash)}`,
  );

  assert.throws(() => encodeStarkValidateUserOpSignatureCalldata({ ...o0, signature: "0x" }), CodecError);
  assert.throws(() => encodeStarkAggregateSignaturesCalldata([]), CommitmentError);
  const other = registerBatch(1, 0x300, { batchSeq: 2, prevHeaderHash: batch.headerHash });
  assert.throws(() => encodeStarkValidateSignaturesCalldata([o0, other.ops[0]!]), CommitmentError);
});

test("every refusal is a GlauxError", () => {
  for (const fn of [
    () => hashStarkBatchHeader(null as never),
    () => encodeStarkPerOpSignature({} as never),
    () => buildStarkMerkleTree([]),
    () => decodeStarkPerOpSignature("0x"),
  ]) {
    assert.throws(fn, GlauxError);
  }
});
