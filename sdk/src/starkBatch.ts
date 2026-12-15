// SPDX-License-Identifier: MIT

/**
 * The transparent STARK batch aggregator of post-quantum daily authorization: the canonical commitments, the batch
 * header and the per-operation signature, the Keccak-256 Merkle tree over a batch, and the calldata of the ERC-7766
 * aggregator `StarkBatchAggregator` and of `IStarkBatchVerifier`.
 *
 * Every encoding follows `StarkBatchAggregator` byte for byte:
 *
 *     opLeaf           = keccak256(abi.encode(OP_TAG, userOpHash, sender, nonce, schemeId, signerCount, keySetHash))
 *     opDigest         = keccak256(abi.encode(SIG_TAG, userOpHash, keySetHash))   // signed inside the circuit
 *     leafNode(i)      = keccak256(0x00 || opLeaf_i)
 *     inner            = keccak256(0x01 || left || right)
 *     headerHash       = keccak256(abi.encode(HEADER_TAG, header))
 *     publicValues     = abi.encode(header)                                     // exactly 352 bytes
 *     publicInputsHash = keccak256(abi.encode(PROGRAM_ID, keccak256(publicValues)))
 *     userOp.signature = envelope (SIG_PREFIX_LENGTH bytes) ||
 *                        abi.encode(headerHash, leafIndex, schemeId, validUntil, keyIds, path)
 *
 * `submitBatch` checks the header, refuses a header hash that is already registered (`BatchAlreadySubmitted`), then
 * calls `IStarkBatchVerifier.verifyProof(publicInputsHash, proof)` and accepts only an exact ABI `true`. The
 * aggregator keeps no global sequence: `batchSeq` must be at least 1 and `prevHeaderHash` is any 32-byte value that
 * the prover commits, so one submitter cannot block another.
 *
 * The envelope is opaque to the aggregator: `SIG_PREFIX_LENGTH` is 0 for a bare signature and 60 for
 * `Glaux7579Adapter` (`validator[20] || namespace[32] || generation[8]`). `GlauxPqDailyModule` uses its own separate
 * protocol, a single `0x01` byte in `userOp.signature`, and cannot pair directly with `StarkBatchAggregator`.
 *
 * SECURITY: `StarkBatchAggregator` does not verify that `keyIds` belong to `userOp.sender`. It proves only that the
 * listed keys signed the operation. The account validator MUST check `keyIds` and `schemeId` against the PQ signer
 * set enrolled for the account; a signature that this module accepts is not an authorization on its own.
 *
 * Decoders accept only the canonical ABI encoding, with the same rejection order as the aggregator. Errors of shape
 * or width are `CodecError`; well-formed values that the aggregator would refuse are `CommitmentError`.
 *
 * Nothing here signs, proves, sends or reads the chain.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import { type Address, type BytesLike, type Hex, type Hex32, type UintLike, WORD_LENGTH, bytesToHex, concatBytes, toUint } from "./bytes.js";
import { ENTRYPOINT, PACKED_USER_OPERATION_ABI, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { type PackedUserOperation, computeUserOpHash } from "./erc4337.js";
import { CodecError, CommitmentError } from "./errors.js";
import {
  AbiReader,
  addressWord,
  bytes32Word,
  bytesTail,
  calldataBody,
  hashText,
  readPlainArray,
  readPlainObject,
  readUserOperation,
  requireAddress,
  requireBytes,
  requireSmallUint,
  requireWord,
  selectorOf,
  uintWord,
  wordArrayTail,
} from "./strict.js";

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------

/** `keccak256("glaux.stark.op.v1")`: the type tag of an operation commitment. */
export const STARK_OP_TAG: Hex32 = hashText("glaux.stark.op.v1");
/** `keccak256("glaux.stark.header.v1")`: the type tag of a batch header. */
export const STARK_HEADER_TAG: Hex32 = hashText("glaux.stark.header.v1");
/** `keccak256("glaux.stark.sig.v1")`: the type tag of the digest that every signer key signs. */
export const STARK_SIG_TAG: Hex32 = hashText("glaux.stark.sig.v1");

/** The only header version that the aggregator accepts. */
export const STARK_HEADER_VERSION = 1;
/** The largest number of operations in one batch. */
export const STARK_MAX_BATCH_SIZE = 65_536;
/** The depth of a tree of `STARK_MAX_BATCH_SIZE` leaves, and the longest Merkle path. */
export const STARK_MAX_TREE_DEPTH = 16;
/** The longest registration window of a batch, in seconds: seven days. */
export const STARK_MAX_BATCH_TTL = 604_800;
/** `schemeId` of Pure SLH-DSA-SHA2-128s with an empty context. */
export const STARK_SCHEME_SLH_DSA_SHA2_128S = 1;
/** Experimental P2SPX-C-GL8-128s. Scheme 2 stays reserved for leanSPHINCS. */
export const STARK_SCHEME_P2SPX_C_GL8_128S = 3;
/** The most signer keys of one operation. */
export const STARK_MAX_SIGNERS = 2;
/** Length of `publicValues = abi.encode(header)`. */
export const STARK_PUBLIC_VALUES_LENGTH = 352;
/** Length of the static head of a per-operation signature. */
export const STARK_SIGNATURE_HEAD_LENGTH = 192;

/** The ABI tuple of `BatchHeader`. */
export const STARK_BATCH_HEADER_ABI = "(uint32,uint64,address,address,uint64,bytes32,uint32,bytes32,uint48,bytes32,bytes32)";

/** The length of the account envelope of `Glaux7579Adapter`: validator (20) || namespace (32) || generation (8). */
export const STARK_SIG_PREFIX_LENGTH_7579 = 60;
/** Maximum account envelope length supported by the SDK. */
export const STARK_MAX_SIG_PREFIX_LENGTH = 65_535;

/** `submitBatch(BatchHeader,bytes)`. */
export const STARK_SUBMIT_BATCH_SELECTOR: Hex = selectorOf(`submitBatch(${STARK_BATCH_HEADER_ABI},bytes)`);
/** `IStarkBatchVerifier.verifyProof(bytes32,bytes)`. */
export const STARK_VERIFY_PROOF_SELECTOR: Hex = selectorOf("verifyProof(bytes32,bytes)");
/** `hashHeader(BatchHeader)`. */
export const STARK_HASH_HEADER_SELECTOR: Hex = selectorOf(`hashHeader(${STARK_BATCH_HEADER_ABI})`);
/** `publicInputsHash(BatchHeader)`. */
export const STARK_PUBLIC_INPUTS_HASH_SELECTOR: Hex = selectorOf(`publicInputsHash(${STARK_BATCH_HEADER_ABI})`);
/** `userOpHash(PackedUserOperation)`: EntryPoint v0.7 `getUserOpHash`, computed by the aggregator. */
export const STARK_USER_OP_HASH_SELECTOR: Hex = selectorOf(`userOpHash(${PACKED_USER_OPERATION_ABI})`);
/** `SIG_PREFIX_LENGTH()`. */
export const STARK_SIG_PREFIX_LENGTH_SELECTOR: Hex = selectorOf("SIG_PREFIX_LENGTH()");
/** topic0 of `BatchSubmitted(bytes32 indexed headerHash, BatchHeader header)`. */
export const STARK_BATCH_SUBMITTED_TOPIC: Hex32 = hashText(`BatchSubmitted(bytes32,${STARK_BATCH_HEADER_ABI})`);

/** The custom errors of `StarkBatchAggregator`. */
export const STARK_ERROR_SIGNATURES = Object.freeze({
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
} as const);

/** The selector of each custom error of `StarkBatchAggregator`. */
export const STARK_ERROR_SELECTORS: Readonly<Record<keyof typeof STARK_ERROR_SIGNATURES, Hex>> = Object.freeze(
  Object.fromEntries(Object.entries(STARK_ERROR_SIGNATURES).map(([name, signature]) => [name, selectorOf(signature)])) as Record<
    keyof typeof STARK_ERROR_SIGNATURES,
    Hex
  >,
);
/** `IAggregator.validateUserOpSignature(PackedUserOperation)`. */
export const STARK_VALIDATE_USER_OP_SIGNATURE_SELECTOR: Hex = selectorOf(
  `validateUserOpSignature(${PACKED_USER_OPERATION_ABI})`,
);
/** `IAggregator.validateSignatures(PackedUserOperation[],bytes)`. */
export const STARK_VALIDATE_SIGNATURES_SELECTOR: Hex = selectorOf(`validateSignatures(${PACKED_USER_OPERATION_ABI}[],bytes)`);
/** `IAggregator.aggregateSignatures(PackedUserOperation[])`. */
export const STARK_AGGREGATE_SIGNATURES_SELECTOR: Hex = selectorOf(`aggregateSignatures(${PACKED_USER_OPERATION_ABI}[])`);
/** `batches(bytes32)`: the stored `(merkleBatchRoot, opCount, validUntil)` of a header hash. */
export const STARK_BATCHES_SELECTOR: Hex = selectorOf("batches(bytes32)");

const UINT32_BITS = 32;
const UINT48_BITS = 48;
const UINT64_BITS = 64;

// ---------------------------------------------------------------------------------------------------------------
// The signer keys and the operation commitment.
// ---------------------------------------------------------------------------------------------------------------

/** `keyId = keccak256(pk)` over the raw bytes of a public key, which must not be empty. */
export function hashStarkKeyId(publicKey: BytesLike): Hex32 {
  const bytes = requireBytes(publicKey, "publicKey");
  if (bytes.length === 0) {
    throw new CodecError("publicKey must not be empty");
  }
  return bytesToHex(keccak_256(bytes));
}

/** The longest array read before its length is judged: a bound on work, not a rule of the aggregator. */
const READ_BOUND = 64;

/** 1 or 2 key ids, the first one not zero, in strictly ascending order. */
function readKeyIds(value: unknown, name: string): readonly Hex32[] {
  const items = readPlainArray(value, name, READ_BOUND);
  return checkKeyIds(
    items.map((item, index) => requireWord(item, `${name}[${index}]`)),
    name,
  );
}

/**
 * The key set rule of `_verifyPerOp`: 1 or 2 key ids, `keyIds[0] != 0`, strictly ascending. With the order, a zero
 * first id is the only way for any id to be zero.
 */
function checkKeyIds(keyIds: readonly Hex32[], name: string): readonly Hex32[] {
  if (keyIds.length < 1 || keyIds.length > STARK_MAX_SIGNERS) {
    throw new CommitmentError(`${name} must have 1 to ${STARK_MAX_SIGNERS} key ids, got ${keyIds.length} (InvalidKeySet)`);
  }
  if (keyIds[0] === ZERO_WORD) {
    throw new CommitmentError(`${name}[0] must not be zero (InvalidKeySet)`);
  }
  for (let index = 1; index < keyIds.length; index++) {
    if ((keyIds[index - 1] as Hex32) >= (keyIds[index] as Hex32)) {
      throw new CommitmentError(`${name} must be strictly ascending and distinct (InvalidKeySet)`);
    }
  }
  return keyIds;
}

/**
 * `keySetHash = keccak256(abi.encode(bytes32[] keyIds))` of 1 or 2 key ids in strictly ascending order. A zero first
 * key id is refused, as the aggregator refuses it (`InvalidKeySet`).
 */
export function hashStarkKeySet(keyIds: readonly BytesLike[]): Hex32 {
  return keySetHashOf(readKeyIds(keyIds, "keyIds"));
}

function keySetHashOf(keyIds: readonly Hex32[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(uintWord(0x20), wordArrayTail(keyIds))));
}

/** `opDigest = keccak256(abi.encode(SIG_TAG, userOpHash, keySetHash))`: the digest that every signer key signs. */
export function hashStarkOpDigest(userOpHash: BytesLike, keySetHash: BytesLike): Hex32 {
  return bytesToHex(
    keccak_256(
      concatBytes(
        bytes32Word(STARK_SIG_TAG),
        bytes32Word(requireWord(userOpHash, "userOpHash")),
        bytes32Word(requireWord(keySetHash, "keySetHash")),
      ),
    ),
  );
}

/** The `OpCommitment` struct of the specification. */
export interface StarkOpCommitment {
  /** EntryPoint v0.7 `getUserOpHash(op)`, 32 bytes. */
  readonly userOpHash: BytesLike;
  /** The account of the operation. */
  readonly sender: string;
  /** The EntryPoint nonce of the operation: a `uint256`. */
  readonly nonce: UintLike;
  /** The scheme pinned by the aggregator (1 or 3). */
  readonly schemeId: UintLike;
  /** 1 or 2. */
  readonly signerCount: UintLike;
  /** `hashStarkKeySet(keyIds)`, 32 bytes. */
  readonly keySetHash: BytesLike;
}

const OP_COMMITMENT_FIELDS: readonly string[] = ["userOpHash", "sender", "nonce", "schemeId", "signerCount", "keySetHash"];

function requireScheme(value: unknown, name: string): number {
  const schemeId = requireSmallUint(value, 8, name);
  if (schemeId !== STARK_SCHEME_SLH_DSA_SHA2_128S && schemeId !== STARK_SCHEME_P2SPX_C_GL8_128S) {
    throw new CommitmentError(`${name} must be 1 or 3, got ${schemeId} (UnsupportedScheme)`);
  }
  return schemeId;
}

/** Resolve the deployment pin for both aggregator and validator replay. */
export function expectedStarkScheme(value: unknown): number {
  return value === undefined ? STARK_SCHEME_SLH_DSA_SHA2_128S : requireScheme(value, "params.expectedSchemeId");
}

/**
 * `opLeaf = keccak256(abi.encode(OP_TAG, userOpHash, sender, nonce, schemeId, signerCount, keySetHash))`.
 *
 * `schemeId` must be 1 or 3 and `signerCount` 1 or 2.
 */
export function hashStarkOpLeaf(commitment: StarkOpCommitment): Hex32 {
  const record = readPlainObject(commitment, OP_COMMITMENT_FIELDS, "commitment", "an operation commitment");
  const schemeId = requireScheme(record["schemeId"], "commitment.schemeId");
  const signerCount = requireSmallUint(record["signerCount"], 8, "commitment.signerCount");
  if (signerCount < 1 || signerCount > STARK_MAX_SIGNERS) {
    throw new CommitmentError(`commitment.signerCount must be 1 or 2, got ${signerCount}`);
  }
  return opLeafOf(
    requireWord(record["userOpHash"], "commitment.userOpHash"),
    requireAddress(record["sender"], "commitment.sender"),
    toUint(record["nonce"], 256, "commitment.nonce"),
    schemeId,
    signerCount,
    requireWord(record["keySetHash"], "commitment.keySetHash"),
  );
}

function opLeafOf(userOpHash: Hex32, sender: Address, nonce: bigint, schemeId: number, signerCount: number, keySetHash: Hex32): Hex32 {
  return bytesToHex(
    keccak_256(
      concatBytes(
        bytes32Word(STARK_OP_TAG),
        bytes32Word(userOpHash),
        addressWord(sender),
        uintWord(nonce),
        uintWord(schemeId),
        uintWord(signerCount),
        bytes32Word(keySetHash),
      ),
    ),
  );
}

/** The inputs of `buildStarkOpLeaf`. */
export interface BuildStarkOpLeafParams {
  /** The operation; its `signature` is not hashed. */
  readonly userOp: PackedUserOperation;
  /** The chain of the aggregator: at least 1. */
  readonly chainId: UintLike;
  /** The pinned EntryPoint v0.7; `ENTRYPOINT` when omitted. */
  readonly entryPoint?: string;
  /** The signer key ids, 1 or 2, the first one not zero, strictly ascending. */
  readonly keyIds: readonly BytesLike[];
  /** `STARK_SCHEME_SLH_DSA_SHA2_128S` when omitted. */
  readonly schemeId?: UintLike;
}

/** Every commitment of one operation, from its user operation hash to its Merkle leaf node. */
export interface StarkOpLeaf {
  readonly userOpHash: Hex32;
  readonly keyIds: readonly Hex32[];
  readonly keySetHash: Hex32;
  readonly opDigest: Hex32;
  readonly opLeaf: Hex32;
  readonly leafNode: Hex32;
}

/**
 * The commitments of one user operation: `userOpHash` recomputed locally with the EntryPoint v0.7 formula, then
 * `keySetHash`, `opDigest`, `opLeaf` and `leafNode`, exactly as `_verifyPerOp` reconstructs them.
 */
export function buildStarkOpLeaf(params: BuildStarkOpLeafParams): StarkOpLeaf {
  const record = readPlainObject(params, ["userOp", "chainId", "entryPoint", "keyIds", "schemeId"], "params", "buildStarkOpLeaf");
  const userOp = readUserOperation(record["userOp"], "params.userOp");
  const entryPoint = record["entryPoint"] === undefined ? ENTRYPOINT : requireAddress(record["entryPoint"], "params.entryPoint");
  const schemeId = requireScheme(record["schemeId"] === undefined ? STARK_SCHEME_SLH_DSA_SHA2_128S : record["schemeId"], "params.schemeId");
  const keyIds = readKeyIds(record["keyIds"], "params.keyIds");
  const userOpHash = computeUserOpHash(userOp, toUint(record["chainId"], 256, "params.chainId"), entryPoint);
  const keySetHash = keySetHashOf(keyIds);
  const opLeaf = opLeafOf(userOpHash, userOp.sender, userOp.nonce, schemeId, keyIds.length, keySetHash);
  return {
    userOpHash,
    keyIds,
    keySetHash,
    opDigest: hashStarkOpDigest(userOpHash, keySetHash),
    opLeaf,
    leafNode: starkLeafNode(opLeaf),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// The Merkle batch root.
// ---------------------------------------------------------------------------------------------------------------

const LEAF_PREFIX = new Uint8Array([0x00]);
const INNER_PREFIX = new Uint8Array([0x01]);

/** `leafNode = keccak256(0x00 || opLeaf)`, 33 bytes hashed. */
export function starkLeafNode(opLeaf: BytesLike): Hex32 {
  return bytesToHex(keccak_256(concatBytes(LEAF_PREFIX, bytes32Word(requireWord(opLeaf, "opLeaf")))));
}

/** `inner = keccak256(0x01 || left || right)`, 65 bytes hashed. */
export function starkInnerNode(left: BytesLike, right: BytesLike): Hex32 {
  return innerOf(requireWord(left, "left"), requireWord(right, "right"));
}

function innerOf(left: Hex32, right: Hex32): Hex32 {
  return bytesToHex(keccak_256(concatBytes(INNER_PREFIX, bytes32Word(left), bytes32Word(right))));
}

function requireOpCount(value: unknown, name: string): number {
  const opCount = requireSmallUint(value, UINT32_BITS, name);
  if (opCount < 1 || opCount > STARK_MAX_BATCH_SIZE) {
    throw new CommitmentError(`${name} must be 1 to ${STARK_MAX_BATCH_SIZE}, got ${opCount}`);
  }
  return opCount;
}

function depthOf(opCount: number): number {
  let depth = 0;
  while (2 ** depth < opCount) {
    depth++;
  }
  return depth;
}

/** `depth = ceil(log2(opCount))` for `1 <= opCount <= 65,536`; zero for a single operation. */
export function starkTreeDepth(opCount: UintLike): number {
  return depthOf(requireOpCount(opCount, "opCount"));
}

/** A Merkle tree over one batch, with the path of every leaf. */
export interface StarkMerkleTree {
  readonly root: Hex32;
  readonly depth: number;
  readonly opCount: number;
  /** `starkLeafNode(opLeaves[i])`, in batch order. */
  readonly leafNodes: readonly Hex32[];
  /** `paths[i]` lists the sibling of leaf `i` at each level, from the leaves up. */
  readonly paths: readonly (readonly Hex32[])[];
}

/**
 * Build the binary Keccak-256 tree over operation leaves in batch order.
 *
 * Leaves are never sorted: the index of a leaf fixes its position. The leaf level is padded with zero words to
 * `2 ** depth` entries, then every adjacent pair `(2 * pair, 2 * pair + 1)` of every level is hashed with
 * `starkInnerNode`, as `_verifyPerOp` folds a path and as `scripts/tools/pq_stark_batch_codec.py` builds a tree. An
 * empty subtree is therefore not a zero word above the leaf level: `inner(0, 0)` is hashed like any other pair. A
 * batch of one operation has depth zero and its root is its leaf node. An empty batch, a batch above
 * `STARK_MAX_BATCH_SIZE` and a batch that commits the same operation twice are refused.
 */
export function buildStarkMerkleTree(opLeaves: readonly BytesLike[]): StarkMerkleTree {
  const items = readPlainArray(opLeaves, "opLeaves", STARK_MAX_BATCH_SIZE);
  const opCount = requireOpCount(items.length, "opLeaves.length");
  const seen = new Set<string>();
  const leafNodes = items.map((item, index) => {
    const opLeaf = requireWord(item, `opLeaves[${index}]`);
    if (seen.has(opLeaf)) {
      throw new CommitmentError(`opLeaves[${index}] repeats an earlier operation: a batch must not commit one operation twice`);
    }
    seen.add(opLeaf);
    return starkLeafNode(opLeaf);
  });
  const depth = depthOf(opCount);
  const paths: Hex32[][] = leafNodes.map(() => []);
  // The full leaf level: 2 ** depth entries, the tail past the last operation being zero words.
  const width = 2 ** depth;
  const padded: Hex32[] = leafNodes.slice();
  while (padded.length < width) {
    padded.push(ZERO_WORD);
  }
  let level: readonly Hex32[] = padded;
  for (let height = 0; height < depth; height++) {
    for (let index = 0; index < opCount; index++) {
      (paths[index] as Hex32[]).push(level[(index >> height) ^ 1] as Hex32);
    }
    const next: Hex32[] = [];
    for (let pair = 0; 2 * pair < level.length; pair++) {
      next.push(innerOf(level[2 * pair] as Hex32, level[2 * pair + 1] as Hex32));
    }
    level = next;
  }
  return { root: level[0] as Hex32, depth, opCount, leafNodes, paths };
}

function foldPath(leafNode: Hex32, leafIndex: number, path: readonly Hex32[]): Hex32 {
  let node = leafNode;
  path.forEach((sibling, height) => {
    node = Math.floor(leafIndex / 2 ** height) % 2 === 0 ? innerOf(node, sibling) : innerOf(sibling, node);
  });
  return node;
}

function readPath(value: unknown, name: string): readonly Hex32[] {
  return readPlainArray(value, name, READ_BOUND).map((item, index) => requireWord(item, `${name}[${index}]`));
}

/** The inputs of `verifyStarkMerkleProof`. */
export interface StarkMerkleProof {
  /** The operation leaf (not its leaf node). */
  readonly opLeaf: BytesLike;
  /** The position of the leaf: a `uint32` below `opCount`. */
  readonly leafIndex: UintLike;
  /** The siblings from the leaves up: exactly `starkTreeDepth(opCount)` words. */
  readonly path: readonly BytesLike[];
  /** The number of operations of the batch. */
  readonly opCount: UintLike;
  /** The registered `merkleBatchRoot`. */
  readonly root: BytesLike;
}

/**
 * True when `opLeaf` sits at `leafIndex` of the tree whose root is `root`.
 *
 * False when `leafIndex >= opCount`, when the path length is not the depth of `opCount`, or when the folded root
 * differs. Malformed input (bad hex, wrong widths, unknown fields) is a `CodecError`, and an `opCount` outside
 * `1..65,536` is a `CommitmentError`.
 */
export function verifyStarkMerkleProof(proof: StarkMerkleProof): boolean {
  const record = readPlainObject(proof, ["opLeaf", "leafIndex", "path", "opCount", "root"], "proof", "a Merkle proof");
  const opLeaf = requireWord(record["opLeaf"], "proof.opLeaf");
  const leafIndex = requireSmallUint(record["leafIndex"], UINT32_BITS, "proof.leafIndex");
  const path = readPath(record["path"], "proof.path");
  const opCount = requireOpCount(record["opCount"], "proof.opCount");
  const root = requireWord(record["root"], "proof.root");
  if (leafIndex >= opCount || path.length !== depthOf(opCount)) {
    return false;
  }
  return foldPath(starkLeafNode(opLeaf), leafIndex, path) === root;
}

// ---------------------------------------------------------------------------------------------------------------
// The batch header.
// ---------------------------------------------------------------------------------------------------------------

/** The `BatchHeader` struct, as given by a caller. */
export interface StarkBatchHeaderParams {
  /** `STARK_HEADER_VERSION`. */
  readonly version: UintLike;
  /** A `uint64`, at least 1. */
  readonly chainId: UintLike;
  /** The pinned EntryPoint v0.7. */
  readonly entryPoint: string;
  /** The verifying aggregator. */
  readonly aggregator: string;
  /** A `uint64`, at least 1. The aggregator keeps no sequence state: the prover commits the value. */
  readonly batchSeq: UintLike;
  /** Any 32 bytes that the prover commits; the aggregator hashes it and never compares it. */
  readonly prevHeaderHash: BytesLike;
  /** 1 to `STARK_MAX_BATCH_SIZE`. */
  readonly opCount: UintLike;
  /** The Merkle root, not zero. */
  readonly merkleBatchRoot: BytesLike;
  /** A `uint48`, not zero. */
  readonly validUntil: UintLike;
  /** The pinned program, not zero. */
  readonly programId: BytesLike;
  /** Availability metadata only; zero when no archive is posted. */
  readonly daCommitment: BytesLike;
}

/** The canonical form of a `BatchHeader`: integers as numbers or bigints, bytes as lowercase hex. */
export interface StarkBatchHeader {
  readonly version: number;
  readonly chainId: bigint;
  readonly entryPoint: Address;
  readonly aggregator: Address;
  readonly batchSeq: bigint;
  readonly prevHeaderHash: Hex32;
  readonly opCount: number;
  readonly merkleBatchRoot: Hex32;
  readonly validUntil: bigint;
  readonly programId: Hex32;
  readonly daCommitment: Hex32;
}

const HEADER_FIELDS: readonly string[] = [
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
];

/** Read a header for its widths and shape only. */
function parseHeader(params: unknown, name: string): StarkBatchHeader {
  const record = readPlainObject(params, HEADER_FIELDS, name, "a STARK batch header");
  return {
    version: requireSmallUint(record["version"], UINT32_BITS, `${name}.version`),
    chainId: toUint(record["chainId"], UINT64_BITS, `${name}.chainId`),
    entryPoint: requireAddress(record["entryPoint"], `${name}.entryPoint`),
    aggregator: requireAddress(record["aggregator"], `${name}.aggregator`),
    batchSeq: toUint(record["batchSeq"], UINT64_BITS, `${name}.batchSeq`),
    prevHeaderHash: requireWord(record["prevHeaderHash"], `${name}.prevHeaderHash`),
    opCount: requireSmallUint(record["opCount"], UINT32_BITS, `${name}.opCount`),
    merkleBatchRoot: requireWord(record["merkleBatchRoot"], `${name}.merkleBatchRoot`),
    validUntil: toUint(record["validUntil"], UINT48_BITS, `${name}.validUntil`),
    programId: requireWord(record["programId"], `${name}.programId`),
    daCommitment: requireWord(record["daCommitment"], `${name}.daCommitment`),
  };
}

/** The rules of a header that hold whatever the chain state. */
function checkHeaderRules(header: StarkBatchHeader, name: string): StarkBatchHeader {
  const fail = (message: string): never => {
    throw new CommitmentError(`${name}.${message}`);
  };
  if (header.version !== STARK_HEADER_VERSION) fail(`version must be ${STARK_HEADER_VERSION}, got ${header.version}`);
  if (header.chainId === 0n) fail("chainId must be at least 1");
  if (header.entryPoint === ZERO_ADDRESS) fail("entryPoint must not be the zero address");
  if (header.aggregator === ZERO_ADDRESS) fail("aggregator must not be the zero address");
  if (header.batchSeq === 0n) fail("batchSeq must be at least 1");
  if (header.opCount < 1 || header.opCount > STARK_MAX_BATCH_SIZE) {
    fail(`opCount must be 1 to ${STARK_MAX_BATCH_SIZE}, got ${header.opCount}`);
  }
  if (header.merkleBatchRoot === ZERO_WORD) fail("merkleBatchRoot must not be zero");
  if (header.validUntil === 0n) fail("validUntil must not be zero");
  if (header.programId === ZERO_WORD) fail("programId must not be zero");
  return header;
}

/**
 * The canonical form of a batch header, after every check that does not depend on chain state.
 *
 * Widths, hex and unknown fields are `CodecError`. A version other than 1, a zero chain id, address, root, program
 * or expiry, an `opCount` outside `1..65,536` and a zero `batchSeq` are `CommitmentError`. `prevHeaderHash` is any
 * 32-byte value: the aggregator binds it into the header hash and the public inputs, and compares it with nothing.
 */
export function validateStarkBatchHeader(header: StarkBatchHeaderParams): StarkBatchHeader {
  return checkHeaderRules(parseHeader(header, "header"), "header");
}

function headerWords(header: StarkBatchHeader): Uint8Array {
  return concatBytes(
    uintWord(header.version),
    uintWord(header.chainId),
    addressWord(header.entryPoint),
    addressWord(header.aggregator),
    uintWord(header.batchSeq),
    bytes32Word(header.prevHeaderHash),
    uintWord(header.opCount),
    bytes32Word(header.merkleBatchRoot),
    uintWord(header.validUntil),
    bytes32Word(header.programId),
    bytes32Word(header.daCommitment),
  );
}

/** `publicValues = abi.encode(header)`: exactly 352 bytes, the only public input of the proof. */
export function encodeStarkBatchHeader(header: StarkBatchHeaderParams): Hex {
  return bytesToHex(headerWords(validateStarkBatchHeader(header)));
}

function readHeaderWords(reader: AbiReader, base: number, name: string): StarkBatchHeader {
  const at = (index: number): number => base + WORD_LENGTH * index;
  return checkHeaderRules(
    {
      version: Number(reader.uint(at(0), UINT32_BITS, "version")),
      chainId: reader.uint(at(1), UINT64_BITS, "chainId"),
      entryPoint: reader.address(at(2), "entryPoint"),
      aggregator: reader.address(at(3), "aggregator"),
      batchSeq: reader.uint(at(4), UINT64_BITS, "batchSeq"),
      prevHeaderHash: reader.bytes32(at(5)),
      opCount: Number(reader.uint(at(6), UINT32_BITS, "opCount")),
      merkleBatchRoot: reader.bytes32(at(7)),
      validUntil: reader.uint(at(8), UINT48_BITS, "validUntil"),
      programId: reader.bytes32(at(9)),
      daCommitment: reader.bytes32(at(10)),
    },
    name,
  );
}

/** Decode exactly 352 bytes of `abi.encode(header)`, refusing dirty high bits and every rule of `validateStarkBatchHeader`. */
export function decodeStarkBatchHeader(publicValues: BytesLike): StarkBatchHeader {
  const bytes = requireBytes(publicValues, "publicValues", STARK_PUBLIC_VALUES_LENGTH);
  return readHeaderWords(new AbiReader(bytes, "publicValues"), 0, "publicValues");
}

/** `headerHash = keccak256(abi.encode(HEADER_TAG, header))`. */
export function hashStarkBatchHeader(header: StarkBatchHeaderParams): Hex32 {
  return headerHashOf(validateStarkBatchHeader(header));
}

function headerHashOf(header: StarkBatchHeader): Hex32 {
  return bytesToHex(keccak_256(concatBytes(bytes32Word(STARK_HEADER_TAG), headerWords(header))));
}

/** The inputs of `hashStarkPublicInputs`. */
export interface StarkPublicInputsParams {
  /** `PROGRAM_ID` of the aggregator, not zero. */
  readonly programId: BytesLike;
  readonly header: StarkBatchHeaderParams;
}

function requireProgramId(value: unknown, name: string): Hex32 {
  const programId = requireWord(value, name);
  if (programId === ZERO_WORD) {
    throw new CommitmentError(`${name} must not be zero`);
  }
  return programId;
}

function publicInputsHashOf(programId: Hex32, header: StarkBatchHeader): Hex32 {
  return bytesToHex(keccak_256(concatBytes(bytes32Word(programId), keccak_256(headerWords(header)))));
}

/**
 * `publicInputsHash(header) = keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))))`: the single public
 * input of the batch proof. Like the view, it uses the aggregator's program, whatever the header's own `programId`;
 * `submitBatch` reaches the verifier only when the two are equal.
 */
export function hashStarkPublicInputs(params: StarkPublicInputsParams): Hex32 {
  const record = readPlainObject(params, ["programId", "header"], "params", "the public inputs");
  return publicInputsHashOf(
    requireProgramId(record["programId"], "params.programId"),
    validateStarkBatchHeader(record["header"] as StarkBatchHeaderParams),
  );
}

/** The chain state against which `submitBatch` checks a header. */
export interface StarkRegistrationContext {
  /** `block.chainid`. */
  readonly chainId: UintLike;
  /** `ENTRY_POINT` of the aggregator. */
  readonly entryPoint: string;
  /** `address(this)` of the aggregator. */
  readonly aggregator: string;
  /** `PROGRAM_ID` of the aggregator. */
  readonly programId: BytesLike;
  /** `block.timestamp` of the registration. */
  readonly now: UintLike;
}

/**
 * The field number of `InvalidHeader(uint8 field)`: 1 version, 2 chainId, 3 entryPoint, 4 aggregator, 5 programId,
 * 6 batchSeq, 8 opCount, 9 merkleBatchRoot, 10 validUntil. Number 7 is not raised: `prevHeaderHash` is unconstrained.
 */
export type StarkHeaderField = 1 | 2 | 3 | 4 | 5 | 6 | 8 | 9 | 10;

/** The name of each field number of `InvalidHeader`. */
export const STARK_INVALID_HEADER_FIELDS: Readonly<Record<StarkHeaderField, string>> = Object.freeze({
  1: "version",
  2: "chainId",
  3: "entryPoint",
  4: "aggregator",
  5: "programId",
  6: "batchSeq",
  8: "opCount",
  9: "merkleBatchRoot",
  10: "validUntil",
});

const CONTEXT_FIELDS: readonly string[] = ["chainId", "entryPoint", "aggregator", "programId", "now"];

/**
 * The `InvalidHeader(field)` that `submitBatch` would raise for `header` in `context`, in the order of `_checkHeader`,
 * or `undefined` when the header passes it. The registration window is
 * `now < validUntil <= now + STARK_MAX_BATCH_TTL`.
 *
 * Only widths and shape are checked before the rules, so every field number can be reported. A header that passes
 * can still be refused with `BatchAlreadySubmitted(headerHash)` when `batches(headerHash).opCount` is not zero: read
 * `batches(hashStarkBatchHeader(header))` to know.
 */
export function starkHeaderRejection(header: StarkBatchHeaderParams, context: StarkRegistrationContext): StarkHeaderField | undefined {
  const h = parseHeader(header, "header");
  const record = readPlainObject(context, CONTEXT_FIELDS, "context", "a registration context");
  const chainId = toUint(record["chainId"], 256, "context.chainId");
  const entryPoint = requireAddress(record["entryPoint"], "context.entryPoint");
  const aggregator = requireAddress(record["aggregator"], "context.aggregator");
  const programId = requireWord(record["programId"], "context.programId");
  const now = toUint(record["now"], 256, "context.now");
  if (h.version !== STARK_HEADER_VERSION) return 1;
  if (h.chainId !== chainId) return 2;
  if (h.entryPoint !== entryPoint) return 3;
  if (h.aggregator !== aggregator) return 4;
  if (h.programId !== programId) return 5;
  if (h.batchSeq === 0n) return 6;
  if (h.opCount === 0 || h.opCount > STARK_MAX_BATCH_SIZE) return 8;
  if (h.merkleBatchRoot === ZERO_WORD) return 9;
  if (h.validUntil <= now || h.validUntil > now + BigInt(STARK_MAX_BATCH_TTL)) return 10;
  return undefined;
}

// ---------------------------------------------------------------------------------------------------------------
// The per-operation signature.
// ---------------------------------------------------------------------------------------------------------------

/** The per-operation signature carried in `userOp.signature`, as given by a caller. */
export interface StarkPerOpSignatureParams {
  /** The registered header, not zero. */
  readonly headerHash: BytesLike;
  /** A `uint32`, below `2 ** path.length`. */
  readonly leafIndex: UintLike;
  /** The scheme pinned by the aggregator (1 or 3). */
  readonly schemeId: UintLike;
  /** The registered `validUntil` of the batch: a `uint48`, not zero. */
  readonly validUntil: UintLike;
  /** 1 or 2 key ids, the first one not zero, strictly ascending. */
  readonly keyIds: readonly BytesLike[];
  /** At most `STARK_MAX_TREE_DEPTH` siblings. */
  readonly path: readonly BytesLike[];
}

/** The canonical form of a per-operation signature. */
export interface StarkPerOpSignature {
  readonly headerHash: Hex32;
  readonly leafIndex: number;
  readonly schemeId: number;
  readonly validUntil: bigint;
  readonly keyIds: readonly Hex32[];
  readonly path: readonly Hex32[];
}

const SIGNATURE_FIELDS: readonly string[] = ["headerHash", "leafIndex", "schemeId", "validUntil", "keyIds", "path"];

function checkSignatureRules(signature: StarkPerOpSignature, name: string): StarkPerOpSignature {
  if (signature.headerHash === ZERO_WORD) {
    throw new CommitmentError(`${name}.headerHash must not be zero (UnknownBatch)`);
  }
  requireScheme(signature.schemeId, `${name}.schemeId`);
  if (signature.validUntil === 0n) {
    throw new CommitmentError(`${name}.validUntil must not be zero`);
  }
  checkKeyIds(signature.keyIds, `${name}.keyIds`);
  if (signature.path.length > STARK_MAX_TREE_DEPTH) {
    throw new CommitmentError(`${name}.path must have at most ${STARK_MAX_TREE_DEPTH} entries (InvalidPathLength)`);
  }
  if (signature.leafIndex >= 2 ** signature.path.length) {
    throw new CommitmentError(`${name}.leafIndex does not fit a tree of depth ${signature.path.length} (LeafIndexOutOfRange)`);
  }
  return signature;
}

/**
 * The canonical form of a per-operation signature.
 *
 * Refuses a zero header hash, a scheme other than 1 or 3, a zero expiry, a key set that is empty, larger than two,
 * unsorted, duplicated or led by a zero key id, a path longer than 16 and a leaf index that no tree of the path's
 * depth can hold.
 */
export function validateStarkPerOpSignature(signature: StarkPerOpSignatureParams): StarkPerOpSignature {
  const record = readPlainObject(signature, SIGNATURE_FIELDS, "signature", "a per-operation signature");
  return checkSignatureRules(
    {
      headerHash: requireWord(record["headerHash"], "signature.headerHash"),
      leafIndex: requireSmallUint(record["leafIndex"], UINT32_BITS, "signature.leafIndex"),
      schemeId: requireSmallUint(record["schemeId"], 8, "signature.schemeId"),
      validUntil: toUint(record["validUntil"], UINT48_BITS, "signature.validUntil"),
      keyIds: readKeyIds(record["keyIds"], "signature.keyIds"),
      path: readPath(record["path"], "signature.path"),
    },
    "signature",
  );
}

function signatureBytes(signature: StarkPerOpSignature): Uint8Array {
  const pathOffset = STARK_SIGNATURE_HEAD_LENGTH + WORD_LENGTH * (1 + signature.keyIds.length);
  return concatBytes(
    bytes32Word(signature.headerHash),
    uintWord(signature.leafIndex),
    uintWord(signature.schemeId),
    uintWord(signature.validUntil),
    uintWord(STARK_SIGNATURE_HEAD_LENGTH),
    uintWord(pathOffset),
    wordArrayTail(signature.keyIds),
    wordArrayTail(signature.path),
  );
}

/**
 * `abi.encode(bytes32 headerHash, uint32 leafIndex, uint8 schemeId, uint48 validUntil, bytes32[] keyIds,
 * bytes32[] path)`: `224 + 32 * keyIds.length + 32 + 32 * path.length` bytes, 832 for two keys at depth 16.
 */
export function encodeStarkPerOpSignature(signature: StarkPerOpSignatureParams): Hex {
  return bytesToHex(signatureBytes(validateStarkPerOpSignature(signature)));
}

/** The reason code of `MalformedSignature(uint8 reason)`. */
export type StarkMalformedReason = 1 | 2 | 3 | 4 | 5 | 6 | 7;

type RawSignature =
  | { readonly ok: true; readonly signature: StarkPerOpSignature }
  | { readonly ok: false; readonly error: "MalformedSignature"; readonly reason: StarkMalformedReason }
  | { readonly ok: false; readonly error: "InvalidKeySet" | "InvalidPathLength" };

/** The options of a reader of `userOp.signature`. */
export interface StarkSignatureOptions {
  /** `SIG_PREFIX_LENGTH` of the aggregator: the bytes of account envelope skipped before the signature. 0 by default. */
  readonly sigPrefixLength?: UintLike;
}

function prefixOption(options: unknown): number {
  if (options === undefined) return 0;
  const record = readPlainObject(options, ["sigPrefixLength"], "options", "the signature options");
  return record["sigPrefixLength"] === undefined ? 0 : requireSmallUint(record["sigPrefixLength"], 16, "options.sigPrefixLength");
}

/**
 * `_decode` of the aggregator: skip the envelope, then accept only the canonical ABI framing, with its reason codes.
 * Reason 1 covers a signature shorter than the envelope and the static head together.
 */
function decodeRawSignature(full: Uint8Array, prefix: number): RawSignature {
  const fail = (reason: StarkMalformedReason): RawSignature => ({ ok: false, error: "MalformedSignature", reason });
  if (full.length < prefix + STARK_SIGNATURE_HEAD_LENGTH) return fail(1);
  const bytes = full.subarray(prefix);
  const reader = new AbiReader(bytes, "signature");
  const length = BigInt(bytes.length);
  const word = (offset: bigint): bigint => reader.big(Number(offset));
  const head = BigInt(STARK_SIGNATURE_HEAD_LENGTH);
  if (word(128n) !== head) return fail(2);
  if (length < head + 32n) return fail(3);
  const keyCount = word(192n);
  if (keyCount > (length - 224n) / 32n) return fail(3);
  const pathOffset = 224n + keyCount * 32n;
  if (word(160n) !== pathOffset) return fail(4);
  if (length < pathOffset + 32n) return fail(5);
  const pathCount = word(pathOffset);
  if (pathCount > (length - pathOffset - 32n) / 32n) return fail(5);
  if (length !== pathOffset + 32n + pathCount * 32n) return fail(6);
  const leafIndex = word(32n);
  const schemeId = word(64n);
  const validUntil = word(96n);
  if (leafIndex >> 32n !== 0n || schemeId >> 8n !== 0n || validUntil >> 48n !== 0n) return fail(7);
  // Solidity checks both counts after framing and before allocating either array.
  if (keyCount === 0n || keyCount > BigInt(STARK_MAX_SIGNERS)) return { ok: false, error: "InvalidKeySet" };
  if (pathCount > BigInt(STARK_MAX_TREE_DEPTH)) return { ok: false, error: "InvalidPathLength" };
  const words = (start: bigint, count: bigint): Hex32[] =>
    Array.from({ length: Number(count) }, (_, index) => reader.bytes32(Number(start) + WORD_LENGTH * index));
  return {
    ok: true,
    signature: {
      headerHash: reader.bytes32(0),
      leafIndex: Number(leafIndex),
      schemeId: Number(schemeId),
      validUntil,
      keyIds: words(224n, keyCount),
      path: words(pathOffset + 32n, pathCount),
    },
  };
}

/**
 * Decode a per-operation signature, accepting only its canonical ABI encoding. With `options.sigPrefixLength`, the
 * account envelope that precedes it is skipped unread.
 *
 * Framing errors are `CodecError` carrying the aggregator's `MalformedSignature(reason)` code: 1 short head, 2 keyIds
 * offset, 3 keyIds length, 4 path offset, 5 path length, 6 total length, 7 dirty high bits. A well-formed signature
 * is then held to every rule of `validateStarkPerOpSignature`.
 */
export function decodeStarkPerOpSignature(signature: BytesLike, options?: StarkSignatureOptions): StarkPerOpSignature {
  const raw = decodeRawSignature(requireBytes(signature, "signature"), prefixOption(options));
  if (!raw.ok) {
    if (raw.error === "MalformedSignature") {
      throw new CodecError(`signature is not canonically encoded (MalformedSignature(${raw.reason}))`);
    }
    if (raw.error === "InvalidKeySet") throw new CommitmentError("signature must have one or two key ids (InvalidKeySet)");
    throw new CommitmentError("signature path exceeds the maximum depth (InvalidPathLength)");
  }
  return checkSignatureRules(raw.signature, "signature");
}

/**
 * `userOp.signature` of an account with an envelope: `envelope || encodeStarkPerOpSignature(signature)`. The envelope
 * must be exactly `SIG_PREFIX_LENGTH` bytes; only the account interprets it.
 */
export function encodeStarkUserOpSignature(envelope: BytesLike, signature: StarkPerOpSignatureParams): Hex {
  const prefix = requireBytes(envelope, "envelope");
  if (prefix.length > STARK_MAX_SIG_PREFIX_LENGTH) {
    throw new CodecError(`envelope must be at most ${STARK_MAX_SIG_PREFIX_LENGTH} bytes, got ${prefix.length}`);
  }
  return bytesToHex(concatBytes(prefix, signatureBytes(validateStarkPerOpSignature(signature))));
}

// ---------------------------------------------------------------------------------------------------------------
// Off-chain replay of `_verifyPerOp`.
// ---------------------------------------------------------------------------------------------------------------

/** A stored `BatchRecord`, as answered by `batches(headerHash)`. */
export interface StarkBatchRecordParams {
  readonly merkleBatchRoot: BytesLike;
  readonly opCount: UintLike;
  readonly validUntil: UintLike;
}

/** The canonical form of a stored `BatchRecord`. */
export interface StarkBatchRecord {
  readonly merkleBatchRoot: Hex32;
  readonly opCount: number;
  readonly validUntil: bigint;
}

/** The custom error that `_verifyPerOp` would raise. */
export type StarkPerOpError =
  | "MalformedSignature"
  | "HeaderHashMismatch"
  | "UnknownBatch"
  | "ValidUntilMismatch"
  | "LeafIndexOutOfRange"
  | "UnsupportedScheme"
  | "InvalidKeySet"
  | "InvalidPathLength"
  | "MerkleRootMismatch";

/** The inputs of `verifyStarkPerOp`. */
export interface VerifyStarkPerOpParams {
  /** The operation with its per-operation signature. */
  readonly userOp: PackedUserOperation;
  /** `block.chainid`. */
  readonly chainId: UintLike;
  /** The pinned EntryPoint v0.7; `ENTRYPOINT` when omitted. */
  readonly entryPoint?: string;
  /** The stored record of the signature's header hash; all zero for an unknown header. */
  readonly record: StarkBatchRecordParams;
  /** When given, the signature's header hash must equal it, as under `validateSignatures`. */
  readonly expectedHeaderHash?: BytesLike;
  /** Aggregator SCHEME_ID. Defaults to 1 for existing SLH-DSA deployments. */
  readonly expectedSchemeId?: UintLike;
  /** `SIG_PREFIX_LENGTH` of the aggregator; 0 when omitted. */
  readonly sigPrefixLength?: UintLike;
}

/** The outcome of `verifyStarkPerOp`. */
export type StarkPerOpVerification =
  | {
      readonly ok: true;
      readonly signature: StarkPerOpSignature;
      readonly userOpHash: Hex32;
      readonly opLeaf: Hex32;
      /** What `validateUserOpSignature` returns: `userOp.signature` unchanged, envelope included. */
      readonly replacementSignature: Hex;
    }
  | {
      readonly ok: false;
      readonly error: StarkPerOpError;
      /** The reason code, for `MalformedSignature` only. */
      readonly reason?: StarkMalformedReason;
    };

/**
 * Replay `_verifyPerOp` of the aggregator off chain, in its exact order, without reading any timestamp:
 *
 * 1. `_decode`: skip the envelope, check the framing (`MalformedSignature(1..7)`), then bound both arrays: 1 or 2
 *    key ids (`InvalidKeySet`) and at most 16 siblings (`InvalidPathLength`);
 * 2. under `validateSignatures`, the header hash (`HeaderHashMismatch`);
 * 3. a registered record, `opCount != 0` (`UnknownBatch`); the exact `validUntil` (`ValidUntilMismatch`); the leaf
 *    index (`LeafIndexOutOfRange`); the scheme (`UnsupportedScheme`); a nonzero first key id and two key ids
 *    strictly ascending (`InvalidKeySet`); the path length `ceil(log2(opCount))` (`InvalidPathLength`); the Merkle
 *    root (`MerkleRootMismatch`).
 *
 * Malformed arguments of the caller (not of the signature) are `CodecError`.
 *
 * A success proves membership in a registered batch only. The aggregator does not check that the key ids belong to
 * `userOp.sender`: the account validator must compare them, and the scheme, with the account's enrolled signer set.
 */
export function verifyStarkPerOp(params: VerifyStarkPerOpParams): StarkPerOpVerification {
  const record = readPlainObject(
    params,
    ["userOp", "chainId", "entryPoint", "record", "expectedHeaderHash", "expectedSchemeId", "sigPrefixLength"],
    "params",
    "verifyStarkPerOp",
  );
  const userOp = readUserOperation(record["userOp"], "params.userOp");
  const chainId = toUint(record["chainId"], 256, "params.chainId");
  if (chainId === 0n) {
    throw new CodecError("params.chainId must be at least 1");
  }
  const entryPoint = record["entryPoint"] === undefined ? ENTRYPOINT : requireAddress(record["entryPoint"], "params.entryPoint");
  const stored = readBatchRecord(record["record"], "params.record");
  const expectedSchemeId = expectedStarkScheme(record["expectedSchemeId"]);
  const expected = record["expectedHeaderHash"] === undefined ? undefined : requireWord(record["expectedHeaderHash"], "params.expectedHeaderHash");
  const prefix = record["sigPrefixLength"] === undefined ? 0 : requireSmallUint(record["sigPrefixLength"], 16, "params.sigPrefixLength");

  const raw = decodeRawSignature(requireBytes(userOp.signature, "params.userOp.signature"), prefix);
  if (!raw.ok) return raw;
  const s = raw.signature;
  const keyCount = s.keyIds.length;
  if (expected !== undefined && s.headerHash !== expected) return { ok: false, error: "HeaderHashMismatch" };
  if (stored.opCount === 0) return { ok: false, error: "UnknownBatch" };
  if (s.validUntil !== stored.validUntil) return { ok: false, error: "ValidUntilMismatch" };
  if (s.leafIndex >= stored.opCount) return { ok: false, error: "LeafIndexOutOfRange" };
  if (s.schemeId !== expectedSchemeId) return { ok: false, error: "UnsupportedScheme" };
  if (s.keyIds[0] === ZERO_WORD || (keyCount === 2 && (s.keyIds[0] as Hex32) >= (s.keyIds[1] as Hex32))) {
    return { ok: false, error: "InvalidKeySet" };
  }
  if (s.path.length !== depthOf(stored.opCount)) return { ok: false, error: "InvalidPathLength" };

  const userOpHash = computeUserOpHash(userOp, chainId, entryPoint);
  const opLeaf = opLeafOf(userOpHash, userOp.sender, userOp.nonce, s.schemeId, keyCount, keySetHashOf(s.keyIds));
  if (foldPath(starkLeafNode(opLeaf), s.leafIndex, s.path) !== stored.merkleBatchRoot) {
    return { ok: false, error: "MerkleRootMismatch" };
  }
  return { ok: true, signature: s, userOpHash, opLeaf, replacementSignature: userOp.signature };
}

export { verifyStarkPerOp as verifyStarkPerOpSignature };

/** A stored record: all zero for an unknown header; a registered one always has `opCount` and `validUntil` set. */
function readBatchRecord(value: unknown, name: string): StarkBatchRecord {
  const record = readPlainObject(value, ["merkleBatchRoot", "opCount", "validUntil"], name, "a batch record");
  const stored = {
    merkleBatchRoot: requireWord(record["merkleBatchRoot"], `${name}.merkleBatchRoot`),
    opCount: requireSmallUint(record["opCount"], UINT32_BITS, `${name}.opCount`),
    validUntil: toUint(record["validUntil"], UINT48_BITS, `${name}.validUntil`),
  };
  if (stored.opCount !== 0) {
    requireOpCount(stored.opCount, `${name}.opCount`);
    if (stored.validUntil === 0n || stored.merkleBatchRoot === ZERO_WORD) {
      throw new CommitmentError(`${name} is not a registered record: submitBatch requires a nonzero root and validUntil`);
    }
  }
  return stored;
}

// ---------------------------------------------------------------------------------------------------------------
// ERC-7766 execution groups.
// ---------------------------------------------------------------------------------------------------------------

const NONCE_SEQUENCE_MASK = (1n << 64n) - 1n;

/**
 * Check one execution group of `handleAggregatedOps` before it is sent, and return its common header hash.
 *
 * Each operation must occupy a distinct leaf of the same batch, with a common expiry and path depth.
 * Operations sharing a `(sender, nonceKey)` must have consecutive sequence numbers in group order.
 * Use `verifyStarkPerOp` with the registered record to check membership and the exact batch bounds.
 */
export function checkStarkExecutionGroup(userOps: readonly PackedUserOperation[], options?: StarkSignatureOptions): Hex32 {
  return checkGroup(readOps(userOps, "userOps"), prefixOption(options));
}

/** Check the same canonical operations that the calldata encoders will serialize. */
function checkGroup(ops: readonly PackedUserOperation[], prefix: number): Hex32 {
  let first: StarkPerOpSignature | undefined;
  const positions = new Set<number>();
  const lastSequence = new Map<string, bigint>();
  for (const [index, op] of ops.entries()) {
    const signature = decodeStarkPerOpSignature(op.signature, { sigPrefixLength: prefix });
    first ??= signature;
    if (signature.headerHash !== first.headerHash) {
      throw new CommitmentError(`userOps[${index}] references another header than userOps[0] (HeaderHashMismatch)`);
    }
    if (signature.schemeId !== first.schemeId) {
      throw new CommitmentError(`userOps[${index}] has a different scheme (UnsupportedScheme)`);
    }
    if (signature.validUntil !== first.validUntil) {
      throw new CommitmentError(`userOps[${index}] has a different expiry (ValidUntilMismatch)`);
    }
    if (signature.path.length !== first.path.length) {
      throw new CommitmentError(`userOps[${index}] has a different tree depth (InvalidPathLength)`);
    }
    const key = `${op.sender}:${(op.nonce >> 64n).toString(16)}`;
    const sequence = op.nonce & NONCE_SEQUENCE_MASK;
    const previous = lastSequence.get(key);
    if (previous !== undefined) {
      if (sequence === previous) {
        throw new CommitmentError(`userOps[${index}] repeats the (sender, nonce) of an earlier operation`);
      }
      if (sequence !== previous + 1n) {
        throw new CommitmentError(`userOps[${index}] is out of nonce order for its (sender, nonceKey): expected sequence ${previous + 1n}`);
      }
    }
    lastSequence.set(key, sequence);
    if (positions.has(signature.leafIndex)) {
      throw new CommitmentError(`userOps[${index}] repeats leaf index ${signature.leafIndex}`);
    }
    positions.add(signature.leafIndex);
  }
  if (first === undefined) throw new CommitmentError("userOps must not be empty (EmptyUserOps)");
  return first.headerHash;
}

function readOps(value: unknown, name: string): readonly PackedUserOperation[] {
  const items = readPlainArray(value, name, STARK_MAX_BATCH_SIZE);
  return items.map((item, index) => readUserOperation(item, `${name}[${index}]`));
}

/** `UserOpsPerAggregator.signature = abi.encode(bytes32 headerHash)`: exactly 32 bytes. */
export function encodeStarkAggregatedSignature(headerHash: BytesLike): Hex {
  const hash = requireWord(headerHash, "headerHash");
  if (hash === ZERO_WORD) {
    throw new CommitmentError("headerHash must not be zero");
  }
  return hash;
}

/** The header hash of an aggregated signature of exactly 32 bytes (`InvalidAggregatedSignature` otherwise). */
export function decodeStarkAggregatedSignature(signature: BytesLike): Hex32 {
  const bytes = requireBytes(signature, "signature");
  if (bytes.length !== WORD_LENGTH) {
    throw new CodecError(`signature must be exactly 32 bytes, got ${bytes.length} (InvalidAggregatedSignature)`);
  }
  return encodeStarkAggregatedSignature(bytes);
}

/** `checkStarkExecutionGroup(userOps)`, then `encodeStarkAggregatedSignature` of its header hash. */
export function buildStarkAggregatedSignature(userOps: readonly PackedUserOperation[], options?: StarkSignatureOptions): Hex {
  return encodeStarkAggregatedSignature(checkStarkExecutionGroup(userOps, options));
}

// ---------------------------------------------------------------------------------------------------------------
// Calldata.
// ---------------------------------------------------------------------------------------------------------------

/** The arguments of `submitBatch`. */
export interface StarkSubmitBatchParams {
  readonly header: StarkBatchHeaderParams;
  /** The proof, not empty. */
  readonly proof: BytesLike;
}

/** The decoded arguments of `submitBatch`. */
export interface StarkSubmitBatchCall {
  readonly header: StarkBatchHeader;
  readonly proof: Hex;
}

const HEADER_LENGTH = STARK_PUBLIC_VALUES_LENGTH;

function requireProof(value: unknown, name: string): Uint8Array {
  const proof = requireBytes(value, name);
  if (proof.length === 0) {
    throw new CommitmentError(`${name} must not be empty`);
  }
  return proof;
}

/** `submitBatch(header, proof)`: the selector, the 11 static header words, the proof offset (384) and the proof. */
export function encodeStarkSubmitBatchCalldata(params: StarkSubmitBatchParams): Hex {
  const record = readPlainObject(params, ["header", "proof"], "params", "submitBatch");
  const header = validateStarkBatchHeader(record["header"] as StarkBatchHeaderParams);
  const proof = requireProof(record["proof"], "params.proof");
  return bytesToHex(
    concatBytes(
      selectorBytes(STARK_SUBMIT_BATCH_SELECTOR),
      headerWords(header),
      uintWord(HEADER_LENGTH + WORD_LENGTH),
      bytesTail(proof),
    ),
  );
}

/** Decode canonical `submitBatch` calldata: exact offsets, exact length, zero padding, a valid header. */
export function decodeStarkSubmitBatchCalldata(data: BytesLike): StarkSubmitBatchCall {
  const body = calldataBody(data, STARK_SUBMIT_BATCH_SELECTOR, "calldata");
  const reader = new AbiReader(body, "calldata");
  const header = readHeaderWords(reader, 0, "calldata.header");
  const { bytes, end } = reader.dynamicBytes(HEADER_LENGTH, HEADER_LENGTH + WORD_LENGTH, "proof");
  if (end !== body.length) {
    throw new CodecError("calldata has trailing bytes");
  }
  return { header, proof: bytesToHex(requireProof(bytes, "calldata.proof")) };
}

/** The arguments of the `IStarkBatchVerifier.verifyProof` call that `submitBatch` makes. */
export interface StarkVerifyProofParams {
  /** `PROGRAM_ID` of the aggregator, not zero. */
  readonly programId: BytesLike;
  /** The header whose `abi.encode` is the public values. Its own `programId` must equal `programId`. */
  readonly header: StarkBatchHeaderParams;
  /** The proof, not empty. */
  readonly proof: BytesLike;
}

/** The decoded arguments of `verifyProof`. */
export interface StarkVerifyProofCall {
  readonly publicInputsHash: Hex32;
  readonly proof: Hex;
}

/**
 * `verifyProof(publicInputsHash(header), proof)`: the staticcall of `submitBatch`, which accepts only exactly 32
 * bytes of ABI `true` in return. A header whose `programId` is not the aggregator's is refused before the call
 * (`InvalidHeader(5)`), and so it is here.
 */
export function encodeStarkVerifyProofCalldata(params: StarkVerifyProofParams): Hex {
  const record = readPlainObject(params, ["programId", "header", "proof"], "params", "verifyProof");
  const programId = requireProgramId(record["programId"], "params.programId");
  const header = validateStarkBatchHeader(record["header"] as StarkBatchHeaderParams);
  if (header.programId !== programId) {
    throw new CommitmentError("params.header.programId must equal params.programId (InvalidHeader(5))");
  }
  const proof = requireProof(record["proof"], "params.proof");
  return bytesToHex(
    concatBytes(
      selectorBytes(STARK_VERIFY_PROOF_SELECTOR),
      bytes32Word(publicInputsHashOf(programId, header)),
      uintWord(2 * WORD_LENGTH),
      bytesTail(proof),
    ),
  );
}

/** Decode canonical `verifyProof` calldata: exact offset, exact length, zero padding, a non-empty proof. */
export function decodeStarkVerifyProofCalldata(data: BytesLike): StarkVerifyProofCall {
  const body = calldataBody(data, STARK_VERIFY_PROOF_SELECTOR, "calldata");
  const reader = new AbiReader(body, "calldata");
  const publicInputsHash = reader.bytes32(0);
  const proof = reader.dynamicBytes(WORD_LENGTH, 2 * WORD_LENGTH, "proof");
  if (proof.end !== body.length) {
    throw new CodecError("calldata has trailing bytes");
  }
  return { publicInputsHash, proof: bytesToHex(requireProof(proof.bytes, "calldata.proof")) };
}

/** True only for the answer that `submitBatch` accepts from the verifier: exactly one word equal to 1. */
export function isStarkVerifierAcceptance(returnData: BytesLike): boolean {
  const bytes = requireBytes(returnData, "returnData");
  return bytes.length === WORD_LENGTH && bytesToHex(bytes) === bytesToHex(uintWord(1));
}

/** `batches(headerHash)`. */
export function encodeStarkBatchesCalldata(headerHash: BytesLike): Hex {
  return bytesToHex(concatBytes(selectorBytes(STARK_BATCHES_SELECTOR), bytes32Word(requireWord(headerHash, "headerHash"))));
}

/** The answer of `batches(headerHash)`: exactly three canonical words. An all-zero record is an unknown header. */
export function decodeStarkBatchRecord(returnData: BytesLike): StarkBatchRecord {
  const bytes = requireBytes(returnData, "returnData", 3 * WORD_LENGTH);
  const reader = new AbiReader(bytes, "returnData");
  return {
    merkleBatchRoot: reader.bytes32(0),
    opCount: Number(reader.uint(WORD_LENGTH, UINT32_BITS, "opCount")),
    validUntil: reader.uint(2 * WORD_LENGTH, UINT48_BITS, "validUntil"),
  };
}

function selectorBytes(selector: Hex): Uint8Array {
  return requireBytes(selector, "selector", 4);
}

/** The ABI tuple of a `PackedUserOperation`: nine head words, then the four `bytes` tails. */
function userOpTuple(op: PackedUserOperation): Uint8Array {
  const tails = [op.initCode, op.callData, op.paymasterAndData, op.signature].map((field) => bytesTail(requireBytes(field, "field")));
  const [initCode, callData, paymasterAndData, signature] = tails as [Uint8Array, Uint8Array, Uint8Array, Uint8Array];
  const headLength = 9 * WORD_LENGTH;
  const initOffset = headLength;
  const callOffset = initOffset + initCode.length;
  const paymasterOffset = callOffset + callData.length;
  const signatureOffset = paymasterOffset + paymasterAndData.length;
  return concatBytes(
    addressWord(op.sender),
    uintWord(op.nonce),
    uintWord(initOffset),
    uintWord(callOffset),
    bytes32Word(op.accountGasLimits),
    uintWord(op.preVerificationGas),
    bytes32Word(op.gasFees),
    uintWord(paymasterOffset),
    uintWord(signatureOffset),
    initCode,
    callData,
    paymasterAndData,
    signature,
  );
}

/** An ABI array of dynamic tuples: its length, the offsets of its elements, then the elements. */
function tupleArray(tuples: readonly Uint8Array[]): Uint8Array {
  // A full batch has more offsets and tuples than can be passed as function arguments.
  const headLength = WORD_LENGTH * (1 + tuples.length);
  const out = new Uint8Array(tuples.reduce((size, tuple) => size + tuple.length, headLength));
  out.set(uintWord(tuples.length));
  let cursor = headLength;
  for (const [index, tuple] of tuples.entries()) {
    out.set(uintWord(cursor - WORD_LENGTH), WORD_LENGTH * (1 + index));
    out.set(tuple, cursor);
    cursor += tuple.length;
  }
  return out;
}

/**
 * `validateUserOpSignature(userOp)`. The signature must decode as a canonical per-operation signature after the
 * envelope; the aggregator returns it unchanged once it verifies.
 */
export function encodeStarkValidateUserOpSignatureCalldata(userOp: PackedUserOperation, options?: StarkSignatureOptions): Hex {
  const op = readUserOperation(userOp, "userOp");
  decodeStarkPerOpSignature(op.signature, { sigPrefixLength: prefixOption(options) });
  return bytesToHex(concatBytes(selectorBytes(STARK_VALIDATE_USER_OP_SIGNATURE_SELECTOR), uintWord(WORD_LENGTH), userOpTuple(op)));
}

/** `aggregateSignatures(userOps)` of one execution group that passes `checkStarkExecutionGroup`. */
export function encodeStarkAggregateSignaturesCalldata(userOps: readonly PackedUserOperation[], options?: StarkSignatureOptions): Hex {
  const ops = readOps(userOps, "userOps");
  checkGroup(ops, prefixOption(options));
  return bytesToHex(
    concatBytes(selectorBytes(STARK_AGGREGATE_SIGNATURES_SELECTOR), uintWord(WORD_LENGTH), tupleArray(ops.map(userOpTuple))),
  );
}

/**
 * `validateSignatures(userOps, abi.encode(headerHash))` of one execution group that passes
 * `checkStarkExecutionGroup`; the aggregated signature is derived from the group.
 */
export function encodeStarkValidateSignaturesCalldata(userOps: readonly PackedUserOperation[], options?: StarkSignatureOptions): Hex {
  const ops = readOps(userOps, "userOps");
  const headerHash = checkGroup(ops, prefixOption(options));
  const array = tupleArray(ops.map(userOpTuple));
  return bytesToHex(
    concatBytes(
      selectorBytes(STARK_VALIDATE_SIGNATURES_SELECTOR),
      uintWord(2 * WORD_LENGTH),
      uintWord(2 * WORD_LENGTH + array.length),
      array,
      bytesTail(bytes32Word(headerHash)),
    ),
  );
}
