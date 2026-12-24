// SPDX-License-Identifier: MIT

/**
 * Commitments, canonical ABI encodings and offline preflight for StarkBatchAggregatorV2.
 *
 * The V2 leaf commits to the signed digest: keccak256(abi.encode(OP_TAG_V2, opDigest, 1, signerCount, keySetHash)).
 * The proof's single public input is keccak256(abi.encode(header)). The registration hash adds HEADER_TAG.
 * Per-operation hooks check membership in a registered batch. The account validator authenticates key ownership
 * and EntryPoint enforces expiry. Read the batch record from the configured aggregator at the signature's header hash.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import { type BytesLike, type Hex, type Hex32, type UintLike, WORD_LENGTH, bytesToHex, concatBytes, toUint } from "./bytes.js";
import { ENTRYPOINT, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { type PackedUserOperation, computeUserOpHash } from "./erc4337.js";
import { CodecError, CommitmentError } from "./errors.js";
import {
  type StarkBatchHeader, type StarkBatchHeaderParams, type StarkBatchRecord, type StarkBatchRecordParams,
  type StarkHeaderField, type StarkMerkleProof, type StarkMerkleTree, type StarkOpLeaf,
  type StarkPerOpSignature, type StarkPerOpSignatureParams, type StarkPerOpVerification, type StarkSignatureOptions,
  type StarkSubmitBatchCall, type StarkVerifyProofCall,
  STARK_AGGREGATE_SIGNATURES_SELECTOR, STARK_ERROR_SELECTORS, STARK_ERROR_SIGNATURES, STARK_HASH_HEADER_SELECTOR,
  STARK_HEADER_TAG, STARK_INVALID_HEADER_FIELDS, STARK_MAX_SIGNERS, STARK_MAX_SIG_PREFIX_LENGTH,
  STARK_PUBLIC_INPUTS_HASH_SELECTOR, STARK_PUBLIC_VALUES_LENGTH, STARK_SUBMIT_BATCH_SELECTOR, STARK_USER_OP_HASH_SELECTOR,
  STARK_VALIDATE_SIGNATURES_SELECTOR, STARK_VALIDATE_USER_OP_SIGNATURE_SELECTOR, STARK_VERIFY_PROOF_SELECTOR,
  buildStarkMerkleTree, hashStarkOpDigest, starkLeafNode, starkTreeDepth, verifyStarkMerkleProof,
} from "./starkBatch.js";
import {
  SIGNATURE_FIELDS, checkKeyIds, checkStarkGroup, decodeRawSignature, headerWords, keySetHashOf, parseHeader,
  prefixOption, readHeaderTuple, readKeyIds, readPath, readStarkOps, selectorBytes, signatureBytes, tupleArray, userOpTuple,
} from "./starkBatchAbi.js";
import {
  AbiReader, bytes32Word, bytesTail, calldataBody, hashText, readPlainArray, readPlainObject,
  readUserOperation, requireAddress, requireBytes, requireSmallUint, requireWord, selectorOf, uintWord,
} from "./strict.js";
import { requireChainId } from "./support.js";

export {
  type StarkBatchHeader as StarkV2BatchHeader,
  type StarkBatchHeaderParams as StarkV2BatchHeaderParams,
  type StarkBatchRecord as StarkV2BatchRecord,
  type StarkBatchRecordParams as StarkV2BatchRecordParams,
  type StarkHeaderField as StarkV2HeaderField,
  type StarkMalformedReason as StarkV2MalformedReason,
  type StarkMerkleProof as StarkV2MerkleProof,
  type StarkMerkleTree as StarkV2MerkleTree,
  type StarkOpLeaf as StarkV2OpLeaf,
  type StarkPerOpError as StarkV2PerOpError,
  type StarkPerOpSignature as StarkV2PerOpSignature,
  type StarkPerOpSignatureParams as StarkV2PerOpSignatureParams,
  type StarkPerOpVerification as StarkV2PerOpVerification,
  type StarkSignatureOptions as StarkV2SignatureOptions,
  type StarkSubmitBatchCall as StarkV2SubmitBatchCall,
  type StarkVerifyProofCall as StarkV2VerifyProofCall,
  STARK_AGGREGATE_SIGNATURES_SELECTOR as STARK_V2_AGGREGATE_SIGNATURES_SELECTOR,
  STARK_BATCHES_SELECTOR as STARK_V2_BATCHES_SELECTOR,
  STARK_BATCH_HEADER_ABI as STARK_V2_BATCH_HEADER_ABI,
  STARK_BATCH_SUBMITTED_TOPIC as STARK_V2_BATCH_SUBMITTED_TOPIC,
  STARK_HASH_HEADER_SELECTOR as STARK_V2_HASH_HEADER_SELECTOR,
  STARK_HEADER_TAG as STARK_V2_HEADER_TAG,
  STARK_INVALID_HEADER_FIELDS as STARK_V2_INVALID_HEADER_FIELDS,
  STARK_MAX_SIGNERS as STARK_V2_MAX_SIGNERS,
  STARK_MAX_SIG_PREFIX_LENGTH as STARK_V2_MAX_SIG_PREFIX_LENGTH,
  STARK_PUBLIC_INPUTS_HASH_SELECTOR as STARK_V2_PUBLIC_INPUTS_HASH_SELECTOR,
  STARK_PUBLIC_VALUES_LENGTH as STARK_V2_PUBLIC_VALUES_LENGTH,
  STARK_SIGNATURE_HEAD_LENGTH as STARK_V2_SIGNATURE_HEAD_LENGTH,
  STARK_SIG_PREFIX_LENGTH_7579 as STARK_V2_SIG_PREFIX_LENGTH_7579,
  STARK_SIG_PREFIX_LENGTH_SELECTOR as STARK_V2_SIG_PREFIX_LENGTH_SELECTOR,
  STARK_SIG_TAG as STARK_V2_SIG_TAG,
  STARK_SUBMIT_BATCH_SELECTOR as STARK_V2_SUBMIT_BATCH_SELECTOR,
  STARK_USER_OP_HASH_SELECTOR as STARK_V2_USER_OP_HASH_SELECTOR,
  STARK_VALIDATE_SIGNATURES_SELECTOR as STARK_V2_VALIDATE_SIGNATURES_SELECTOR,
  STARK_VALIDATE_USER_OP_SIGNATURE_SELECTOR as STARK_V2_VALIDATE_USER_OP_SIGNATURE_SELECTOR,
  STARK_VERIFY_PROOF_SELECTOR as STARK_V2_VERIFY_PROOF_SELECTOR,
  decodeStarkBatchRecord as decodeStarkV2BatchRecord,
  encodeStarkBatchesCalldata as encodeStarkV2BatchesCalldata,
  hashStarkKeyId as hashStarkV2KeyId,
  hashStarkKeySet as hashStarkV2KeySet,
  hashStarkOpDigest as hashStarkV2OpDigest,
  isStarkVerifierAcceptance as isStarkV2VerifierAcceptance,
  starkInnerNode as starkV2InnerNode,
  starkLeafNode as starkV2LeafNode,
} from "./starkBatch.js";

export const STARK_V2_OP_TAG: Hex32 = hashText("glaux.stark.op.v2");
export const STARK_V2_PROGRAM_ID: Hex32 = hashText("glaux.slh.sha2_128s.stark.v1.scheme1");
export const STARK_V2_HEADER_VERSION = 2;
export const STARK_V2_MAX_TREE_DEPTH = 7;
export const STARK_V2_MAX_BATCH_SIZE = 2 ** STARK_V2_MAX_TREE_DEPTH;
export const STARK_V2_MAX_BATCH_TTL = 7 * 24 * 60 * 60;

/** Pure SLH-DSA-SHA2-128s with an empty context. */
export const STARK_V2_SCHEME_ID = 1;

export const STARK_V2_GETTER_SELECTORS = Object.freeze({
  OP_TAG_V2: selectorOf("OP_TAG_V2()"),
  HEADER_TAG: selectorOf("HEADER_TAG()"),
  SIG_TAG: selectorOf("SIG_TAG()"),
  HEADER_VERSION: selectorOf("HEADER_VERSION()"),
  MAX_BATCH_SIZE: selectorOf("MAX_BATCH_SIZE()"),
  MAX_BATCH_TTL: selectorOf("MAX_BATCH_TTL()"),
  SCHEME_ID: selectorOf("SCHEME_ID()"),
  PROGRAM_ID: selectorOf("PROGRAM_ID()"),
  ENTRY_POINT: selectorOf("ENTRY_POINT()"),
  VERIFIER: selectorOf("VERIFIER()"),
  VERIFIER_HASH: selectorOf("VERIFIER_HASH()"),
  SIG_PREFIX_LENGTH: selectorOf("SIG_PREFIX_LENGTH()"),
});

const BATCH_ALREADY_SUBMITTED = "BatchAlreadySubmitted(bytes32)";
export const STARK_V2_ERROR_SIGNATURES = Object.freeze({
  ...STARK_ERROR_SIGNATURES,
  BatchAlreadySubmitted: BATCH_ALREADY_SUBMITTED,
} as const);
export const STARK_V2_ERROR_SELECTORS = Object.freeze({
  ...STARK_ERROR_SELECTORS,
  BatchAlreadySubmitted: selectorOf(BATCH_ALREADY_SUBMITTED),
});

// Operation commitments and Merkle paths.

export interface StarkV2OpCommitment {
  readonly userOpHash: BytesLike;
  readonly signerCount: UintLike;
  readonly keySetHash: BytesLike;
}

function opLeafOf(opDigest: Hex32, signerCount: number, keySetHash: Hex32): Hex32 {
  return bytesToHex(keccak_256(concatBytes(
    bytes32Word(STARK_V2_OP_TAG),
    bytes32Word(opDigest),
    uintWord(STARK_V2_SCHEME_ID),
    uintWord(signerCount),
    bytes32Word(keySetHash),
  )));
}

/** Recreate the V2 operation leaf from its key-set commitment. */
export function hashStarkV2OpLeaf(commitment: StarkV2OpCommitment): Hex32 {
  const record = readPlainObject(commitment, ["userOpHash", "signerCount", "keySetHash"], "commitment", "a STARK V2 operation commitment");
  const userOpHash = requireWord(record["userOpHash"], "commitment.userOpHash");
  const keySetHash = requireWord(record["keySetHash"], "commitment.keySetHash");
  const signerCount = requireSmallUint(record["signerCount"], 8, "commitment.signerCount");
  if (signerCount < 1 || signerCount > STARK_MAX_SIGNERS) {
    throw new CommitmentError("commitment.signerCount must be one or two");
  }
  return opLeafOf(hashStarkOpDigest(userOpHash, keySetHash), signerCount, keySetHash);
}

export interface BuildStarkV2OpLeafParams {
  readonly userOp: PackedUserOperation;
  readonly chainId: UintLike;
  /** The aggregator's EntryPoint v0.7. Defaults to the canonical deployment. */
  readonly entryPoint?: string;
  readonly keyIds: readonly BytesLike[];
}

function leafFromKeys(userOpHash: Hex32, keyIds: readonly Hex32[]): StarkOpLeaf {
  const keySetHash = keySetHashOf(keyIds);
  const opDigest = hashStarkOpDigest(userOpHash, keySetHash);
  const opLeaf = opLeafOf(opDigest, keyIds.length, keySetHash);
  return { userOpHash, keyIds, keySetHash, opDigest, opLeaf, leafNode: starkLeafNode(opLeaf) };
}

/** The EntryPoint v0.7 hash used by the aggregator. The operation signature is excluded. */
export function hashStarkV2UserOp(userOp: PackedUserOperation, chainId: UintLike, entryPoint: string = ENTRYPOINT): Hex32 {
  return computeUserOpHash(readUserOperation(userOp, "userOp"), chainId, requireAddress(entryPoint, "entryPoint"));
}

export function buildStarkV2OpLeaf(params: BuildStarkV2OpLeafParams): StarkOpLeaf {
  const record = readPlainObject(params, ["userOp", "chainId", "entryPoint", "keyIds"], "params", "buildStarkV2OpLeaf");
  const userOp = readUserOperation(record["userOp"], "params.userOp");
  const chainId = requireChainId(record["chainId"], "params.chainId");
  const entryPoint = record["entryPoint"] === undefined ? ENTRYPOINT : requireAddress(record["entryPoint"], "params.entryPoint");
  return leafFromKeys(computeUserOpHash(userOp, chainId, entryPoint), readKeyIds(record["keyIds"], "params.keyIds"));
}

export function starkV2TreeDepth(opCount: UintLike): number {
  const count = requireSmallUint(opCount, 32, "opCount");
  if (count === 0 || count > STARK_V2_MAX_BATCH_SIZE) {
    throw new CommitmentError(`opCount must be 1 to ${STARK_V2_MAX_BATCH_SIZE}`);
  }
  return starkTreeDepth(count);
}

/** Build the batch tree in operation order, padding its leaf level with zero words. */
export function buildStarkV2MerkleTree(opLeaves: readonly BytesLike[]): StarkMerkleTree {
  const leaves = readPlainArray(opLeaves, "opLeaves", STARK_V2_MAX_BATCH_SIZE);
  if (leaves.length === 0) {
    throw new CommitmentError(`opLeaves.length must be 1 to ${STARK_V2_MAX_BATCH_SIZE}, got 0`);
  }
  return buildStarkMerkleTree(leaves.map((leaf, index) => requireWord(leaf, `opLeaves[${index}]`)));
}

export function verifyStarkV2MerkleProof(proof: StarkMerkleProof): boolean {
  const record = readPlainObject(proof, ["opLeaf", "leafIndex", "path", "opCount", "root"], "proof", "a Merkle proof");
  const opLeaf = requireWord(record["opLeaf"], "proof.opLeaf");
  const leafIndex = requireSmallUint(record["leafIndex"], 32, "proof.leafIndex");
  const path = readPath(record["path"], "proof.path");
  const opCount = requireSmallUint(record["opCount"], 32, "proof.opCount");
  const root = requireWord(record["root"], "proof.root");
  if (opCount === 0 || opCount > STARK_V2_MAX_BATCH_SIZE) {
    throw new CommitmentError(`proof.opCount must be 1 to ${STARK_V2_MAX_BATCH_SIZE}, got ${opCount}`);
  }
  return verifyStarkMerkleProof({ opCount, opLeaf, leafIndex, path, root });
}

// Batch header and registration.

export interface StarkV2RegistrationContext {
  readonly chainId: UintLike;
  readonly entryPoint: string;
  readonly aggregator: string;
  readonly now: UintLike;
}

export interface StarkV2SubmitBatchParams {
  readonly header: StarkBatchHeaderParams;
  /** Opaque bytes passed to the configured verifier. */
  readonly proof: BytesLike;
}

export type StarkV2VerifyProofParams = StarkV2SubmitBatchParams;

/** ABI encoding of the 352-byte static tuple. Use validateStarkV2BatchHeader before submission. */
export function encodeStarkV2BatchHeader(header: StarkBatchHeaderParams): Hex {
  return bytesToHex(headerWords(parseHeader(header, "header")));
}

/** Decode the tuple with canonical integer and address words. */
export function decodeStarkV2BatchHeader(publicValues: BytesLike): StarkBatchHeader {
  const bytes = requireBytes(publicValues, "publicValues", STARK_PUBLIC_VALUES_LENGTH);
  return readHeaderTuple(new AbiReader(bytes, "publicValues"), 0);
}

/** The pure contract view: keccak256(abi.encode(HEADER_TAG, header)). */
export function hashStarkV2BatchHeader(header: StarkBatchHeaderParams): Hex32 {
  return bytesToHex(keccak_256(concatBytes(bytes32Word(STARK_HEADER_TAG), headerWords(parseHeader(header, "header")))));
}

/** The pure contract view: keccak256(abi.encode(header)). */
export function hashStarkV2PublicInputs(header: StarkBatchHeaderParams): Hex32 {
  return bytesToHex(keccak_256(headerWords(parseHeader(header, "header"))));
}

function headerRejection(
  header: StarkBatchHeader, chainId: bigint, entryPoint: string, aggregator: string, now?: bigint,
): StarkHeaderField | undefined {
  if (header.version !== STARK_V2_HEADER_VERSION) return 1;
  if (header.chainId === 0n || header.chainId !== chainId) return 2;
  if (header.entryPoint === ZERO_ADDRESS || header.entryPoint !== entryPoint) return 3;
  if (header.aggregator === ZERO_ADDRESS || header.aggregator !== aggregator) return 4;
  if (header.programId !== STARK_V2_PROGRAM_ID) return 5;
  if (header.batchSeq === 0n) return 6;
  if (header.opCount === 0 || header.opCount > STARK_V2_MAX_BATCH_SIZE) return 8;
  if (header.merkleBatchRoot === ZERO_WORD) return 9;
  if (header.validUntil === 0n) return 10;
  if (now !== undefined && (header.validUntil <= now || header.validUntil > now + BigInt(STARK_V2_MAX_BATCH_TTL))) return 10;
  return undefined;
}

/** The first InvalidHeader field for this chain and block, in contract order. */
export function starkV2HeaderRejection(header: StarkBatchHeaderParams, context: StarkV2RegistrationContext): StarkHeaderField | undefined {
  const h = parseHeader(header, "header");
  const ctx = readPlainObject(context, ["chainId", "entryPoint", "aggregator", "now"], "context", "a registration context");
  return headerRejection(
    h,
    toUint(ctx["chainId"], 256, "context.chainId"),
    requireAddress(ctx["entryPoint"], "context.entryPoint"),
    requireAddress(ctx["aggregator"], "context.aggregator"),
    toUint(ctx["now"], 256, "context.now"),
  );
}

function checkHeaderRules(header: StarkBatchHeader): StarkBatchHeader {
  const field = headerRejection(header, header.chainId, header.entryPoint, header.aggregator);
  if (field !== undefined) {
    throw new CommitmentError(`header.${STARK_INVALID_HEADER_FIELDS[field]} is invalid (InvalidHeader(${field}))`);
  }
  return header;
}

/** Check the submission rules that do not require a chain, deployment address or timestamp. */
export function validateStarkV2BatchHeader(header: StarkBatchHeaderParams): StarkBatchHeader {
  return checkHeaderRules(parseHeader(header, "header"));
}

// Per-operation signatures and offline membership checks.

function checkSignatureRules(signature: StarkPerOpSignature): StarkPerOpSignature {
  if (signature.schemeId !== STARK_V2_SCHEME_ID) {
    throw new CommitmentError("signature.schemeId must be 1 (UnsupportedScheme)");
  }
  if (signature.validUntil === 0n) {
    throw new CommitmentError("signature.validUntil must not be zero (ValidUntilMismatch)");
  }
  checkKeyIds(signature.keyIds, "signature.keyIds");
  if (signature.path.length > STARK_V2_MAX_TREE_DEPTH) {
    throw new CommitmentError("signature path exceeds the maximum depth (InvalidPathLength)");
  }
  if (signature.leafIndex >= 2 ** signature.path.length) {
    throw new CommitmentError("signature leaf index does not fit the path depth (LeafIndexOutOfRange)");
  }
  return signature;
}

export function validateStarkV2PerOpSignature(signature: StarkPerOpSignatureParams): StarkPerOpSignature {
  const record = readPlainObject(signature, SIGNATURE_FIELDS, "signature", "a per-operation signature");
  return checkSignatureRules({
    headerHash: requireWord(record["headerHash"], "signature.headerHash"),
    leafIndex: requireSmallUint(record["leafIndex"], 32, "signature.leafIndex"),
    schemeId: requireSmallUint(record["schemeId"], 8, "signature.schemeId"),
    validUntil: toUint(record["validUntil"], 48, "signature.validUntil"),
    keyIds: readKeyIds(record["keyIds"], "signature.keyIds"),
    path: readPath(record["path"], "signature.path"),
  });
}

export function encodeStarkV2PerOpSignature(signature: StarkPerOpSignatureParams): Hex {
  return bytesToHex(signatureBytes(validateStarkV2PerOpSignature(signature)));
}

function decodePerOpSignature(signature: BytesLike, prefix: number): StarkPerOpSignature {
  const raw = decodeRawSignature(requireBytes(signature, "signature"), prefix, STARK_V2_MAX_TREE_DEPTH);
  if (raw.ok) return checkSignatureRules(raw.signature);
  if (raw.error === "MalformedSignature") {
    throw new CodecError(`signature is not canonically encoded (MalformedSignature(${raw.reason}))`);
  }
  throw new CommitmentError(`signature has an invalid array length (${raw.error})`);
}

export function decodeStarkV2PerOpSignature(signature: BytesLike, options?: StarkSignatureOptions): StarkPerOpSignature {
  return decodePerOpSignature(signature, prefixOption(options));
}

/** The opaque envelope must match the aggregator's configured SIG_PREFIX_LENGTH. */
export function encodeStarkV2UserOpSignature(envelope: BytesLike, signature: StarkPerOpSignatureParams): Hex {
  const prefix = requireBytes(envelope, "envelope");
  if (prefix.length > STARK_MAX_SIG_PREFIX_LENGTH) {
    throw new CodecError(`envelope must be at most ${STARK_MAX_SIG_PREFIX_LENGTH} bytes`);
  }
  return bytesToHex(concatBytes(prefix, signatureBytes(validateStarkV2PerOpSignature(signature))));
}

export interface VerifyStarkV2PerOpParams {
  readonly userOp: PackedUserOperation;
  readonly chainId: UintLike;
  readonly entryPoint?: string;
  /** The result of batches(signature.headerHash) on this aggregator. */
  readonly record: StarkBatchRecordParams;
  readonly expectedHeaderHash?: BytesLike;
  readonly sigPrefixLength?: UintLike;
}

function readBatchRecord(input: unknown): StarkBatchRecord {
  const record = readPlainObject(input, ["merkleBatchRoot", "opCount", "validUntil"], "params.record", "a batch record");
  const merkleBatchRoot = requireWord(record["merkleBatchRoot"], "params.record.merkleBatchRoot");
  const opCount = requireSmallUint(record["opCount"], 32, "params.record.opCount");
  const validUntil = toUint(record["validUntil"], 48, "params.record.validUntil");
  if (opCount === 0) {
    if (merkleBatchRoot !== ZERO_WORD || validUntil !== 0n) {
      throw new CommitmentError("params.record must be all zero for an unknown batch");
    }
  } else if (opCount > STARK_V2_MAX_BATCH_SIZE || merkleBatchRoot === ZERO_WORD || validUntil === 0n) {
    throw new CommitmentError("params.record requires a valid batch size, nonzero root and nonzero expiry");
  }
  return { merkleBatchRoot, opCount, validUntil };
}

/** Replay _verifyPerOp in contract order using the supplied chain state. */
export function verifyStarkV2PerOp(params: VerifyStarkV2PerOpParams): StarkPerOpVerification {
  const record = readPlainObject(
    params, ["userOp", "chainId", "entryPoint", "record", "expectedHeaderHash", "sigPrefixLength"], "params", "verifyStarkV2PerOp",
  );
  const userOp = readUserOperation(record["userOp"], "params.userOp");
  const chainId = requireChainId(record["chainId"], "params.chainId");
  const entryPoint = record["entryPoint"] === undefined ? ENTRYPOINT : requireAddress(record["entryPoint"], "params.entryPoint");
  if (entryPoint === ZERO_ADDRESS) throw new CodecError("params.entryPoint must not be the zero address");
  const stored = readBatchRecord(record["record"]);
  const expected = record["expectedHeaderHash"] === undefined
    ? undefined : requireWord(record["expectedHeaderHash"], "params.expectedHeaderHash");
  const prefix = record["sigPrefixLength"] === undefined
    ? 0 : requireSmallUint(record["sigPrefixLength"], 16, "params.sigPrefixLength");

  const raw = decodeRawSignature(requireBytes(userOp.signature, "params.userOp.signature"), prefix, STARK_V2_MAX_TREE_DEPTH);
  if (!raw.ok) return raw;
  const s = raw.signature;
  if (expected !== undefined && s.headerHash !== expected) return { ok: false, error: "HeaderHashMismatch" };
  if (stored.opCount === 0) return { ok: false, error: "UnknownBatch" };
  if (s.validUntil !== stored.validUntil) return { ok: false, error: "ValidUntilMismatch" };
  if (s.leafIndex >= stored.opCount) return { ok: false, error: "LeafIndexOutOfRange" };
  if (s.schemeId !== STARK_V2_SCHEME_ID) return { ok: false, error: "UnsupportedScheme" };
  if (s.keyIds[0] === ZERO_WORD || (s.keyIds.length === 2 && (s.keyIds[0] as Hex32) >= (s.keyIds[1] as Hex32))) {
    return { ok: false, error: "InvalidKeySet" };
  }
  if (s.path.length !== starkV2TreeDepth(stored.opCount)) return { ok: false, error: "InvalidPathLength" };

  const userOpHash = computeUserOpHash(userOp, chainId, entryPoint);
  const { opLeaf } = leafFromKeys(userOpHash, s.keyIds);
  if (!verifyStarkMerkleProof({ opLeaf, leafIndex: s.leafIndex, path: s.path, opCount: stored.opCount, root: stored.merkleBatchRoot })) {
    return { ok: false, error: "MerkleRootMismatch" };
  }
  return { ok: true, signature: s, userOpHash, opLeaf, replacementSignature: userOp.signature };
}

export { verifyStarkV2PerOp as verifyStarkV2PerOpSignature };

// ERC-7766 execution groups and calldata.

function groupHeader(ops: readonly PackedUserOperation[], options: StarkSignatureOptions | undefined): Hex32 {
  const prefix = prefixOption(options);
  return checkStarkGroup(ops, (signature) => decodePerOpSignature(signature, prefix));
}

/** Check one execution group for common header, expiry and depth, distinct leaves and ordered nonce sequences. */
export function checkStarkV2ExecutionGroup(userOps: readonly PackedUserOperation[], options?: StarkSignatureOptions): Hex32 {
  return groupHeader(readStarkOps(userOps, "userOps", STARK_V2_MAX_BATCH_SIZE), options);
}

/** abi.encode(bytes32 headerHash). */
export function encodeStarkV2AggregatedSignature(headerHash: BytesLike): Hex32 {
  return requireWord(headerHash, "headerHash");
}

export function decodeStarkV2AggregatedSignature(signature: BytesLike): Hex32 {
  const bytes = requireBytes(signature, "signature");
  if (bytes.length !== WORD_LENGTH) {
    throw new CodecError(`signature must be exactly 32 bytes, got ${bytes.length} (InvalidAggregatedSignature)`);
  }
  return bytesToHex(bytes);
}

export function buildStarkV2AggregatedSignature(userOps: readonly PackedUserOperation[], options?: StarkSignatureOptions): Hex32 {
  return checkStarkV2ExecutionGroup(userOps, options);
}

/** submitBatch(header, proof). The application supplies the verifier's opaque proof bytes. */
export function encodeStarkV2SubmitBatchCalldata(params: StarkV2SubmitBatchParams): Hex {
  const record = readPlainObject(params, ["header", "proof"], "params", "submitBatch");
  const header = checkHeaderRules(parseHeader(record["header"], "params.header"));
  const proof = requireBytes(record["proof"], "params.proof");
  return bytesToHex(concatBytes(
    selectorBytes(STARK_SUBMIT_BATCH_SELECTOR), headerWords(header), uintWord(STARK_PUBLIC_VALUES_LENGTH + WORD_LENGTH), bytesTail(proof),
  ));
}

export function decodeStarkV2SubmitBatchCalldata(data: BytesLike): StarkSubmitBatchCall {
  const reader = new AbiReader(calldataBody(data, STARK_SUBMIT_BATCH_SELECTOR, "calldata"), "calldata");
  const rawHeader = readHeaderTuple(reader, 0);
  const proof = reader.dynamicBytes(STARK_PUBLIC_VALUES_LENGTH, STARK_PUBLIC_VALUES_LENGTH + WORD_LENGTH, "proof");
  if (proof.end !== reader.length) throw new CodecError("calldata has trailing bytes");
  return { header: checkHeaderRules(rawHeader), proof: bytesToHex(proof.bytes) };
}

/** verifyProof(keccak256(abi.encode(header)), proof). */
export function encodeStarkV2VerifyProofCalldata(params: StarkV2VerifyProofParams): Hex {
  const record = readPlainObject(params, ["header", "proof"], "params", "verifyProof");
  const header = checkHeaderRules(parseHeader(record["header"], "params.header"));
  const proof = requireBytes(record["proof"], "params.proof");
  return bytesToHex(concatBytes(
    selectorBytes(STARK_VERIFY_PROOF_SELECTOR), keccak_256(headerWords(header)), uintWord(2 * WORD_LENGTH), bytesTail(proof),
  ));
}

export function decodeStarkV2VerifyProofCalldata(data: BytesLike): StarkVerifyProofCall {
  const reader = new AbiReader(calldataBody(data, STARK_VERIFY_PROOF_SELECTOR, "calldata"), "calldata");
  const publicInputsHash = reader.bytes32(0);
  const proof = reader.dynamicBytes(WORD_LENGTH, 2 * WORD_LENGTH, "proof");
  if (proof.end !== reader.length) throw new CodecError("calldata has trailing bytes");
  return { publicInputsHash, proof: bytesToHex(proof.bytes) };
}

export function encodeStarkV2HashHeaderCalldata(header: StarkBatchHeaderParams): Hex {
  return bytesToHex(concatBytes(selectorBytes(STARK_HASH_HEADER_SELECTOR), headerWords(parseHeader(header, "header"))));
}

export function encodeStarkV2PublicInputsHashCalldata(header: StarkBatchHeaderParams): Hex {
  return bytesToHex(concatBytes(selectorBytes(STARK_PUBLIC_INPUTS_HASH_SELECTOR), headerWords(parseHeader(header, "header"))));
}

export function encodeStarkV2UserOpHashCalldata(userOp: PackedUserOperation): Hex {
  const op = readUserOperation(userOp, "userOp");
  return bytesToHex(concatBytes(selectorBytes(STARK_USER_OP_HASH_SELECTOR), uintWord(WORD_LENGTH), userOpTuple(op)));
}

export function encodeStarkV2ValidateUserOpSignatureCalldata(userOp: PackedUserOperation, options?: StarkSignatureOptions): Hex {
  const op = readUserOperation(userOp, "userOp");
  decodePerOpSignature(op.signature, prefixOption(options));
  return bytesToHex(concatBytes(selectorBytes(STARK_VALIDATE_USER_OP_SIGNATURE_SELECTOR), uintWord(WORD_LENGTH), userOpTuple(op)));
}

export function encodeStarkV2AggregateSignaturesCalldata(userOps: readonly PackedUserOperation[], options?: StarkSignatureOptions): Hex {
  const ops = readStarkOps(userOps, "userOps", STARK_V2_MAX_BATCH_SIZE);
  groupHeader(ops, options);
  return bytesToHex(concatBytes(
    selectorBytes(STARK_AGGREGATE_SIGNATURES_SELECTOR), uintWord(WORD_LENGTH), tupleArray(ops.map(userOpTuple)),
  ));
}

export function encodeStarkV2ValidateSignaturesCalldata(userOps: readonly PackedUserOperation[], options?: StarkSignatureOptions): Hex {
  const ops = readStarkOps(userOps, "userOps", STARK_V2_MAX_BATCH_SIZE);
  const headerHash = groupHeader(ops, options);
  const array = tupleArray(ops.map(userOpTuple));
  return bytesToHex(concatBytes(
    selectorBytes(STARK_VALIDATE_SIGNATURES_SELECTOR),
    uintWord(2 * WORD_LENGTH),
    uintWord(2 * WORD_LENGTH + array.length),
    array,
    bytesTail(bytes32Word(headerHash)),
  ));
}
