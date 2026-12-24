// SPDX-License-Identifier: MIT

/** Shared ABI framing for StarkBatchAggregator and StarkBatchAggregatorV2. */
import { keccak_256 } from "@noble/hashes/sha3";

import { type Hex, type Hex32, WORD_LENGTH, bytesToHex, concatBytes, toUint } from "./bytes.js";
import { ZERO_WORD } from "./constants.js";
import { type PackedUserOperation } from "./erc4337.js";
import { CommitmentError } from "./errors.js";
import { type StarkBatchHeader, type StarkMalformedReason, type StarkPerOpSignature } from "./starkBatch.js";
import {
  AbiReader, addressWord, bytes32Word, bytesTail, readPlainArray, readPlainObject, readUserOperation,
  requireAddress, requireBytes, requireSmallUint, requireWord, uintWord, wordArrayTail,
} from "./strict.js";

const UINT32_BITS = 32;
const UINT48_BITS = 48;
const UINT64_BITS = 64;

/** The longest array read before its length is judged: a bound on work, not a rule of the aggregator. */
const READ_BOUND = 64;

/** 1 or 2 key ids, the first one not zero, in strictly ascending order. */
export function readKeyIds(value: unknown, name: string): readonly Hex32[] {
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
export function checkKeyIds(keyIds: readonly Hex32[], name: string): readonly Hex32[] {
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

export function keySetHashOf(keyIds: readonly Hex32[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(uintWord(0x20), wordArrayTail(keyIds))));
}

export function readPath(value: unknown, name: string): readonly Hex32[] {
  return readPlainArray(value, name, READ_BOUND).map((item, index) => requireWord(item, `${name}[${index}]`));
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
export function parseHeader(params: unknown, name: string): StarkBatchHeader {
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

export function headerWords(header: StarkBatchHeader): Uint8Array {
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

export function readHeaderTuple(reader: AbiReader, base: number): StarkBatchHeader {
  const at = (index: number): number => base + WORD_LENGTH * index;
  return {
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
  };
}

export const STARK_SIGNATURE_HEAD_LENGTH = 192;
export const STARK_MAX_SIGNERS = 2;
export const SIGNATURE_FIELDS: readonly string[] = ["headerHash", "leafIndex", "schemeId", "validUntil", "keyIds", "path"];

export function signatureBytes(signature: StarkPerOpSignature): Uint8Array {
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

type RawSignature =
  | { readonly ok: true; readonly signature: StarkPerOpSignature }
  | { readonly ok: false; readonly error: "MalformedSignature"; readonly reason: StarkMalformedReason }
  | { readonly ok: false; readonly error: "InvalidKeySet" | "InvalidPathLength" };

export function prefixOption(options: unknown): number {
  if (options === undefined) return 0;
  const record = readPlainObject(options, ["sigPrefixLength"], "options", "the signature options");
  return record["sigPrefixLength"] === undefined ? 0 : requireSmallUint(record["sigPrefixLength"], 16, "options.sigPrefixLength");
}

/**
 * `_decode` of the aggregator: skip the envelope, then accept only the canonical ABI framing, with its reason codes.
 * Reason 1 covers a signature shorter than the envelope and the static head together.
 */
export function decodeRawSignature(full: Uint8Array, prefix: number, maxDepth: number): RawSignature {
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
  if (pathCount > BigInt(maxDepth)) return { ok: false, error: "InvalidPathLength" };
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

const NONCE_SEQUENCE_MASK = (1n << 64n) - 1n;

/** Check the same canonical operations that the calldata encoders will serialize. */
export function checkStarkGroup(
  ops: readonly PackedUserOperation[],
  decode: (signature: Hex) => StarkPerOpSignature,
): Hex32 {
  let first: StarkPerOpSignature | undefined;
  const positions = new Set<number>();
  const lastSequence = new Map<string, bigint>();
  for (const [index, op] of ops.entries()) {
    const signature = decode(op.signature);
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

export function readStarkOps(value: unknown, name: string, maxBatchSize: number): readonly PackedUserOperation[] {
  const items = readPlainArray(value, name, maxBatchSize);
  return items.map((item, index) => readUserOperation(item, `${name}[${index}]`));
}

export function selectorBytes(selector: Hex): Uint8Array {
  return requireBytes(selector, "selector", 4);
}

/** The ABI tuple of a `PackedUserOperation`: nine head words, then the four `bytes` tails. */
export function userOpTuple(op: PackedUserOperation): Uint8Array {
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
export function tupleArray(tuples: readonly Uint8Array[]): Uint8Array {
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
