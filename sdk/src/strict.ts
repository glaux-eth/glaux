// SPDX-License-Identifier: MIT

/**
 * Strict argument readers and canonical ABI word helpers shared by the STARK batch and post-quantum policy modules.
 *
 * Every reader refuses rather than coerces. An object must be plain (its prototype is `Object.prototype` or `null`)
 * and carry only the declared keys, each as a data property; an array must be a genuine dense array with no other
 * keys; bytes must be canonical lowercase hex text or a genuine `Uint8Array`. No accessor is ever invoked and no
 * inherited property is ever read, so a polluted `Object.prototype` cannot supply a field.
 *
 * Nothing here is part of the public interface.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Hex,
  type Hex32,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  bytesToUint,
  concatBytes,
  hexToBytes,
  toUint,
  uintToBytes,
  utf8ToBytes,
} from "./bytes.js";
import { checksumAddress } from "./deployments.js";
import type { PackedUserOperation } from "./erc4337.js";
import { CodecError, CommitmentError } from "./errors.js";

// ---------------------------------------------------------------------------------------------------------------
// Objects and arrays.
// ---------------------------------------------------------------------------------------------------------------

/** A plain snapshot of the fields of an object, read once each. Its prototype is `null`. */
export type Snapshot = Readonly<Record<string, unknown>>;

function isArray(value: unknown, name: string): boolean {
  try {
    return Array.isArray(value);
  } catch (cause) {
    throw new CodecError(`${name} could not be inspected`, { cause });
  }
}

function ownDescriptor(value: object, key: string | number, name: string): PropertyDescriptor {
  let descriptor: PropertyDescriptor | undefined;
  try {
    descriptor = Object.getOwnPropertyDescriptor(value, key);
  } catch (cause) {
    throw new CodecError(`${name} could not be read`, { cause });
  }
  if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) {
    throw new CodecError(`${name} must be a data property`);
  }
  return descriptor;
}

/**
 * Read a plain object that has only the fields of `allowed`.
 *
 * A value that is not an object, an array, a typed array, a class instance or an object with a foreign prototype is
 * refused. A symbol key, an unknown key (`__proto__` included, when it is an own key) and an accessor are refused
 * with `CodecError` without being invoked.
 */
export function readPlainObject(value: unknown, allowed: readonly string[], name: string, owner: string): Snapshot {
  if (typeof value !== "object" || value === null || isArray(value, name) || ArrayBuffer.isView(value)) {
    throw new CodecError(`${name} must be a plain object`);
  }
  let prototype: unknown;
  let keys: (string | symbol)[];
  try {
    prototype = Object.getPrototypeOf(value);
    keys = Reflect.ownKeys(value);
  } catch (cause) {
    throw new CodecError(`${name} must be a plain object`, { cause });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new CodecError(`${name} must be a plain object, not an instance of another type`);
  }
  const snapshot = Object.create(null) as Record<string, unknown>;
  for (const key of keys) {
    if (typeof key === "symbol") {
      throw new CodecError(`${name} must not have a symbol key`);
    }
    if (!allowed.includes(key)) {
      throw new CodecError(`${name}.${key} is not a field of ${owner}`);
    }
    snapshot[key] = ownDescriptor(value, key, `${name}.${key}`).value;
  }
  return snapshot;
}

/**
 * Read the elements of a genuine, dense array with no keys besides its indices and `length`.
 *
 * `maxLength` is checked before any element is read.
 */
export function readPlainArray(value: unknown, name: string, maxLength?: number): readonly unknown[] {
  if (typeof value !== "object" || value === null || !isArray(value, name)) {
    throw new CodecError(`${name} must be an array`);
  }
  const length: unknown = ownDescriptor(value, "length", `${name}.length`).value;
  if (typeof length !== "number" || !Number.isInteger(length) || length < 0 || length > 0xffff_ffff) {
    throw new CodecError(`${name} must have a valid array length`);
  }
  if (maxLength !== undefined && length > maxLength) {
    throw new CodecError(`${name} must have at most ${maxLength} entries, got ${length}`);
  }
  let prototype: unknown;
  let keys: (string | symbol)[];
  try {
    prototype = Object.getPrototypeOf(value);
    keys = Reflect.ownKeys(value);
  } catch (cause) {
    throw new CodecError(`${name} must be an array`, { cause });
  }
  if (prototype !== Array.prototype) {
    throw new CodecError(`${name} must be a plain array`);
  }
  if (keys.length !== length + 1) {
    throw new CodecError(`${name} must be a dense array with no extra properties`);
  }
  const out: unknown[] = [];
  for (let index = 0; index < length; index++) {
    out.push(ownDescriptor(value, index, `${name}[${index}]`).value);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Bytes, words and addresses.
// ---------------------------------------------------------------------------------------------------------------

const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype) as object;

/** The intrinsic `%TypedArray%.prototype[Symbol.toStringTag]` getter: `[[TypedArrayName]]`, unforgeable. */
const typedArrayTag = (
  Object.getOwnPropertyDescriptor(typedArrayPrototype, Symbol.toStringTag) as {
    readonly get: (this: unknown) => string | undefined;
  }
).get;

/** The intrinsic `length` getter of every typed array: an own `length` property cannot replace it. */
const typedArrayLength = (
  Object.getOwnPropertyDescriptor(typedArrayPrototype, "length") as {
    readonly get: (this: unknown) => number;
  }
).get;

/**
 * A fresh copy of `length` bytes (any length when omitted) from canonical hex text or a genuine `Uint8Array`.
 *
 * A typed array of another kind is refused even when it spoofs `Symbol.toStringTag`, and a `Uint8Array` is read by
 * index under its intrinsic length, so an overridden iterator, `length` or method cannot change the result.
 */
export function requireBytes(value: unknown, name: string, length?: number): Uint8Array {
  if (typeof value === "string") {
    return hexToBytes(value, name, length);
  }
  let tag: string | undefined;
  let size: number;
  try {
    tag = typedArrayTag.call(value);
    size = typedArrayLength.call(value);
  } catch {
    throw new CodecError(`${name} must be hex text or a Uint8Array`);
  }
  if (tag !== "Uint8Array") {
    throw new CodecError(`${name} must be hex text or a Uint8Array`);
  }
  if (length !== undefined && size !== length) {
    throw new CodecError(`${name} must be ${length} bytes, got ${size}`);
  }
  const bytes = value as Uint8Array;
  const copy = new Uint8Array(size);
  for (let index = 0; index < size; index++) {
    copy[index] = bytes[index] as number;
  }
  return copy;
}

/** A 32-byte word as canonical hex text. */
export function requireWord(value: unknown, name: string): Hex32 {
  return bytesToHex(requireBytes(value, name, WORD_LENGTH));
}

/** EntryPoint v0.7 sponsorship requires a nonzero address and both packed gas limits. */
export function readPaymasterAndData(value: unknown, name: string): Uint8Array {
  const bytes = requireBytes(value === undefined ? "0x" : value, name);
  if (bytes.length !== 0 && (bytes.length < 52 || bytesToUint(bytes.subarray(0, ADDRESS_LENGTH)) === 0n)) {
    throw new CommitmentError(`${name} must be empty or include a nonzero paymaster and both gas limits (InvalidOperation)`);
  }
  return bytes;
}

const ADDRESS_TEXT_PATTERN = /^0x[0-9a-fA-F]{40}$/;

/**
 * An address as canonical lowercase hex text.
 *
 * Hex text of one case is accepted as it is. Mixed case must carry the EIP-55 checksum of the address.
 */
export function requireAddress(value: unknown, name: string): Hex {
  if (typeof value !== "string" || !ADDRESS_TEXT_PATTERN.test(value)) {
    throw new CodecError(`${name} must be 0x followed by ${2 * ADDRESS_LENGTH} hex digits`);
  }
  const digits = value.slice(2);
  const lower = `0x${digits.toLowerCase()}` as Hex;
  if (digits !== digits.toLowerCase() && digits !== digits.toUpperCase() && value !== checksumAddress(lower)) {
    throw new CodecError(`${name} does not carry a valid EIP-55 checksum`);
  }
  return lower;
}

/** An unsigned integer of `bits` bits as a JavaScript number. `bits` is at most 48. */
export function requireSmallUint(value: unknown, bits: number, name: string): number {
  return Number(toUint(value, bits, name));
}

/** Strict lexicographic order of two byte strings of equal length. */
export function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const size = Math.min(left.length, right.length);
  for (let index = 0; index < size; index++) {
    const difference = (left[index] as number) - (right[index] as number);
    if (difference !== 0) {
      return difference;
    }
  }
  return left.length - right.length;
}

// ---------------------------------------------------------------------------------------------------------------
// ABI encoding.
// ---------------------------------------------------------------------------------------------------------------

/** The first four bytes of `keccak256(signature)`. */
export function selectorOf(signature: string): Hex {
  return bytesToHex(keccak_256(utf8ToBytes(signature)).subarray(0, 4));
}

/** `keccak256` of UTF-8 text, as a word. */
export function hashText(text: string): Hex32 {
  return bytesToHex(keccak_256(utf8ToBytes(text)));
}

/** The ABI word of an unsigned integer. */
export function uintWord(value: bigint | number): Uint8Array {
  return uintToBytes(BigInt(value), WORD_LENGTH, "word");
}

/** The ABI word of an address given as canonical hex text. */
export function addressWord(address: Hex): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH);
  out.set(hexToBytes(address, "address", ADDRESS_LENGTH), WORD_LENGTH - ADDRESS_LENGTH);
  return out;
}

/** The ABI word of a `bytes4` given as canonical hex text: left-aligned, zero-padded on the right. */
export function bytes4Word(value: Hex): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH);
  out.set(hexToBytes(value, "bytes4", 4), 0);
  return out;
}

/** The ABI word of a `bytes32` given as canonical hex text. */
export function bytes32Word(value: Hex32): Uint8Array {
  return hexToBytes(value, "bytes32", WORD_LENGTH);
}

/** `length` rounded up to a whole number of words. */
export function paddedLength(length: number): number {
  return Math.ceil(length / WORD_LENGTH) * WORD_LENGTH;
}

/** The tail of an ABI `bytes` value: its length word, then the bytes zero-padded to a whole number of words. */
export function bytesTail(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH + paddedLength(bytes.length));
  out.set(uintWord(bytes.length), 0);
  out.set(bytes, WORD_LENGTH);
  return out;
}

/** The tail of an ABI `bytes32[]` value: its length word, then the words. */
export function wordArrayTail(words: readonly Hex32[]): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH * (1 + words.length));
  out.set(uintWord(words.length), 0);
  words.forEach((item, index) => out.set(bytes32Word(item), WORD_LENGTH * (1 + index)));
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// The gas fields of a user operation.
// ---------------------------------------------------------------------------------------------------------------

const UINT128_MASK = (1n << 128n) - 1n;

/**
 * `keccak256(abi.encode(bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees))`: three static words.
 *
 * The daily and the policy module bind this hash into the digest that the signers approve, so a bundler cannot raise
 * a gas limit or a fee of a signed operation.
 */
export function gasHashOf(accountGasLimits: Hex32, preVerificationGas: bigint, gasFees: Hex32): Hex32 {
  return bytesToHex(
    keccak_256(concatBytes(bytes32Word(accountGasLimits), uintWord(preVerificationGas), bytes32Word(gasFees))),
  );
}

/**
 * The most that the packed gas fields let an operation pay, in wei, as both modules compute it:
 * `(verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas`.
 *
 * `accountGasLimits` is `verificationGasLimit (high 128 bits) || callGasLimit (low 128 bits)` and `maxFeePerGas` is
 * the low 128 bits of `gasFees`. The result is exact: it is not reduced modulo `2 ** 256`.
 */
export function maxOperationFeeOf(accountGasLimits: Hex32, preVerificationGas: bigint, gasFees: Hex32): bigint {
  const limits = bytesToUint(bytes32Word(accountGasLimits));
  const price = bytesToUint(bytes32Word(gasFees)) & UINT128_MASK;
  return ((limits >> 128n) + (limits & UINT128_MASK) + preVerificationGas) * price;
}

// ---------------------------------------------------------------------------------------------------------------
// ABI decoding.
// ---------------------------------------------------------------------------------------------------------------

/** A reader of canonical ABI words that refuses dirty high bits, short data and non-canonical offsets. */
export class AbiReader {
  readonly data: Uint8Array;
  readonly name: string;

  constructor(data: Uint8Array, name: string) {
    this.data = data;
    this.name = name;
  }

  get length(): number {
    return this.data.length;
  }

  word(offset: number): Uint8Array {
    if (offset < 0 || offset + WORD_LENGTH > this.data.length) {
      throw new CodecError(`${this.name} is too short: no word at byte ${offset}`);
    }
    return this.data.subarray(offset, offset + WORD_LENGTH);
  }

  /** The full 256-bit value of a word. */
  big(offset: number): bigint {
    return bytesToUint(this.word(offset));
  }

  uint(offset: number, bits: number, field: string): bigint {
    const value = this.big(offset);
    if (value >> BigInt(bits) !== 0n) {
      throw new CodecError(`${this.name}: ${field} is not a canonical uint${bits} word`);
    }
    return value;
  }

  address(offset: number, field: string): Hex {
    const word = this.word(offset);
    for (let index = 0; index < WORD_LENGTH - ADDRESS_LENGTH; index++) {
      if (word[index] !== 0) {
        throw new CodecError(`${this.name}: ${field} is not a canonical address word`);
      }
    }
    return bytesToHex(word.slice(WORD_LENGTH - ADDRESS_LENGTH));
  }

  bytes4(offset: number, field: string): Hex {
    const word = this.word(offset);
    for (let index = 4; index < WORD_LENGTH; index++) {
      if (word[index] !== 0) {
        throw new CodecError(`${this.name}: ${field} is not a canonical bytes4 word`);
      }
    }
    return bytesToHex(word.slice(0, 4));
  }

  bytes32(offset: number): Hex32 {
    return bytesToHex(this.word(offset).slice());
  }

  /**
   * A `bytes` value whose offset word sits at `head` and must equal `expectedOffset` exactly. Its padding must be
   * zero. Returns the bytes and the end of its tail.
   */
  dynamicBytes(head: number, expectedOffset: number, field: string): { readonly bytes: Uint8Array; readonly end: number } {
    if (this.big(head) !== BigInt(expectedOffset)) {
      throw new CodecError(`${this.name}: ${field} has a non-canonical offset`);
    }
    const length = this.big(expectedOffset);
    const start = expectedOffset + WORD_LENGTH;
    if (length > BigInt(this.data.length - start)) {
      throw new CodecError(`${this.name}: ${field} is longer than the data`);
    }
    const size = Number(length);
    const end = start + paddedLength(size);
    if (end > this.data.length) {
      throw new CodecError(`${this.name}: ${field} is missing its padding`);
    }
    for (let index = start + size; index < end; index++) {
      if (this.data[index] !== 0) {
        throw new CodecError(`${this.name}: ${field} has non-zero padding`);
      }
    }
    return { bytes: this.data.slice(start, start + size), end };
  }
}

/** The body of calldata after its selector, which must be `selector`. */
export function calldataBody(data: unknown, selector: Hex, name: string): Uint8Array {
  const bytes = requireBytes(data, name);
  if (bytes.length < 4 || bytesToHex(bytes.subarray(0, 4)) !== selector) {
    throw new CodecError(`${name} does not start with the selector ${selector}`);
  }
  return bytes.slice(4);
}

// ---------------------------------------------------------------------------------------------------------------
// The packed user operation.
// ---------------------------------------------------------------------------------------------------------------

const USER_OP_FIELDS: readonly string[] = [
  "sender",
  "nonce",
  "initCode",
  "callData",
  "accountGasLimits",
  "preVerificationGas",
  "gasFees",
  "paymasterAndData",
  "signature",
];

/** A packed user operation read strictly into its canonical form. Every field is required. */
export function readUserOperation(value: unknown, name: string): PackedUserOperation {
  const record = readPlainObject(value, USER_OP_FIELDS, name, "a packed user operation");
  const bytes = (field: string): Hex => bytesToHex(requireBytes(record[field], `${name}.${field}`));
  return {
    sender: requireAddress(record["sender"], `${name}.sender`),
    nonce: toUint(record["nonce"], 256, `${name}.nonce`),
    initCode: bytes("initCode"),
    callData: bytes("callData"),
    accountGasLimits: requireWord(record["accountGasLimits"], `${name}.accountGasLimits`),
    preVerificationGas: toUint(record["preVerificationGas"], 256, `${name}.preVerificationGas`),
    gasFees: requireWord(record["gasFees"], `${name}.gasFees`),
    paymasterAndData: bytes("paymasterAndData"),
    signature: bytes("signature"),
  };
}
