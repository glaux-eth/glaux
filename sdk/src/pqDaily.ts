// SPDX-License-Identifier: MIT

/**
 * The daily authorization of a post-quantum account and the fee ceiling that a wallet applies before it asks for one.
 *
 * `encodeDailyAuthorization` and `hashDailyAuthorization` give the canonical commitment over one bounded batch of
 * calls: an EIP-712 style struct under its own domain, so a signature over it cannot be replayed as any other Glaux
 * message. `evaluateFeeCap` is the exact fee test of the wallet: a transaction whose estimated fee is above the
 * ceiling, three US dollars by default, is deferred.
 *
 * Nothing here signs, sends or reads the chain.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  concatBytes,
  hexToBytes,
  toUint,
  uintToBytes,
  utf8ToBytes,
} from "./bytes.js";
import { checksumAddress } from "./deployments.js";
import { CodecError, GlauxError } from "./errors.js";
import { requireChainId, requireRecord, requireValidUntil } from "./support.js";

// ---------------------------------------------------------------------------------------------------------------
// Strict argument reading.
// ---------------------------------------------------------------------------------------------------------------

/** The largest `uint256`. */
const UINT256_MAX = (1n << 256n) - 1n;

/**
 * Read an object that has exactly the fields of `allowed`, each as a plain data property.
 *
 * Every own (and non-`Object.prototype` inherited) key counts, whatever its value or its enumerability: unknown
 * keys, symbol keys, and accessor descriptors (getters/setters) are refused with `CodecError` without invoking any
 * accessor. Each allowed field is read once into a plain snapshot.
 */
function readExactFields(params: unknown, allowed: readonly string[], name: string, owner: string): Readonly<Record<string, unknown>> {
  const record = requireRecord(params, name);
  let cursor: object | null = record;
  while (cursor !== null && cursor !== Object.prototype) {
    for (const key of Reflect.ownKeys(cursor)) {
      if (typeof key === "symbol") {
        throw new CodecError(`${name} must not have a symbol key`);
      }
      if (!allowed.includes(key)) {
        throw new CodecError(`${name}.${key} is not a field of ${owner}`);
      }
      const descriptor = Object.getOwnPropertyDescriptor(cursor, key);
      if (descriptor !== undefined && !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
        throw new CodecError(`${name}.${key} must be a data property`);
      }
    }
    cursor = Object.getPrototypeOf(cursor) as object | null;
  }
  const snapshot: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const field of allowed) {
    snapshot[field] = record[field];
  }
  return snapshot;
}

const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype) as object;

/** The intrinsic `%TypedArray%.prototype[Symbol.toStringTag]` getter, returning `[[TypedArrayName]]` unforgeably. */
const typedArrayTag = (
  Object.getOwnPropertyDescriptor(typedArrayPrototype, Symbol.toStringTag) as {
    readonly get: (this: unknown) => string | undefined;
  }
).get;

/** The getter behind `length` of every typed array, taken once: an own `length` of a value cannot replace it. */
const typedArrayLength = (
  Object.getOwnPropertyDescriptor(typedArrayPrototype, "length") as {
    readonly get: (this: unknown) => number;
  }
).get;

/**
 * A fresh 32-byte word from canonical hex text or from a genuine `Uint8Array`.
 *
 * Checks internal `[[TypedArrayName]] === "Uint8Array"` (refusing `Float32Array`/`Int8Array`/`Uint8ClampedArray` even
 * when spoofed with `Symbol.toStringTag`) and reads by index and intrinsic length only. The copy is encoded to hex
 * and checked to be `0x` and 64 digits.
 */
function requireWord(value: unknown, name: string): Uint8Array {
  return requireBytes(value, name, WORD_LENGTH);
}

/** Like `requireWord`, for `length` bytes, or for any length when `length` is omitted. */
function requireBytes(value: unknown, name: string, length?: number): Uint8Array {
  if (typeof value === "string") {
    return hexToBytes(value, name, length);
  }
  let tag: string | undefined;
  try {
    tag = typedArrayTag.call(value);
  } catch {
    throw new CodecError(`${name} must be hex text or a Uint8Array`);
  }
  if (tag !== "Uint8Array") {
    throw new CodecError(`${name} must be hex text or a Uint8Array`);
  }
  let size: number;
  try {
    size = typedArrayLength.call(value);
  } catch {
    throw new CodecError(`${name} must be a Uint8Array`);
  }
  if (length !== undefined && size !== length) {
    throw new CodecError(`${name} must be ${length} bytes, got ${size}`);
  }
  const bytes = value as Uint8Array;
  const copy = new Uint8Array(size);
  let text = "0x";
  for (let index = 0; index < size; index++) {
    const byte = bytes[index] as number;
    copy[index] = byte;
    text += (byte >> 4).toString(16) + (byte & 0x0f).toString(16);
  }
  if (text.length !== 2 + 2 * size) {
    throw new CodecError(`${name} must encode to 0x followed by ${2 * size} hex digits`);
  }
  return copy;
}

// ---------------------------------------------------------------------------------------------------------------
// The daily authorization.
// ---------------------------------------------------------------------------------------------------------------

/** Name of the EIP-712 domain of a daily authorization. */
export const DAILY_AUTHORIZATION_DOMAIN_NAME = "GlauxDailyAuthorization";
/** Version of the EIP-712 domain of a daily authorization. */
export const DAILY_AUTHORIZATION_DOMAIN_VERSION = "1";
/** The EIP-712 type string of a daily authorization. */
export const DAILY_AUTHORIZATION_TYPE =
  "DailyAuthorization(address account,uint256 chainId,bytes32 policyHash,uint32 moduleEpoch,uint32 schemeId," +
  "bytes32 signerSetRoot,uint64 nonce,uint40 validUntil,bytes32 callsHash,bytes32 assetLimitsHash,uint256 maxFeeWei)";

function hashText(text: string): Uint8Array {
  return keccak_256(utf8ToBytes(text));
}

/** `keccak256` of `DAILY_AUTHORIZATION_TYPE`. */
export const DAILY_AUTHORIZATION_TYPEHASH: Hex32 = bytesToHex(hashText(DAILY_AUTHORIZATION_TYPE));

/**
 * `keccak256(abi.encode(keccak256("EIP712Domain(string name,string version)"), keccak256(name), keccak256(version)))`.
 *
 * The domain carries neither a chain nor a contract: `account` and `chainId` are members of the struct, so every
 * commitment is bound to them whatever the wallet that shows it.
 */
export const DAILY_AUTHORIZATION_DOMAIN_SEPARATOR: Hex32 = bytesToHex(
  keccak_256(
    concatBytes(
      hashText("EIP712Domain(string name,string version)"),
      hashText(DAILY_AUTHORIZATION_DOMAIN_NAME),
      hashText(DAILY_AUTHORIZATION_DOMAIN_VERSION),
    ),
  ),
);

/** The fields of a daily authorization. */
export interface DailyAuthorizationParams {
  /** The account that the authorization spends from: 20 bytes of hex text, lowercase or with a valid EIP-55 checksum. */
  readonly account: string;
  /** The chain of the account: at least 1. */
  readonly chainId: UintLike;
  /** The policy of the account, 32 bytes. */
  readonly policyHash: BytesLike;
  /** The module epoch of the account: a `uint32`. */
  readonly moduleEpoch: UintLike;
  /** The post-quantum scheme: a `uint32`, so every `uint8` scheme number is valid. */
  readonly schemeId: UintLike;
  /** The root of the set of signers that may answer, 32 bytes. */
  readonly signerSetRoot: BytesLike;
  /** The position of the authorization in its sequence: a `uint64`. */
  readonly nonce: UintLike;
  /** The last second at which the authorization holds: a `uint40` that is not zero. */
  readonly validUntil: UintLike;
  /** The commitment over the calls that it allows, 32 bytes. */
  readonly callsHash: BytesLike;
  /** The commitment over the asset limits that it allows, 32 bytes. */
  readonly assetLimitsHash: BytesLike;
  /** The most that the transaction may pay in fees, in wei: a `uint256`. */
  readonly maxFeeWei: UintLike;
}

const DAILY_AUTHORIZATION_FIELDS: readonly string[] = [
  "account",
  "chainId",
  "policyHash",
  "moduleEpoch",
  "schemeId",
  "signerSetRoot",
  "nonce",
  "validUntil",
  "callsHash",
  "assetLimitsHash",
  "maxFeeWei",
];

const ADDRESS_TEXT_PATTERN = /^0x[0-9a-fA-F]{40}$/;

/**
 * An address as canonical lowercase hex text.
 *
 * Hex text of one case is accepted as it is. Hex text of mixed case must carry the EIP-55 checksum of its address:
 * a single wrong letter is refused.
 */
function requireAccount(value: unknown, name: string): Hex {
  if (typeof value !== "string" || !ADDRESS_TEXT_PATTERN.test(value)) {
    throw new CodecError(`${name} must be 0x followed by ${2 * ADDRESS_LENGTH} hex digits`);
  }
  const digits = value.slice(2);
  const lower = `0x${digits.toLowerCase()}`;
  if (digits !== digits.toLowerCase() && digits !== digits.toUpperCase() && value !== checksumAddress(lower as Hex)) {
    throw new CodecError(`${name} does not carry a valid EIP-55 checksum`);
  }
  return lower as Hex;
}

function word(value: bigint, name: string): Uint8Array {
  return uintToBytes(value, WORD_LENGTH, name);
}

function readDailyAuthorization(params: unknown): readonly Uint8Array[] {
  const record = readExactFields(params, DAILY_AUTHORIZATION_FIELDS, "params", "a daily authorization");
  const account = hexToBytes(requireAccount(record["account"], "params.account"), "params.account", ADDRESS_LENGTH);
  const accountWord = new Uint8Array(WORD_LENGTH);
  accountWord.set(account, WORD_LENGTH - ADDRESS_LENGTH);
  const bytes32 = (field: string): Uint8Array => requireWord(record[field], `params.${field}`);
  return [
    hexToBytes(DAILY_AUTHORIZATION_TYPEHASH),
    accountWord,
    word(requireChainId(record["chainId"], "params.chainId"), "params.chainId"),
    bytes32("policyHash"),
    word(toUint(record["moduleEpoch"], 32, "params.moduleEpoch"), "params.moduleEpoch"),
    word(toUint(record["schemeId"], 32, "params.schemeId"), "params.schemeId"),
    bytes32("signerSetRoot"),
    word(toUint(record["nonce"], 64, "params.nonce"), "params.nonce"),
    word(requireValidUntil(record["validUntil"], "params.validUntil"), "params.validUntil"),
    bytes32("callsHash"),
    bytes32("assetLimitsHash"),
    word(toUint(record["maxFeeWei"], 256, "params.maxFeeWei"), "params.maxFeeWei"),
  ];
}

/**
 * The struct encoding of a daily authorization: `abi.encode(DAILY_AUTHORIZATION_TYPEHASH, account, chainId,
 * policyHash, moduleEpoch, schemeId, signerSetRoot, nonce, validUntil, callsHash, assetLimitsHash, maxFeeWei)`,
 * twelve words.
 *
 * Every field is checked before anything is encoded, and a field that the struct does not have is refused. Anything
 * out of range is a `CodecError`.
 */
export function encodeDailyAuthorization(params: DailyAuthorizationParams): Hex {
  return bytesToHex(concatBytes(...readDailyAuthorization(params)));
}

/**
 * The commitment to sign: `keccak256(0x19 || 0x01 || DAILY_AUTHORIZATION_DOMAIN_SEPARATOR ||
 * keccak256(encodeDailyAuthorization(params)))`.
 */
export function hashDailyAuthorization(params: DailyAuthorizationParams): Hex32 {
  const structHash = keccak_256(concatBytes(...readDailyAuthorization(params)));
  return bytesToHex(
    keccak_256(concatBytes(new Uint8Array([0x19, 0x01]), hexToBytes(DAILY_AUTHORIZATION_DOMAIN_SEPARATOR), structHash)),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// The fee cap.
// ---------------------------------------------------------------------------------------------------------------

/** The default fee ceiling of a daily transaction, in US dollars. */
export const DEFAULT_MAX_FEE_USD = 3;

const WEI_PER_ETH = 10n ** 18n;
const WEI_PER_GWEI = 10n ** 9n;
const USD_DECIMALS = 18;
const NUMBER_TEXT_PATTERN = /^(\d+)(?:\.(\d+))?(?:e([+-]?\d+))?$/;

/** A non-negative rational number. */
interface Ratio {
  readonly num: bigint;
  readonly den: bigint;
}

/**
 * The exact value of a number or a `bigint`.
 *
 * A number is read from its shortest decimal text, the one that the user wrote, never from its binary expansion.
 * Anything else, a string and a boolean included, is refused, and so are `NaN`, an infinity, a negative number and
 * negative zero.
 */
function requireRatio(value: unknown, name: string): Ratio {
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new GlauxError(`${name} must not be negative`);
    }
    return { num: value, den: 1n };
  }
  if (typeof value !== "number") {
    throw new GlauxError(`${name} must be a finite number or a bigint`);
  }
  if (!Number.isFinite(value)) {
    throw new GlauxError(`${name} must be finite`);
  }
  if (value < 0 || Object.is(value, -0)) {
    throw new GlauxError(`${name} must not be negative`);
  }
  const match = NUMBER_TEXT_PATTERN.exec(String(value));
  if (match === null) {
    throw new GlauxError(`${name} is not a decimal number`);
  }
  const fraction = match[2] ?? "";
  const exponent = Number(match[3] ?? "0") - fraction.length;
  const digits = BigInt(`${match[1]}${fraction}`);
  return exponent >= 0
    ? { num: digits * 10n ** BigInt(exponent), den: 1n }
    : { num: digits, den: 10n ** BigInt(-exponent) };
}

function requireWholeNumber(value: unknown, name: string): bigint {
  const ratio = requireRatio(value, name);
  if (typeof value === "number" && !Number.isSafeInteger(value)) {
    throw new GlauxError(`${name} must be a safe integer or a bigint`);
  }
  if (ratio.den !== 1n) {
    throw new GlauxError(`${name} must be a whole number`);
  }
  return ratio.num;
}

function requirePositive(value: unknown, name: string): Ratio {
  const ratio = requireRatio(value, name);
  if (ratio.num === 0n) {
    throw new GlauxError(`${name} must be greater than zero`);
  }
  return ratio;
}

/** The inputs of the fee test. Numbers are read as the decimal text they print as; strings are refused. */
export interface FeeCapParams {
  /** The ceiling in US dollars: greater than zero, `DEFAULT_MAX_FEE_USD` when omitted. */
  readonly maxFeeUsd?: number | bigint;
  /** The price of one ether in US dollars: greater than zero. */
  readonly ethUsd: number | bigint;
  /** The gas that the execution is expected to use: a whole number. */
  readonly executionGas: number | bigint;
  /** The price of one unit of gas in gwei: not negative, fractions allowed. */
  readonly gasPriceGwei: number | bigint;
  /** The fee for posting the data to layer 1, in wei: a whole number, zero on a chain that has none. */
  readonly l1DataFeeWei: number | bigint;
}

/** The reason of a deferral. */
export type FeeCapReason = "FEE_CAP_EXCEEDED";

/** The outcome of the fee test. */
export interface FeeCapEvaluation {
  /** `executionGas * gasPriceGwei` in wei, rounded up to a whole wei, plus `l1DataFeeWei`. */
  readonly estimatedFeeWei: bigint;
  /** The ceiling in wei at the given price of ether, rounded down to a whole wei. Fit for `maxFeeWei` of an authorization. */
  readonly maxFeeWei: bigint;
  /** The estimated fee in US dollars, rounded up at the eighteenth decimal. For display: `allowed` does not depend on it. */
  readonly estimatedFeeUsd: number;
  /** True when `estimatedFeeWei` is not above `maxFeeWei`: a fee exactly at the ceiling is allowed. */
  readonly allowed: boolean;
  /** `FEE_CAP_EXCEEDED` when the transaction is to be deferred; absent when it is allowed. */
  readonly reason?: FeeCapReason;
}

function ceilDiv(numerator: bigint, denominator: bigint): bigint {
  return (numerator + denominator - 1n) / denominator;
}

/**
 * Test an estimated fee against the ceiling, exactly.
 *
 * All the arithmetic is on integers: the estimate is rounded up and the ceiling is rounded down, each to a whole
 * wei, so a fee is never allowed by a rounding error. Equal inputs always give an equal answer.
 *
 * A field that the fee test does not have is refused, whatever its value. A ceiling whose value in wei is above the
 * largest `uint256` is refused, so the `maxFeeWei` of every answer is accepted by `encodeDailyAuthorization`.
 */
export function evaluateFeeCap(params: FeeCapParams): FeeCapEvaluation {
  const record = readExactFields(
    params,
    ["maxFeeUsd", "ethUsd", "executionGas", "gasPriceGwei", "l1DataFeeWei"],
    "params",
    "the fee test",
  );
  const maxFeeUsd = requirePositive(record["maxFeeUsd"] === undefined ? DEFAULT_MAX_FEE_USD : record["maxFeeUsd"], "params.maxFeeUsd");
  const ethUsd = requirePositive(record["ethUsd"], "params.ethUsd");
  const executionGas = requireWholeNumber(record["executionGas"], "params.executionGas");
  const gasPriceGwei = requireRatio(record["gasPriceGwei"], "params.gasPriceGwei");
  const l1DataFeeWei = requireWholeNumber(record["l1DataFeeWei"], "params.l1DataFeeWei");

  const executionFeeWei = ceilDiv(executionGas * gasPriceGwei.num * WEI_PER_GWEI, gasPriceGwei.den);
  const estimatedFeeWei = executionFeeWei + l1DataFeeWei;
  const maxFeeWei = (maxFeeUsd.num * WEI_PER_ETH * ethUsd.den) / (maxFeeUsd.den * ethUsd.num);
  if (maxFeeWei > UINT256_MAX) {
    throw new GlauxError("params.maxFeeUsd is too large at this price of ether: its ceiling in wei does not fit a uint256");
  }

  // The fee in units of 10^-18 US dollar, rounded up: one wei at one dollar per ether is exactly one unit.
  const attoUsd = ceilDiv(estimatedFeeWei * ethUsd.num, ethUsd.den);
  const unit = 10n ** BigInt(USD_DECIMALS);
  const estimatedFeeUsd = Number(`${attoUsd / unit}.${(attoUsd % unit).toString().padStart(USD_DECIMALS, "0")}`);

  const allowed = estimatedFeeWei <= maxFeeWei;
  return allowed
    ? { estimatedFeeWei, maxFeeWei, estimatedFeeUsd, allowed }
    : { estimatedFeeWei, maxFeeWei, estimatedFeeUsd, allowed, reason: "FEE_CAP_EXCEEDED" };
}

// ---------------------------------------------------------------------------------------------------------------
// The commitments over signers, calls and asset limits.
// ---------------------------------------------------------------------------------------------------------------

/** The most signers of a signer set. */
const MAX_DAILY_SIGNERS = 4;

/** One call that a daily authorization allows. */
export interface DailyAuthorizedCall {
  /** The callee: 20 bytes of hex text, lowercase or with a valid EIP-55 checksum. */
  readonly target: string;
  /** The value sent with the call, in wei: a `uint256`. */
  readonly value: UintLike;
  /** The calldata of the call. */
  readonly data: BytesLike;
}

/** One limit of a daily authorization on the amount of an asset moved by an action. */
export interface DailyAssetLimit {
  /** The token, or the zero address for native ether. */
  readonly token: string;
  /** The action: a 4-byte selector. */
  readonly action: BytesLike;
  /** The counterparty of the action. */
  readonly counterparty: string;
  /** The most that the action may move: a `uint256`. */
  readonly maxAmount: UintLike;
}

/** The inputs of `buildDailyAuthorization`. Exactly one of `signerKeyIds` and `signerSetRoot` is given. */
export interface BuildDailyAuthorizationParams {
  readonly account: string;
  readonly chainId: UintLike;
  readonly policyHash: BytesLike;
  readonly moduleEpoch: UintLike;
  readonly schemeId: UintLike;
  /** The key ids of the signers, 1 to 4, strictly ascending. */
  readonly signerKeyIds?: readonly BytesLike[];
  /** The root of the signer set, when it is already known. */
  readonly signerSetRoot?: BytesLike;
  readonly nonce: UintLike;
  readonly validUntil: UintLike;
  readonly calls: readonly DailyAuthorizedCall[];
  readonly assetLimits: readonly DailyAssetLimit[];
  /** The fee test: the ceiling of the authorization is its `maxFeeWei`. */
  readonly feeCap: FeeCapParams;
  /** Build the authorization although the estimated fee is above the ceiling. */
  readonly allowExceededFee?: boolean;
}

/** The outcome of `buildDailyAuthorization`. */
export interface DailyAuthorizationBuild {
  /** The resolved fields of the authorization. */
  readonly params: DailyAuthorizationParams;
  /** `encodeDailyAuthorization(params)`. */
  readonly encoding: Hex;
  /** `hashDailyAuthorization(params)`: the commitment to sign. */
  readonly digest: Hex32;
  readonly signerSetRoot: Hex32;
  readonly callsHash: Hex32;
  readonly assetLimitsHash: Hex32;
  readonly fee: FeeCapEvaluation;
}

/** The elements of an array, read once each as plain data properties. */
function readArray(value: unknown, name: string): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new CodecError(`${name} must be an array`);
  }
  const length = value.length;
  const out: unknown[] = [];
  for (let index = 0; index < length; index++) {
    const descriptor = Object.getOwnPropertyDescriptor(value, index);
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      throw new CodecError(`${name}[${index}] must be a data property`);
    }
    out.push(descriptor.value);
  }
  return out;
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const size = Math.min(left.length, right.length);
  for (let index = 0; index < size; index++) {
    const difference = (left[index] as number) - (right[index] as number);
    if (difference !== 0) {
      return difference;
    }
  }
  return left.length - right.length;
}

function padLeft(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH);
  out.set(bytes, WORD_LENGTH - bytes.length);
  return out;
}

function padRight(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(Math.ceil(bytes.length / WORD_LENGTH) * WORD_LENGTH);
  out.set(bytes, 0);
  return out;
}

function addressBytes(value: unknown, name: string): Uint8Array {
  return hexToBytes(requireAccount(value, name), name, ADDRESS_LENGTH);
}

function signerSetWords(keyIds: unknown): Uint8Array[] {
  const items = readArray(keyIds, "keyIds");
  if (items.length < 1 || items.length > MAX_DAILY_SIGNERS) {
    throw new CodecError(`keyIds must have 1 to ${MAX_DAILY_SIGNERS} entries, got ${items.length}`);
  }
  const words = items.map((item, index) => requireWord(item, `keyIds[${index}]`));
  for (let index = 1; index < words.length; index++) {
    if (compareBytes(words[index - 1] as Uint8Array, words[index] as Uint8Array) >= 0) {
      throw new CodecError(`keyIds must be strictly ascending: keyIds[${index}] is not above keyIds[${index - 1}]`);
    }
  }
  return words;
}

/**
 * `keccak256(abi.encode(bytes32[] keyIds))` of a signer set of 1 to 4 key ids in strictly ascending order.
 */
export function hashDailySignerSet(keyIds: readonly BytesLike[]): Hex32 {
  const words = signerSetWords(keyIds);
  return bytesToHex(keccak_256(concatBytes(word(0x20n, "offset"), word(BigInt(words.length), "length"), ...words)));
}

const ASSET_LIMIT_FIELDS: readonly string[] = ["token", "action", "counterparty", "maxAmount"];

function assetLimitWords(limits: unknown): Uint8Array[] {
  const items = readArray(limits, "limits");
  const words: Uint8Array[] = [];
  let previous: Uint8Array | undefined;
  items.forEach((item, index) => {
    const name = `limits[${index}]`;
    const record = readExactFields(item, ASSET_LIMIT_FIELDS, name, "an asset limit");
    const token = addressBytes(record["token"], `${name}.token`);
    const action = requireBytes(record["action"], `${name}.action`, 4);
    const counterparty = addressBytes(record["counterparty"], `${name}.counterparty`);
    const maxAmount = word(toUint(record["maxAmount"], 256, `${name}.maxAmount`), `${name}.maxAmount`);
    const key = concatBytes(token, action, counterparty);
    if (previous !== undefined && compareBytes(previous, key) >= 0) {
      throw new CodecError(`limits must be strictly ascending by (token, action, counterparty): ${name} is out of order or a duplicate`);
    }
    previous = key;
    words.push(padLeft(token), padRight(action), padLeft(counterparty), maxAmount);
  });
  return words;
}

/**
 * `keccak256(abi.encode(AssetLimit[] limits))` with `AssetLimit(address token, bytes4 action, address counterparty,
 * uint256 maxAmount)`, the limits strictly ascending and unique by `(token, action, counterparty)`.
 */
export function hashDailyAssetLimits(limits: readonly DailyAssetLimit[]): Hex32 {
  const words = assetLimitWords(limits);
  return bytesToHex(
    keccak_256(concatBytes(word(0x20n, "offset"), word(BigInt(words.length / 4), "length"), ...words)),
  );
}

const AUTHORIZED_CALL_FIELDS: readonly string[] = ["target", "value", "data"];

function callsEncoding(calls: unknown): Uint8Array {
  const items = readArray(calls, "calls");
  if (items.length < 1) {
    throw new CodecError("calls must have at least one entry");
  }
  const tuples = items.map((item, index) => {
    const name = `calls[${index}]`;
    const record = readExactFields(item, AUTHORIZED_CALL_FIELDS, name, "an authorized call");
    const target = addressBytes(record["target"], `${name}.target`);
    const value = word(toUint(record["value"], 256, `${name}.value`), `${name}.value`);
    const data = requireBytes(record["data"], `${name}.data`);
    return concatBytes(padLeft(target), value, word(0x60n, "offset"), word(BigInt(data.length), "length"), padRight(data));
  });
  const offsets: Uint8Array[] = [];
  let offset = tuples.length * WORD_LENGTH;
  for (const tuple of tuples) {
    offsets.push(word(BigInt(offset), "offset"));
    offset += tuple.length;
  }
  return concatBytes(word(0x20n, "offset"), word(BigInt(tuples.length), "length"), ...offsets, ...tuples);
}

/**
 * `keccak256(abi.encode(AuthorizedCall[] calls))` with `AuthorizedCall(address target, uint256 value, bytes data)`,
 * at least one call.
 */
export function hashDailyCalls(calls: readonly DailyAuthorizedCall[]): Hex32 {
  return bytesToHex(keccak_256(callsEncoding(calls)));
}

const BUILD_DAILY_AUTHORIZATION_FIELDS: readonly string[] = [
  "account",
  "chainId",
  "policyHash",
  "moduleEpoch",
  "schemeId",
  "signerKeyIds",
  "signerSetRoot",
  "nonce",
  "validUntil",
  "calls",
  "assetLimits",
  "feeCap",
  "allowExceededFee",
];

/**
 * Build a daily authorization from its parts: the commitments over the signers, calls and asset limits, the fee
 * ceiling, the struct encoding and the digest to sign.
 *
 * Fails closed: when the estimated fee is above the ceiling a `GlauxError` is thrown, unless `allowExceededFee` is
 * `true`. Exactly one of `signerKeyIds` and `signerSetRoot` must be given.
 */
export function buildDailyAuthorization(params: BuildDailyAuthorizationParams): DailyAuthorizationBuild {
  const record = readExactFields(params, BUILD_DAILY_AUTHORIZATION_FIELDS, "params", "a daily authorization build");
  const allowExceededFee = record["allowExceededFee"];
  if (allowExceededFee !== undefined && typeof allowExceededFee !== "boolean") {
    throw new CodecError("params.allowExceededFee must be a boolean");
  }
  const hasKeyIds = record["signerKeyIds"] !== undefined;
  const hasRoot = record["signerSetRoot"] !== undefined;
  if (hasKeyIds === hasRoot) {
    throw new CodecError("exactly one of params.signerKeyIds and params.signerSetRoot is required");
  }
  const fee = evaluateFeeCap(record["feeCap"] as FeeCapParams);
  if (!fee.allowed && allowExceededFee !== true) {
    throw new GlauxError("the estimated fee is above the fee cap (FEE_CAP_EXCEEDED)");
  }
  const signerSetRoot = hasKeyIds
    ? hashDailySignerSet(record["signerKeyIds"] as readonly BytesLike[])
    : bytesToHex(requireWord(record["signerSetRoot"], "params.signerSetRoot"));
  const callsHash = hashDailyCalls(record["calls"] as readonly DailyAuthorizedCall[]);
  const assetLimitsHash = hashDailyAssetLimits(record["assetLimits"] as readonly DailyAssetLimit[]);
  const resolved: DailyAuthorizationParams = {
    account: requireAccount(record["account"], "params.account"),
    chainId: requireChainId(record["chainId"], "params.chainId"),
    policyHash: bytesToHex(requireWord(record["policyHash"], "params.policyHash")),
    moduleEpoch: toUint(record["moduleEpoch"], 32, "params.moduleEpoch"),
    schemeId: toUint(record["schemeId"], 32, "params.schemeId"),
    signerSetRoot,
    nonce: toUint(record["nonce"], 64, "params.nonce"),
    validUntil: requireValidUntil(record["validUntil"], "params.validUntil"),
    callsHash,
    assetLimitsHash,
    maxFeeWei: fee.maxFeeWei,
  };
  return {
    params: resolved,
    encoding: encodeDailyAuthorization(resolved),
    digest: hashDailyAuthorization(resolved),
    signerSetRoot,
    callsHash,
    assetLimitsHash,
    fee,
  };
}
