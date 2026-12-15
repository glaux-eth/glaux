// SPDX-License-Identifier: MIT

/**
 * `GlauxStarkDailyValidator`: the ERC-7579 validator (module type 1) that binds a `StarkBatchAggregator` batch to the
 * post-quantum daily keys an account enrolled, reached through `Glaux7579Adapter` 1.1.0.
 *
 * Every encoding follows the contract byte for byte:
 *
 *     installData       = abi.encode(bytes32[] keyIds, uint8 threshold)
 *     onInstall         = onInstall(bytes installData)
 *     setSignerSet      = setSignerSet(bytes32[] keyIds, uint8 threshold)
 *     signerSetRoot     = keccak256(abi.encode(bytes32[] keyIds))
 *     userOp.signature  = validator[20] || namespace[32] || generation[8] || perOpSignature
 *     userOp.nonce      = validator << 96 | subKey << 64 | sequence          (ERC-4337 key = validator << 32 | subKey)
 *     validationData    = 1, or uint160(AGGREGATOR) | validUntil << 160
 *
 * A signer set holds one to four nonzero key ids (`keccak256` of each public key) in strictly ascending order and a
 * threshold of one or two, no larger than the number of keys: exactly the checks of `_store`. A rotation through
 * `setSignerSet` is accepted only while the account holds its core spend lock, that is inside a classical root or
 * PQ reserve spend whose call targets the account itself; an ERC-4337 operation reverts with `Unauthorized`.
 *
 * Decoders accept only the canonical ABI encoding: exact offsets, exact lengths, clean high bits and zero padding.
 * Errors of shape or width are `CodecError`; well-formed values that the contract would refuse, or could never
 * hold, are `CommitmentError`. Every structured output is deeply frozen.
 *
 * Nothing here signs, proves, sends or reads the chain.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import { type Address, type BytesLike, type Hex, type Hex32, type UintLike, WORD_LENGTH, bytesToHex, bytesToUint, toUint, uintToBytes } from "./bytes.js";
import { PACKED_USER_OPERATION_ABI, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import type { PackedUserOperation } from "./erc4337.js";
import { CodecError, CommitmentError } from "./errors.js";
import { type StarkPerOpSignatureParams, STARK_SCHEME_SLH_DSA_SHA2_128S, encodeStarkPerOpSignature, expectedStarkScheme } from "./starkBatch.js";
import {
  type Snapshot,
  AbiReader,
  addressWord,
  bytes32Word,
  calldataBody,
  hashText,
  paddedLength,
  readPlainArray,
  readPlainObject,
  readUserOperation,
  requireAddress,
  requireBytes,
  requireSmallUint,
  requireWord,
  selectorOf,
  uintWord,
} from "./strict.js";

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------

/** The ERC-7579 module type of the validator: `isModuleType(typeId)` is true for 1 only. */
export const STARK_DAILY_MODULE_TYPE = 1;
/** `ENVELOPE_LENGTH`: the `Glaux7579Adapter` envelope, equal to `SIG_PREFIX_LENGTH` of the pinned aggregator. */
export const STARK_DAILY_ENVELOPE_LENGTH = 60;
/** Length of the validator address at the start of the envelope. */
export const STARK_DAILY_ENVELOPE_VALIDATOR_LENGTH = 20;
/** Length of the adapter namespace, after the validator address. */
export const STARK_DAILY_ENVELOPE_NAMESPACE_LENGTH = 32;
/** Length of the big-endian `uint64` installation generation that closes the envelope. */
export const STARK_DAILY_ENVELOPE_GENERATION_LENGTH = 8;
/** Default SCHEME_ID for existing Pure SLH-DSA-SHA2-128s deployments. */
export const STARK_DAILY_SCHEME_ID = STARK_SCHEME_SLH_DSA_SHA2_128S;
/** `MAX_ENROLLED_KEYS`. */
export const STARK_DAILY_MAX_ENROLLED_KEYS = 4;
/** `MAX_SIGNERS`: the largest threshold and the largest signer count of one operation. */
export const STARK_DAILY_MAX_SIGNERS = 2;
/** `SIG_VALIDATION_FAILED`: the validation data of every rejected operation. */
export const STARK_DAILY_SIG_VALIDATION_FAILED = 1n;
/** `HEAD`: the static head of a per-operation signature. */
export const STARK_DAILY_SIGNATURE_HEAD = 192;
/** `KEYS_AT`: the offset of the first key id of a per-operation signature. */
export const STARK_DAILY_KEYS_AT = STARK_DAILY_SIGNATURE_HEAD + 32;
/** `MIN_LENGTH`: the head, the keyIds length word, one key and the path length word. */
export const STARK_DAILY_MIN_SIGNATURE_LENGTH = STARK_DAILY_KEYS_AT + 64;
/** `MAX_DEPTH`: the longest Merkle path of a per-operation signature. */
export const STARK_DAILY_MAX_DEPTH = 16;
/** What `isValidSignatureWithSender` always returns: ERC-1271 is not supported. */
export const STARK_DAILY_ERC1271_UNSUPPORTED: Hex = "0xffffffff";
/** `GlauxConstants.LOCK`: the core spend lock bit of the account state word that `setSignerSet` requires. */
export const STARK_DAILY_CORE_LOCK_BIT = 1n << 57n;
/** `accountId()` of the adapter release this module targets. */
export const GLAUX_7579_ADAPTER_ACCOUNT_ID = "glaux.Glaux7579Adapter.1.1.0";
/** The domain of `namespace = keccak256(abi.encode(domain, isPq, moduleEpoch, policy))`. */
export const GLAUX_7579_NAMESPACE_DOMAIN = "erc7579.glaux.v1";

const WORD = WORD_LENGTH;
const SELECTOR_LENGTH = 4;
const UINT32_MAX = (1n << 32n) - 1n;
const UINT48_MAX = (1n << 48n) - 1n;
const ADDRESS_MASK = (1n << 160n) - 1n;

// ---------------------------------------------------------------------------------------------------------------
// Selector, error and event tables.
// ---------------------------------------------------------------------------------------------------------------

type Entries = readonly (readonly [string, string])[];
type NameOf<E extends Entries> = E[number][0];
type SignatureTable<E extends Entries> = { readonly [T in E[number] as T[0]]: T[1] };

/** A frozen table built with `Object.fromEntries`, so no inherited setter runs while it is filled. */
function signatureTable<E extends Entries>(entries: E): SignatureTable<E> {
  return Object.freeze(Object.fromEntries(entries)) as unknown as SignatureTable<E>;
}

function digestTable<E extends Entries>(entries: E, digest: (signature: string) => Hex): Readonly<Record<NameOf<E>, Hex>> {
  return Object.freeze(
    Object.fromEntries(entries.map(([name, signature]): [string, Hex] => [name, digest(signature)])),
  ) as unknown as Readonly<Record<NameOf<E>, Hex>>;
}

const FUNCTION_ENTRIES = [
  ["supportsGlauxNamespace", "supportsGlauxNamespace()"],
  ["isModuleType", "isModuleType(uint256)"],
  ["signerSet", "signerSet(address,bytes32)"],
  ["onInstall", "onInstall(bytes)"],
  ["onUninstall", "onUninstall(bytes)"],
  ["setSignerSet", "setSignerSet(bytes32[],uint8)"],
  ["validateUserOp", `validateUserOp(${PACKED_USER_OPERATION_ABI},bytes32)`],
  ["isValidSignatureWithSender", "isValidSignatureWithSender(address,bytes32,bytes)"],
  ["installedNamespace", "installedNamespace(address)"],
  ["ENVELOPE_LENGTH", "ENVELOPE_LENGTH()"],
  ["SCHEME_ID", "SCHEME_ID()"],
  ["SCHEME_ID_SLH_DSA", "SCHEME_ID_SLH_DSA()"],
  ["SCHEME_ID_P2SPX", "SCHEME_ID_P2SPX()"],
  ["MAX_ENROLLED_KEYS", "MAX_ENROLLED_KEYS()"],
  ["MAX_SIGNERS", "MAX_SIGNERS()"],
  ["AGGREGATOR", "AGGREGATOR()"],
  ["AGGREGATOR_HASH", "AGGREGATOR_HASH()"],
] as const;

const ACCOUNT_FUNCTION_ENTRIES = [
  ["execute", "execute(bytes32,bytes)"],
  ["installModule", "installModule(uint256,address,bytes)"],
  ["uninstallModule", "uninstallModule(uint256,address,bytes)"],
  ["setAggregator", "setAggregator(address,bytes32)"],
  ["validatorContext", "validatorContext(address)"],
  ["installContext", "installContext(address,address)"],
  ["state", "state()"],
  ["module", "module()"],
] as const;

const ERROR_ENTRIES = [
  ["InvalidConfiguration", "InvalidConfiguration()"],
  ["InvalidInstallation", "InvalidInstallation()"],
  ["InvalidSignerSet", "InvalidSignerSet()"],
  ["NotInstalled", "NotInstalled()"],
  ["Unauthorized", "Unauthorized()"],
] as const;

const EVENT_ENTRIES = [
  ["StarkSignerSetInstalled", "StarkSignerSetInstalled(address,bytes32,uint64,bytes32,uint8,bytes32[])"],
  ["StarkSignerSetChanged", "StarkSignerSetChanged(address,bytes32,uint64,bytes32,uint8,bytes32[])"],
  ["StarkSignerSetUninstalled", "StarkSignerSetUninstalled(address,bytes32,uint64)"],
] as const;

/** The name of an external function of `GlauxStarkDailyValidator`, public getters included. */
export type StarkDailyFunctionName = NameOf<typeof FUNCTION_ENTRIES>;
/** The name of a function of the account (core or `Glaux7579Adapter`) that this module encodes or that the validator calls. */
export type StarkDailyAccountFunctionName = NameOf<typeof ACCOUNT_FUNCTION_ENTRIES>;
/** The name of a custom error of `GlauxStarkDailyValidator`. */
export type StarkDailyErrorName = NameOf<typeof ERROR_ENTRIES>;
/** The name of an event of `GlauxStarkDailyValidator`. */
export type StarkDailyEventName = NameOf<typeof EVENT_ENTRIES>;

/** The canonical signature of every external function of `GlauxStarkDailyValidator`. */
export const STARK_DAILY_FUNCTION_SIGNATURES = signatureTable(FUNCTION_ENTRIES);
/** The selector of every external function of `GlauxStarkDailyValidator`. */
export const STARK_DAILY_SELECTORS: Readonly<Record<StarkDailyFunctionName, Hex>> = digestTable(FUNCTION_ENTRIES, selectorOf);
/** The account functions on the install, rotation and validation paths. */
export const STARK_DAILY_ACCOUNT_FUNCTION_SIGNATURES = signatureTable(ACCOUNT_FUNCTION_ENTRIES);
/** The selector of each account function on the install, rotation and validation paths. */
export const STARK_DAILY_ACCOUNT_SELECTORS: Readonly<Record<StarkDailyAccountFunctionName, Hex>> = digestTable(
  ACCOUNT_FUNCTION_ENTRIES,
  selectorOf,
);
/** The custom errors of `GlauxStarkDailyValidator`. */
export const STARK_DAILY_ERROR_SIGNATURES = signatureTable(ERROR_ENTRIES);
/** The selector of each custom error of `GlauxStarkDailyValidator`. */
export const STARK_DAILY_ERROR_SELECTORS: Readonly<Record<StarkDailyErrorName, Hex>> = digestTable(ERROR_ENTRIES, selectorOf);
/** The events of `GlauxStarkDailyValidator`. */
export const STARK_DAILY_EVENT_SIGNATURES = signatureTable(EVENT_ENTRIES);
/** topic0 of each event of `GlauxStarkDailyValidator`. */
export const STARK_DAILY_EVENT_TOPICS: Readonly<Record<StarkDailyEventName, Hex32>> = digestTable(EVENT_ENTRIES, hashText);

// ---------------------------------------------------------------------------------------------------------------
// Internal helpers.
// ---------------------------------------------------------------------------------------------------------------

/** Freeze an object and everything it holds. Outputs hold only primitives, plain objects and arrays. */
function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    const record = value as unknown as Record<PropertyKey, unknown>;
    for (const key of Reflect.ownKeys(record)) {
      deepFreeze(record[key]);
    }
    Object.freeze(value);
  }
  return value;
}

/** A writer into one buffer allocated up front at its final size. */
class ByteBuilder {
  readonly #out: Uint8Array;
  #at = 0;

  constructor(size: number) {
    this.#out = new Uint8Array(size);
  }

  put(part: Uint8Array): this {
    this.#out.set(part, this.#at);
    this.#at += part.length;
    return this;
  }

  selector(selector: Hex): this {
    return this.put(requireBytes(selector, "selector", SELECTOR_LENGTH));
  }

  uint(value: bigint | number): this {
    return this.put(uintWord(value));
  }

  address(address: Address): this {
    return this.put(addressWord(address));
  }

  word(word: Hex32): this {
    return this.put(bytes32Word(word));
  }

  words(words: readonly Hex32[]): this {
    for (const word of words) {
      this.word(word);
    }
    return this;
  }

  /** The tail of an ABI `bytes` value: its length word, then the bytes zero-padded to whole words. */
  dynamic(bytes: Uint8Array): this {
    this.uint(bytes.length);
    this.put(bytes);
    this.#at += paddedLength(bytes.length) - bytes.length;
    return this;
  }

  finish(): Uint8Array {
    if (this.#at !== this.#out.length) {
      throw new CodecError(`internal encoding error: wrote ${this.#at} of ${this.#out.length} bytes`);
    }
    return this.#out;
  }
}

/** The size of the tail of an ABI `bytes` value of `length` bytes. */
function dynamicSize(length: number): number {
  return WORD + paddedLength(length);
}

function addressOf(value: bigint): Address {
  return `0x${value.toString(16).padStart(40, "0")}`;
}

function requireNonZeroAddress(value: unknown, name: string): Address {
  const address = requireAddress(value, name);
  if (address === ZERO_ADDRESS) {
    throw new CommitmentError(`${name} must not be the zero address`);
  }
  return address;
}

function noTrailingBytes(end: number, length: number, name: string): void {
  if (end !== length) {
    throw new CodecError(`${name} has trailing bytes`);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Signer sets.
// ---------------------------------------------------------------------------------------------------------------

/** A signer set as given by a caller. */
export interface StarkDailySignerSetParams {
  /** One to four nonzero key ids (`keccak256` of each public key), strictly ascending. */
  readonly keyIds: readonly BytesLike[];
  /** 1 or 2, at most `keyIds.length`. */
  readonly threshold: UintLike;
}

/** The canonical form of a signer set, with the root the validator stores and emits. */
export interface StarkDailySignerSet {
  readonly keyIds: readonly Hex32[];
  readonly threshold: number;
  /** `keccak256(abi.encode(bytes32[] keyIds))`. */
  readonly signerSetRoot: Hex32;
}

function invalidSignerSet(message: string): never {
  throw new CommitmentError(`${message} (InvalidSignerSet)`);
}

function checkKeyCount(count: number, name: string): void {
  if (count > STARK_DAILY_MAX_ENROLLED_KEYS) {
    invalidSignerSet(`${name} must hold at most ${STARK_DAILY_MAX_ENROLLED_KEYS} keys, got ${count}`);
  }
}

/** The key array is always the last ABI tail. Check framing before enforcing the storage bound. */
function readKeyTail(reader: AbiReader, offset: number): Hex32[] {
  const count = reader.big(offset);
  const start = offset + WORD;
  if (BigInt(reader.length - start) !== count * BigInt(WORD)) {
    throw new CodecError(`${reader.name}: keyIds length disagrees with the data length`);
  }
  checkKeyCount(Number(count), `${reader.name}.keyIds`);
  return Array.from({ length: Number(count) }, (_, index) => reader.bytes32(start + WORD * index));
}

/** The key rule of `_store`: every id above the previous one, starting from zero. */
function checkKeyOrder(keyIds: readonly Hex32[], label: string): void {
  let previous: Hex32 = ZERO_WORD;
  keyIds.forEach((id, index) => {
    if (id <= previous) {
      invalidSignerSet(
        id === ZERO_WORD
          ? `${label}[${index}] must not be zero`
          : `${label} must be strictly ascending and distinct: entry ${index} is not above entry ${index - 1}`,
      );
    }
    previous = id;
  });
}

function signerSetRootOf(keyIds: readonly Hex32[]): Hex32 {
  return bytesToHex(keccak_256(new ByteBuilder(WORD * (2 + keyIds.length)).uint(WORD).uint(keyIds.length).words(keyIds).finish()));
}

/** After the reader bounds the count, check the threshold and key order as in `_store`. */
function checkSignerSet(keyIds: readonly Hex32[], threshold: number, name: string): StarkDailySignerSet {
  const count = keyIds.length;
  if (threshold === 0 || threshold > STARK_DAILY_MAX_SIGNERS) {
    invalidSignerSet(`${name}.threshold must be 1 to ${STARK_DAILY_MAX_SIGNERS}, got ${threshold}`);
  }
  if (count < threshold) {
    invalidSignerSet(`${name}.keyIds must hold at least threshold (${threshold}) keys, got ${count}`);
  }
  checkKeyOrder(keyIds, `${name}.keyIds`);
  return deepFreeze({ keyIds: keyIds.slice(), threshold, signerSetRoot: signerSetRootOf(keyIds) });
}

function readKeyIds(value: unknown, name: string): Hex32[] {
  // Classify overlong arrays as InvalidSignerSet before enumerating indices or reading any key.
  let count: unknown;
  try {
    if (Array.isArray(value)) count = Object.getOwnPropertyDescriptor(value, "length")?.value;
  } catch (cause) {
    throw new CodecError(`${name} could not be inspected`, { cause });
  }
  if (typeof count === "number") checkKeyCount(count, name);
  return readPlainArray(value, name, STARK_DAILY_MAX_ENROLLED_KEYS).map((item, index) => requireWord(item, `${name}[${index}]`));
}

function readSignerSetFields(record: Snapshot, name: string): StarkDailySignerSet {
  const keyIds = readKeyIds(record["keyIds"], `${name}.keyIds`);
  const threshold = requireSmallUint(record["threshold"], 8, `${name}.threshold`);
  return checkSignerSet(keyIds, threshold, name);
}

function readSignerSet(value: unknown, name: string): StarkDailySignerSet {
  return readSignerSetFields(readPlainObject(value, ["keyIds", "threshold"], name, "a STARK daily signer set"), name);
}

/**
 * The canonical form of a signer set, held to every check of `_store`: a threshold of 1 or 2, at least that many
 * keys and at most four, each nonzero and strictly above the previous one. Any failure is a `CommitmentError`
 * (`InvalidSignerSet`).
 */
export function validateStarkDailySignerSet(signerSet: StarkDailySignerSetParams): StarkDailySignerSet {
  return readSignerSet(signerSet, "signerSet");
}

/** `signerSetRoot = keccak256(abi.encode(bytes32[] keyIds))` of one to four nonzero, strictly ascending key ids. */
export function hashStarkDailySignerSetRoot(keyIds: readonly BytesLike[]): Hex32 {
  const ids = readKeyIds(keyIds, "keyIds");
  if (ids.length === 0) {
    invalidSignerSet(`keyIds must hold 1 to ${STARK_DAILY_MAX_ENROLLED_KEYS} keys, got ${ids.length}`);
  }
  checkKeyOrder(ids, "keyIds");
  return signerSetRootOf(ids);
}

/** `abi.encode(bytes32[] keyIds, uint8 threshold)`: `96 + 32 * keyIds.length` bytes. */
function signerSetBody(set: StarkDailySignerSet): Uint8Array {
  return signerSetBodyInto(new ByteBuilder(WORD * (3 + set.keyIds.length)), set).finish();
}

function signerSetBodyInto(builder: ByteBuilder, set: StarkDailySignerSet): ByteBuilder {
  return builder.uint(2 * WORD).uint(set.threshold).uint(set.keyIds.length).words(set.keyIds);
}

/** Read exactly `abi.encode(bytes32[] keyIds, uint8 threshold)`, then hold it to `_store`. */
function readSignerSetBody(body: Uint8Array, name: string): StarkDailySignerSet {
  const reader = new AbiReader(body, name);
  if (body.length < 3 * WORD) {
    throw new CodecError(`${name} is too short: ${body.length} bytes`);
  }
  if (reader.big(0) !== BigInt(2 * WORD)) {
    throw new CodecError(`${name}: keyIds has a non-canonical offset`);
  }
  const threshold = Number(reader.uint(WORD, 8, "threshold"));
  return checkSignerSet(readKeyTail(reader, 2 * WORD), threshold, name);
}

/** The install data of `onInstall`: `abi.encode(bytes32[] keyIds, uint8 threshold)`. */
export function encodeStarkDailyInstallData(signerSet: StarkDailySignerSetParams): Hex {
  return bytesToHex(signerSetBody(readSignerSet(signerSet, "signerSet")));
}

/** Decode canonical install data and hold it to `_store`. */
export function decodeStarkDailyInstallData(installData: BytesLike): StarkDailySignerSet {
  return readSignerSetBody(requireBytes(installData, "installData"), "installData");
}

// ---------------------------------------------------------------------------------------------------------------
// Validator calldata: onInstall, onUninstall, setSignerSet.
// ---------------------------------------------------------------------------------------------------------------

function bytesArgCalldata(selector: Hex, data: Uint8Array): Uint8Array {
  return new ByteBuilder(SELECTOR_LENGTH + WORD + dynamicSize(data.length)).selector(selector).uint(WORD).dynamic(data).finish();
}

function readBytesArg(calldata: unknown, selector: Hex, name: string): Uint8Array {
  const body = calldataBody(calldata, selector, name);
  const { bytes, end } = new AbiReader(body, name).dynamicBytes(0, WORD, "data");
  noTrailingBytes(end, body.length, name);
  return bytes;
}

/** `onInstall(abi.encode(keyIds, threshold))`, as the adapter forwards it to the validator. */
export function encodeStarkDailyOnInstallCalldata(signerSet: StarkDailySignerSetParams): Hex {
  return bytesToHex(bytesArgCalldata(STARK_DAILY_SELECTORS.onInstall, signerSetBody(readSignerSet(signerSet, "signerSet"))));
}

/** Decode canonical `onInstall` calldata into its signer set. */
export function decodeStarkDailyOnInstallCalldata(calldata: BytesLike): StarkDailySignerSet {
  return readSignerSetBody(readBytesArg(calldata, STARK_DAILY_SELECTORS.onInstall, "calldata"), "installData");
}

/** `onUninstall(data)`. The validator ignores `data`; it is empty by default. */
export function encodeStarkDailyOnUninstallCalldata(data?: BytesLike): Hex {
  return bytesToHex(bytesArgCalldata(STARK_DAILY_SELECTORS.onUninstall, data === undefined ? new Uint8Array(0) : requireBytes(data, "data")));
}

/** The `data` of canonical `onUninstall` calldata. */
export function decodeStarkDailyOnUninstallCalldata(calldata: BytesLike): Hex {
  return bytesToHex(readBytesArg(calldata, STARK_DAILY_SELECTORS.onUninstall, "calldata"));
}

function setSignerSetBytes(set: StarkDailySignerSet): Uint8Array {
  const builder = new ByteBuilder(SELECTOR_LENGTH + WORD * (3 + set.keyIds.length)).selector(STARK_DAILY_SELECTORS.setSignerSet);
  return signerSetBodyInto(builder, set).finish();
}

/** `setSignerSet(keyIds, threshold)`: the call to the validator that a locked root or PQ reserve spend makes. */
export function encodeStarkDailySetSignerSetCalldata(signerSet: StarkDailySignerSetParams): Hex {
  return bytesToHex(setSignerSetBytes(readSignerSet(signerSet, "signerSet")));
}

/** Decode canonical `setSignerSet` calldata and hold it to `_store`. */
export function decodeStarkDailySetSignerSetCalldata(calldata: BytesLike): StarkDailySignerSet {
  return readSignerSetBody(calldataBody(calldata, STARK_DAILY_SELECTORS.setSignerSet, "calldata"), "calldata");
}

// ---------------------------------------------------------------------------------------------------------------
// Account calldata: installation, uninstallation, rotation and aggregator registration.
// ---------------------------------------------------------------------------------------------------------------

/** A signer set for a named validator deployment. */
export interface StarkDailyInstallParams extends StarkDailySignerSetParams {
  /** The `GlauxStarkDailyValidator` deployment. */
  readonly validator: string;
}

/** The decoded arguments of an installation or a rotation of the validator. */
export interface StarkDailyInstallCall {
  readonly validator: Address;
  readonly signerSet: StarkDailySignerSet;
}

const INSTALL_FIELDS: readonly string[] = ["validator", "keyIds", "threshold"];

function readInstall(value: unknown, name: string, owner: string): StarkDailyInstallCall {
  const record = readPlainObject(value, INSTALL_FIELDS, name, owner);
  const validator = requireNonZeroAddress(record["validator"], `${name}.validator`);
  return { validator, signerSet: readSignerSetFields(record, name) };
}

function moduleCallBytes(selector: Hex, validator: Address, data: Uint8Array): Uint8Array {
  return new ByteBuilder(SELECTOR_LENGTH + 3 * WORD + dynamicSize(data.length))
    .selector(selector)
    .uint(STARK_DAILY_MODULE_TYPE)
    .address(validator)
    .uint(3 * WORD)
    .dynamic(data)
    .finish();
}

function readModuleCall(calldata: unknown, selector: Hex, name: string): { readonly validator: Address; readonly data: Uint8Array } {
  const body = calldataBody(calldata, selector, name);
  const reader = new AbiReader(body, name);
  const typeId = reader.big(0);
  const validator = reader.address(WORD, "module");
  const { bytes, end } = reader.dynamicBytes(2 * WORD, 3 * WORD, "data");
  noTrailingBytes(end, body.length, name);
  if (typeId !== BigInt(STARK_DAILY_MODULE_TYPE)) {
    throw new CommitmentError(`${name}: typeId must be ${STARK_DAILY_MODULE_TYPE} (validator), got ${typeId}`);
  }
  if (validator === ZERO_ADDRESS) {
    throw new CommitmentError(`${name}: module must not be the zero address`);
  }
  return { validator, data: bytes };
}

/**
 * `installModule(1, validator, abi.encode(keyIds, threshold))` on the account. The call must reach the account from
 * itself, inside a root or PQ reserve spend; the adapter then hands the install data to `onInstall`.
 */
export function encodeStarkDailyInstallModuleCalldata(params: StarkDailyInstallParams): Hex {
  const install = readInstall(params, "params", "installModule");
  return bytesToHex(moduleCallBytes(STARK_DAILY_ACCOUNT_SELECTORS.installModule, install.validator, signerSetBody(install.signerSet)));
}

/** Decode canonical `installModule` calldata of a validator installation and hold its data to `_store`. */
export function decodeStarkDailyInstallModuleCalldata(calldata: BytesLike): StarkDailyInstallCall {
  const call = readModuleCall(calldata, STARK_DAILY_ACCOUNT_SELECTORS.installModule, "calldata");
  return deepFreeze({ validator: call.validator, signerSet: readSignerSetBody(call.data, "calldata.data") });
}

/** The arguments of an uninstallation. */
export interface StarkDailyUninstallParams {
  readonly validator: string;
  /** Forwarded to `onUninstall`, which ignores it. Empty when omitted. */
  readonly data?: BytesLike;
}

/** The decoded arguments of an uninstallation. */
export interface StarkDailyUninstallCall {
  readonly validator: Address;
  readonly data: Hex;
}

/** `uninstallModule(1, validator, data)` on the account, inside a root or PQ reserve spend. */
export function encodeStarkDailyUninstallModuleCalldata(params: StarkDailyUninstallParams): Hex {
  const record = readPlainObject(params, ["validator", "data"], "params", "uninstallModule");
  const validator = requireNonZeroAddress(record["validator"], "params.validator");
  const data = record["data"] === undefined ? new Uint8Array(0) : requireBytes(record["data"], "params.data");
  return bytesToHex(moduleCallBytes(STARK_DAILY_ACCOUNT_SELECTORS.uninstallModule, validator, data));
}

/** Decode canonical `uninstallModule` calldata of a validator. */
export function decodeStarkDailyUninstallModuleCalldata(calldata: BytesLike): StarkDailyUninstallCall {
  const call = readModuleCall(calldata, STARK_DAILY_ACCOUNT_SELECTORS.uninstallModule, "calldata");
  return deepFreeze({ validator: call.validator, data: bytesToHex(call.data) });
}

/** The ERC-7579 mode of a single call with the default execution type. */
const SINGLE_CALL_MODE: Hex32 = ZERO_WORD;
const SINGLE_CALL_HEAD = 20 + WORD;

/**
 * The account call of a rotation: `execute(bytes32(0), validator || uint256(0) || setSignerSet(keyIds, threshold))`.
 *
 * `setSignerSet` requires the account's core spend lock, so this call must be carried by a classical root or PQ
 * reserve spend whose single call targets the account. Sent as an ERC-4337 operation it reverts with `Unauthorized`.
 */
export function encodeStarkDailyRotationCalldata(params: StarkDailyInstallParams): Hex {
  const install = readInstall(params, "params", "a signer-set rotation");
  const inner = setSignerSetBytes(install.signerSet);
  // abi.encodePacked(target, value, callData): 20 address bytes, a value word, then the call.
  const execution = new ByteBuilder(SINGLE_CALL_HEAD + inner.length)
    .put(requireBytes(install.validator, "validator", STARK_DAILY_ENVELOPE_VALIDATOR_LENGTH))
    .uint(0)
    .put(inner)
    .finish();
  return bytesToHex(
    new ByteBuilder(SELECTOR_LENGTH + 2 * WORD + dynamicSize(execution.length))
      .selector(STARK_DAILY_ACCOUNT_SELECTORS.execute)
      .word(SINGLE_CALL_MODE)
      .uint(2 * WORD)
      .dynamic(execution)
      .finish(),
  );
}

/** Decode a canonical rotation call: single-call mode, zero value, and canonical `setSignerSet` calldata. */
export function decodeStarkDailyRotationCalldata(calldata: BytesLike): StarkDailyInstallCall {
  const body = calldataBody(calldata, STARK_DAILY_ACCOUNT_SELECTORS.execute, "calldata");
  const reader = new AbiReader(body, "calldata");
  const mode = reader.bytes32(0);
  const { bytes, end } = reader.dynamicBytes(WORD, 2 * WORD, "executionCalldata");
  noTrailingBytes(end, body.length, "calldata");
  if (mode !== SINGLE_CALL_MODE) {
    throw new CommitmentError("calldata: mode must be bytes32(0), a single call with the default execution type");
  }
  if (bytes.length < SINGLE_CALL_HEAD) {
    throw new CodecError(`calldata: executionCalldata is shorter than ${SINGLE_CALL_HEAD} bytes (BadExecution)`);
  }
  const validator = bytesToHex(bytes.slice(0, 20));
  if (validator === ZERO_ADDRESS) {
    throw new CommitmentError("calldata: the call target must not be the zero address");
  }
  if (bytesToUint(bytes.subarray(20, SINGLE_CALL_HEAD)) !== 0n) {
    throw new CommitmentError("calldata: setSignerSet is not payable, the call value must be zero");
  }
  const signerSet = readSignerSetBody(
    calldataBody(bytes.slice(SINGLE_CALL_HEAD), STARK_DAILY_SELECTORS.setSignerSet, "calldata.setSignerSet"),
    "calldata.setSignerSet",
  );
  return deepFreeze({ validator, signerSet });
}

/** The arguments of `Glaux7579Adapter.setAggregator`. */
export interface StarkDailySetAggregatorParams {
  /** The `StarkBatchAggregator` that the validator pins. */
  readonly aggregator: string;
  /** Its runtime code hash; zero revokes it. */
  readonly codeHash: BytesLike;
}

/** The decoded arguments of `setAggregator`. */
export interface StarkDailySetAggregatorCall {
  readonly aggregator: Address;
  readonly codeHash: Hex32;
}

function checkAggregator(aggregator: Address): void {
  if (aggregator === ZERO_ADDRESS || BigInt(aggregator) === STARK_DAILY_SIG_VALIDATION_FAILED) {
    throw new CommitmentError("aggregator must not be the zero address or the ERC-4337 signature failure sentinel");
  }
}

/**
 * `setAggregator(aggregator, codeHash)` on the account, inside a root or PQ reserve spend: the registration that
 * lets the adapter accept validation data naming the aggregator in its live namespace.
 */
export function encodeStarkDailySetAggregatorCalldata(params: StarkDailySetAggregatorParams): Hex {
  const record = readPlainObject(params, ["aggregator", "codeHash"], "params", "setAggregator");
  const aggregator = requireAddress(record["aggregator"], "params.aggregator");
  const codeHash = requireWord(record["codeHash"], "params.codeHash");
  // The adapter skips the code check on revocation.
  if (codeHash !== ZERO_WORD) checkAggregator(aggregator);
  return bytesToHex(
    new ByteBuilder(SELECTOR_LENGTH + 2 * WORD).selector(STARK_DAILY_ACCOUNT_SELECTORS.setAggregator).address(aggregator).word(codeHash).finish(),
  );
}

/** Decode canonical `setAggregator` calldata. */
export function decodeStarkDailySetAggregatorCalldata(calldata: BytesLike): StarkDailySetAggregatorCall {
  const body = calldataBody(calldata, STARK_DAILY_ACCOUNT_SELECTORS.setAggregator, "calldata");
  if (body.length !== 2 * WORD) {
    throw new CodecError(`calldata must carry exactly two words, got ${body.length} bytes`);
  }
  const reader = new AbiReader(body, "calldata");
  const aggregator = reader.address(0, "aggregator");
  const codeHash = reader.bytes32(WORD);
  if (codeHash !== ZERO_WORD) checkAggregator(aggregator);
  return deepFreeze({ aggregator, codeHash });
}

/** An entry of `bootstrapModules`, shaped like `ModuleInit`. */
export interface StarkDailyModuleInit {
  readonly typeId: number;
  readonly module: Address;
  readonly codeHash: Hex32;
  readonly initData: Hex;
}

/** The inputs of `buildStarkDailyModuleInit`. */
export interface StarkDailyModuleInitParams extends StarkDailyInstallParams {
  /** The runtime code hash of the validator deployment, not zero. */
  readonly codeHash: BytesLike;
}

/** The `ModuleInit` of the validator for a permissionless `bootstrapModules` call and its policy hash. */
export function buildStarkDailyModuleInit(params: StarkDailyModuleInitParams): StarkDailyModuleInit {
  const record = readPlainObject(params, [...INSTALL_FIELDS, "codeHash"], "params", "a module init");
  const module = requireNonZeroAddress(record["validator"], "params.validator");
  const codeHash = requireWord(record["codeHash"], "params.codeHash");
  if (codeHash === ZERO_WORD) {
    throw new CommitmentError("params.codeHash must not be zero");
  }
  const signerSet = readSignerSetFields(record, "params");
  return deepFreeze({ typeId: STARK_DAILY_MODULE_TYPE, module, codeHash, initData: bytesToHex(signerSetBody(signerSet)) });
}

/**
 * The authorization check of `setSignerSet` requires a successful `state()` call and exactly one word with the
 * core spend lock bit set. Pass false for a failed staticcall. The validator checks installation separately.
 */
export function isStarkDailyRotationAuthorized(stateReturnData: BytesLike, callSucceeded = true): boolean {
  if (typeof callSucceeded !== "boolean") throw new CodecError("callSucceeded must be a boolean");
  if (!callSucceeded) return false;
  const bytes = requireBytes(stateReturnData, "stateReturnData");
  return bytes.length === WORD && (bytesToUint(bytes) & STARK_DAILY_CORE_LOCK_BIT) !== 0n;
}

// ---------------------------------------------------------------------------------------------------------------
// Views.
// ---------------------------------------------------------------------------------------------------------------

/** The answer of `signerSet(account, namespace)`. */
export interface StarkDailySignerSetView {
  readonly keyIds: readonly Hex32[];
  readonly signerSetRoot: Hex32;
  readonly threshold: number;
  readonly generation: bigint;
  readonly installed: boolean;
}

/** `signerSet(account, namespace)`. */
export function encodeStarkDailySignerSetCalldata(account: string, namespace: BytesLike): Hex {
  return bytesToHex(
    new ByteBuilder(SELECTOR_LENGTH + 2 * WORD)
      .selector(STARK_DAILY_SELECTORS.signerSet)
      .address(requireAddress(account, "account"))
      .word(requireWord(namespace, "namespace"))
      .finish(),
  );
}

const VIEW_HEAD = WORD + 5 * WORD;

/**
 * Decode the answer of `signerSet`: `abi.encode(SignerSetView)`, exactly `224 + 32 * keyIds.length` bytes.
 *
 * Beyond the framing, the record must be one that the validator can hold: an installed set obeys `_store`, carries
 * its own root and a generation of at least 1; a record that is not installed has no key, no threshold and a zero
 * root. Anything else is a `CommitmentError`.
 */
export function decodeStarkDailySignerSetView(returnData: BytesLike): StarkDailySignerSetView {
  const bytes = requireBytes(returnData, "returnData");
  const reader = new AbiReader(bytes, "returnData");
  if (bytes.length < VIEW_HEAD + WORD) {
    throw new CodecError(`returnData is too short: ${bytes.length} bytes`);
  }
  if (reader.big(0) !== BigInt(WORD)) {
    throw new CodecError("returnData: the tuple has a non-canonical offset");
  }
  if (reader.big(WORD) !== BigInt(5 * WORD)) {
    throw new CodecError("returnData: keyIds has a non-canonical offset");
  }
  const signerSetRoot = reader.bytes32(2 * WORD);
  const threshold = Number(reader.uint(3 * WORD, 8, "threshold"));
  const generation = reader.uint(4 * WORD, 64, "generation");
  const installedWord = reader.big(5 * WORD);
  if (installedWord > 1n) {
    throw new CodecError("returnData: installed is not a canonical bool word");
  }
  const keyIds = readKeyTail(reader, VIEW_HEAD);
  const installed = installedWord === 1n;
  if (installed) {
    const set = checkSignerSet(keyIds, threshold, "returnData");
    if (set.signerSetRoot !== signerSetRoot) {
      throw new CommitmentError("returnData: signerSetRoot is not keccak256(abi.encode(keyIds))");
    }
    if (generation === 0n) {
      throw new CommitmentError("returnData: an installed record has a generation of at least 1");
    }
  } else if (keyIds.length !== 0 || threshold !== 0 || signerSetRoot !== ZERO_WORD) {
    throw new CommitmentError("returnData: a record that is not installed holds no key, threshold or root");
  }
  return deepFreeze({ keyIds, signerSetRoot, threshold, generation, installed });
}

/** `installedNamespace(account)`: the namespace of the latest installation, zero after an uninstall. */
export function encodeStarkDailyInstalledNamespaceCalldata(account: string): Hex {
  return bytesToHex(
    new ByteBuilder(SELECTOR_LENGTH + WORD).selector(STARK_DAILY_SELECTORS.installedNamespace).address(requireAddress(account, "account")).finish(),
  );
}

/** `isModuleType(typeId)`. */
export function encodeStarkDailyIsModuleTypeCalldata(typeId: UintLike): Hex {
  return bytesToHex(new ByteBuilder(SELECTOR_LENGTH + WORD).selector(STARK_DAILY_SELECTORS.isModuleType).uint(toUint(typeId, 256, "typeId")).finish());
}

/** The validator's answer to `isModuleType(typeId)`, computed locally. */
export function starkDailyIsModuleType(typeId: UintLike): boolean {
  return toUint(typeId, 256, "typeId") === BigInt(STARK_DAILY_MODULE_TYPE);
}

/** A view without arguments: the calldata is its selector alone. */
export type StarkDailyNoArgView =
  | "supportsGlauxNamespace"
  | "ENVELOPE_LENGTH"
  | "SCHEME_ID"
  | "SCHEME_ID_SLH_DSA"
  | "SCHEME_ID_P2SPX"
  | "MAX_ENROLLED_KEYS"
  | "MAX_SIGNERS"
  | "AGGREGATOR"
  | "AGGREGATOR_HASH";

const NO_ARG_VIEWS: readonly string[] = [
  "supportsGlauxNamespace",
  "ENVELOPE_LENGTH",
  "SCHEME_ID",
  "SCHEME_ID_SLH_DSA",
  "SCHEME_ID_P2SPX",
  "MAX_ENROLLED_KEYS",
  "MAX_SIGNERS",
  "AGGREGATOR",
  "AGGREGATOR_HASH",
];

/** The calldata of a view without arguments. */
export function encodeStarkDailyViewCalldata(view: StarkDailyNoArgView): Hex {
  if (typeof view !== "string" || !NO_ARG_VIEWS.includes(view)) {
    throw new CodecError(`view must be one of ${NO_ARG_VIEWS.join(", ")}`);
  }
  return STARK_DAILY_SELECTORS[view];
}

function oneWord(returnData: unknown): AbiReader {
  return new AbiReader(requireBytes(returnData, "returnData", WORD), "returnData");
}

/** A `bool` answer: exactly one word, 0 or 1. */
export function decodeStarkDailyBoolReturn(returnData: BytesLike): boolean {
  const value = oneWord(returnData).big(0);
  if (value > 1n) {
    throw new CodecError("returnData is not a canonical bool word");
  }
  return value === 1n;
}

/** A `uint<bits>` answer: exactly one word with clean high bits. */
export function decodeStarkDailyUintReturn(returnData: BytesLike, bits: number): bigint {
  if (typeof bits !== "number" || !Number.isInteger(bits) || bits < 8 || bits > 256 || bits % 8 !== 0) {
    throw new CodecError("bits must be a multiple of 8 from 8 to 256");
  }
  return oneWord(returnData).uint(0, bits, `uint${bits}`);
}

/** An `address` answer, such as `AGGREGATOR()`: exactly one canonical address word. */
export function decodeStarkDailyAddressReturn(returnData: BytesLike): Address {
  return oneWord(returnData).address(0, "address");
}

/** A `bytes32` answer, such as `AGGREGATOR_HASH()` or `installedNamespace(account)`: exactly one word. */
export function decodeStarkDailyWordReturn(returnData: BytesLike): Hex32 {
  return oneWord(returnData).bytes32(0);
}

// ---------------------------------------------------------------------------------------------------------------
// validateUserOp: calldata, the answer, and an off-chain replay.
// ---------------------------------------------------------------------------------------------------------------

/**
 * `validateUserOp(op, userOpHash)` as the adapter makes it: `op.signature` must already be the per-operation
 * signature alone, after the 60-byte envelope.
 */
export function encodeStarkDailyValidateUserOpCalldata(userOp: PackedUserOperation, userOpHash: BytesLike): Hex {
  const op = readUserOperation(userOp, "userOp");
  const hash = requireWord(userOpHash, "userOpHash");
  const initCode = requireBytes(op.initCode, "userOp.initCode");
  const callData = requireBytes(op.callData, "userOp.callData");
  const paymasterAndData = requireBytes(op.paymasterAndData, "userOp.paymasterAndData");
  const signature = requireBytes(op.signature, "userOp.signature");
  const initOffset = 9 * WORD;
  const callOffset = initOffset + dynamicSize(initCode.length);
  const paymasterOffset = callOffset + dynamicSize(callData.length);
  const signatureOffset = paymasterOffset + dynamicSize(paymasterAndData.length);
  const tupleLength = signatureOffset + dynamicSize(signature.length);
  return bytesToHex(
    new ByteBuilder(SELECTOR_LENGTH + 2 * WORD + tupleLength)
      .selector(STARK_DAILY_SELECTORS.validateUserOp)
      .uint(2 * WORD)
      .word(hash)
      .address(op.sender)
      .uint(op.nonce)
      .uint(initOffset)
      .uint(callOffset)
      .word(op.accountGasLimits)
      .uint(op.preVerificationGas)
      .word(op.gasFees)
      .uint(paymasterOffset)
      .uint(signatureOffset)
      .dynamic(initCode)
      .dynamic(callData)
      .dynamic(paymasterAndData)
      .dynamic(signature)
      .finish(),
  );
}

/** The decoded validation data of the validator. */
export type StarkDailyValidation =
  | { readonly ok: false; readonly validationData: bigint }
  | {
      readonly ok: true;
      readonly validationData: bigint;
      /** The pinned `StarkBatchAggregator`, which EntryPoint must consult for the operation's group. */
      readonly aggregator: Address;
      /** The signed expiry: a nonzero `uint48`. */
      readonly validUntil: bigint;
    };

/**
 * Decode the answer of `validateUserOp`: `1` (`SIG_VALIDATION_FAILED`), or the aggregator in the low 160 bits and a
 * nonzero `validUntil` above it, with no `validAfter`. Any other word is one the validator never returns
 * (`CommitmentError`).
 */
export function decodeStarkDailyValidationData(validationData: BytesLike | bigint): StarkDailyValidation {
  const value =
    typeof validationData === "bigint"
      ? toUint(validationData, 256, "validationData")
      : bytesToUint(requireBytes(validationData, "validationData", WORD));
  if (value === STARK_DAILY_SIG_VALIDATION_FAILED) {
    return deepFreeze<StarkDailyValidation>({ ok: false, validationData: value });
  }
  const aggregator = value & ADDRESS_MASK;
  const validUntil = (value >> 160n) & UINT48_MAX;
  if (aggregator <= 1n) {
    throw new CommitmentError("validationData: the validator either fails with exactly 1 or names its aggregator");
  }
  if (value >> 208n !== 0n) {
    throw new CommitmentError("validationData: the validator never sets validAfter");
  }
  if (validUntil === 0n) {
    throw new CommitmentError("validationData: the validator never names its aggregator with a zero validUntil");
  }
  return deepFreeze<StarkDailyValidation>({ ok: true, validationData: value, aggregator: addressOf(aggregator), validUntil });
}

function word(sig: Uint8Array, offset: number): bigint {
  return bytesToUint(sig.subarray(offset, offset + WORD));
}

/**
 * `_decode`, `_enrolled` and the final checks of `validateUserOp`, in their order. Returns the signed expiry, or
 * zero for a rejected signature: a zero expiry is itself rejected.
 */
function replayValidation(sig: Uint8Array, set: StarkDailySignerSet | undefined, expectedSchemeId: number): bigint {
  if (set === undefined) return 0n;
  const length = sig.length;
  if (length < STARK_DAILY_MIN_SIGNATURE_LENGTH) return 0n;
  const keyCount = word(sig, STARK_DAILY_SIGNATURE_HEAD);
  if (word(sig, 128) !== BigInt(STARK_DAILY_SIGNATURE_HEAD) || keyCount === 0n || keyCount > BigInt(STARK_DAILY_MAX_SIGNERS)) return 0n;
  const pathOffset = STARK_DAILY_KEYS_AT + Number(keyCount) * WORD;
  if (length < pathOffset + WORD) return 0n;
  const pathCount = word(sig, pathOffset);
  if (
    word(sig, 160) !== BigInt(pathOffset) ||
    pathCount > BigInt(STARK_DAILY_MAX_DEPTH) ||
    BigInt(length) !== BigInt(pathOffset + WORD) + pathCount * BigInt(WORD) ||
    word(sig, 32) > UINT32_MAX ||
    word(sig, 64) !== BigInt(expectedSchemeId)
  ) {
    return 0n;
  }
  let validUntil = word(sig, 96);
  if (validUntil > UINT48_MAX) validUntil = 0n;
  if (validUntil === 0n || keyCount < BigInt(set.threshold)) return 0n;
  // _enrolled: the keys are nonzero and strictly ascending, so one pass over the enrolled keys decides them all.
  let cursor = 0;
  let previous: Hex32 = ZERO_WORD;
  for (let at = STARK_DAILY_KEYS_AT; at < pathOffset; at += WORD) {
    const id = bytesToHex(sig.slice(at, at + WORD));
    if (id <= previous) return 0n;
    previous = id;
    for (;;) {
      if (cursor === set.keyIds.length) return 0n;
      if (set.keyIds[cursor++] === id) break;
    }
  }
  return validUntil;
}

/** The inputs of `starkDailyValidationData`. */
export interface StarkDailyValidationParams {
  /** Validator SCHEME_ID. Defaults to 1 for existing SLH-DSA deployments. */
  readonly expectedSchemeId?: UintLike;
  /** `AGGREGATOR` of the validator. */
  readonly aggregator: string;
  /** The account's record in its live namespace, or `null` when nothing is installed there. */
  readonly enrollment: StarkDailySignerSetParams | null;
  /** `op.signature` as the validator receives it: the per-operation signature after the envelope. */
  readonly signature: BytesLike;
}

/**
 * Replay `validateUserOp` off chain: `1`, or `uint160(aggregator) | validUntil << 160`.
 *
 * The signature must be canonical as `StarkBatchAggregator` decodes it with the pinned scheme, one or two keys and at
 * most 16 path elements; its expiry nonzero and within `uint48`; its keys nonzero, strictly ascending, at least
 * `threshold` of them, and every one enrolled. The checks that read chain state (the caller is the sender, the
 * adapter context is live, the aggregator code still matches its pin) are the caller's to make.
 */
export function starkDailyValidationData(params: StarkDailyValidationParams): bigint {
  const record = readPlainObject(params, ["aggregator", "enrollment", "signature", "expectedSchemeId"], "params", "starkDailyValidationData");
  const aggregator = requireAddress(record["aggregator"], "params.aggregator");
  checkAggregator(aggregator);
  const enrollment = record["enrollment"] === null ? undefined : readSignerSet(record["enrollment"], "params.enrollment");
  const signature = requireBytes(record["signature"], "params.signature");
  const validUntil = replayValidation(signature, enrollment, expectedStarkScheme(record["expectedSchemeId"]));
  return validUntil === 0n ? STARK_DAILY_SIG_VALIDATION_FAILED : BigInt(aggregator) | (validUntil << 160n);
}

// ---------------------------------------------------------------------------------------------------------------
// The adapter envelope and the ERC-4337 nonce.
// ---------------------------------------------------------------------------------------------------------------

/** The envelope fields as given by a caller. */
export interface StarkDailyEnvelopeParams {
  /** The validator deployment, which must also own the high 160 bits of the nonce. */
  readonly validator: string;
  /** `validatorContext(validator).namespace` of the account: the live adapter namespace. */
  readonly namespace: BytesLike;
  /** `validatorContext(validator).generation`: the adapter's installation generation, a nonzero `uint64`. */
  readonly generation: UintLike;
}

/** The canonical envelope. */
export interface StarkDailyEnvelope {
  readonly validator: Address;
  readonly namespace: Hex32;
  readonly generation: bigint;
}

/** An envelope with the per-operation signature that follows it. */
export interface StarkDailySignedEnvelope extends StarkDailyEnvelope {
  readonly innerSignature: Hex;
}

function checkEnvelope(envelope: StarkDailyEnvelope, name: string): StarkDailyEnvelope {
  if (envelope.validator === ZERO_ADDRESS) {
    throw new CommitmentError(`${name}.validator must not be the zero address`);
  }
  if (envelope.namespace === ZERO_WORD) {
    throw new CommitmentError(`${name}.namespace must not be zero`);
  }
  if (envelope.generation === 0n) {
    throw new CommitmentError(`${name}.generation must be at least 1: an installed validator has a nonzero generation`);
  }
  return envelope;
}

function readEnvelope(record: Snapshot, name: string): StarkDailyEnvelope {
  return checkEnvelope(
    {
      validator: requireAddress(record["validator"], `${name}.validator`),
      namespace: requireWord(record["namespace"], `${name}.namespace`),
      generation: toUint(record["generation"], 64, `${name}.generation`),
    },
    name,
  );
}

function envelopeInto(builder: ByteBuilder, envelope: StarkDailyEnvelope): ByteBuilder {
  return builder
    .put(requireBytes(envelope.validator, "validator", STARK_DAILY_ENVELOPE_VALIDATOR_LENGTH))
    .word(envelope.namespace)
    .put(uintToBytes(envelope.generation, STARK_DAILY_ENVELOPE_GENERATION_LENGTH, "generation"));
}

/** `validator[20] || namespace[32] || generation[8]`: exactly 60 bytes. */
export function encodeStarkDailyEnvelope(envelope: StarkDailyEnvelopeParams): Hex {
  const record = readPlainObject(envelope, ["validator", "namespace", "generation"], "envelope", "an adapter envelope");
  return bytesToHex(envelopeInto(new ByteBuilder(STARK_DAILY_ENVELOPE_LENGTH), readEnvelope(record, "envelope")).finish());
}

/** Split `userOp.signature` into its envelope and the per-operation signature the adapter hands the validator. */
export function decodeStarkDailyEnvelope(signature: BytesLike): StarkDailySignedEnvelope {
  const bytes = requireBytes(signature, "signature");
  if (bytes.length < STARK_DAILY_ENVELOPE_LENGTH) {
    throw new CodecError(`signature must be at least ${STARK_DAILY_ENVELOPE_LENGTH} bytes, got ${bytes.length}`);
  }
  const envelope = checkEnvelope(
    {
      validator: bytesToHex(bytes.slice(0, 20)),
      namespace: bytesToHex(bytes.slice(20, 52)),
      generation: bytesToUint(bytes.subarray(52, STARK_DAILY_ENVELOPE_LENGTH)),
    },
    "signature",
  );
  return deepFreeze({ ...envelope, innerSignature: bytesToHex(bytes.slice(STARK_DAILY_ENVELOPE_LENGTH)) });
}

function requireNonceBinding(nonce: bigint, validator: Address, name: string): void {
  if (nonce >> 96n !== BigInt(validator)) {
    throw new CommitmentError(`${name} does not carry ${validator} in its high 160 bits: Glaux7579Adapter would reject the operation`);
  }
}

/** The inputs of `buildStarkDailyUserOpSignature`. */
export interface BuildStarkDailyUserOpSignatureParams extends StarkDailyEnvelopeParams {
  /** Validator SCHEME_ID. Defaults to 1 for existing SLH-DSA deployments. */
  readonly expectedSchemeId?: UintLike;
  /** The per-operation signature of the `StarkBatchAggregator` batch. */
  readonly signature: StarkPerOpSignatureParams;
  /** When given, the operation's nonce, which must carry the validator in its high 160 bits. */
  readonly nonce?: UintLike;
  /** When given, the account's enrolled set, which the signature must satisfy. */
  readonly enrollment?: StarkDailySignerSetParams;
}

/**
 * `userOp.signature` for `Glaux7579Adapter` 1.1.0 routing to `GlauxStarkDailyValidator` with `StarkBatchAggregator`
 * (`SIG_PREFIX_LENGTH = 60`): the envelope, then `encodeStarkPerOpSignature(signature)`.
 *
 * With `nonce`, the nonce must name the validator in its high 160 bits; with `enrollment`, the signature must pass
 * the validator's checks against that set. Either failure is a `CommitmentError`.
 */
export function buildStarkDailyUserOpSignature(params: BuildStarkDailyUserOpSignatureParams): Hex {
  const record = readPlainObject(
    params,
    ["validator", "namespace", "generation", "signature", "nonce", "enrollment", "expectedSchemeId"],
    "params",
    "buildStarkDailyUserOpSignature",
  );
  const envelope = readEnvelope(record, "params");
  if (record["nonce"] !== undefined) {
    requireNonceBinding(toUint(record["nonce"], 256, "params.nonce"), envelope.validator, "params.nonce");
  }
  const inner = requireBytes(encodeStarkPerOpSignature(record["signature"] as StarkPerOpSignatureParams), "signature");
  const expectedSchemeId = expectedStarkScheme(record["expectedSchemeId"]);
  if (word(inner, 64) !== BigInt(expectedSchemeId)) {
    throw new CommitmentError("params.signature.schemeId must match params.expectedSchemeId (UnsupportedScheme)");
  }
  // The aggregator enforces strict ordering. The validator also requires the first key to be above zero.
  if (word(inner, STARK_DAILY_KEYS_AT) === 0n) {
    throw new CommitmentError("params.signature.keyIds[0] must not be zero");
  }
  if (record["enrollment"] !== undefined) {
    const enrollment = readSignerSet(record["enrollment"], "params.enrollment");
    if (replayValidation(inner, enrollment, expectedSchemeId) === 0n) {
      throw new CommitmentError(
        "params.signature does not satisfy params.enrollment: every key must be enrolled and at least threshold keys must sign",
      );
    }
  }
  return bytesToHex(envelopeInto(new ByteBuilder(STARK_DAILY_ENVELOPE_LENGTH + inner.length), envelope).put(inner).finish());
}

/** The inputs of `buildStarkDailyNonce`. */
export interface StarkDailyNonceParams {
  readonly validator: string;
  /** The free low 32 bits of the 192-bit ERC-4337 key: a `uint32`, 0 when omitted. */
  readonly subKey?: UintLike;
  /** The sequence number: a `uint64`. */
  readonly sequence: UintLike;
}

/** The fields of a validator nonce. */
export interface StarkDailyNonce {
  readonly validator: Address;
  readonly subKey: bigint;
  readonly sequence: bigint;
  /** `validator << 32 | subKey`: the key of `EntryPoint.getNonce(sender, key)`. */
  readonly nonceKey: bigint;
}

/** `validator << 96 | subKey << 64 | sequence`: a nonce that `Glaux7579Adapter` routes to `validator`. */
export function buildStarkDailyNonce(params: StarkDailyNonceParams): bigint {
  const record = readPlainObject(params, ["validator", "subKey", "sequence"], "params", "a validator nonce");
  const validator = requireNonZeroAddress(record["validator"], "params.validator");
  const subKey = record["subKey"] === undefined ? 0n : toUint(record["subKey"], 32, "params.subKey");
  const sequence = toUint(record["sequence"], 64, "params.sequence");
  return (BigInt(validator) << 96n) | (subKey << 64n) | sequence;
}

/** `validator << 32 | subKey`: the 192-bit ERC-4337 nonce key of the validator's lane. */
export function starkDailyNonceKey(validator: string, subKey?: UintLike): bigint {
  const address = requireNonZeroAddress(validator, "validator");
  return (BigInt(address) << 32n) | (subKey === undefined ? 0n : toUint(subKey, 32, "subKey"));
}

/** Split a nonce routed to a generic validator. A nonce whose high 160 bits are zero names no validator. */
export function decodeStarkDailyNonce(nonce: UintLike): StarkDailyNonce {
  const value = toUint(nonce, 256, "nonce");
  const validator = value >> 96n;
  if (validator === 0n) {
    throw new CommitmentError("nonce names no validator in its high 160 bits");
  }
  return deepFreeze({
    validator: addressOf(validator),
    subKey: (value >> 64n) & UINT32_MAX,
    sequence: value & ((1n << 64n) - 1n),
    nonceKey: value >> 64n,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Events and errors.
// ---------------------------------------------------------------------------------------------------------------

/** A log as given by a caller: its topics and data only. */
export interface StarkDailyLogParams {
  readonly topics: readonly BytesLike[];
  readonly data: BytesLike;
}

/** `StarkSignerSetInstalled` or `StarkSignerSetChanged`. */
export interface StarkDailySignerSetEvent {
  readonly event: "StarkSignerSetInstalled" | "StarkSignerSetChanged";
  readonly account: Address;
  readonly namespace: Hex32;
  readonly generation: bigint;
  readonly signerSetRoot: Hex32;
  readonly threshold: number;
  readonly keyIds: readonly Hex32[];
}

/** `StarkSignerSetUninstalled`. */
export interface StarkDailyUninstalledEvent {
  readonly event: "StarkSignerSetUninstalled";
  readonly account: Address;
  readonly namespace: Hex32;
  readonly generation: bigint;
}

/** A decoded event of the validator. */
export type StarkDailyEvent = StarkDailySignerSetEvent | StarkDailyUninstalledEvent;

function topicAddress(topic: Hex32, name: string): Address {
  if (!topic.startsWith(`0x${"00".repeat(12)}`)) {
    throw new CodecError(`${name} is not a canonical address topic`);
  }
  return `0x${topic.slice(26)}`;
}

/**
 * Decode an event of the validator from its three topics and its data, in canonical ABI form. A signer-set event
 * must carry a set that obeys `_store`, its own root and a nonzero generation (`CommitmentError` otherwise).
 */
export function decodeStarkDailyEvent(log: StarkDailyLogParams): StarkDailyEvent {
  const record = readPlainObject(log, ["topics", "data"], "log", "an event log");
  const topics = readPlainArray(record["topics"], "log.topics", 4).map((topic, index) => requireWord(topic, `log.topics[${index}]`));
  const data = requireBytes(record["data"], "log.data");
  if (topics.length !== 3) {
    throw new CodecError(`log must carry 3 topics, got ${topics.length}`);
  }
  const [topic0, accountTopic, namespace] = topics as [Hex32, Hex32, Hex32];
  const account = topicAddress(accountTopic, "log.topics[1]");
  const reader = new AbiReader(data, "log.data");
  if (topic0 === STARK_DAILY_EVENT_TOPICS.StarkSignerSetUninstalled) {
    if (data.length !== WORD) {
      throw new CodecError(`log.data must be exactly one word, got ${data.length} bytes`);
    }
    const generation = reader.uint(0, 64, "generation");
    // Without a prior installation, installedNamespace points to the zero namespace.
    if (generation === 0n || (generation === 1n && namespace !== ZERO_WORD)) {
      throw new CommitmentError("log: invalid generation for an uninstallation in this namespace");
    }
    return deepFreeze<StarkDailyUninstalledEvent>({ event: "StarkSignerSetUninstalled", account, namespace, generation });
  }
  let event: StarkDailySignerSetEvent["event"];
  if (topic0 === STARK_DAILY_EVENT_TOPICS.StarkSignerSetInstalled) {
    event = "StarkSignerSetInstalled";
  } else if (topic0 === STARK_DAILY_EVENT_TOPICS.StarkSignerSetChanged) {
    event = "StarkSignerSetChanged";
  } else {
    throw new CodecError("log.topics[0] is not an event of GlauxStarkDailyValidator");
  }
  if (data.length < 5 * WORD) {
    throw new CodecError(`log.data is too short: ${data.length} bytes`);
  }
  const generation = reader.uint(0, 64, "generation");
  const signerSetRoot = reader.bytes32(WORD);
  const threshold = Number(reader.uint(2 * WORD, 8, "threshold"));
  if (reader.big(3 * WORD) !== BigInt(4 * WORD)) {
    throw new CodecError("log.data: keyIds has a non-canonical offset");
  }
  const set = checkSignerSet(readKeyTail(reader, 4 * WORD), threshold, "log");
  if (set.signerSetRoot !== signerSetRoot) {
    throw new CommitmentError("log: signerSetRoot is not keccak256(abi.encode(keyIds))");
  }
  if (generation === 0n || (generation === 1n && event === "StarkSignerSetChanged")) {
    throw new CommitmentError("log: generation must be at least 1 on installation and 2 on rotation");
  }
  return deepFreeze<StarkDailySignerSetEvent>({ event, account, namespace, generation, signerSetRoot, threshold, keyIds: set.keyIds });
}

/** Unknown selectors return `undefined`. A known error takes no arguments and must end after its selector. */
export function decodeStarkDailyRevert(revertData: BytesLike): StarkDailyErrorName | undefined {
  const bytes = requireBytes(revertData, "revertData");
  if (bytes.length < SELECTOR_LENGTH) return undefined;
  const selector = bytesToHex(bytes.subarray(0, SELECTOR_LENGTH));
  for (const [name, value] of Object.entries(STARK_DAILY_ERROR_SELECTORS)) {
    if (value === selector) {
      noTrailingBytes(SELECTOR_LENGTH, bytes.length, "revertData");
      return name as StarkDailyErrorName;
    }
  }
  return undefined;
}
