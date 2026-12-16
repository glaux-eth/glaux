// SPDX-License-Identifier: MIT

/**
 * The interface of `GlauxClassicalPolicyModule`, the opt-in anti-theft policy of a personal self-custody account in
 * classical mode, before MIGRA: its constants, selectors, custom errors, events, calldata, EIP-712 operation digest,
 * signature envelope, storage layout, validation data, fee cap and an exact offline replay of its rolling 24-hour
 * windows, its delay queue and its emergency freeze.
 *
 * The module runs by DELEGATECALL from the account's module route. EntryPoint v0.7 reaches it through
 * `validateUserOp` and `executeUserOp`. A policy operation is a user operation of the account with
 *
 *     callData  = executeUserOp.selector || action
 *     signature = role (1 byte) || validAfter (6 bytes) || validUntil (6 bytes, not zero) || proof
 *
 * where `action` is the calldata of `spend`, `proposeLargeSpend`, `executeLargeSpend`, `cancelLargeSpend` or
 * `emergencyFreeze` of `IGlauxClassicalPolicyActions`. The role is `0` for the operating key, which signs every
 * action, and `1` for the optional guardian key, which signs `emergencyFreeze` and `cancelLargeSpend` only. The proof
 * is `r || vs` (secp256k1, EIP-2098), `r || s` (raw P-256) or `r || s || len(authenticatorData) (1 byte) ||
 * authenticatorData || clientDataFields` (WebAuthn P-256). Every key signs the EIP-712 digest of
 * `ClassicalPolicyOperation`, which binds the chain, the account, the module, the module epoch, the authority
 * generation, the nonce, the call data, the packed gas fields, the signed interval and the paymaster data.
 *
 * A self-funded operation is bounded by `MAX_FEE_WEI`. Each role has a cancellation ring. Freezes bypass all rings.
 * Spends, proposals and queued executions share the regular fee ring. Each has 16 slots and its own rolling
 * 24-hour budget of `MAX_PERIOD_FEE_WEI`. A non-zero paymaster in at least 52 bytes of `paymasterAndData`
 * sponsors the operation. Sponsored and zero-price operations debit no ring.
 *
 * The core of the account (a classical spend that calls the account itself) installs the keys with `setPolicyKeys`,
 * edits the rows with `setAssetRule` and `setRecipientAllowlist`, freezes, lifts a freeze with `unfreeze` and cancels.
 *
 * Errors of shape or width are `CodecError`. Well-formed values that the module refuses are `CommitmentError`, and
 * the message names the custom error of the module in parentheses, or `SIG_VALIDATION_FAILED` when the module would
 * answer validation with 1 instead of reverting. Structured outputs are deeply frozen. Nothing here sends a
 * transaction or reads the chain.
 */

import { sha256 } from "@noble/hashes/sha2";
import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  bytesToUint,
  hexToBytes,
  toUint,
  uintToBytes,
} from "./bytes.js";
import { ENTRYPOINT, PACKED_USER_OPERATION_ABI, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { buildWebAuthnClientDataJson } from "./digests.js";
import type { PackedUserOperation } from "./erc4337.js";
import { CodecError, CommitmentError } from "./errors.js";
import { verifyP256Raw } from "./signers/p256Raw.js";
import { verifySecp256k1Raw } from "./signers/secp256k1Raw.js";
import {
  AbiReader,
  addressWord,
  bytes32Word,
  bytesTail,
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
  type Snapshot,
} from "./strict.js";

// ---------------------------------------------------------------------------------------------------------------
// Frozen tables.
// ---------------------------------------------------------------------------------------------------------------

/**
 * A frozen copy of `entries`, built with `Object.fromEntries`, which defines own data properties and therefore never
 * reaches a setter inherited from `Object.prototype`.
 */
function freezeTable<T extends Readonly<Record<string, unknown>>>(entries: T): Readonly<T> {
  return Object.freeze(Object.fromEntries(Object.entries(entries))) as unknown as Readonly<T>;
}

/** A frozen table with the keys of `source` and the image of each value under `map`. */
function mapTable<K extends string, V>(source: Readonly<Record<K, string>>, map: (text: string) => V): Readonly<Record<K, V>> {
  const keys = Object.keys(source) as K[];
  return Object.freeze(Object.fromEntries(keys.map((key): [K, V] => [key, map(source[key])]))) as unknown as Readonly<
    Record<K, V>
  >;
}

/** Freeze a structured output and everything it holds. Outputs hold no typed arrays. */
function deepFreeze<T>(value: T): T {
  if (typeof value !== "object" || value === null || ArrayBuffer.isView(value)) {
    return value;
  }
  Object.freeze(value);
  for (const key of Reflect.ownKeys(value)) {
    deepFreeze((value as Record<string | symbol, unknown>)[key]);
  }
  return value;
}

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------

/** `WINDOW`: the length of every rolling cap and the longest signed interval, in seconds. */
export const CLASSICAL_POLICY_WINDOW = 86_400;
/** `RING` counts the entries in each asset, counterparty and fee ring. */
export const CLASSICAL_POLICY_RING = 16;
/** `MAX_CALLS`: the most calls of a spend or a proposal. */
export const CLASSICAL_POLICY_MAX_CALLS = 8;
/** `MIN_DELAY`: the shortest queue delay, in seconds: 1 hour. */
export const CLASSICAL_POLICY_MIN_DELAY = 3_600;
/** `MAX_DELAY`: the longest queue delay and execution window, in seconds: 30 days. */
export const CLASSICAL_POLICY_MAX_DELAY = 30 * 86_400;
/** `ROLE_OPERATING`: the role byte of the operating key, which signs every action. */
export const CLASSICAL_POLICY_ROLE_OPERATING = 0;
/** `ROLE_GUARDIAN`: the role byte of the guardian key, which signs `emergencyFreeze` and `cancelLargeSpend` only. */
export const CLASSICAL_POLICY_ROLE_GUARDIAN = 1;
/** `RESERVED_TIMESTAMP`: the stamp of a ring entry that reserves a capped approval: `type(uint64).max`. */
export const CLASSICAL_POLICY_RESERVED_TIMESTAMP = (1n << 64n) - 1n;
/** `PAYMASTER_OFFSET`: the shortest `paymasterAndData` of a sponsored operation. */
export const CLASSICAL_POLICY_PAYMASTER_OFFSET = 52;
/** `P256_ORDER`: the order of the P-256 group; a P-256 message equal to it, or zero, never verifies. */
export const CLASSICAL_POLICY_P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
/** The order of the secp256k1 group: `r` is in `[1, n - 1]` and `s` in `[1, n / 2]`. */
export const CLASSICAL_POLICY_SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
/** `TRANSFER`: `transfer(address,uint256)`, the only ERC-20 payment call. */
export const CLASSICAL_POLICY_TRANSFER_SELECTOR: Hex = selectorOf("transfer(address,uint256)");
/** `APPROVE`: `approve(address,uint256)`, the only ERC-20 allowance call. */
export const CLASSICAL_POLICY_APPROVE_SELECTOR: Hex = selectorOf("approve(address,uint256)");
/** The largest daily cap of a row and the largest `MAX_PERIOD_FEE_WEI`: `type(uint192).max`. */
export const CLASSICAL_POLICY_MAX_CAP = (1n << 192n) - 1n;
/** The asset of native ether. */
export const CLASSICAL_POLICY_NATIVE_ASSET: Address = ZERO_ADDRESS;
/** The length of `role || validAfter || validUntil` at the head of a policy signature. */
export const CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH = 13;
/** The length of `r || s` (or `r || vs`) at the head of every proof. */
export const CLASSICAL_POLICY_PROOF_LENGTH = 64;
/** `AD_LEN_MIN` of the core: the shortest WebAuthn authenticator data. */
export const CLASSICAL_POLICY_AD_LEN_MIN = 37;
/** The longest WebAuthn authenticator data that the one-byte length prefix of the proof can carry. */
export const CLASSICAL_POLICY_AD_LEN_MAX = 255;
/** `CF_LEN_MAX` of the core: the longest client data fields. */
export const CLASSICAL_POLICY_CF_LEN_MAX = 1966;
/** The offset of the flags byte in the authenticator data. */
export const CLASSICAL_POLICY_AD_FLAGS_OFFSET = 32;
/** The user-present and user-verified flags, both required. */
export const CLASSICAL_POLICY_AD_FLAGS_UP_UV = 5;
/** The answer of `isValidSignature`: the policy keys never sign messages. */
export const CLASSICAL_POLICY_ERC1271_REJECTION: Hex = "0xffffffff";
/** `ENTRYPOINT`: the only caller of `validateUserOp` and `executeUserOp` (EntryPoint v0.7). */
export const CLASSICAL_POLICY_ENTRYPOINT: Address = ENTRYPOINT;
/** `P256_SOFT_HASH` of the core: the code hash that the constructor requires of `p256Verifier`. */
export const CLASSICAL_POLICY_P256_SOFT_HASH: Hex32 = "0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4";

/** The kinds of a policy key: the curve kinds of the core. `none` is the all-zero key, a guardian only. */
export const CLASSICAL_POLICY_KEY_KINDS = freezeTable({ none: 0, p256Raw: 1, p256WebAuthn: 2, secp256k1: 3 } as const);

/** `FREEZE`, `CANCEL`, `SPEND`, `PROPOSE` and `EXECUTE`: the kind of each action, as `_kind` answers it. */
export const CLASSICAL_POLICY_ACTION_KINDS = freezeTable({
  emergencyFreeze: 1,
  cancelLargeSpend: 2,
  spend: 3,
  proposeLargeSpend: 4,
  executeLargeSpend: 5,
} as const);

/** The name of the EIP-712 domain of a policy operation. */
export const CLASSICAL_POLICY_DOMAIN_NAME = "GlauxClassicalPolicy";
/** The version of the EIP-712 domain of a policy operation. */
export const CLASSICAL_POLICY_DOMAIN_VERSION = "1";
/** The EIP-712 domain type: it names neither a chain nor a contract, which are members of the struct. */
export const CLASSICAL_POLICY_DOMAIN_TYPE = "EIP712Domain(string name,string version)";

function joinBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function keccak(bytes: Uint8Array): Hex32 {
  return bytesToHex(keccak_256(bytes));
}

/** `POLICY_DOMAIN_SEPARATOR`: `keccak256(abi.encode(keccak256(DOMAIN_TYPE), keccak256(name), keccak256(version)))`. */
export const CLASSICAL_POLICY_DOMAIN_SEPARATOR: Hex32 = keccak(
  joinBytes([
    bytes32Word(hashText(CLASSICAL_POLICY_DOMAIN_TYPE)),
    bytes32Word(hashText(CLASSICAL_POLICY_DOMAIN_NAME)),
    bytes32Word(hashText(CLASSICAL_POLICY_DOMAIN_VERSION)),
  ]),
);

/** The EIP-712 type of a policy operation: the preimage of `CLASSICAL_POLICY_OP_TYPEHASH`. */
export const CLASSICAL_POLICY_OPERATION_TYPE =
  "ClassicalPolicyOperation(address account,uint256 chainId,address module,uint32 moduleEpoch," +
  "uint256 authorityGeneration,uint256 nonce,bytes32 callDataHash,bytes32 gasHash,uint48 validAfter," +
  "uint48 validUntil,bytes32 paymasterHash)";
/** `CLASSICAL_POLICY_OP_TYPEHASH`. */
export const CLASSICAL_POLICY_OPERATION_TYPEHASH: Hex32 = hashText(CLASSICAL_POLICY_OPERATION_TYPE);

/** The members of `ClassicalPolicyOperation`, in their declared order, as `[name, type]`. */
export const CLASSICAL_POLICY_OPERATION_MEMBERS: readonly (readonly [string, string])[] = deepFreeze([
  ["account", "address"],
  ["chainId", "uint256"],
  ["module", "address"],
  ["moduleEpoch", "uint32"],
  ["authorityGeneration", "uint256"],
  ["nonce", "uint256"],
  ["callDataHash", "bytes32"],
  ["gasHash", "bytes32"],
  ["validAfter", "uint48"],
  ["validUntil", "uint48"],
  ["paymasterHash", "bytes32"],
] as const);

/** The preimage of each storage namespace of the module, keyed by its Solidity name. */
export const CLASSICAL_POLICY_TAG_PREIMAGES = freezeTable({
  KEY_TAG: "glaux.classicalPolicy.key",
  GENERATION_TAG: "glaux.classicalPolicy.authorityGeneration",
  FROZEN_TAG: "glaux.classicalPolicy.frozen",
  FEE_RING_TAG: "glaux.classicalPolicy.feeRing",
  EMERGENCY_FEE_RING_TAG: "glaux.classicalPolicy.emergencyFeeRing",
  RULE_TAG: "glaux.classicalPolicy.rule",
  WINDOW_TAG: "glaux.classicalPolicy.window",
  QUEUE_TAG: "glaux.classicalPolicy.queue",
  TICKET_TAG: "glaux.classicalPolicy.ticket",
} as const);

/** The Solidity name of a storage namespace. */
export type ClassicalPolicyTag = keyof typeof CLASSICAL_POLICY_TAG_PREIMAGES;

/** `keccak256(preimage)` of each storage namespace. */
export const CLASSICAL_POLICY_TAGS: Readonly<Record<ClassicalPolicyTag, Hex32>> = mapTable(CLASSICAL_POLICY_TAG_PREIMAGES, hashText);

/** The ABI tuple of `ClassicalCall(address target, uint256 value, bytes data)`. */
export const CLASSICAL_POLICY_CALL_ABI = "(address,uint256,bytes)";
/** The ABI tuple of `ClassicalKey(uint8 kind, bytes32 x, bytes32 y)`. */
export const CLASSICAL_POLICY_KEY_ABI = "(uint8,bytes32,bytes32)";
/** The ABI tuple of `ClassicalPolicyConfig(address p256Verifier, uint256 maxFeeWei, uint256 maxPeriodFeeWei, uint256 delay, uint256 expiry)`. */
export const CLASSICAL_POLICY_CONFIG_ABI = "(address,uint256,uint256,uint256,uint256)";
/** The ABI tuple of `ClassicalPolicyOperation`. */
export const CLASSICAL_POLICY_OPERATION_ABI =
  "(address,uint256,address,uint32,uint256,uint256,bytes32,bytes32,uint48,uint48,bytes32)";

/** The actions of `IGlauxClassicalPolicyActions`: the payload after the `executeUserOp` selector. */
export const CLASSICAL_POLICY_ACTION_SIGNATURES = freezeTable({
  spend: `spend(${CLASSICAL_POLICY_CALL_ABI}[])`,
  proposeLargeSpend: `proposeLargeSpend(${CLASSICAL_POLICY_CALL_ABI}[])`,
  executeLargeSpend: `executeLargeSpend(uint256,${CLASSICAL_POLICY_CALL_ABI}[])`,
  cancelLargeSpend: "cancelLargeSpend(uint256)",
  emergencyFreeze: "emergencyFreeze()",
} as const);

/** The name of an action of a policy operation. */
export type ClassicalPolicyAction = keyof typeof CLASSICAL_POLICY_ACTION_SIGNATURES;

/** The selector of each action. */
export const CLASSICAL_POLICY_ACTION_SELECTORS: Readonly<Record<ClassicalPolicyAction, Hex>> = mapTable(
  CLASSICAL_POLICY_ACTION_SIGNATURES,
  selectorOf,
);

/** The external functions of `GlauxClassicalPolicyModule`, its public constants and its immutables. */
export const CLASSICAL_POLICY_SIGNATURES = freezeTable({
  validateUserOp: `validateUserOp(${PACKED_USER_OPERATION_ABI},bytes32,uint256)`,
  executeUserOp: `executeUserOp(${PACKED_USER_OPERATION_ABI},bytes32)`,
  setPolicyKeys: `setPolicyKeys(${CLASSICAL_POLICY_KEY_ABI},${CLASSICAL_POLICY_KEY_ABI})`,
  setAssetRule: "setAssetRule(address,uint256)",
  setRecipientAllowlist: "setRecipientAllowlist(address,address,uint256)",
  emergencyFreeze: "emergencyFreeze()",
  unfreeze: "unfreeze()",
  cancelLargeSpend: "cancelLargeSpend(uint256)",
  isValidSignature: "isValidSignature(bytes32,bytes)",
  operationDigest: `operationDigest(${PACKED_USER_OPERATION_ABI},uint48,uint48)`,
  hashPolicyOperation: `hashPolicyOperation(${CLASSICAL_POLICY_OPERATION_ABI})`,
  policyState: "policyState()",
  policyKey: "policyKey(uint256)",
  dailyCap: "dailyCap(address,address)",
  largeSpend: "largeSpend(uint256)",
  WINDOW: "WINDOW()",
  RING: "RING()",
  MAX_CALLS: "MAX_CALLS()",
  MIN_DELAY: "MIN_DELAY()",
  MAX_DELAY: "MAX_DELAY()",
  ROLE_OPERATING: "ROLE_OPERATING()",
  ROLE_GUARDIAN: "ROLE_GUARDIAN()",
  CLASSICAL_POLICY_OP_TYPEHASH: "CLASSICAL_POLICY_OP_TYPEHASH()",
  POLICY_DOMAIN_SEPARATOR: "POLICY_DOMAIN_SEPARATOR()",
  P256_VERIFIER: "P256_VERIFIER()",
  P256_BACKEND: "P256_BACKEND()",
  MAX_FEE_WEI: "MAX_FEE_WEI()",
  MAX_PERIOD_FEE_WEI: "MAX_PERIOD_FEE_WEI()",
  DELAY: "DELAY()",
  EXPIRY: "EXPIRY()",
} as const);

/** The name of an external function of `GlauxClassicalPolicyModule`. */
export type ClassicalPolicyMethod = keyof typeof CLASSICAL_POLICY_SIGNATURES;

/** The selector of each external function of `GlauxClassicalPolicyModule`. */
export const CLASSICAL_POLICY_SELECTORS: Readonly<Record<ClassicalPolicyMethod, Hex>> = mapTable(
  CLASSICAL_POLICY_SIGNATURES,
  selectorOf,
);

/** The custom errors of `GlauxClassicalPolicyModule`. `Overflow()` and `NoModule()` come from the core constants. */
export const CLASSICAL_POLICY_ERROR_SIGNATURES = freezeTable({
  Unauthorized: "Unauthorized()",
  InvalidConfig: "InvalidConfig()",
  InvalidKey: "InvalidKey()",
  InvalidOperation: "InvalidOperation()",
  UnsupportedAction: "UnsupportedAction()",
  Frozen: "Frozen()",
  NotConfigured: "NotConfigured()",
  FeeCapExceeded: "FeeCapExceeded()",
  InvalidTicket: "InvalidTicket()",
  InvalidCalls: "InvalidCalls()",
  UnsupportedCall: "UnsupportedCall()",
  NotAllowed: "NotAllowed()",
  ApprovalOutstanding: "ApprovalOutstanding()",
  WindowCapExceeded: "WindowCapExceeded()",
  WindowFull: "WindowFull()",
  UnknownSpend: "UnknownSpend()",
  NotExecutable: "NotExecutable()",
  CallFailed: "CallFailed(uint256)",
  Overflow: "Overflow()",
  NoModule: "NoModule()",
} as const);

/** The name of a custom error of `GlauxClassicalPolicyModule`. */
export type ClassicalPolicyError = keyof typeof CLASSICAL_POLICY_ERROR_SIGNATURES;

/** The selector of each custom error. */
export const CLASSICAL_POLICY_ERROR_SELECTORS: Readonly<Record<ClassicalPolicyError, Hex>> = mapTable(
  CLASSICAL_POLICY_ERROR_SIGNATURES,
  selectorOf,
);

/** The events of `GlauxClassicalPolicyModule`. */
export const CLASSICAL_POLICY_EVENT_SIGNATURES = freezeTable({
  PolicyKeySet: `PolicyKeySet(uint32,uint256,uint256,${CLASSICAL_POLICY_KEY_ABI})`,
  RuleSet: "RuleSet(uint32,address,address,uint256)",
  FreezeSet: "FreezeSet(uint32,bool)",
  LargeSpendProposed: "LargeSpendProposed(uint32,uint256,bytes32,uint256)",
  LargeSpendExecuted: "LargeSpendExecuted(uint32,uint256)",
  LargeSpendCancelled: "LargeSpendCancelled(uint32,uint256)",
} as const);

/** The name of an event of `GlauxClassicalPolicyModule`. */
export type ClassicalPolicyEventName = keyof typeof CLASSICAL_POLICY_EVENT_SIGNATURES;

/** The topic0 of each event. */
export const CLASSICAL_POLICY_EVENT_TOPICS: Readonly<Record<ClassicalPolicyEventName, Hex32>> = mapTable(
  CLASSICAL_POLICY_EVENT_SIGNATURES,
  hashText,
);

const UINT8_BITS = 8;
const UINT32_BITS = 32;
const UINT48_BITS = 48;
const UINT64_BITS = 64;
const UINT48_MAX = (1n << 48n) - 1n;
const UINT128_MASK = (1n << 128n) - 1n;
const RING = BigInt(CLASSICAL_POLICY_RING);
const WINDOW = BigInt(CLASSICAL_POLICY_WINDOW);
/** The largest reservation word that the module writes: `1 + (RING - 1) * RING + (RING - 1)`. */
const MAX_RESERVATION = RING * RING;
/** The longest array read before its length is judged: a bound on work, not a rule of the module. */
const READ_BOUND = 256;
const USER_OP_HEAD = 9 * WORD_LENGTH;
const FREEZE = 1;
const CANCEL = 2;
const SPEND = 3;
const EXECUTE = 5;
const ACTION_NAMES: readonly ClassicalPolicyAction[] = [
  "spend",
  "proposeLargeSpend",
  "executeLargeSpend",
  "cancelLargeSpend",
  "emergencyFreeze",
];

// ---------------------------------------------------------------------------------------------------------------
// Shared readers.
// ---------------------------------------------------------------------------------------------------------------

/** A refusal of the module: one of its custom errors, or a signature that validation answers with 1. */
export type ClassicalPolicyRefusal = ClassicalPolicyError | "SIG_VALIDATION_FAILED";

function refuse(message: string, error: ClassicalPolicyRefusal): never {
  throw new CommitmentError(`${message} (${error})`);
}

function selectorBytes(selector: Hex): Uint8Array {
  return hexToBytes(selector, "selector", 4);
}

function wordHex(value: bigint): Hex32 {
  return bytesToHex(uintWord(value));
}

/** A storage word given as a `uint256` or as 32 bytes. */
function readWordValue(value: unknown, name: string): bigint {
  if (typeof value === "bigint" || typeof value === "number") {
    return toUint(value, 256, name);
  }
  return bytesToUint(requireBytes(value, name, WORD_LENGTH));
}

function readBoolean(value: unknown, name: string): boolean {
  if (value === undefined) return false;
  if (typeof value !== "boolean") {
    throw new CodecError(`${name} must be a boolean`);
  }
  return value;
}

/** The options of a call encoder or decoder. */
export interface ClassicalPolicyAccountOptions {
  /** The account that runs the module: a call that targets it is refused (`UnsupportedCall`). */
  readonly account?: string;
}

function accountOption(options: unknown): Address | undefined {
  if (options === undefined) return undefined;
  const record = readPlainObject(options, ["account"], "options", "the options");
  return record["account"] === undefined ? undefined : requireAddress(record["account"], "options.account");
}

/** `EXPIRY`, the execution window of a queued spend: `1..MAX_DELAY` seconds. */
function requireExpiry(value: unknown, name: string): bigint {
  const period = toUint(value, 256, name);
  if (period === 0n || period > BigInt(CLASSICAL_POLICY_MAX_DELAY)) {
    refuse(`${name} must be 1 to ${CLASSICAL_POLICY_MAX_DELAY} seconds, got ${period}`, "InvalidConfig");
  }
  return period;
}

/** `DELAY`, the queue delay of a large spend: `MIN_DELAY..MAX_DELAY` seconds. */
function requireDelay(value: unknown, name: string): bigint {
  const delay = toUint(value, 256, name);
  if (delay < BigInt(CLASSICAL_POLICY_MIN_DELAY) || delay > BigInt(CLASSICAL_POLICY_MAX_DELAY)) {
    refuse(`${name} must be ${CLASSICAL_POLICY_MIN_DELAY} to ${CLASSICAL_POLICY_MAX_DELAY} seconds, got ${delay}`, "InvalidConfig");
  }
  return delay;
}

/** A daily cap of a row: `0..2^192 - 1`, zero removing the row. */
function requireCap(value: unknown, name: string): bigint {
  const cap = toUint(value, 256, name);
  if (cap > CLASSICAL_POLICY_MAX_CAP) {
    refuse(`${name} must be at most 2^192 - 1`, "InvalidConfig");
  }
  return cap;
}

/** Why `_authenticate` fails a signed interval, or `undefined` when it accepts it. */
function intervalProblem(validAfter: bigint, validUntil: bigint): string | undefined {
  if (validUntil === 0n) return "validUntil must not be zero";
  if (validUntil < validAfter) return "validUntil must not precede validAfter";
  if (validUntil - validAfter > WINDOW) return `the signed interval must span at most ${CLASSICAL_POLICY_WINDOW} seconds`;
  return undefined;
}

function readInterval(record: Snapshot, name: string): { readonly validAfter: bigint; readonly validUntil: bigint } {
  const validAfter = toUint(record["validAfter"], UINT48_BITS, `${name}.validAfter`);
  const validUntil = toUint(record["validUntil"], UINT48_BITS, `${name}.validUntil`);
  const problem = intervalProblem(validAfter, validUntil);
  if (problem !== undefined) {
    refuse(`${name}: ${problem}`, "SIG_VALIDATION_FAILED");
  }
  return { validAfter, validUntil };
}

function isZeroBytes(bytes: Uint8Array): boolean {
  for (const byte of bytes) {
    if (byte !== 0) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------------------------------------------
// The deployment.
// ---------------------------------------------------------------------------------------------------------------

/** The deployment parameters of a policy module, as given by a caller: the `ClassicalPolicyConfig` struct. */
export interface ClassicalPolicyConfigParams {
  /** The software P-256 verifier of the core, pinned by code hash (`CLASSICAL_POLICY_P256_SOFT_HASH`). */
  readonly p256Verifier: string;
  /** `MAX_FEE_WEI`: the most that one self-funded operation may pay, in wei, greater than zero. */
  readonly maxFeeWei: UintLike;
  /** `MAX_PERIOD_FEE_WEI`: the rolling 24-hour fee budget, at least `maxFeeWei` and at most `2^192 - 1`. */
  readonly maxPeriodFeeWei: UintLike;
  /** `DELAY`: the queue delay of a large spend, `MIN_DELAY..MAX_DELAY` seconds. */
  readonly delay: UintLike;
  /** `EXPIRY`: the execution window of a queued spend after its `eta`, `1..MAX_DELAY` seconds. */
  readonly expiry: UintLike;
}

/** The canonical form of `ClassicalPolicyConfig`. */
export interface ClassicalPolicyConfig {
  readonly p256Verifier: Address;
  readonly maxFeeWei: bigint;
  readonly maxPeriodFeeWei: bigint;
  readonly delay: bigint;
  readonly expiry: bigint;
}

const CONFIG_FIELDS: readonly string[] = ["p256Verifier", "maxFeeWei", "maxPeriodFeeWei", "delay", "expiry"];

function readConfig(value: unknown, name: string): ClassicalPolicyConfig {
  const record = readPlainObject(value, CONFIG_FIELDS, name, "a classical policy configuration");
  const p256Verifier = requireAddress(record["p256Verifier"], `${name}.p256Verifier`);
  const maxFeeWei = toUint(record["maxFeeWei"], 256, `${name}.maxFeeWei`);
  const maxPeriodFeeWei = toUint(record["maxPeriodFeeWei"], 256, `${name}.maxPeriodFeeWei`);
  const delay = toUint(record["delay"], 256, `${name}.delay`);
  const expiry = toUint(record["expiry"], 256, `${name}.expiry`);
  if (p256Verifier === ZERO_ADDRESS) {
    refuse(`${name}.p256Verifier must be the deployed software verifier, not the zero address`, "InvalidConfig");
  }
  if (maxFeeWei === 0n || maxPeriodFeeWei < maxFeeWei) {
    refuse(`${name}.maxFeeWei must be greater than zero and not above maxPeriodFeeWei`, "InvalidConfig");
  }
  if (maxPeriodFeeWei > CLASSICAL_POLICY_MAX_CAP) {
    refuse(`${name}.maxPeriodFeeWei must be at most 2^192 - 1`, "InvalidConfig");
  }
  return {
    p256Verifier,
    maxFeeWei,
    maxPeriodFeeWei,
    delay: requireDelay(delay, `${name}.delay`),
    expiry: requireExpiry(expiry, `${name}.expiry`),
  };
}

/**
 * The canonical form of `ClassicalPolicyConfig`, after every check of the constructor that needs no chain state, in
 * its order: a non-zero verifier (the constructor also pins its code hash), `0 < maxFeeWei <= maxPeriodFeeWei <=
 * 2^192 - 1`, a delay of `MIN_DELAY..MAX_DELAY` seconds and an expiry of `1..MAX_DELAY` seconds. Refusals are
 * `CommitmentError` (`InvalidConfig`).
 */
export function validateClassicalPolicyConfig(config: ClassicalPolicyConfigParams): ClassicalPolicyConfig {
  return deepFreeze(readConfig(config, "config"));
}

/** `abi.encode(ClassicalPolicyConfig config)`: the constructor arguments appended to the creation code. */
export function encodeClassicalPolicyConfig(config: ClassicalPolicyConfigParams): Hex {
  const checked = readConfig(config, "config");
  return bytesToHex(
    joinBytes([
      addressWord(checked.p256Verifier),
      uintWord(checked.maxFeeWei),
      uintWord(checked.maxPeriodFeeWei),
      uintWord(checked.delay),
      uintWord(checked.expiry),
    ]),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Keys.
// ---------------------------------------------------------------------------------------------------------------

/** A `ClassicalKey`, as given by a caller. */
export interface ClassicalPolicyKeyParams {
  /** `1` raw P-256, `2` WebAuthn P-256, `3` secp256k1 address; `0` with zero words is no key (guardian only). */
  readonly kind: UintLike;
  readonly x: BytesLike;
  readonly y: BytesLike;
}

/** The canonical form of `ClassicalKey`. */
export interface ClassicalPolicyKey {
  readonly kind: number;
  readonly x: Hex32;
  readonly y: Hex32;
}

/** The all-zero key: no guardian. */
export const CLASSICAL_POLICY_NO_KEY: ClassicalPolicyKey = deepFreeze({ kind: 0, x: ZERO_WORD, y: ZERO_WORD });

function readKeyShape(value: unknown, name: string): ClassicalPolicyKey {
  const record = readPlainObject(value, ["kind", "x", "y"], name, "a policy key");
  return {
    kind: requireSmallUint(record["kind"], UINT8_BITS, `${name}.kind`),
    x: requireWord(record["x"], `${name}.x`),
    y: requireWord(record["y"], `${name}.y`),
  };
}

function isNoKey(key: ClassicalPolicyKey): boolean {
  return key.kind === 0 && key.x === ZERO_WORD && key.y === ZERO_WORD;
}

/** `_keyOk`. */
function keyOk(key: ClassicalPolicyKey): boolean {
  if (key.kind === CLASSICAL_POLICY_KEY_KINDS.secp256k1) {
    return key.x !== ZERO_WORD && bytesToUint(hexToBytes(key.x)) >> 160n === 0n && key.y === ZERO_WORD;
  }
  return (key.kind === CLASSICAL_POLICY_KEY_KINDS.p256Raw || key.kind === CLASSICAL_POLICY_KEY_KINDS.p256WebAuthn) && key.x !== ZERO_WORD;
}

/** The keys of `setPolicyKeys`, as given by a caller. */
export interface ClassicalPolicyKeysParams {
  readonly operating: ClassicalPolicyKeyParams;
  /** The guardian; `CLASSICAL_POLICY_NO_KEY` when omitted. */
  readonly guardian?: ClassicalPolicyKeyParams;
}

/** The canonical keys of `setPolicyKeys`. */
export interface ClassicalPolicyKeys {
  readonly operating: ClassicalPolicyKey;
  readonly guardian: ClassicalPolicyKey;
}

function checkKeys(operating: ClassicalPolicyKey, guardian: ClassicalPolicyKey, name: string): ClassicalPolicyKeys {
  if (!keyOk(operating)) {
    refuse(`${name}.operating is not a valid policy key`, "InvalidKey");
  }
  if (!isNoKey(guardian) && !keyOk(guardian)) {
    refuse(`${name}.guardian is neither the all-zero key nor a valid policy key`, "InvalidKey");
  }
  return { operating, guardian };
}

function readKeys(value: unknown, name: string): ClassicalPolicyKeys {
  const record = readPlainObject(value, ["operating", "guardian"], name, "the policy keys");
  const operating = readKeyShape(record["operating"], `${name}.operating`);
  const guardian = record["guardian"] === undefined ? CLASSICAL_POLICY_NO_KEY : readKeyShape(record["guardian"], `${name}.guardian`);
  return checkKeys(operating, guardian, name);
}

/**
 * The checks of `setPolicyKeys`: the operating key, and the guardian unless it is the all-zero key, must pass
 * `_keyOk`. A secp256k1 key (kind 3) holds a non-zero address in the low 160 bits of `x` and a zero `y`; a P-256 key
 * (kind 1 or 2) has a non-zero `x`. Refusals are `CommitmentError` (`InvalidKey`).
 */
export function validateClassicalPolicyKeys(keys: ClassicalPolicyKeysParams): ClassicalPolicyKeys {
  return deepFreeze(readKeys(keys, "keys"));
}

/** The kind 3 key of a secp256k1 address. */
export function classicalPolicySecp256k1Key(address: string): ClassicalPolicyKey {
  const signer = requireAddress(address, "address");
  if (signer === ZERO_ADDRESS) {
    refuse("address must not be the zero address", "InvalidKey");
  }
  return deepFreeze({ kind: CLASSICAL_POLICY_KEY_KINDS.secp256k1, x: bytesToHex(addressWord(signer)), y: ZERO_WORD });
}

function p256Key(point: BytesLike, kind: number, name: string): ClassicalPolicyKey {
  const bytes = requireBytes(point, name, 2 * WORD_LENGTH);
  const key = { kind, x: bytesToHex(bytes.slice(0, WORD_LENGTH)), y: bytesToHex(bytes.slice(WORD_LENGTH)) };
  if (!keyOk(key)) {
    refuse(`${name} must have a non-zero x`, "InvalidKey");
  }
  return deepFreeze(key);
}

/** The kind 1 key of a raw P-256 public point `x || y` (64 bytes). */
export function classicalPolicyP256Key(publicKey: BytesLike): ClassicalPolicyKey {
  return p256Key(publicKey, CLASSICAL_POLICY_KEY_KINDS.p256Raw, "publicKey");
}

/** The kind 2 key of a WebAuthn P-256 public point `x || y` (64 bytes). */
export function classicalPolicyWebAuthnKey(publicKey: BytesLike): ClassicalPolicyKey {
  return p256Key(publicKey, CLASSICAL_POLICY_KEY_KINDS.p256WebAuthn, "publicKey");
}

function keyWords(key: ClassicalPolicyKey): Uint8Array {
  return joinBytes([uintWord(key.kind), bytes32Word(key.x), bytes32Word(key.y)]);
}

// ---------------------------------------------------------------------------------------------------------------
// Calls and their legs.
// ---------------------------------------------------------------------------------------------------------------

/** One call of a policy operation, as given by a caller. */
export interface ClassicalPolicyCallParams {
  readonly target: string;
  readonly value: UintLike;
  readonly data: BytesLike;
}

/** The canonical form of `ClassicalCall`. */
export interface ClassicalPolicyCall {
  readonly target: Address;
  readonly value: bigint;
  readonly data: Hex;
}

/** The movement of one call, as `_classify` reads it. */
export interface ClassicalPolicyLeg {
  /** The token, or `CLASSICAL_POLICY_NATIVE_ASSET`. */
  readonly asset: Address;
  /** The payee, or the spender of an approval. */
  readonly counterparty: Address;
  /** The amount moved or approved. An approval of zero is a revocation, which is never capped. */
  readonly amount: bigint;
  readonly approval: boolean;
}

function readCall(value: unknown, name: string): ClassicalPolicyCall {
  const record = readPlainObject(value, ["target", "value", "data"], name, "a policy call");
  return {
    target: requireAddress(record["target"], `${name}.target`),
    value: toUint(record["value"], 256, `${name}.value`),
    data: bytesToHex(requireBytes(record["data"], `${name}.data`)),
  };
}

/** `_classify`: the leg of a call, or the reason that the module refuses it with `UnsupportedCall`. */
function legOf(call: ClassicalPolicyCall, account: Address | undefined, codeless?: ReadonlySet<string>): ClassicalPolicyLeg | string {
  const data = hexToBytes(call.data, "data");
  let leg: ClassicalPolicyLeg;
  if (data.length === 0) {
    leg = { asset: CLASSICAL_POLICY_NATIVE_ASSET, counterparty: call.target, amount: call.value, approval: false };
  } else {
    if (data.length !== 4 + 2 * WORD_LENGTH) return "is neither a native payment (no calldata) nor a 68-byte transfer or approve";
    if (call.value !== 0n) return "sends value with calldata";
    if (call.target === ZERO_ADDRESS || codeless?.has(call.target) === true) return "calls a target that has no code";
    const selector = bytesToHex(data.subarray(0, 4));
    if (selector !== CLASSICAL_POLICY_TRANSFER_SELECTOR && selector !== CLASSICAL_POLICY_APPROVE_SELECTOR) {
      return `has the selector ${selector}, neither transfer nor approve`;
    }
    if (bytesToUint(data.subarray(4, 36)) >> 160n !== 0n) return "has dirty high bits in its address word";
    leg = {
      asset: call.target,
      counterparty: bytesToHex(data.subarray(16, 36)),
      amount: bytesToUint(data.subarray(36, 68)),
      approval: selector === CLASSICAL_POLICY_APPROVE_SELECTOR,
    };
  }
  if (account !== undefined && call.target === account) return "targets the account itself";
  if (leg.counterparty === ZERO_ADDRESS) return "names the zero address as counterparty";
  return leg;
}

function requireLeg(call: ClassicalPolicyCall, account: Address | undefined, name: string): ClassicalPolicyLeg {
  const leg = legOf(call, account);
  if (typeof leg === "string") {
    refuse(`${name} ${leg}`, "UnsupportedCall");
  }
  return leg;
}

/**
 * The leg of one call, classified exactly as `_classify` does.
 *
 * Empty calldata is a native payment of `value` to `target` (a zero value included). Otherwise the call must be
 * exactly 68 bytes of `transfer` or `approve`, send no value and carry a clean address word; its target is the token,
 * which must also have code on chain, checked at execution. No call may target the account (`options.account`, when
 * given) or name a zero counterparty. Refusals are `CommitmentError` (`UnsupportedCall`).
 */
export function classifyClassicalPolicyCall(call: ClassicalPolicyCallParams, options?: ClassicalPolicyAccountOptions): ClassicalPolicyLeg {
  return deepFreeze(requireLeg(readCall(call, "call"), accountOption(options), "call"));
}

function requireCallCount(count: number, name: string): void {
  if (count === 0 || count > CLASSICAL_POLICY_MAX_CALLS) {
    refuse(`${name} must have 1 to ${CLASSICAL_POLICY_MAX_CALLS} calls, got ${count}`, "InvalidCalls");
  }
}

function checkLegs(calls: readonly ClassicalPolicyCall[], name: string, account: Address | undefined, transfersOnly: boolean): readonly ClassicalPolicyCall[] {
  requireCallCount(calls.length, name);
  calls.forEach((call, index) => {
    const label = `${name}[${index}]`;
    const leg = requireLeg(call, account, label);
    if (transfersOnly && leg.approval) refuse(`${label} must be a transfer in the large-spend queue`, "UnsupportedCall");
  });
  return calls;
}

function readCalls(value: unknown, name: string, account: Address | undefined, transfersOnly: boolean): readonly ClassicalPolicyCall[] {
  const items = readPlainArray(value, name, READ_BOUND);
  const calls = items.map((item, index) => readCall(item, `${name}[${index}]`));
  return checkLegs(calls, name, account, transfersOnly);
}

function callTuple(call: ClassicalPolicyCall): Uint8Array {
  return joinBytes([addressWord(call.target), uintWord(call.value), uintWord(3 * WORD_LENGTH), bytesTail(hexToBytes(call.data, "data"))]);
}

/** The ABI array of `ClassicalCall`: its length, the offsets of its elements, then the elements. */
function callsArray(calls: readonly ClassicalPolicyCall[]): Uint8Array {
  const tuples = calls.map(callTuple);
  const parts: Uint8Array[] = [uintWord(tuples.length)];
  let offset = WORD_LENGTH * tuples.length;
  for (const tuple of tuples) {
    parts.push(uintWord(offset));
    offset += tuple.length;
  }
  for (const tuple of tuples) {
    parts.push(tuple);
  }
  return joinBytes(parts);
}

/** `abi.encode(ClassicalCall[] calls)`. */
function callsEncoding(calls: readonly ClassicalPolicyCall[]): Uint8Array {
  return joinBytes([uintWord(WORD_LENGTH), callsArray(calls)]);
}

/** `abi.encode(ClassicalCall[] calls)` of 1 to `CLASSICAL_POLICY_MAX_CALLS` supported calls. */
export function encodeClassicalPolicyCalls(calls: readonly ClassicalPolicyCallParams[], options?: ClassicalPolicyAccountOptions): Hex {
  return bytesToHex(callsEncoding(readCalls(calls, "calls", accountOption(options), false)));
}

/** `callsHash = keccak256(abi.encode(calls))`: the commitment that a proposal queues and `largeSpend` returns. */
export function hashClassicalPolicyCalls(calls: readonly ClassicalPolicyCallParams[], options?: ClassicalPolicyAccountOptions): Hex32 {
  return keccak(callsEncoding(readCalls(calls, "calls", accountOption(options), false)));
}

/** Decode a canonical `ClassicalCall[]` whose length word sits at `start` of `body`. */
function decodeCallsAt(body: Uint8Array, start: number, name: string): { readonly calls: ClassicalPolicyCall[]; readonly end: number } {
  const reader = new AbiReader(body, name);
  const count = reader.big(start);
  const head = start + WORD_LENGTH;
  if (count > BigInt(Math.floor((body.length - head) / WORD_LENGTH))) {
    throw new CodecError(`${name}: the call array is longer than the data`);
  }
  if (count > BigInt(READ_BOUND)) {
    throw new CodecError(`${name}: the call array has more than ${READ_BOUND} entries`);
  }
  const size = Number(count);
  const calls: ClassicalPolicyCall[] = [];
  let expected = WORD_LENGTH * size;
  for (let index = 0; index < size; index++) {
    if (reader.big(head + WORD_LENGTH * index) !== BigInt(expected)) {
      throw new CodecError(`${name}: calls[${index}] has a non-canonical offset`);
    }
    const tuple = new AbiReader(body.subarray(head + expected), `${name}.calls[${index}]`);
    const target = tuple.address(0, "target");
    const value = tuple.big(WORD_LENGTH);
    const data = tuple.dynamicBytes(2 * WORD_LENGTH, 3 * WORD_LENGTH, "data");
    calls.push({ target, value, data: bytesToHex(data.bytes) });
    expected += data.end;
  }
  return { calls, end: head + expected };
}

// ---------------------------------------------------------------------------------------------------------------
// Action calldata.
// ---------------------------------------------------------------------------------------------------------------

/** One decoded action of a policy operation. */
export type ClassicalPolicyActionCall =
  | { readonly action: "spend"; readonly calls: readonly ClassicalPolicyCall[] }
  | { readonly action: "proposeLargeSpend"; readonly calls: readonly ClassicalPolicyCall[] }
  | { readonly action: "executeLargeSpend"; readonly id: bigint; readonly calls: readonly ClassicalPolicyCall[] }
  | { readonly action: "cancelLargeSpend"; readonly id: bigint }
  | { readonly action: "emergencyFreeze" };

function actionCalldata(action: ClassicalPolicyAction, parts: readonly Uint8Array[]): Hex {
  return bytesToHex(joinBytes([selectorBytes(CLASSICAL_POLICY_ACTION_SELECTORS[action]), ...parts]));
}

/** `spend(calls)`: 1 to 8 supported calls, each debited against the rolling caps (revocations only while frozen). */
export function encodeClassicalPolicySpendCalldata(calls: readonly ClassicalPolicyCallParams[], options?: ClassicalPolicyAccountOptions): Hex {
  return actionCalldata("spend", [callsEncoding(readCalls(calls, "calls", accountOption(options), false))]);
}

/**
 * `proposeLargeSpend(calls)`: queue 1 to 8 transfers above the caps or to payees outside the allowlist. The queue id
 * is the EntryPoint nonce of the proposing operation, and the spend becomes executable at `block.timestamp + DELAY`.
 */
export function encodeClassicalPolicyProposeLargeSpendCalldata(
  calls: readonly ClassicalPolicyCallParams[],
  options?: ClassicalPolicyAccountOptions,
): Hex {
  return actionCalldata("proposeLargeSpend", [callsEncoding(readCalls(calls, "calls", accountOption(options), true))]);
}

/** `executeLargeSpend(id, calls)`: the calls must be exactly those queued under `id`, the proposing nonce. */
export function encodeClassicalPolicyExecuteLargeSpendCalldata(
  id: UintLike,
  calls: readonly ClassicalPolicyCallParams[],
  options?: ClassicalPolicyAccountOptions,
): Hex {
  const queueId = toUint(id, 256, "id");
  return actionCalldata("executeLargeSpend", [
    uintWord(queueId),
    uintWord(2 * WORD_LENGTH),
    callsArray(readCalls(calls, "calls", accountOption(options), true)),
  ]);
}

/** `cancelLargeSpend(id)`: as an action of either key, or as a core call of the account to itself. */
export function encodeClassicalPolicyCancelLargeSpendCalldata(id: UintLike): Hex {
  return actionCalldata("cancelLargeSpend", [uintWord(toUint(id, 256, "id"))]);
}

/** `emergencyFreeze()`: as an action of either key, or as a core call of the account to itself. */
export function encodeClassicalPolicyEmergencyFreezeCalldata(): Hex {
  return CLASSICAL_POLICY_ACTION_SELECTORS.emergencyFreeze;
}

function actionOfSelector(selector: Hex): ClassicalPolicyAction | undefined {
  for (const name of ACTION_NAMES) {
    if (CLASSICAL_POLICY_ACTION_SELECTORS[name] === selector) return name;
  }
  return undefined;
}

function decodeAction(bytes: Uint8Array, name: string, account: Address | undefined): ClassicalPolicyActionCall {
  if (bytes.length < 4) {
    throw new CodecError(`${name} is shorter than a selector`);
  }
  const selector = bytesToHex(bytes.subarray(0, 4));
  const action = actionOfSelector(selector);
  if (action === undefined) {
    refuse(`${name} selector ${selector} is not an action of the policy`, "UnsupportedAction");
  }
  const body = bytes.subarray(4);
  const reader = new AbiReader(body, name);
  const exact = (length: number): void => {
    if (body.length !== length) {
      throw new CodecError(`${name}: ${action} must have ${length} bytes of arguments, got ${body.length}`);
    }
  };
  const callsFrom = (offsetAt: number): readonly ClassicalPolicyCall[] => {
    const offset = offsetAt + WORD_LENGTH;
    if (reader.big(offsetAt) !== BigInt(offset)) {
      throw new CodecError(`${name}: the call array has a non-canonical offset`);
    }
    const { calls, end } = decodeCallsAt(body, offset, name);
    if (end !== body.length) {
      throw new CodecError(`${name} has trailing bytes`);
    }
    return checkLegs(calls, `${name}.calls`, account, action !== "spend");
  };
  switch (action) {
    case "spend":
    case "proposeLargeSpend":
      return { action, calls: callsFrom(0) };
    case "executeLargeSpend": {
      const id = reader.big(0);
      return { action, id, calls: callsFrom(WORD_LENGTH) };
    }
    case "cancelLargeSpend":
      exact(WORD_LENGTH);
      return { action, id: reader.big(0) };
    case "emergencyFreeze":
      exact(0);
      return { action };
  }
}

/**
 * Decode the canonical calldata of one action.
 *
 * Only the canonical ABI encoding is accepted: exact offsets, exact length, zero padding and clean address words
 * (`CodecError`). The decoded calls are held to `InvalidCalls` and `UnsupportedCall`, a queued spend to transfers
 * only, and an unknown selector is `UnsupportedAction`.
 */
export function decodeClassicalPolicyActionCalldata(data: BytesLike, options?: ClassicalPolicyAccountOptions): ClassicalPolicyActionCall {
  return deepFreeze(decodeAction(requireBytes(data, "calldata"), "calldata", accountOption(options)));
}

/** `executeUserOp.selector || action`: the call data of a policy user operation. The action must decode canonically. */
export function encodeClassicalPolicyUserOpCallData(action: BytesLike, options?: ClassicalPolicyAccountOptions): Hex {
  const bytes = requireBytes(action, "action");
  decodeAction(bytes, "action", accountOption(options));
  return bytesToHex(joinBytes([selectorBytes(CLASSICAL_POLICY_SELECTORS.executeUserOp), bytes]));
}

/** Decode the call data of a policy user operation: the `executeUserOp` selector, then one canonical action. */
export function decodeClassicalPolicyUserOpCallData(callData: BytesLike, options?: ClassicalPolicyAccountOptions): ClassicalPolicyActionCall {
  const bytes = requireBytes(callData, "callData");
  if (bytes.length < 4 || bytesToHex(bytes.subarray(0, 4)) !== CLASSICAL_POLICY_SELECTORS.executeUserOp) {
    throw new CodecError(`callData does not start with the selector ${CLASSICAL_POLICY_SELECTORS.executeUserOp}`);
  }
  return deepFreeze(decodeAction(bytes.subarray(4), "callData.action", accountOption(options)));
}

// ---------------------------------------------------------------------------------------------------------------
// Core management calldata: calls of the account to itself, from a classical core spend.
// ---------------------------------------------------------------------------------------------------------------

/** `setPolicyKeys(operating, guardian)`: install the keys and advance the authority generation. */
export function encodeClassicalPolicySetPolicyKeysCalldata(keys: ClassicalPolicyKeysParams): Hex {
  const checked = readKeys(keys, "keys");
  return bytesToHex(joinBytes([selectorBytes(CLASSICAL_POLICY_SELECTORS.setPolicyKeys), keyWords(checked.operating), keyWords(checked.guardian)]));
}

/** The arguments of `setAssetRule`. */
export interface ClassicalPolicyAssetRuleParams {
  /** The token address or `CLASSICAL_POLICY_NATIVE_ASSET`. Clearing a row works even if the token lost its code. */
  readonly asset: string;
  /** The rolling 24-hour cap across all counterparties: `0..2^192 - 1`, zero removing the row. */
  readonly cap: UintLike;
  /** Optional on-chain observation of `asset.code.length != 0`. Omit to leave the code check to the module. */
  readonly assetHasCode?: boolean;
}

/** `setAssetRule(asset, cap)` requires code only for a non-native asset with a nonzero cap. */
export function encodeClassicalPolicySetAssetRuleCalldata(params: ClassicalPolicyAssetRuleParams): Hex {
  const record = readPlainObject(params, ["asset", "cap", "assetHasCode"], "params", "setAssetRule");
  const asset = requireAddress(record["asset"], "params.asset");
  const cap = requireCap(record["cap"], "params.cap");
  const hasCode = record["assetHasCode"] === undefined || readBoolean(record["assetHasCode"], "params.assetHasCode");
  if (cap !== 0n && asset !== ZERO_ADDRESS && !hasCode) {
    refuse("params.asset must have code for a nonzero token cap", "InvalidConfig");
  }
  return bytesToHex(joinBytes([selectorBytes(CLASSICAL_POLICY_SELECTORS.setAssetRule), addressWord(asset), uintWord(cap)]));
}

/** The arguments of `setRecipientAllowlist`. */
export interface ClassicalPolicyRecipientRuleParams {
  readonly asset: string;
  /** A payee or a spender, not the zero address. */
  readonly recipient: string;
  /** The rolling 24-hour cap of the pair: `0..2^192 - 1`, zero removing the row. */
  readonly cap: UintLike;
}

/** `setRecipientAllowlist(asset, recipient, cap)`. A zero recipient or a cap above `2^192 - 1` is `InvalidConfig`. */
export function encodeClassicalPolicySetRecipientAllowlistCalldata(params: ClassicalPolicyRecipientRuleParams): Hex {
  const record = readPlainObject(params, ["asset", "recipient", "cap"], "params", "setRecipientAllowlist");
  const asset = requireAddress(record["asset"], "params.asset");
  const recipient = requireAddress(record["recipient"], "params.recipient");
  if (recipient === ZERO_ADDRESS) {
    refuse("params.recipient must not be the zero address", "InvalidConfig");
  }
  const cap = requireCap(record["cap"], "params.cap");
  return bytesToHex(
    joinBytes([selectorBytes(CLASSICAL_POLICY_SELECTORS.setRecipientAllowlist), addressWord(asset), addressWord(recipient), uintWord(cap)]),
  );
}

/** `unfreeze()`: only the core lifts a freeze. */
export function encodeClassicalPolicyUnfreezeCalldata(): Hex {
  return CLASSICAL_POLICY_SELECTORS.unfreeze;
}

/** One decoded core management call. */
export type ClassicalPolicyManagementCall =
  | { readonly method: "setPolicyKeys"; readonly operating: ClassicalPolicyKey; readonly guardian: ClassicalPolicyKey }
  | { readonly method: "setAssetRule"; readonly asset: Address; readonly cap: bigint }
  | { readonly method: "setRecipientAllowlist"; readonly asset: Address; readonly recipient: Address; readonly cap: bigint }
  | { readonly method: "emergencyFreeze" }
  | { readonly method: "unfreeze" }
  | { readonly method: "cancelLargeSpend"; readonly id: bigint };

const MANAGEMENT_METHODS: readonly ClassicalPolicyManagementCall["method"][] = [
  "setPolicyKeys",
  "setAssetRule",
  "setRecipientAllowlist",
  "emergencyFreeze",
  "unfreeze",
  "cancelLargeSpend",
];

/**
 * Decode the canonical calldata of a core management call, held to the checks of the module that need no chain
 * state (`InvalidKey`, `InvalidConfig`). Malformed ABI is `CodecError`; another selector is `CodecError` too.
 */
export function decodeClassicalPolicyManagementCalldata(data: BytesLike): ClassicalPolicyManagementCall {
  const bytes = requireBytes(data, "calldata");
  if (bytes.length < 4) {
    throw new CodecError("calldata is shorter than a selector");
  }
  const selector = bytesToHex(bytes.subarray(0, 4));
  const method = MANAGEMENT_METHODS.find((name) => CLASSICAL_POLICY_SELECTORS[name] === selector);
  if (method === undefined) {
    throw new CodecError(`calldata selector ${selector} is not a core management call of the policy`);
  }
  const body = bytes.subarray(4);
  const reader = new AbiReader(body, "calldata");
  const exact = (words: number): void => {
    if (body.length !== words * WORD_LENGTH) {
      throw new CodecError(`calldata: ${method} must have ${words * WORD_LENGTH} bytes of arguments, got ${body.length}`);
    }
  };
  const keyAt = (offset: number, label: string): ClassicalPolicyKey => ({
    kind: Number(reader.uint(offset, UINT8_BITS, `${label}.kind`)),
    x: reader.bytes32(offset + WORD_LENGTH),
    y: reader.bytes32(offset + 2 * WORD_LENGTH),
  });
  const done = (call: ClassicalPolicyManagementCall): ClassicalPolicyManagementCall => deepFreeze(call);
  switch (method) {
    case "setPolicyKeys": {
      exact(6);
      const keys = checkKeys(keyAt(0, "operating"), keyAt(3 * WORD_LENGTH, "guardian"), "calldata");
      return done({ method, operating: keys.operating, guardian: keys.guardian });
    }
    case "setAssetRule":
      exact(2);
      return done({ method, asset: reader.address(0, "asset"), cap: requireCap(reader.big(WORD_LENGTH), "calldata.cap") });
    case "setRecipientAllowlist": {
      exact(3);
      const asset = reader.address(0, "asset");
      const recipient = reader.address(WORD_LENGTH, "recipient");
      if (recipient === ZERO_ADDRESS) {
        refuse("calldata.recipient must not be the zero address", "InvalidConfig");
      }
      return done({ method, asset, recipient, cap: requireCap(reader.big(2 * WORD_LENGTH), "calldata.cap") });
    }
    case "cancelLargeSpend":
      exact(1);
      return done({ method, id: reader.big(0) });
    case "emergencyFreeze":
    case "unfreeze":
      exact(0);
      return done({ method });
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The operation digest.
// ---------------------------------------------------------------------------------------------------------------

/** The packed gas fields of a user operation, which the digest binds. */
export interface ClassicalPolicyGasParams {
  /** `verificationGasLimit (high 128 bits) || callGasLimit (low 128 bits)`, 32 bytes. */
  readonly accountGasLimits: BytesLike;
  /** `preVerificationGas`: a `uint256`. */
  readonly preVerificationGas: UintLike;
  /** `maxPriorityFeePerGas (high 128 bits) || maxFeePerGas (low 128 bits)`, 32 bytes. */
  readonly gasFees: BytesLike;
}

const GAS_FIELDS: readonly string[] = ["accountGasLimits", "preVerificationGas", "gasFees"];

function gasHashOf(accountGasLimits: Hex32, preVerificationGas: bigint, gasFees: Hex32): Hex32 {
  return keccak(joinBytes([bytes32Word(accountGasLimits), uintWord(preVerificationGas), bytes32Word(gasFees)]));
}

function gasHashOfRecord(record: Snapshot, name: string): Hex32 {
  return gasHashOf(
    requireWord(record["accountGasLimits"], `${name}.accountGasLimits`),
    toUint(record["preVerificationGas"], 256, `${name}.preVerificationGas`),
    requireWord(record["gasFees"], `${name}.gasFees`),
  );
}

/** `gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))`. */
export function hashClassicalPolicyGas(params: ClassicalPolicyGasParams): Hex32 {
  return gasHashOfRecord(readPlainObject(params, GAS_FIELDS, "params", "the gas fields"), "params");
}

/** `paymasterHash = keccak256(paymasterAndData)`: `keccak256("")` for a self-funded operation. */
export function hashClassicalPolicyPaymaster(paymasterAndData: BytesLike): Hex32 {
  return keccak(requireBytes(paymasterAndData, "paymasterAndData"));
}

/** The `ClassicalPolicyOperation` struct, as given by a caller. */
export interface ClassicalPolicyOperationParams {
  readonly account: string;
  readonly chainId: UintLike;
  readonly module: string;
  /** A `uint32`. */
  readonly moduleEpoch: UintLike;
  /** A `uint256`. */
  readonly authorityGeneration: UintLike;
  /** The EntryPoint nonce: a `uint256`. */
  readonly nonce: UintLike;
  /** `keccak256(userOp.callData)`. */
  readonly callDataHash: BytesLike;
  /** `hashClassicalPolicyGas(...)` of the user operation. */
  readonly gasHash: BytesLike;
  /** A `uint48`. */
  readonly validAfter: UintLike;
  /** A `uint48`. */
  readonly validUntil: UintLike;
  /** `keccak256(userOp.paymasterAndData)`. */
  readonly paymasterHash: BytesLike;
}

/** The canonical form of `ClassicalPolicyOperation`. */
export interface ClassicalPolicyOperation {
  readonly account: Address;
  readonly chainId: bigint;
  readonly module: Address;
  readonly moduleEpoch: number;
  readonly authorityGeneration: bigint;
  readonly nonce: bigint;
  readonly callDataHash: Hex32;
  readonly gasHash: Hex32;
  readonly validAfter: bigint;
  readonly validUntil: bigint;
  readonly paymasterHash: Hex32;
}

const OPERATION_FIELDS: readonly string[] = CLASSICAL_POLICY_OPERATION_MEMBERS.map(([name]) => name);

function readOperation(value: unknown, name: string): ClassicalPolicyOperation {
  const record = readPlainObject(value, OPERATION_FIELDS, name, "a classical policy operation");
  return {
    account: requireAddress(record["account"], `${name}.account`),
    chainId: toUint(record["chainId"], 256, `${name}.chainId`),
    module: requireAddress(record["module"], `${name}.module`),
    moduleEpoch: requireSmallUint(record["moduleEpoch"], UINT32_BITS, `${name}.moduleEpoch`),
    authorityGeneration: toUint(record["authorityGeneration"], 256, `${name}.authorityGeneration`),
    nonce: toUint(record["nonce"], 256, `${name}.nonce`),
    callDataHash: requireWord(record["callDataHash"], `${name}.callDataHash`),
    gasHash: requireWord(record["gasHash"], `${name}.gasHash`),
    validAfter: toUint(record["validAfter"], UINT48_BITS, `${name}.validAfter`),
    validUntil: toUint(record["validUntil"], UINT48_BITS, `${name}.validUntil`),
    paymasterHash: requireWord(record["paymasterHash"], `${name}.paymasterHash`),
  };
}

/** The eleven static words of the struct, in its declared order. */
function operationWords(operation: ClassicalPolicyOperation): Uint8Array {
  return joinBytes([
    addressWord(operation.account),
    uintWord(operation.chainId),
    addressWord(operation.module),
    uintWord(operation.moduleEpoch),
    uintWord(operation.authorityGeneration),
    uintWord(operation.nonce),
    bytes32Word(operation.callDataHash),
    bytes32Word(operation.gasHash),
    uintWord(operation.validAfter),
    uintWord(operation.validUntil),
    bytes32Word(operation.paymasterHash),
  ]);
}

function structHashOf(operation: ClassicalPolicyOperation): Hex32 {
  return keccak(joinBytes([bytes32Word(CLASSICAL_POLICY_OPERATION_TYPEHASH), operationWords(operation)]));
}

function digestOf(structHash: Hex32): Hex32 {
  return keccak(joinBytes([Uint8Array.of(0x19, 0x01), bytes32Word(CLASSICAL_POLICY_DOMAIN_SEPARATOR), bytes32Word(structHash)]));
}

/** `keccak256(abi.encode(CLASSICAL_POLICY_OP_TYPEHASH, operation))`. */
export function hashClassicalPolicyOperationStruct(operation: ClassicalPolicyOperationParams): Hex32 {
  return structHashOf(readOperation(operation, "operation"));
}

/**
 * `hashPolicyOperation(o)`: `keccak256("\x19\x01" || POLICY_DOMAIN_SEPARATOR || structHash)`. Like the view, it checks
 * widths only.
 */
export function hashClassicalPolicyOperation(operation: ClassicalPolicyOperationParams): Hex32 {
  return digestOf(structHashOf(readOperation(operation, "operation")));
}

/** The live state under which `operationDigest` signs: the frame of `_digest`. */
export interface ClassicalPolicyContextParams {
  /** `block.chainid`. */
  readonly chainId: UintLike;
  /** The address of the module code (`SELF`), not the account. */
  readonly module: string;
  /** The live module epoch of the account: a `uint32`. */
  readonly moduleEpoch: UintLike;
  /** The live authority generation of the epoch. */
  readonly authorityGeneration: UintLike;
}

interface Context {
  readonly chainId: bigint;
  readonly module: Address;
  readonly moduleEpoch: number;
  readonly authorityGeneration: bigint;
}

const CONTEXT_FIELDS: readonly string[] = ["chainId", "module", "moduleEpoch", "authorityGeneration"];

function readContextRecord(record: Snapshot, name: string): Context {
  return {
    chainId: toUint(record["chainId"], 256, `${name}.chainId`),
    module: requireAddress(record["module"], `${name}.module`),
    moduleEpoch: requireSmallUint(record["moduleEpoch"], UINT32_BITS, `${name}.moduleEpoch`),
    authorityGeneration: toUint(record["authorityGeneration"], 256, `${name}.authorityGeneration`),
  };
}

function operationFromUserOp(op: PackedUserOperation, context: Context, validAfter: bigint, validUntil: bigint): ClassicalPolicyOperation {
  return {
    account: op.sender,
    chainId: context.chainId,
    module: context.module,
    moduleEpoch: context.moduleEpoch,
    authorityGeneration: context.authorityGeneration,
    nonce: op.nonce,
    callDataHash: keccak(hexToBytes(op.callData, "callData")),
    gasHash: gasHashOf(op.accountGasLimits, op.preVerificationGas, op.gasFees),
    validAfter,
    validUntil,
    paymasterHash: keccak(hexToBytes(op.paymasterAndData, "paymasterAndData")),
  };
}

/** The inputs of `classicalPolicyDigest`: the user operation, the live frame and the signed interval. */
export interface ClassicalPolicyDigestParams extends ClassicalPolicyContextParams {
  /** The user operation; its `signature` is not read. */
  readonly userOp: PackedUserOperation;
  /** A `uint48`. */
  readonly validAfter: UintLike;
  /** A `uint48`. */
  readonly validUntil: UintLike;
}

/**
 * `operationDigest(op, validAfter, validUntil)`: the digest that a policy key signs, exactly as `_digest` builds it.
 * `account` is `op.sender`, which validation requires to be the account. Like the view, it checks widths only.
 */
export function classicalPolicyDigest(params: ClassicalPolicyDigestParams): Hex32 {
  const record = readPlainObject(params, ["userOp", ...CONTEXT_FIELDS, "validAfter", "validUntil"], "params", "operationDigest");
  const op = readUserOperation(record["userOp"], "params.userOp");
  const context = readContextRecord(record, "params");
  const validAfter = toUint(record["validAfter"], UINT48_BITS, "params.validAfter");
  const validUntil = toUint(record["validUntil"], UINT48_BITS, "params.validUntil");
  return digestOf(structHashOf(operationFromUserOp(op, context, validAfter, validUntil)));
}

/**
 * The inputs of `buildClassicalPolicyOperation`: the struct with the call data, the packed gas fields and the
 * paymaster data of the user operation in place of their hashes.
 */
export interface BuildClassicalPolicyOperationParams extends ClassicalPolicyGasParams, ClassicalPolicyContextParams {
  readonly account: string;
  readonly nonce: UintLike;
  /** The full call data of the user operation: `executeUserOp.selector || action`. */
  readonly callData: BytesLike;
  /** Empty (self-funded, the default) or a paymaster address and its data, at least 52 bytes. */
  readonly paymasterAndData?: BytesLike;
  readonly validAfter: UintLike;
  /** Not zero, not before `validAfter`, at most `WINDOW` seconds after it. */
  readonly validUntil: UintLike;
}

/** The outcome of `buildClassicalPolicyOperation`. */
export interface ClassicalPolicyOperationBuild {
  readonly operation: ClassicalPolicyOperation;
  readonly action: ClassicalPolicyActionCall;
  /** True when a paymaster sponsors the operation: no prefund and no rolling fee debit. */
  readonly sponsored: boolean;
  readonly structHash: Hex32;
  /** What the key signs: equal to `operationDigest(op, validAfter, validUntil)` under the live state. */
  readonly digest: Hex32;
}

/**
 * The digest that a policy key signs for a policy operation, with the checks that the module makes without chain
 * state: the call data decodes as one canonical action for the account; the paymaster data is empty or names a
 * non-zero paymaster in at least 52 bytes (`InvalidOperation`); the chain id and the authority generation
 * (`NotConfigured`) are at least 1; and the interval is not empty, ends after zero and spans at most `WINDOW`
 * (`SIG_VALIDATION_FAILED`).
 */
export function buildClassicalPolicyOperation(params: BuildClassicalPolicyOperationParams): ClassicalPolicyOperationBuild {
  const record = readPlainObject(
    params,
    ["account", ...CONTEXT_FIELDS, "nonce", "callData", ...GAS_FIELDS, "paymasterAndData", "validAfter", "validUntil"],
    "params",
    "a classical policy operation",
  );
  const account = requireAddress(record["account"], "params.account");
  const context = readContextRecord(record, "params");
  const callData = requireBytes(record["callData"], "params.callData");
  const paymasterAndData = record["paymasterAndData"] === undefined ? new Uint8Array(0) : requireBytes(record["paymasterAndData"], "params.paymasterAndData");
  const nonce = toUint(record["nonce"], 256, "params.nonce");
  const gasHash = gasHashOfRecord(record, "params");
  const { validAfter, validUntil } = readInterval(record, "params");
  if (callData.length < 4 || bytesToHex(callData.subarray(0, 4)) !== CLASSICAL_POLICY_SELECTORS.executeUserOp) {
    refuse("params.callData must start with the executeUserOp selector", "InvalidOperation");
  }
  const action = decodeAction(callData.subarray(4), "params.callData.action", account);
  if (context.chainId === 0n) {
    throw new CommitmentError("params.chainId must be at least 1");
  }
  if (context.authorityGeneration === 0n) {
    refuse("params.authorityGeneration must be at least 1: no key is installed at generation 0", "NotConfigured");
  }
  if (paymasterAndData.length !== 0 && (paymasterAndData.length < CLASSICAL_POLICY_PAYMASTER_OFFSET || isZeroBytes(paymasterAndData.subarray(0, ADDRESS_LENGTH)))) {
    refuse(`params.paymasterAndData must be empty or name a non-zero paymaster in at least ${CLASSICAL_POLICY_PAYMASTER_OFFSET} bytes`, "InvalidOperation");
  }
  const operation: ClassicalPolicyOperation = {
    account,
    chainId: context.chainId,
    module: context.module,
    moduleEpoch: context.moduleEpoch,
    authorityGeneration: context.authorityGeneration,
    nonce,
    callDataHash: keccak(callData),
    gasHash,
    validAfter,
    validUntil,
    paymasterHash: keccak(paymasterAndData),
  };
  const structHash = structHashOf(operation);
  return deepFreeze({ operation, action, sponsored: paymasterAndData.length !== 0, structHash, digest: digestOf(structHash) });
}

/** The EIP-712 typed data of a policy operation, for `eth_signTypedData_v4`. Its hash is the operation digest. */
export interface ClassicalPolicyTypedData {
  readonly domain: { readonly name: string; readonly version: string };
  readonly types: {
    readonly EIP712Domain: readonly { readonly name: string; readonly type: string }[];
    readonly ClassicalPolicyOperation: readonly { readonly name: string; readonly type: string }[];
  };
  readonly primaryType: "ClassicalPolicyOperation";
  /** Addresses and words as lowercase hex, integers as decimal strings. */
  readonly message: Readonly<Record<string, string>>;
}

/**
 * The typed data whose EIP-712 hash is `hashClassicalPolicyOperation(operation)`. A secp256k1 key may sign it with a
 * wallet: the module recovers the key from the raw digest, with no further prefix.
 */
export function classicalPolicyTypedData(operation: ClassicalPolicyOperationParams): ClassicalPolicyTypedData {
  const o = readOperation(operation, "operation");
  const typedData: ClassicalPolicyTypedData = {
    domain: { name: CLASSICAL_POLICY_DOMAIN_NAME, version: CLASSICAL_POLICY_DOMAIN_VERSION },
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
      ],
      ClassicalPolicyOperation: CLASSICAL_POLICY_OPERATION_MEMBERS.map(([name, type]) => ({ name, type })),
    },
    primaryType: "ClassicalPolicyOperation",
    message: {
      account: o.account,
      chainId: o.chainId.toString(),
      module: o.module,
      moduleEpoch: String(o.moduleEpoch),
      authorityGeneration: o.authorityGeneration.toString(),
      nonce: o.nonce.toString(),
      callDataHash: o.callDataHash,
      gasHash: o.gasHash,
      validAfter: o.validAfter.toString(),
      validUntil: o.validUntil.toString(),
      paymasterHash: o.paymasterHash,
    },
  };
  return deepFreeze(typedData);
}

// ---------------------------------------------------------------------------------------------------------------
// The signature envelope and the proofs.
// ---------------------------------------------------------------------------------------------------------------

/** `role || validAfter || validUntil || proof`, as given by a caller. */
export interface ClassicalPolicySignatureParams {
  /** `CLASSICAL_POLICY_ROLE_OPERATING` (0) or `CLASSICAL_POLICY_ROLE_GUARDIAN` (1). */
  readonly role: UintLike;
  /** A `uint48`. */
  readonly validAfter: UintLike;
  /** A `uint48`: not zero, not before `validAfter`, at most `WINDOW` seconds after it. */
  readonly validUntil: UintLike;
  /** At least 64 bytes. */
  readonly proof: BytesLike;
}

/** The canonical form of a policy signature. */
export interface ClassicalPolicySignature {
  readonly role: number;
  readonly validAfter: bigint;
  readonly validUntil: bigint;
  readonly proof: Hex;
}

function readRole(value: unknown, name: string): number {
  const role = requireSmallUint(value, UINT8_BITS, name);
  if (role > CLASSICAL_POLICY_ROLE_GUARDIAN) {
    refuse(`${name} must be 0 (operating) or 1 (guardian), got ${role}`, "SIG_VALIDATION_FAILED");
  }
  return role;
}

function envelope(role: number, validAfter: bigint, validUntil: bigint, proof: Uint8Array): Hex {
  return bytesToHex(joinBytes([Uint8Array.of(role), uintToBytes(validAfter, 6, "validAfter"), uintToBytes(validUntil, 6, "validUntil"), proof]));
}

function readPrefix(record: Snapshot, name: string): { readonly role: number; readonly validAfter: bigint; readonly validUntil: bigint } {
  const role = readRole(record["role"], `${name}.role`);
  return { role, ...readInterval(record, name) };
}

/** Encode a policy signature around a proof that is already assembled. */
export function encodeClassicalPolicySignature(params: ClassicalPolicySignatureParams): Hex {
  const record = readPlainObject(params, ["role", "validAfter", "validUntil", "proof"], "params", "a classical policy signature");
  const prefix = readPrefix(record, "params");
  const proof = requireBytes(record["proof"], "params.proof");
  if (proof.length < CLASSICAL_POLICY_PROOF_LENGTH) {
    refuse(`params.proof must have at least ${CLASSICAL_POLICY_PROOF_LENGTH} bytes, got ${proof.length}`, "SIG_VALIDATION_FAILED");
  }
  return envelope(prefix.role, prefix.validAfter, prefix.validUntil, proof);
}

/**
 * Decode a policy signature, held to the checks of `_authenticate` that need no key: at least 13 bytes (`CodecError`),
 * a role of 0 or 1, and a non-empty interval that ends after zero and spans at most `WINDOW`
 * (`SIG_VALIDATION_FAILED`). The proof is returned as it stands.
 */
export function decodeClassicalPolicySignature(signature: BytesLike): ClassicalPolicySignature {
  const bytes = requireBytes(signature, "signature");
  if (bytes.length < CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH) {
    throw new CodecError(`signature must have at least ${CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH} bytes, got ${bytes.length}`);
  }
  const role = readRole(bytes[0] as number, "signature.role");
  const validAfter = bytesToUint(bytes.subarray(1, 7));
  const validUntil = bytesToUint(bytes.subarray(7, 13));
  const problem = intervalProblem(validAfter, validUntil);
  if (problem !== undefined) {
    refuse(`signature: ${problem}`, "SIG_VALIDATION_FAILED");
  }
  return deepFreeze({ role, validAfter, validUntil, proof: bytesToHex(bytes.subarray(CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH)) });
}

function scalarOf(value: unknown, name: string): bigint {
  return bytesToUint(requireBytes(value, name, WORD_LENGTH));
}

/** The inputs of `packClassicalPolicySecp256k1Signature`: give either `vs`, or `s` and `yParity`. */
export interface ClassicalPolicySecp256k1SignatureParams {
  readonly role: UintLike;
  readonly validAfter: UintLike;
  readonly validUntil: UintLike;
  /** 32 bytes, in `[1, n - 1]`. */
  readonly r: BytesLike;
  /** EIP-2098 `yParity << 255 | s`, 32 bytes. */
  readonly vs?: BytesLike;
  /** 32 bytes, in `[1, n / 2]`: the module accepts the low `s` only. */
  readonly s?: BytesLike;
  /** 0 or 1. */
  readonly yParity?: number;
}

/**
 * `role || validAfter || validUntil || r || vs`: the signature of a secp256k1 key (kind 3) over the operation digest,
 * in the EIP-2098 compact form that `GlauxVerify.secp256k1` reads. `r` outside `[1, n - 1]` or `s` outside
 * `[1, n / 2]` never verifies (`SIG_VALIDATION_FAILED`).
 */
export function packClassicalPolicySecp256k1Signature(params: ClassicalPolicySecp256k1SignatureParams): Hex {
  const record = readPlainObject(params, ["role", "validAfter", "validUntil", "r", "vs", "s", "yParity"], "params", "a secp256k1 policy signature");
  const prefix = readPrefix(record, "params");
  const r = scalarOf(record["r"], "params.r");
  let vs: bigint;
  if (record["vs"] !== undefined) {
    if (record["s"] !== undefined || record["yParity"] !== undefined) {
      throw new CodecError("params must give either vs, or s and yParity, not both");
    }
    vs = scalarOf(record["vs"], "params.vs");
  } else {
    const yParity = record["yParity"];
    if (yParity !== 0 && yParity !== 1) {
      throw new CodecError("params.yParity must be 0 or 1 when params.vs is not given");
    }
    const low = scalarOf(record["s"], "params.s");
    if (low >> 255n !== 0n) {
      refuse("params.s must be in [1, n / 2]", "SIG_VALIDATION_FAILED");
    }
    vs = (BigInt(yParity as number) << 255n) | low;
  }
  const s = vs & ((1n << 255n) - 1n);
  if (r === 0n || r >= CLASSICAL_POLICY_SECP256K1_ORDER) {
    refuse("params.r must be in [1, n - 1]", "SIG_VALIDATION_FAILED");
  }
  if (s === 0n || s > CLASSICAL_POLICY_SECP256K1_ORDER / 2n) {
    refuse("params.s must be in [1, n / 2]: the module accepts the low s only", "SIG_VALIDATION_FAILED");
  }
  return envelope(prefix.role, prefix.validAfter, prefix.validUntil, joinBytes([uintWord(r), uintWord(vs)]));
}

/** The inputs of `packClassicalPolicyP256Signature`. */
export interface ClassicalPolicyP256SignatureParams {
  readonly role: UintLike;
  readonly validAfter: UintLike;
  readonly validUntil: UintLike;
  /** 32 bytes, in `[1, n - 1]`. */
  readonly r: BytesLike;
  /** 32 bytes, in `[1, n - 1]`; a high `s` is accepted. */
  readonly s: BytesLike;
}

function requireP256Scalars(record: Snapshot, name: string): Uint8Array {
  const r = scalarOf(record["r"], `${name}.r`);
  const s = scalarOf(record["s"], `${name}.s`);
  if (r === 0n || r >= CLASSICAL_POLICY_P256_ORDER || s === 0n || s >= CLASSICAL_POLICY_P256_ORDER) {
    refuse(`${name}.r and ${name}.s must be in [1, n - 1]`, "SIG_VALIDATION_FAILED");
  }
  return joinBytes([uintWord(r), uintWord(s)]);
}

/** `role || validAfter || validUntil || r || s`: the signature of a raw P-256 key (kind 1) over the operation digest. */
export function packClassicalPolicyP256Signature(params: ClassicalPolicyP256SignatureParams): Hex {
  const record = readPlainObject(params, ["role", "validAfter", "validUntil", "r", "s"], "params", "a P-256 policy signature");
  const prefix = readPrefix(record, "params");
  return envelope(prefix.role, prefix.validAfter, prefix.validUntil, requireP256Scalars(record, "params"));
}

/** The inputs of `packClassicalPolicyWebAuthnSignature`. */
export interface ClassicalPolicyWebAuthnSignatureParams extends ClassicalPolicyP256SignatureParams {
  /** 37 to 255 bytes, with the user-present and user-verified flags set. */
  readonly authenticatorData: BytesLike;
  /** The client data fields after the challenge member, at most 1966 bytes. */
  readonly clientDataFields: BytesLike;
}

function checkWebAuthnParts(authenticatorData: Uint8Array, clientDataFields: Uint8Array, name: string): void {
  if (authenticatorData.length > CLASSICAL_POLICY_AD_LEN_MAX) {
    throw new CodecError(`${name}.authenticatorData must be at most ${CLASSICAL_POLICY_AD_LEN_MAX} bytes, got ${authenticatorData.length}`);
  }
  if (authenticatorData.length < CLASSICAL_POLICY_AD_LEN_MIN) {
    refuse(`${name}.authenticatorData must be at least ${CLASSICAL_POLICY_AD_LEN_MIN} bytes`, "SIG_VALIDATION_FAILED");
  }
  if (((authenticatorData[CLASSICAL_POLICY_AD_FLAGS_OFFSET] as number) & CLASSICAL_POLICY_AD_FLAGS_UP_UV) !== CLASSICAL_POLICY_AD_FLAGS_UP_UV) {
    refuse(`${name}.authenticatorData must carry the user-present and user-verified flags`, "SIG_VALIDATION_FAILED");
  }
  if (clientDataFields.length > CLASSICAL_POLICY_CF_LEN_MAX) {
    refuse(`${name}.clientDataFields must be at most ${CLASSICAL_POLICY_CF_LEN_MAX} bytes`, "SIG_VALIDATION_FAILED");
  }
}

/**
 * `role || validAfter || validUntil || r || s || len(authenticatorData) || authenticatorData || clientDataFields`: the
 * signature of a WebAuthn P-256 key (kind 2). `r, s` sign `classicalPolicyWebAuthnMessage(digest, ...)`.
 */
export function packClassicalPolicyWebAuthnSignature(params: ClassicalPolicyWebAuthnSignatureParams): Hex {
  const record = readPlainObject(
    params,
    ["role", "validAfter", "validUntil", "r", "s", "authenticatorData", "clientDataFields"],
    "params",
    "a WebAuthn policy signature",
  );
  const prefix = readPrefix(record, "params");
  const scalars = requireP256Scalars(record, "params");
  const authenticatorData = requireBytes(record["authenticatorData"], "params.authenticatorData");
  const clientDataFields = requireBytes(record["clientDataFields"], "params.clientDataFields");
  checkWebAuthnParts(authenticatorData, clientDataFields, "params");
  return envelope(
    prefix.role,
    prefix.validAfter,
    prefix.validUntil,
    joinBytes([scalars, Uint8Array.of(authenticatorData.length), authenticatorData, clientDataFields]),
  );
}

/** The inputs of `classicalPolicyWebAuthnMessage`. */
export interface ClassicalPolicyWebAuthnMessageParams {
  readonly digest: BytesLike;
  readonly authenticatorData: BytesLike;
  readonly clientDataFields: BytesLike;
}

/**
 * `GlauxDigest.webauthnMessage(digest, authenticatorData, fields)`: `sha256(authenticatorData ||
 * sha256({"type":"webauthn.get","challenge":"<base64url(digest)>",<fields>}))`, the message that a WebAuthn key signs.
 */
export function classicalPolicyWebAuthnMessage(params: ClassicalPolicyWebAuthnMessageParams): Hex32 {
  const record = readPlainObject(params, ["digest", "authenticatorData", "clientDataFields"], "params", "a WebAuthn message");
  const digest = requireWord(record["digest"], "params.digest");
  const authenticatorData = requireBytes(record["authenticatorData"], "params.authenticatorData");
  const clientDataFields = requireBytes(record["clientDataFields"], "params.clientDataFields");
  return webauthnMessageOf(digest, authenticatorData, clientDataFields);
}

function webauthnMessageOf(digest: Hex32, authenticatorData: Uint8Array, clientDataFields: Uint8Array): Hex32 {
  return bytesToHex(sha256(joinBytes([authenticatorData, sha256(buildWebAuthnClientDataJson(digest, clientDataFields))])));
}

/** A proof split by the kind of the key that it is checked against. */
export type ClassicalPolicyProof =
  | { readonly kind: 3; readonly r: Hex32; readonly vs: Hex32 }
  | { readonly kind: 1; readonly r: Hex32; readonly s: Hex32 }
  | {
      readonly kind: 2;
      readonly r: Hex32;
      readonly s: Hex32;
      readonly authenticatorData: Hex;
      readonly clientDataFields: Hex;
    };

/** The shape checks of `_verify` and `_webauthn`: the split proof, or `undefined` when the module fails it. */
function proofOf(kind: number, proof: Uint8Array): ClassicalPolicyProof | undefined {
  if (proof.length < CLASSICAL_POLICY_PROOF_LENGTH || (kind !== CLASSICAL_POLICY_KEY_KINDS.p256WebAuthn && proof.length !== CLASSICAL_POLICY_PROOF_LENGTH)) {
    return undefined;
  }
  const r = bytesToHex(proof.slice(0, WORD_LENGTH));
  const second = bytesToHex(proof.slice(WORD_LENGTH, 2 * WORD_LENGTH));
  if (kind === CLASSICAL_POLICY_KEY_KINDS.secp256k1) return { kind: 3, r, vs: second };
  if (kind === CLASSICAL_POLICY_KEY_KINDS.p256Raw) return { kind: 1, r, s: second };
  if (kind !== CLASSICAL_POLICY_KEY_KINDS.p256WebAuthn) return undefined;
  const tail = proof.subarray(CLASSICAL_POLICY_PROOF_LENGTH);
  if (tail.length === 0) return undefined;
  const split = 1 + (tail[0] as number);
  if (tail.length < split) return undefined;
  const authenticatorData = tail.subarray(1, split);
  const clientDataFields = tail.subarray(split);
  if (authenticatorData.length < CLASSICAL_POLICY_AD_LEN_MIN || clientDataFields.length > CLASSICAL_POLICY_CF_LEN_MAX) return undefined;
  if (((authenticatorData[CLASSICAL_POLICY_AD_FLAGS_OFFSET] as number) & CLASSICAL_POLICY_AD_FLAGS_UP_UV) !== CLASSICAL_POLICY_AD_FLAGS_UP_UV) {
    return undefined;
  }
  return { kind: 2, r, s: second, authenticatorData: bytesToHex(authenticatorData), clientDataFields: bytesToHex(clientDataFields) };
}

/** The inputs of `decodeClassicalPolicyProof`. */
export interface ClassicalPolicyProofParams {
  /** The kind of the installed key: 1, 2 or 3. */
  readonly keyKind: UintLike;
  readonly proof: BytesLike;
}

/**
 * Split a proof as `_verify` reads it for a key of `keyKind`: exactly 64 bytes for kinds 1 and 3; for kind 2, 64 bytes,
 * a length byte, 37 or more bytes of authenticator data with the UP and UV flags, then at most 1966 bytes of client
 * data fields. A proof that the module fails is `SIG_VALIDATION_FAILED`.
 */
export function decodeClassicalPolicyProof(params: ClassicalPolicyProofParams): ClassicalPolicyProof {
  const record = readPlainObject(params, ["keyKind", "proof"], "params", "a classical policy proof");
  const keyKind = requireSmallUint(record["keyKind"], UINT8_BITS, "params.keyKind");
  const parsed = proofOf(keyKind, requireBytes(record["proof"], "params.proof"));
  if (parsed === undefined) {
    refuse(`params.proof is not a proof of shape for a key of kind ${keyKind}`, "SIG_VALIDATION_FAILED");
  }
  return deepFreeze(parsed);
}

/** `_verify`: the proof of a configured key over a digest. Never throws on the proof. */
function verifyProof(key: ClassicalPolicyKey, digest: Hex32, proof: Uint8Array): boolean {
  const parsed = proofOf(key.kind, proof);
  if (parsed === undefined) return false;
  const x = hexToBytes(key.x, "key.x", WORD_LENGTH);
  if (parsed.kind === 3) {
    return verifySecp256k1Raw(x.subarray(WORD_LENGTH - ADDRESS_LENGTH), digest, parsed.r, parsed.vs);
  }
  const point = joinBytes([x, hexToBytes(key.y, "key.y", WORD_LENGTH)]);
  if (parsed.kind === 1) {
    return verifyP256Raw(point, digest, parsed.r, parsed.s);
  }
  const message = webauthnMessageOf(digest, hexToBytes(parsed.authenticatorData), hexToBytes(parsed.clientDataFields));
  return verifyP256Raw(point, message, parsed.r, parsed.s);
}

/** The inputs of `verifyClassicalPolicyProof`. */
export interface VerifyClassicalPolicyProofParams {
  /** The installed key of the signing role: not the all-zero key (`NotConfigured`). */
  readonly key: ClassicalPolicyKeyParams;
  /** The operation digest. */
  readonly digest: BytesLike;
  /** The signature after its 13-byte prefix. */
  readonly proof: BytesLike;
}

/**
 * `_verify`, off chain: true only for a proof that the module accepts for `key` over `digest`. A secp256k1 key needs
 * `r || vs` with a low `s`; a raw P-256 key `r || s`; a WebAuthn key `r || s` over `classicalPolicyWebAuthnMessage`,
 * followed by its authenticator data and client data fields. A zero digest or one equal to the group order never
 * verifies. An invalid key is `InvalidKey`, the all-zero key `NotConfigured`.
 */
export function verifyClassicalPolicyProof(params: VerifyClassicalPolicyProofParams): boolean {
  const record = readPlainObject(params, ["key", "digest", "proof"], "params", "a classical policy proof");
  const key = readKeyShape(record["key"], "params.key");
  if (key.kind === 0) {
    refuse("params.key is not configured", "NotConfigured");
  }
  if (!keyOk(key)) {
    refuse("params.key is not a valid policy key", "InvalidKey");
  }
  return verifyProof(key, requireWord(record["digest"], "params.digest"), requireBytes(record["proof"], "params.proof"));
}

// ---------------------------------------------------------------------------------------------------------------
// Fees: the per-operation cap, sponsorship and the rolling fee budget.
// ---------------------------------------------------------------------------------------------------------------

/** The outcome of the fee check of `_maxOpFee`. */
export interface ClassicalPolicyFeeEvaluation {
  /** True when a non-zero paymaster sponsors the operation. */
  readonly sponsored: boolean;
  /** The paymaster of a sponsored operation. */
  readonly paymaster?: Address;
  readonly maxFeeWei: bigint;
  /** The low 128 bits of `gasFees`. */
  readonly maxFeePerGas: bigint;
  /** `verificationGasLimit + callGasLimit + preVerificationGas`. */
  readonly gas: bigint;
  /** `MAX_FEE_WEI / maxFeePerGas`, rounded down; present when the cap applies. */
  readonly gasBudget?: bigint;
  /**
   * `maxOpFee`: the most that the account itself may pay, in wei. Zero under a paymaster or a zero price. Validation
   * debits a nonzero fee from the action's rolling budget and caps the prefund by it.
   */
  readonly maxOperationFeeWei: bigint;
  readonly allowed: boolean;
  readonly reason?: "FeeCapExceeded" | "InvalidOperation";
}

function feeOf(op: PackedUserOperation, maxFeeWei: bigint): ClassicalPolicyFeeEvaluation {
  const limits = bytesToUint(hexToBytes(op.accountGasLimits, "accountGasLimits", WORD_LENGTH));
  const maxFeePerGas = bytesToUint(hexToBytes(op.gasFees, "gasFees", WORD_LENGTH)) & UINT128_MASK;
  const limitSum = (limits >> 128n) + (limits & UINT128_MASK);
  const gas = limitSum + op.preVerificationGas;
  const sponsor = hexToBytes(op.paymasterAndData, "paymasterAndData");
  if (sponsor.length !== 0) {
    if (sponsor.length < CLASSICAL_POLICY_PAYMASTER_OFFSET || isZeroBytes(sponsor.subarray(0, ADDRESS_LENGTH))) {
      return { sponsored: false, maxFeeWei, maxFeePerGas, gas, maxOperationFeeWei: 0n, allowed: false, reason: "InvalidOperation" };
    }
    return {
      sponsored: true,
      paymaster: bytesToHex(sponsor.slice(0, ADDRESS_LENGTH)),
      maxFeeWei,
      maxFeePerGas,
      gas,
      maxOperationFeeWei: 0n,
      allowed: true,
    };
  }
  if (maxFeePerGas === 0n) {
    return { sponsored: false, maxFeeWei, maxFeePerGas, gas, maxOperationFeeWei: 0n, allowed: true };
  }
  const gasBudget = maxFeeWei / maxFeePerGas;
  if (limitSum > gasBudget || op.preVerificationGas > gasBudget - limitSum) {
    return { sponsored: false, maxFeeWei, maxFeePerGas, gas, gasBudget, maxOperationFeeWei: gas * maxFeePerGas, allowed: false, reason: "FeeCapExceeded" };
  }
  return { sponsored: false, maxFeeWei, maxFeePerGas, gas, gasBudget, maxOperationFeeWei: gas * maxFeePerGas, allowed: true };
}

/** The inputs of `evaluateClassicalPolicyFee`. */
export interface EvaluateClassicalPolicyFeeParams {
  readonly userOp: PackedUserOperation;
  /** `MAX_FEE_WEI` of the module. */
  readonly maxFeeWei: UintLike;
}

/**
 * `_maxOpFee`, exactly. Non-empty `paymasterAndData` shorter than 52 bytes or naming the zero paymaster is
 * `InvalidOperation`; any other non-empty value sponsors the operation (`maxOperationFeeWei = 0`). A self-funded
 * operation with `price = maxFeePerGas` not zero and `budget = MAX_FEE_WEI / price` passes when `verificationGasLimit
 * + callGasLimit <= budget` and `preVerificationGas <= budget - (verificationGasLimit + callGasLimit)`
 * (`FeeCapExceeded` otherwise). A zero price is never capped.
 */
export function evaluateClassicalPolicyFee(params: EvaluateClassicalPolicyFeeParams): ClassicalPolicyFeeEvaluation {
  const record = readPlainObject(params, ["userOp", "maxFeeWei"], "params", "the fee cap");
  return deepFreeze(feeOf(readUserOperation(record["userOp"], "params.userOp"), toUint(record["maxFeeWei"], 256, "params.maxFeeWei")));
}

/** Whether the action skips rolling fees. The per-operation fee ceiling always applies. */
export function isClassicalPolicyFeeExempt(action: ClassicalPolicyAction): boolean {
  if (typeof action !== "string" || !Object.hasOwn(CLASSICAL_POLICY_ACTION_KINDS, action)) {
    throw new CodecError("action must be an action of the policy");
  }
  return action === "emergencyFreeze";
}

function isLive(entry: bigint, liveAt: bigint): boolean {
  if (entry === 0n) return false;
  const stamp = entry >> 192n;
  return stamp === CLASSICAL_POLICY_RESERVED_TIMESTAMP || stamp + WINDOW > liveAt;
}

type RingOutcome =
  | { readonly ok: true; readonly slot: number; readonly used: bigint }
  | { readonly ok: false; readonly full: boolean; readonly used: bigint };

/**
 * `_debitRing`: sum the live entries, refuse an amount above the remainder, then write the highest free slot. A ring
 * whose live entries already exceed the cap is answered like the module: no debit fits.
 */
function debitRing(ring: bigint[], cap: bigint, amount: bigint, stamp: bigint, liveAt: bigint): RingOutcome {
  let used = 0n;
  let free = CLASSICAL_POLICY_RING;
  for (let index = 0; index < CLASSICAL_POLICY_RING; index++) {
    const entry = ring[index] as bigint;
    if (isLive(entry, liveAt)) {
      used += entry & CLASSICAL_POLICY_MAX_CAP;
    } else {
      free = index;
    }
  }
  if (used > cap || amount > cap - used) return { ok: false, full: false, used };
  if (free === CLASSICAL_POLICY_RING) return { ok: false, full: true, used };
  ring[free] = (stamp << 192n) | amount;
  return { ok: true, slot: free, used };
}

function readRing(value: unknown, name: string): bigint[] {
  if (value === undefined) {
    return Array.from({ length: CLASSICAL_POLICY_RING }, () => 0n);
  }
  const items = readPlainArray(value, name, CLASSICAL_POLICY_RING);
  if (items.length !== CLASSICAL_POLICY_RING) {
    throw new CodecError(`${name} must have exactly ${CLASSICAL_POLICY_RING} words, got ${items.length}`);
  }
  return items.map((item, index) => readWordValue(item, `${name}[${index}]`));
}

function requirePeriodCap(value: unknown, name: string): bigint {
  const cap = toUint(value, 256, name);
  if (cap === 0n || cap > CLASSICAL_POLICY_MAX_CAP) {
    refuse(`${name} must be 1 to 2^192 - 1`, "InvalidConfig");
  }
  return cap;
}

/** One rolling fee budget of the live epoch. */
export interface ClassicalPolicyFeeRingParams {
  /** `MAX_PERIOD_FEE_WEI` of the module. */
  readonly maxPeriodFeeWei: UintLike;
  /** The `RING` words of the fee ring, `_recordSlot(base, 0..15)`; an empty ring when omitted. */
  readonly ring?: readonly (UintLike | BytesLike)[];
}

/** The inputs of `simulateClassicalPolicyFeeDebit`. */
export interface SimulateClassicalPolicyFeeDebitParams extends ClassicalPolicyFeeRingParams {
  /** `maxOperationFeeWei` of the fee evaluation. */
  readonly fee: UintLike;
  /** The signed `validAfter`, after the queue intersection of an execution: the instant at which entries are judged. */
  readonly validAfter: UintLike;
  /** The signed `validUntil`, after the queue intersection of an execution: the stamp of the new entry. */
  readonly validUntil: UintLike;
}

/** The outcome of `simulateClassicalPolicyFeeDebit`. */
export type ClassicalPolicyFeeDebit =
  | {
      readonly ok: true;
      /** The slot that the debit wrote; absent for a zero fee, which debits nothing. */
      readonly slot?: number;
      /** The sum of the live entries before the debit. */
      readonly used: bigint;
      /** `MAX_PERIOD_FEE_WEI - used - fee`. */
      readonly remaining: bigint;
      /** The ring after the debit. */
      readonly ring: readonly bigint[];
    }
  | { readonly ok: false; readonly error: "FeeCapExceeded" | "WindowFull"; readonly used: bigint };

/**
 * Replay a single debit using the regular or emergency ring supplied by the caller.
 *
 * Validation never reads the clock: an entry `(stamp << 192) | fee` is live while `stamp + WINDOW > validAfter`, and
 * the new entry is stamped `validUntil`, in the highest free slot. A fee above the remainder of `MAX_PERIOD_FEE_WEI`
 * is `FeeCapExceeded`; with no free slot the operation is `WindowFull`. A zero fee debits nothing.
 */
export function simulateClassicalPolicyFeeDebit(params: SimulateClassicalPolicyFeeDebitParams): ClassicalPolicyFeeDebit {
  const record = readPlainObject(params, ["maxPeriodFeeWei", "ring", "fee", "validAfter", "validUntil"], "params", "simulateClassicalPolicyFeeDebit");
  const cap = requirePeriodCap(record["maxPeriodFeeWei"], "params.maxPeriodFeeWei");
  const ring = readRing(record["ring"], "params.ring");
  const fee = toUint(record["fee"], 256, "params.fee");
  const validAfter = toUint(record["validAfter"], UINT48_BITS, "params.validAfter");
  const validUntil = toUint(record["validUntil"], UINT48_BITS, "params.validUntil");
  let result: ClassicalPolicyFeeDebit;
  if (fee === 0n) {
    let used = 0n;
    for (const entry of ring) {
      if (isLive(entry, validAfter)) used += entry & CLASSICAL_POLICY_MAX_CAP;
    }
    result = { ok: true, used, remaining: used > cap ? 0n : cap - used, ring };
  } else {
    const outcome = debitRing(ring, cap, fee, validUntil, validAfter);
    result = outcome.ok
      ? { ok: true, slot: outcome.slot, used: outcome.used, remaining: cap - outcome.used - fee, ring }
      : { ok: false, error: outcome.full ? "WindowFull" : "FeeCapExceeded", used: outcome.used };
  }
  return deepFreeze(result);
}

// ---------------------------------------------------------------------------------------------------------------
// Validation: an exact replay of `validateUserOp`.
// ---------------------------------------------------------------------------------------------------------------

/** The answer of `largeSpend(id)`: all zero when nothing is queued under `id` in the live epoch and generation. */
export interface ClassicalLargeSpendParams {
  readonly callsHash: BytesLike;
  readonly eta: UintLike;
}

/** The canonical answer of `largeSpend(id)`. */
export interface ClassicalLargeSpend {
  readonly callsHash: Hex32;
  readonly eta: bigint;
}

function readLargeSpend(value: unknown, name: string): ClassicalLargeSpend {
  const record = readPlainObject(value, ["callsHash", "eta"], name, "a queued spend");
  return {
    callsHash: requireWord(record["callsHash"], `${name}.callsHash`),
    eta: toUint(record["eta"], UINT48_BITS, `${name}.eta`),
  };
}

/** The keys installed under the live epoch, as `policyKey(role)` answers them. A missing or all-zero key is not configured. */
export interface ClassicalPolicyInstalledKeysParams {
  readonly operating?: ClassicalPolicyKeyParams;
  readonly guardian?: ClassicalPolicyKeyParams;
}

function readInstalledKey(value: unknown, name: string): ClassicalPolicyKey | undefined {
  if (value === undefined) return undefined;
  const key = readKeyShape(value, name);
  if (isNoKey(key)) return undefined;
  if (!keyOk(key)) {
    refuse(`${name} is not a key that setPolicyKeys installs`, "InvalidKey");
  }
  return key;
}

/** The inputs of `checkClassicalPolicyOperation`. */
export interface CheckClassicalPolicyOperationParams {
  readonly userOp: PackedUserOperation;
  /** The account that runs the module: `address(this)`. */
  readonly account: string;
  /** `MAX_FEE_WEI` of the module. */
  readonly maxFeeWei: UintLike;
  /** The installed keys of the live epoch. */
  readonly keys: ClassicalPolicyInstalledKeysParams;
  /** The freeze flag of the live epoch; false when omitted. */
  readonly frozen?: boolean;
  /** `cancelLargeSpend` and `executeLargeSpend` only, and required for them: `largeSpend(id)` of the action's id. */
  readonly largeSpend?: ClassicalLargeSpendParams;
  /** `executeLargeSpend` only, and required for it: `EXPIRY` of the module. */
  readonly expiry?: UintLike;
  /** Supply both budgets under the same per-ring cap. An omitted ring starts empty. Omit the object to skip replay. */
  readonly feeRing?: ClassicalPolicyFeeRingParams & {
    /** The signing role's 16 cancellation entries. The inherited `ring` holds regular fees. */
    readonly emergencyRing?: readonly (UintLike | BytesLike)[];
  };
  /** The live frame. When given, the proof is verified against the digest and the ticket slot is derived. */
  readonly context?: ClassicalPolicyContextParams;
  /** The prefund that the EntryPoint requests: at most `maxOperationFeeWei` (`FeeCapExceeded`). Zero when omitted. */
  readonly missingAccountFunds?: UintLike;
}

/** The outcome of `checkClassicalPolicyOperation`. */
export type ClassicalPolicyValidation =
  | {
      /** Validation answers `SIG_VALIDATION_FAILED` and changes nothing. */
      readonly ok: false;
      readonly action: ClassicalPolicyAction;
      readonly fee: ClassicalPolicyFeeEvaluation;
      /** `1`. */
      readonly validationData: bigint;
      readonly reason: string;
    }
  | {
      readonly ok: true;
      readonly action: ClassicalPolicyAction;
      readonly role: number;
      readonly fee: ClassicalPolicyFeeEvaluation;
      /** The interval that the EntryPoint enforces: for an execution, intersected with the queue window. */
      readonly validAfter: bigint;
      readonly validUntil: bigint;
      /** `(validAfter << 208) | (validUntil << 160)`, with no aggregator. */
      readonly validationData: bigint;
      /** `verified` when `context` was given; `unchecked` otherwise, and the proof was taken as valid. */
      readonly signature: "verified" | "unchecked";
      /** The freeze flag after validation: a freeze takes effect here. */
      readonly frozen: boolean;
      /** True if validation skips the rolling fee debit. */
      readonly feeExempt: boolean;
      /** The id of a cancellation, which takes effect here. */
      readonly cancelled?: bigint;
      /** Updated regular ring, present only for a replayed regular debit. */
      readonly feeRing?: readonly bigint[];
      /** Updated emergency ring, present only for a replayed cancellation debit. */
      readonly emergencyFeeRing?: readonly bigint[];
      /** Index written in the returned ring. */
      readonly feeSlot?: number;
      /** The operation digest, when `context` was given. */
      readonly digest?: Hex32;
      /** The transient ticket slot that execution consumes, when `context` was given. */
      readonly ticketSlot?: Hex32;
    };

const CHECK_FIELDS: readonly string[] = [
  "userOp",
  "account",
  "maxFeeWei",
  "keys",
  "frozen",
  "largeSpend",
  "expiry",
  "feeRing",
  "context",
  "missingAccountFunds",
];

/** `_kind`: the action of `inner`, with the exact length of a freeze and a cancellation (`InvalidOperation`). */
function actionKind(inner: Uint8Array, name: string): ClassicalPolicyAction {
  const head = new Uint8Array(4);
  head.set(inner.subarray(0, 4));
  const action = actionOfSelector(bytesToHex(head));
  if (action === undefined) {
    refuse(`${name} names no action of the policy`, "UnsupportedAction");
  }
  if (action === "emergencyFreeze" && inner.length !== 4) {
    refuse(`${name}: emergencyFreeze must carry no argument`, "InvalidOperation");
  }
  if (action === "cancelLargeSpend" && inner.length !== 4 + WORD_LENGTH) {
    refuse(`${name}: cancelLargeSpend must carry exactly one word, the id`, "InvalidOperation");
  }
  return action;
}

/**
 * Replay `validateUserOp` off chain, in the module's exact order.
 *
 * 1. `_checkOperation`: the sender is the account, there is no `initCode`, and the call data starts with the
 *    `executeUserOp` selector (`InvalidOperation`); the action is known (`UnsupportedAction`), a freeze is exactly its
 *    selector and a cancellation one word more (`InvalidOperation`); while frozen only a cancellation and a spend
 *    pass (`Frozen`); then the fee check of `evaluateClassicalPolicyFee`.
 * 2. `_authenticate`: a signature shorter than 13 bytes or with a role above 1 fails; the guardian signs a freeze or a
 *    cancellation only (`Unauthorized`); the role must have a key (`NotConfigured`); the interval must be valid; and,
 *    when `context` is given, the proof must verify. A failure answers `ok: false` with validation data 1.
 * 3. The effects: a freeze sets the flag; a cancellation needs a queued spend (`UnknownSpend`); an execution
 *    intersects the interval with `[eta, eta + EXPIRY]` (`UnknownSpend`, `NotExecutable`). A nonzero fee debits
 *    the signer's ring for a cancellation and the regular ring for other actions except freeze. Both use `validAfter` to
 *    determine expiry and stamp the new entry with `validUntil` (`FeeCapExceeded`, `WindowFull`).
 * 4. A requested prefund must not exceed `maxOperationFeeWei` (`FeeCapExceeded`): a sponsored operation pays none.
 *
 * Reverts are `CommitmentError` naming the custom error. Malformed input is `CodecError`.
 */
export function checkClassicalPolicyOperation(params: CheckClassicalPolicyOperationParams): ClassicalPolicyValidation {
  const record = readPlainObject(params, CHECK_FIELDS, "params", "checkClassicalPolicyOperation");
  const op = readUserOperation(record["userOp"], "params.userOp");
  const account = requireAddress(record["account"], "params.account");
  const maxFeeWei = toUint(record["maxFeeWei"], 256, "params.maxFeeWei");
  if (maxFeeWei === 0n) {
    refuse("params.maxFeeWei must be greater than zero", "InvalidConfig");
  }
  const keyRecord = readPlainObject(record["keys"], ["operating", "guardian"], "params.keys", "the installed keys");
  const operatingKey = readInstalledKey(keyRecord["operating"], "params.keys.operating");
  const guardianKey = readInstalledKey(keyRecord["guardian"], "params.keys.guardian");
  const frozen = readBoolean(record["frozen"], "params.frozen");
  const largeSpend = record["largeSpend"] === undefined ? undefined : readLargeSpend(record["largeSpend"], "params.largeSpend");
  const expiry = record["expiry"] === undefined ? undefined : requireExpiry(record["expiry"], "params.expiry");
  let feeState: { readonly cap: bigint; readonly ring: bigint[]; readonly emergencyRing: bigint[] } | undefined;
  if (record["feeRing"] !== undefined) {
    const fees = readPlainObject(record["feeRing"], ["maxPeriodFeeWei", "ring", "emergencyRing"], "params.feeRing", "the rolling fee budgets");
    feeState = {
      cap: requirePeriodCap(fees["maxPeriodFeeWei"], "params.feeRing.maxPeriodFeeWei"),
      ring: readRing(fees["ring"], "params.feeRing.ring"),
      emergencyRing: readRing(fees["emergencyRing"], "params.feeRing.emergencyRing"),
    };
  }
  const context =
    record["context"] === undefined
      ? undefined
      : readContextRecord(readPlainObject(record["context"], CONTEXT_FIELDS, "params.context", "the live frame"), "params.context");
  const missing = record["missingAccountFunds"] === undefined ? 0n : toUint(record["missingAccountFunds"], 256, "params.missingAccountFunds");

  // _checkOperation
  const callData = hexToBytes(op.callData, "params.userOp.callData");
  if (
    op.sender !== account ||
    op.initCode !== "0x" ||
    callData.length < 4 ||
    bytesToHex(callData.subarray(0, 4)) !== CLASSICAL_POLICY_SELECTORS.executeUserOp
  ) {
    refuse("params.userOp must be sent by the account with no initCode and the executeUserOp selector", "InvalidOperation");
  }
  const action = actionKind(callData.subarray(4), "params.userOp.callData");
  const kind: number = CLASSICAL_POLICY_ACTION_KINDS[action];
  if (frozen && kind !== CANCEL && kind !== SPEND) {
    refuse(`params.userOp: ${action} is blocked while the policy is frozen`, "Frozen");
  }
  const fee = feeOf(op, maxFeeWei);
  if (!fee.allowed) {
    refuse(
      fee.reason === "InvalidOperation"
        ? `params.userOp.paymasterAndData must name a non-zero paymaster in at least ${CLASSICAL_POLICY_PAYMASTER_OFFSET} bytes`
        : "params.userOp may pay more than MAX_FEE_WEI",
      fee.reason ?? "FeeCapExceeded",
    );
  }

  // _authenticate
  const fail = (reason: string): ClassicalPolicyValidation => {
    const failure: ClassicalPolicyValidation = { ok: false, action, fee, validationData: 1n, reason };
    return deepFreeze(failure);
  };
  const signature = hexToBytes(op.signature, "params.userOp.signature");
  if (signature.length < CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH || (signature[0] as number) > CLASSICAL_POLICY_ROLE_GUARDIAN) {
    return fail("the signature is shorter than its prefix or names an unknown role");
  }
  const role = signature[0] as number;
  if (role === CLASSICAL_POLICY_ROLE_GUARDIAN && kind > CANCEL) {
    refuse(`params.userOp: the guardian cannot sign ${action}`, "Unauthorized");
  }
  const key = role === CLASSICAL_POLICY_ROLE_OPERATING ? operatingKey : guardianKey;
  if (key === undefined) {
    refuse(`params.userOp: no ${role === CLASSICAL_POLICY_ROLE_OPERATING ? "operating" : "guardian"} key is installed`, "NotConfigured");
  }
  let validAfter = bytesToUint(signature.subarray(1, 7));
  let validUntil = bytesToUint(signature.subarray(7, 13));
  const problem = intervalProblem(validAfter, validUntil);
  if (problem !== undefined) {
    return fail(problem);
  }
  let verified: { readonly digest: Hex32; readonly ticketSlot: Hex32 } | undefined;
  if (context !== undefined) {
    const digest = digestOf(structHashOf(operationFromUserOp(op, context, validAfter, validUntil)));
    if (!verifyProof(key, digest, signature.subarray(CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH))) {
      return fail("the proof does not verify against the installed key");
    }
    verified = {
      digest,
      ticketSlot: ticketSlotOf(account, context.moduleEpoch, context.authorityGeneration, op.nonce, keccak(callData)),
    };
  }

  // The effects of validation.
  let frozenAfter = frozen;
  let cancelled: bigint | undefined;
  let debit: { feeRing: bigint[]; feeSlot: number } | { emergencyFeeRing: bigint[]; feeSlot: number } | undefined;
  if (kind === FREEZE) {
    frozenAfter = true;
  } else if (kind === CANCEL) {
    if (largeSpend === undefined) {
      throw new CodecError("params.largeSpend is required for cancelLargeSpend");
    }
    if (largeSpend.callsHash === ZERO_WORD) {
      refuse("params.userOp: no spend is queued under the id of cancelLargeSpend", "UnknownSpend");
    }
    cancelled = bytesToUint(callData.subarray(8, 8 + WORD_LENGTH));
  } else if (kind === EXECUTE) {
    if (largeSpend === undefined || expiry === undefined) {
      throw new CodecError("params.largeSpend and params.expiry are required for executeLargeSpend");
    }
    const eta = largeSpend.eta;
    if (eta === 0n) {
      refuse("params.userOp: no spend is queued under the id of executeLargeSpend", "UnknownSpend");
    }
    if (eta > validAfter) validAfter = eta;
    if (eta + expiry < validUntil) validUntil = eta + expiry;
    if (validAfter > validUntil) {
      refuse("params.userOp: the signed interval does not meet the queue window", "NotExecutable");
    }
  }
  if (kind !== FREEZE && fee.maxOperationFeeWei !== 0n && feeState !== undefined) {
    const emergency = kind === CANCEL;
    const ring = emergency ? feeState.emergencyRing : feeState.ring;
    const outcome = debitRing(ring, feeState.cap, fee.maxOperationFeeWei, validUntil, validAfter);
    if (!outcome.ok) {
      refuse(
        outcome.full ? "params.userOp: the fee ring has no free entry" : "params.userOp may take the fees of the window above MAX_PERIOD_FEE_WEI",
        outcome.full ? "WindowFull" : "FeeCapExceeded",
      );
    }
    debit = emergency ? { emergencyFeeRing: ring, feeSlot: outcome.slot } : { feeRing: ring, feeSlot: outcome.slot };
  }
  if (missing !== 0n && missing > fee.maxOperationFeeWei) {
    refuse("params.missingAccountFunds is above the fee that the account may pay", "FeeCapExceeded");
  }
  const result: ClassicalPolicyValidation = {
    ok: true,
    action,
    role,
    fee,
    validAfter,
    validUntil,
    validationData: (validAfter << 208n) | (validUntil << 160n),
    signature: verified === undefined ? "unchecked" : "verified",
    frozen: frozenAfter,
    feeExempt: kind === FREEZE || fee.maxOperationFeeWei === 0n,
    ...(cancelled === undefined ? {} : { cancelled }),
    ...debit,
    ...(verified === undefined ? {} : { digest: verified.digest, ticketSlot: verified.ticketSlot }),
  };
  return deepFreeze(result);
}

/** The inputs of `classicalPolicyValidationData`. */
export interface ClassicalPolicyValidationDataParams {
  readonly action: ClassicalPolicyAction;
  readonly validAfter: UintLike;
  readonly validUntil: UintLike;
  /** `executeLargeSpend` only: the `eta` of the queued spend. */
  readonly eta?: UintLike;
  /** `executeLargeSpend` only: `EXPIRY` of the module. */
  readonly expiry?: UintLike;
}

/** The validation data that `validateUserOp` returns for a valid signature. */
export interface ClassicalPolicyValidationData {
  readonly validAfter: bigint;
  readonly validUntil: bigint;
  /** `(validAfter << 208) | (validUntil << 160)`. */
  readonly validationData: bigint;
}

/**
 * The validation data of a policy operation whose signature verifies: the signed interval, intersected with
 * `[eta, eta + EXPIRY]` for an execution (`UnknownSpend` for a zero eta, `NotExecutable` for an empty intersection).
 */
export function classicalPolicyValidationData(params: ClassicalPolicyValidationDataParams): ClassicalPolicyValidationData {
  const record = readPlainObject(params, ["action", "validAfter", "validUntil", "eta", "expiry"], "params", "the validation data");
  const action = record["action"];
  if (typeof action !== "string" || !Object.hasOwn(CLASSICAL_POLICY_ACTION_KINDS, action)) {
    throw new CodecError("params.action must be an action of the policy");
  }
  let { validAfter, validUntil } = readInterval(record, "params");
  if (action === "executeLargeSpend") {
    if (record["eta"] === undefined || record["expiry"] === undefined) {
      throw new CodecError("params.eta and params.expiry are required for executeLargeSpend");
    }
    const eta = toUint(record["eta"], UINT48_BITS, "params.eta");
    const expiry = requireExpiry(record["expiry"], "params.expiry");
    if (eta === 0n) {
      refuse("params.eta is zero: no spend is queued under this id", "UnknownSpend");
    }
    if (eta > validAfter) validAfter = eta;
    if (eta + expiry < validUntil) validUntil = eta + expiry;
    if (validAfter > validUntil) {
      refuse("the signed interval does not meet the queue window", "NotExecutable");
    }
  } else if (record["eta"] !== undefined || record["expiry"] !== undefined) {
    throw new CodecError("params.eta and params.expiry apply to executeLargeSpend only");
  }
  return deepFreeze({ validAfter, validUntil, validationData: (validAfter << 208n) | (validUntil << 160n) });
}

// ---------------------------------------------------------------------------------------------------------------
// The delay queue.
// ---------------------------------------------------------------------------------------------------------------

/** The inputs of `classicalPolicyLargeSpendEta`. */
export interface ClassicalPolicyLargeSpendEtaParams {
  /** The `block.timestamp` of the execution of the proposal. */
  readonly now: UintLike;
  readonly delay: UintLike;
  readonly expiry: UintLike;
}

/** `eta = now + DELAY` of a proposal; `Overflow` when `now > 2^48 - 1 - DELAY - EXPIRY`. */
export function classicalPolicyLargeSpendEta(params: ClassicalPolicyLargeSpendEtaParams): bigint {
  const record = readPlainObject(params, ["now", "delay", "expiry"], "params", "a proposal time");
  const now = toUint(record["now"], 256, "params.now");
  const delay = requireDelay(record["delay"], "params.delay");
  const expiry = requireExpiry(record["expiry"], "params.expiry");
  if (now > UINT48_MAX - delay - expiry) {
    refuse("params.now is too late: eta + EXPIRY must fit a uint48", "Overflow");
  }
  return now + delay;
}

/** The state of a queued spend at a given time. */
export type ClassicalLargeSpendStatus = "none" | "pending" | "executable" | "expired";

/** `none` for a zero eta, `pending` before `eta`, `executable` while `eta <= now <= eta + EXPIRY`, then `expired`. */
export function classicalLargeSpendStatus(params: { readonly eta: UintLike; readonly expiry: UintLike; readonly now: UintLike }): ClassicalLargeSpendStatus {
  const record = readPlainObject(params, ["eta", "expiry", "now"], "params", "a queued spend");
  const eta = toUint(record["eta"], UINT48_BITS, "params.eta");
  const expiry = requireExpiry(record["expiry"], "params.expiry");
  const now = toUint(record["now"], 256, "params.now");
  if (eta === 0n) return "none";
  if (now < eta) return "pending";
  return now <= eta + expiry ? "executable" : "expired";
}

// ---------------------------------------------------------------------------------------------------------------
// Storage.
// ---------------------------------------------------------------------------------------------------------------

/** `_slot(tag, epoch, a, b)`: `keccak256(abi.encode(tag, account, uint32 epoch, a, b))`. */
function slotOf(tag: Hex32, account: Address, epoch: number, a: Uint8Array, b: Uint8Array): Hex32 {
  return keccak(joinBytes([bytes32Word(tag), addressWord(account), uintWord(epoch), a, b]));
}

/** `_recordSlot(base, index)`: `keccak256(base || index)`. */
function recordSlotOf(base: Hex32, index: bigint): Hex32 {
  return keccak(joinBytes([bytes32Word(base), uintWord(index)]));
}

function ticketSlotOf(account: Address, epoch: number, generation: bigint, nonce: bigint, callDataHash: Hex32): Hex32 {
  const inner = keccak(joinBytes([uintWord(nonce), bytes32Word(callDataHash)]));
  return slotOf(CLASSICAL_POLICY_TAGS.TICKET_TAG, account, epoch, uintWord(generation), bytes32Word(inner));
}

function frame(record: Snapshot, name: string): { readonly account: Address; readonly epoch: number } {
  return {
    account: requireAddress(record["account"], `${name}.account`),
    epoch: requireSmallUint(record["moduleEpoch"], UINT32_BITS, `${name}.moduleEpoch`),
  };
}

/** The frame of every slot: the account and the module epoch. */
export interface ClassicalPolicyFrameParams {
  readonly account: string;
  readonly moduleEpoch: UintLike;
}

/** The inputs of `classicalPolicySlot`. */
export interface ClassicalPolicySlotParams extends ClassicalPolicyFrameParams {
  /** One of `CLASSICAL_POLICY_TAGS`, or any namespace word. */
  readonly tag: BytesLike;
  readonly a: UintLike;
  readonly b: UintLike;
}

/** `_slot(tag, epoch, a, b)` of an account: `keccak256(abi.encode(tag, account, moduleEpoch, a, b))`. */
export function classicalPolicySlot(params: ClassicalPolicySlotParams): Hex32 {
  const record = readPlainObject(params, ["tag", "account", "moduleEpoch", "a", "b"], "params", "a policy slot");
  const { account, epoch } = frame(record, "params");
  return slotOf(
    requireWord(record["tag"], "params.tag"),
    account,
    epoch,
    uintWord(toUint(record["a"], 256, "params.a")),
    uintWord(toUint(record["b"], 256, "params.b")),
  );
}

/** `_recordSlot(base, index)`: `keccak256(abi.encode(base, index))`. */
export function classicalPolicyRecordSlot(base: BytesLike, index: UintLike): Hex32 {
  return recordSlotOf(requireWord(base, "base"), toUint(index, 256, "index"));
}

/** The slots of the key of a role. */
export interface ClassicalPolicyKeySlots {
  /** `_slot(KEY_TAG, epoch, role, 0)`: the kind; zero when the role has no key. */
  readonly kind: Hex32;
  /** `_recordSlot(base, 1)`. */
  readonly x: Hex32;
  /** `_recordSlot(base, 2)`. */
  readonly y: Hex32;
}

/** The slots of the key of `role` (0 operating, 1 guardian) under an epoch. */
export function classicalPolicyKeySlots(params: ClassicalPolicyFrameParams & { readonly role: UintLike }): ClassicalPolicyKeySlots {
  const record = readPlainObject(params, ["account", "moduleEpoch", "role"], "params", "a key slot");
  const { account, epoch } = frame(record, "params");
  const base = slotOf(CLASSICAL_POLICY_TAGS.KEY_TAG, account, epoch, uintWord(toUint(record["role"], 256, "params.role")), uintWord(0));
  return deepFreeze({ kind: base, x: recordSlotOf(base, 1n), y: recordSlotOf(base, 2n) });
}

function simpleSlot(params: unknown, tag: ClassicalPolicyTag): Hex32 {
  const record = readPlainObject(params, ["account", "moduleEpoch"], "params", "a policy slot");
  const { account, epoch } = frame(record, "params");
  return slotOf(CLASSICAL_POLICY_TAGS[tag], account, epoch, uintWord(0), uintWord(0));
}

/** `_slot(GENERATION_TAG, epoch, 0, 0)`: the authority generation of an epoch. */
export function classicalPolicyGenerationSlot(params: ClassicalPolicyFrameParams): Hex32 {
  return simpleSlot(params, "GENERATION_TAG");
}

/** `_slot(FROZEN_TAG, epoch, 0, 0)`: the freeze flag of an epoch. */
export function classicalPolicyFrozenSlot(params: ClassicalPolicyFrameParams): Hex32 {
  return simpleSlot(params, "FROZEN_TAG");
}

/** The slots of one fee ring of an epoch. */
export interface ClassicalPolicyFeeRingSlots {
  /** `_slot(tag, epoch, role, 0)` with role zero for regular fees. */
  readonly base: Hex32;
  /** `_recordSlot(base, 0..15)`: one packed entry each. */
  readonly entries: readonly Hex32[];
}

function feeRingSlots(base: Hex32): ClassicalPolicyFeeRingSlots {
  return deepFreeze({ base, entries: Array.from({ length: CLASSICAL_POLICY_RING }, (_, index) => recordSlotOf(base, BigInt(index))) });
}

/** The fee slots for spends, proposals and queued executions. */
export function classicalPolicyFeeRingSlots(params: ClassicalPolicyFrameParams): ClassicalPolicyFeeRingSlots {
  return feeRingSlots(simpleSlot(params, "FEE_RING_TAG"));
}

/** Cancellation fees for the signing role. Omitting role selects the operating key. */
export function classicalPolicyEmergencyFeeRingSlots(params: ClassicalPolicyFrameParams & { readonly role?: UintLike }): ClassicalPolicyFeeRingSlots {
  const record = readPlainObject(params, ["account", "moduleEpoch", "role"], "params", "a cancellation fee ring");
  const { account, epoch } = frame(record, "params");
  const role = record["role"] === undefined ? 0 : readRole(record["role"], "params.role");
  return feeRingSlots(slotOf(CLASSICAL_POLICY_TAGS.EMERGENCY_FEE_RING_TAG, account, epoch, uintWord(role), uintWord(0)));
}

/** A row or a window: an asset and a counterparty, zero for the aggregate row of the asset. */
export interface ClassicalPolicyPairParams extends ClassicalPolicyFrameParams {
  readonly asset: string;
  readonly counterparty: string;
}

function pairSlot(params: unknown, tag: ClassicalPolicyTag): Hex32 {
  const record = readPlainObject(params, ["account", "moduleEpoch", "asset", "counterparty"], "params", "a pair slot");
  const { account, epoch } = frame(record, "params");
  return slotOf(
    CLASSICAL_POLICY_TAGS[tag],
    account,
    epoch,
    addressWord(requireAddress(record["asset"], "params.asset")),
    addressWord(requireAddress(record["counterparty"], "params.counterparty")),
  );
}

/** `_slot(RULE_TAG, epoch, asset, counterparty)`: the daily cap of a row. */
export function classicalPolicyRuleSlot(params: ClassicalPolicyPairParams): Hex32 {
  return pairSlot(params, "RULE_TAG");
}

/** The slots of one rolling window. */
export interface ClassicalPolicyWindowSlots {
  /** `_slot(WINDOW_TAG, epoch, asset, counterparty)`. */
  readonly base: Hex32;
  /** `_recordSlot(base, 0..15)`. */
  readonly ring: readonly Hex32[];
  /** `_recordSlot(base, RING)`: the reservation word of a counterparty window. */
  readonly reservation: Hex32;
}

/** The slots of the window of `(asset, counterparty)`; a zero counterparty is the aggregate window of `asset`. */
export function classicalPolicyWindowSlots(params: ClassicalPolicyPairParams): ClassicalPolicyWindowSlots {
  const base = pairSlot(params, "WINDOW_TAG");
  return deepFreeze({
    base,
    ring: Array.from({ length: CLASSICAL_POLICY_RING }, (_, index) => recordSlotOf(base, BigInt(index))),
    reservation: recordSlotOf(base, RING),
  });
}

/** The queue slots of a large spend. */
export interface ClassicalPolicyQueueSlots {
  /** `_slot(QUEUE_TAG, epoch, generation, id)`: the calls hash. */
  readonly callsHash: Hex32;
  /** `_recordSlot(base, 1)`: the eta. */
  readonly eta: Hex32;
}

/** The queue slots of `id` under an epoch and an authority generation: new keys drop the queue. */
export function classicalPolicyQueueSlots(
  params: ClassicalPolicyFrameParams & { readonly authorityGeneration: UintLike; readonly id: UintLike },
): ClassicalPolicyQueueSlots {
  const record = readPlainObject(params, ["account", "moduleEpoch", "authorityGeneration", "id"], "params", "a queue slot");
  const { account, epoch } = frame(record, "params");
  const base = slotOf(
    CLASSICAL_POLICY_TAGS.QUEUE_TAG,
    account,
    epoch,
    uintWord(toUint(record["authorityGeneration"], 256, "params.authorityGeneration")),
    uintWord(toUint(record["id"], 256, "params.id")),
  );
  return deepFreeze({ callsHash: base, eta: recordSlotOf(base, 1n) });
}

/** The inputs of `classicalPolicyTicketSlot`. */
export interface ClassicalPolicyTicketParams extends ClassicalPolicyFrameParams {
  readonly authorityGeneration: UintLike;
  readonly nonce: UintLike;
  /** `keccak256(userOp.callData)`. */
  readonly callDataHash: BytesLike;
}

/**
 * The transient slot of the one-use validation ticket:
 * `_slot(TICKET_TAG, epoch, generation, uint256(keccak256(abi.encode(nonce, callDataHash))))`.
 */
export function classicalPolicyTicketSlot(params: ClassicalPolicyTicketParams): Hex32 {
  const record = readPlainObject(params, ["account", "moduleEpoch", "authorityGeneration", "nonce", "callDataHash"], "params", "a ticket");
  const { account, epoch } = frame(record, "params");
  return ticketSlotOf(
    account,
    epoch,
    toUint(record["authorityGeneration"], 256, "params.authorityGeneration"),
    toUint(record["nonce"], 256, "params.nonce"),
    requireWord(record["callDataHash"], "params.callDataHash"),
  );
}

/** One ring entry: the high 64 bits hold a stamp or `RESERVED_TIMESTAMP`, the low 192 bits the amount. */
export interface ClassicalPolicyWindowEntry {
  readonly timestamp: bigint;
  readonly amount: bigint;
  /** True for a capped approval that is still reserved: it never expires until revoked. */
  readonly reserved: boolean;
}

/** Split a ring word into its stamp and amount. */
export function decodeClassicalPolicyWindowEntry(word: UintLike | BytesLike): ClassicalPolicyWindowEntry {
  const value = readWordValue(word, "word");
  const timestamp = value >> 192n;
  return deepFreeze({ timestamp, amount: value & CLASSICAL_POLICY_MAX_CAP, reserved: timestamp === CLASSICAL_POLICY_RESERVED_TIMESTAMP });
}

/** `(timestamp << 192) | amount`, with a `uint64` stamp and a `uint192` amount. */
export function packClassicalPolicyWindowEntry(entry: { readonly timestamp: UintLike; readonly amount: UintLike }): bigint {
  const record = readPlainObject(entry, ["timestamp", "amount"], "entry", "a window entry");
  return (toUint(record["timestamp"], UINT64_BITS, "entry.timestamp") << 192n) | toUint(record["amount"], 192, "entry.amount");
}

// ---------------------------------------------------------------------------------------------------------------
// Execution: an exact replay of `executeUserOp` for a spend, a proposal and a queued execution.
// ---------------------------------------------------------------------------------------------------------------

/** One row of the rule table, as `dailyCap(asset, counterparty)` answers it. */
export interface ClassicalPolicyRuleParams {
  readonly asset: string;
  /** The zero address for the aggregate row of `asset`. */
  readonly counterparty: string;
  /** `0..2^192 - 1`; zero is no row. */
  readonly dailyCap: UintLike;
}

/** One rolling window as read from storage. */
export interface ClassicalPolicyWindowParams {
  readonly asset: string;
  /** The zero address for the aggregate window of `asset`. */
  readonly counterparty: string;
  /** Exactly `RING` words. */
  readonly ring: readonly (UintLike | BytesLike)[];
  /** The word at `_recordSlot(base, RING)`: zero, or `1 + aggregateIndex * RING + counterpartyIndex`. */
  readonly reservation?: UintLike | BytesLike;
}

/** The canonical form of a window. */
export interface ClassicalPolicyWindow {
  readonly asset: Address;
  readonly counterparty: Address;
  readonly ring: readonly bigint[];
  readonly reservation: bigint;
}

/** A live ERC-20 allowance of the account. */
export interface ClassicalPolicyAllowanceParams {
  readonly asset: string;
  readonly spender: string;
  readonly amount: UintLike;
}

/** The canonical form of an allowance. */
export interface ClassicalPolicyAllowance {
  readonly asset: Address;
  readonly spender: Address;
  readonly amount: bigint;
}

/** The state that a run reads. Rows, windows and allowances that are not listed are zero. */
export interface ClassicalPolicyStateParams {
  /** `block.timestamp`: a `uint64`. */
  readonly now: UintLike;
  /** The freeze flag of the live epoch; false when omitted. */
  readonly frozen?: boolean;
  readonly rules?: readonly ClassicalPolicyRuleParams[];
  readonly windows?: readonly ClassicalPolicyWindowParams[];
  readonly allowances?: readonly ClassicalPolicyAllowanceParams[];
  /** Token targets that have no code: a token call to one is `UnsupportedCall`. Every other target has code. */
  readonly codeless?: readonly string[];
}

interface WindowState {
  readonly asset: Address;
  readonly counterparty: Address;
  readonly ring: bigint[];
  reservation: bigint;
}

interface RunState {
  readonly now: bigint;
  readonly frozen: boolean;
  readonly rules: Map<string, bigint>;
  readonly windows: Map<string, WindowState>;
  readonly allowances: Map<string, ClassicalPolicyAllowance>;
  readonly codeless: Set<string>;
}

const pairKey = (asset: Address, other: Address): string => `${asset}${other.slice(2)}`;

function readState(value: unknown, name: string): RunState {
  const record = readPlainObject(value, ["now", "frozen", "rules", "windows", "allowances", "codeless"], name, "a classical policy state");
  const rules = new Map<string, bigint>();
  const ruleItems: readonly unknown[] = record["rules"] === undefined ? [] : readPlainArray(record["rules"], `${name}.rules`, READ_BOUND);
  ruleItems.forEach((item, index) => {
    const label = `${name}.rules[${index}]`;
    const entry = readPlainObject(item, ["asset", "counterparty", "dailyCap"], label, "a rule row");
    const key = pairKey(requireAddress(entry["asset"], `${label}.asset`), requireAddress(entry["counterparty"], `${label}.counterparty`));
    if (rules.has(key)) {
      throw new CodecError(`${label} repeats the row of an earlier entry`);
    }
    rules.set(key, requireCap(entry["dailyCap"], `${label}.dailyCap`));
  });
  const windows = new Map<string, WindowState>();
  const windowItems: readonly unknown[] = record["windows"] === undefined ? [] : readPlainArray(record["windows"], `${name}.windows`, READ_BOUND);
  windowItems.forEach((item, index) => {
    const label = `${name}.windows[${index}]`;
    const entry = readPlainObject(item, ["asset", "counterparty", "ring", "reservation"], label, "a window");
    const asset = requireAddress(entry["asset"], `${label}.asset`);
    const counterparty = requireAddress(entry["counterparty"], `${label}.counterparty`);
    const reservation = entry["reservation"] === undefined ? 0n : readWordValue(entry["reservation"], `${label}.reservation`);
    if (reservation > MAX_RESERVATION) {
      throw new CodecError(`${label}.reservation is not a word that the module writes: at most ${MAX_RESERVATION}`);
    }
    const key = pairKey(asset, counterparty);
    if (windows.has(key)) {
      throw new CodecError(`${label} repeats the window of an earlier entry`);
    }
    windows.set(key, { asset, counterparty, ring: readRing(entry["ring"], `${label}.ring`), reservation });
  });
  const allowances = new Map<string, ClassicalPolicyAllowance>();
  const allowanceItems: readonly unknown[] =
    record["allowances"] === undefined ? [] : readPlainArray(record["allowances"], `${name}.allowances`, READ_BOUND);
  allowanceItems.forEach((item, index) => {
    const label = `${name}.allowances[${index}]`;
    const entry = readPlainObject(item, ["asset", "spender", "amount"], label, "an allowance");
    const asset = requireAddress(entry["asset"], `${label}.asset`);
    const spender = requireAddress(entry["spender"], `${label}.spender`);
    const key = pairKey(asset, spender);
    if (allowances.has(key)) {
      throw new CodecError(`${label} repeats the allowance of an earlier entry`);
    }
    allowances.set(key, { asset, spender, amount: toUint(entry["amount"], 256, `${label}.amount`) });
  });
  const codeless = new Set<string>();
  const codelessItems: readonly unknown[] = record["codeless"] === undefined ? [] : readPlainArray(record["codeless"], `${name}.codeless`, READ_BOUND);
  codelessItems.forEach((item, index) => codeless.add(requireAddress(item, `${name}.codeless[${index}]`)));
  return {
    now: toUint(record["now"], UINT64_BITS, `${name}.now`),
    frozen: readBoolean(record["frozen"], `${name}.frozen`),
    rules,
    windows,
    allowances,
    codeless,
  };
}

function capOf(state: RunState, asset: Address, counterparty: Address): bigint {
  return state.rules.get(pairKey(asset, counterparty)) ?? 0n;
}

function windowOf(state: RunState, asset: Address, counterparty: Address): WindowState {
  const key = pairKey(asset, counterparty);
  let window = state.windows.get(key);
  if (window === undefined) {
    window = { asset, counterparty, ring: Array.from({ length: CLASSICAL_POLICY_RING }, () => 0n), reservation: 0n };
    state.windows.set(key, window);
  }
  return window;
}

/** The custom error that a replayed execution would raise. */
export type ClassicalPolicyRunError =
  | "Frozen"
  | "InvalidCalls"
  | "UnknownSpend"
  | "NotExecutable"
  | "Overflow"
  | "UnsupportedCall"
  | "NotAllowed"
  | "ApprovalOutstanding"
  | "WindowCapExceeded"
  | "WindowFull";

/** `_charge`: debit the aggregate window, then the counterparty window; a capped approval records its reservation. */
function charge(state: RunState, leg: ClassicalPolicyLeg, assetCap: bigint, pairCap: bigint): ClassicalPolicyRunError | undefined {
  const stamp = leg.approval ? CLASSICAL_POLICY_RESERVED_TIMESTAMP : state.now;
  const aggregate = debitRing(windowOf(state, leg.asset, ZERO_ADDRESS).ring, assetCap, leg.amount, stamp, state.now);
  if (!aggregate.ok) return aggregate.full ? "WindowFull" : "WindowCapExceeded";
  const pair = windowOf(state, leg.asset, leg.counterparty);
  const local = debitRing(pair.ring, pairCap, leg.amount, stamp, state.now);
  if (!local.ok) return local.full ? "WindowFull" : "WindowCapExceeded";
  if (leg.approval) pair.reservation = 1n + BigInt(aggregate.slot) * RING + BigInt(local.slot);
  return undefined;
}

/** `_revoke`: convert both reserved entries in place to entries stamped now, and clear the reservation. */
function revoke(state: RunState, leg: ClassicalPolicyLeg): void {
  const pair = state.windows.get(pairKey(leg.asset, leg.counterparty));
  if (pair === undefined || pair.reservation === 0n) return;
  const location = pair.reservation - 1n;
  const local = Number(location % RING);
  const aggregate = windowOf(state, leg.asset, ZERO_ADDRESS);
  const entry = (state.now << 192n) | ((pair.ring[local] as bigint) & CLASSICAL_POLICY_MAX_CAP);
  pair.ring[local] = entry;
  aggregate.ring[Number(location / RING)] = entry;
  pair.reservation = 0n;
}

/** The inputs of `simulateClassicalPolicyExecution`. */
export interface SimulateClassicalPolicyExecutionParams {
  /**
   * `spend` runs capped (revocations only while frozen); `proposeLargeSpend` checks and queues its calls and runs none;
   * `executeLargeSpend` runs uncapped after the queue checks.
   */
  readonly action: "spend" | "proposeLargeSpend" | "executeLargeSpend";
  readonly calls: readonly ClassicalPolicyCallParams[];
  readonly state: ClassicalPolicyStateParams;
  /** The account that runs the module; a call that targets it is `UnsupportedCall`. */
  readonly account?: string;
  /** `executeLargeSpend` only, and required for it: `largeSpend(id)`. */
  readonly largeSpend?: ClassicalLargeSpendParams;
  /** `proposeLargeSpend` only, and required for it: `DELAY` of the module. */
  readonly delay?: UintLike;
  /** `proposeLargeSpend` and `executeLargeSpend` only, and required for them: `EXPIRY` of the module. */
  readonly expiry?: UintLike;
}

/** The outcome of `simulateClassicalPolicyExecution`. */
export type ClassicalPolicySimulation =
  | {
      readonly ok: true;
      readonly legs: readonly ClassicalPolicyLeg[];
      /** Every window of the input state and every window that the run wrote, after the run. */
      readonly windows: readonly ClassicalPolicyWindow[];
      /** Every allowance of the input state and every allowance that the run set, after the run. */
      readonly allowances: readonly ClassicalPolicyAllowance[];
      /** A proposal: what `largeSpend(nonce)` answers afterwards. */
      readonly queued?: ClassicalLargeSpend;
    }
  | {
      readonly ok: false;
      readonly error: ClassicalPolicyRunError;
      /** The index of the failing call, for the errors of one call. */
      readonly index?: number;
    };

/**
 * Replay the execution of `spend(calls)`, `proposeLargeSpend(calls)` or `executeLargeSpend(id, calls)` off chain, in
 * the module's exact order, after validation has consumed its ticket.
 *
 * - `spend` needs 1 to `MAX_CALLS` calls (`InvalidCalls`). Each call, in order, is classified (`UnsupportedCall`) and
 *   its asset must have a row (`NotAllowed`). `approve(spender, 0)` revokes: a reservation of the pair is converted
 *   in place, in both rings, to an entry stamped now, which counts for a full `WINDOW`. While frozen every other leg
 *   is `Frozen`. Otherwise the counterparty must have a row (`NotAllowed`), a new approval needs no reservation and
 *   no live allowance (`ApprovalOutstanding`), and the leg debits the asset window, then the counterparty window
 *   (`WindowCapExceeded`, `WindowFull`); an approval is stamped `RESERVED_TIMESTAMP` and records
 *   `1 + aggregateSlot * RING + counterpartySlot`.
 * - `proposeLargeSpend` is `Frozen` while frozen, needs 1 to `MAX_CALLS` transfers on assets that have a row
 *   (`InvalidCalls`, `NotAllowed`, `UnsupportedCall`, any payee allowed), and `now <= 2^48 - 1 - DELAY - EXPIRY`
 *   (`Overflow`). It queues `keccak256(abi.encode(calls))` at `eta = now + DELAY` and runs nothing.
 * - `executeLargeSpend` is `Frozen` while frozen, must match the queued calls hash (`UnknownSpend`) and run within
 *   `[eta, eta + EXPIRY]` (`NotExecutable`), then checks each transfer like a proposal and touches no window.
 *
 * An executed approval sets the modelled allowance. The replay assumes that every call succeeds: see
 * `classicalPolicyCallSucceeded` for the return data that the module accepts (`CallFailed(i)` otherwise).
 */
export function simulateClassicalPolicyExecution(params: SimulateClassicalPolicyExecutionParams): ClassicalPolicySimulation {
  const record = readPlainObject(
    params,
    ["action", "calls", "state", "account", "largeSpend", "delay", "expiry"],
    "params",
    "simulateClassicalPolicyExecution",
  );
  const action = record["action"];
  if (action !== "spend" && action !== "proposeLargeSpend" && action !== "executeLargeSpend") {
    throw new CodecError('params.action must be "spend", "proposeLargeSpend" or "executeLargeSpend"');
  }
  const account = record["account"] === undefined ? undefined : requireAddress(record["account"], "params.account");
  const calls = readPlainArray(record["calls"], "params.calls", READ_BOUND).map((item, index) => readCall(item, `params.calls[${index}]`));
  const state = readState(record["state"], "params.state");
  const fail = (error: ClassicalPolicyRunError, index?: number): ClassicalPolicySimulation => {
    const failure: ClassicalPolicySimulation = index === undefined ? { ok: false, error } : { ok: false, error, index };
    return deepFreeze(failure);
  };

  let delay: bigint | undefined;
  let expiry: bigint | undefined;
  let largeSpend: ClassicalLargeSpend | undefined;
  if (action === "spend") {
    if (record["largeSpend"] !== undefined || record["delay"] !== undefined || record["expiry"] !== undefined) {
      throw new CodecError("params.largeSpend, params.delay and params.expiry do not apply to spend");
    }
  } else if (action === "proposeLargeSpend") {
    if (record["largeSpend"] !== undefined) {
      throw new CodecError("params.largeSpend applies to executeLargeSpend only");
    }
    if (record["delay"] === undefined || record["expiry"] === undefined) {
      throw new CodecError("params.delay and params.expiry are required for proposeLargeSpend");
    }
    delay = requireDelay(record["delay"], "params.delay");
    expiry = requireExpiry(record["expiry"], "params.expiry");
  } else {
    if (record["delay"] !== undefined) {
      throw new CodecError("params.delay applies to proposeLargeSpend only");
    }
    if (record["largeSpend"] === undefined || record["expiry"] === undefined) {
      throw new CodecError("params.largeSpend and params.expiry are required for executeLargeSpend");
    }
    largeSpend = readLargeSpend(record["largeSpend"], "params.largeSpend");
    expiry = requireExpiry(record["expiry"], "params.expiry");
  }

  const uncapped = action !== "spend";
  if (action === "spend") {
    if (calls.length === 0 || calls.length > CLASSICAL_POLICY_MAX_CALLS) return fail("InvalidCalls");
  } else {
    if (state.frozen) return fail("Frozen");
    if (action === "proposeLargeSpend" && (calls.length === 0 || calls.length > CLASSICAL_POLICY_MAX_CALLS)) return fail("InvalidCalls");
    if (largeSpend !== undefined && expiry !== undefined) {
      if (largeSpend.callsHash !== keccak(callsEncoding(calls))) return fail("UnknownSpend");
      if (state.now < largeSpend.eta || state.now > largeSpend.eta + expiry) return fail("NotExecutable");
    }
  }

  const legs: ClassicalPolicyLeg[] = [];
  for (let index = 0; index < calls.length; index++) {
    const leg = legOf(calls[index] as ClassicalPolicyCall, account, state.codeless);
    if (typeof leg === "string") return fail("UnsupportedCall", index);
    const assetCap = capOf(state, leg.asset, ZERO_ADDRESS);
    if (assetCap === 0n) return fail("NotAllowed", index);
    if (uncapped) {
      if (leg.approval) return fail("UnsupportedCall", index);
    } else if (leg.approval && leg.amount === 0n) {
      revoke(state, leg);
    } else {
      if (state.frozen) return fail("Frozen", index);
      const pairCap = capOf(state, leg.asset, leg.counterparty);
      if (pairCap === 0n) return fail("NotAllowed", index);
      if (leg.approval) {
        const key = pairKey(leg.asset, leg.counterparty);
        const reservation = state.windows.get(key)?.reservation ?? 0n;
        const allowance = state.allowances.get(key)?.amount ?? 0n;
        if (reservation !== 0n || allowance !== 0n) return fail("ApprovalOutstanding", index);
      }
      const error = charge(state, leg, assetCap, pairCap);
      if (error !== undefined) return fail(error, index);
    }
    if (action !== "proposeLargeSpend" && leg.approval) {
      state.allowances.set(pairKey(leg.asset, leg.counterparty), { asset: leg.asset, spender: leg.counterparty, amount: leg.amount });
    }
    legs.push(leg);
  }

  let queued: ClassicalLargeSpend | undefined;
  if (action === "proposeLargeSpend" && delay !== undefined && expiry !== undefined) {
    if (state.now > UINT48_MAX - delay - expiry) return fail("Overflow");
    queued = { callsHash: keccak(callsEncoding(calls)), eta: state.now + delay };
  }
  const windows: ClassicalPolicyWindow[] = [];
  for (const window of state.windows.values()) {
    windows.push({ asset: window.asset, counterparty: window.counterparty, ring: [...window.ring], reservation: window.reservation });
  }
  const allowances: ClassicalPolicyAllowance[] = [];
  for (const allowance of state.allowances.values()) {
    allowances.push({ asset: allowance.asset, spender: allowance.spender, amount: allowance.amount });
  }
  const success: ClassicalPolicySimulation =
    queued === undefined ? { ok: true, legs, windows, allowances } : { ok: true, legs, windows, allowances, queued };
  return deepFreeze(success);
}

/** The inputs of `classicalPolicyHeadroom`. */
export interface ClassicalPolicyHeadroomParams {
  /** Only `now`, `rules` and `windows` are read. */
  readonly state: ClassicalPolicyStateParams;
  readonly asset: string;
  /** The allowlisted counterparty, not zero. */
  readonly counterparty: string;
}

/** What one capped leg of `(asset, counterparty)` may still move. */
export interface ClassicalPolicyHeadroom {
  readonly aggregateCap: bigint;
  /** The sum of the live entries of the asset window, reserved approvals included. */
  readonly aggregateUsed: bigint;
  readonly aggregateFreeSlots: number;
  readonly counterpartyCap: bigint;
  readonly counterpartyUsed: bigint;
  readonly counterpartyFreeSlots: number;
  /** The reservation word of the pair: not zero while a capped approval is outstanding. */
  readonly reservation: bigint;
  /** The largest amount of one capped transfer now: the smaller remainder, or zero when either ring is full. */
  readonly maxAmount: bigint;
}

/**
 * The headroom of `(asset, counterparty)` under the rolling caps at `state.now`. A revocation does not raise it: the
 * revoked amount stays charged for a full `WINDOW` from the revocation. A missing row is `NotAllowed`.
 */
export function classicalPolicyHeadroom(params: ClassicalPolicyHeadroomParams): ClassicalPolicyHeadroom {
  const record = readPlainObject(params, ["state", "asset", "counterparty"], "params", "classicalPolicyHeadroom");
  const state = readState(record["state"], "params.state");
  const asset = requireAddress(record["asset"], "params.asset");
  const counterparty = requireAddress(record["counterparty"], "params.counterparty");
  if (counterparty === ZERO_ADDRESS) {
    refuse("params.counterparty must not be the zero address", "UnsupportedCall");
  }
  const aggregateCap = capOf(state, asset, ZERO_ADDRESS);
  const counterpartyCap = capOf(state, asset, counterparty);
  if (aggregateCap === 0n || counterpartyCap === 0n) {
    refuse(`(${asset}, ${counterparty}) has no row`, "NotAllowed");
  }
  const measure = (other: Address): { readonly used: bigint; readonly free: number; readonly reservation: bigint } => {
    const window = state.windows.get(pairKey(asset, other));
    if (window === undefined) return { used: 0n, free: CLASSICAL_POLICY_RING, reservation: 0n };
    let used = 0n;
    let free = 0;
    for (const entry of window.ring) {
      if (isLive(entry, state.now)) used += entry & CLASSICAL_POLICY_MAX_CAP;
      else free++;
    }
    return { used, free, reservation: window.reservation };
  };
  const aggregate = measure(ZERO_ADDRESS);
  const pair = measure(counterparty);
  const remaining = (cap: bigint, used: bigint): bigint => (cap > used ? cap - used : 0n);
  const aggregateLeft = remaining(aggregateCap, aggregate.used);
  const pairLeft = remaining(counterpartyCap, pair.used);
  return deepFreeze({
    aggregateCap,
    aggregateUsed: aggregate.used,
    aggregateFreeSlots: aggregate.free,
    counterpartyCap,
    counterpartyUsed: pair.used,
    counterpartyFreeSlots: pair.free,
    reservation: pair.reservation,
    maxAmount: aggregate.free === 0 || pair.free === 0 ? 0n : aggregateLeft < pairLeft ? aggregateLeft : pairLeft,
  });
}

/** The inputs of `classicalPolicyCallSucceeded`. */
export interface ClassicalPolicyCallResultParams {
  /** The calldata of the call: empty for a native payment. */
  readonly data: BytesLike;
  /** Whether the call itself succeeded. */
  readonly success: boolean;
  readonly returnData: BytesLike;
}

/**
 * `_call`, the SafeERC20 rule of the module: a call that succeeds with no calldata passes whatever it returns; a token
 * call passes only with an empty return (USDT-style tokens) or exactly one word equal to 1. Anything else reverts
 * `CallFailed(i)`.
 */
export function classicalPolicyCallSucceeded(params: ClassicalPolicyCallResultParams): boolean {
  const record = readPlainObject(params, ["data", "success", "returnData"], "params", "a call result");
  const data = requireBytes(record["data"], "params.data");
  const success = record["success"];
  if (typeof success !== "boolean") {
    throw new CodecError("params.success must be a boolean");
  }
  const returned = requireBytes(record["returnData"], "params.returnData");
  if (!success) return false;
  if (data.length === 0) return true;
  return returned.length === 0 || (returned.length === WORD_LENGTH && bytesToUint(returned) === 1n);
}

// ---------------------------------------------------------------------------------------------------------------
// Entry points and views.
// ---------------------------------------------------------------------------------------------------------------

/** The ABI tuple of a packed user operation: nine head words, then the four byte strings. */
function userOpTuple(op: PackedUserOperation): Uint8Array {
  const tails = [op.initCode, op.callData, op.paymasterAndData, op.signature].map((field) => bytesTail(hexToBytes(field)));
  const offsets: Uint8Array[] = [];
  let offset = USER_OP_HEAD;
  for (const tail of tails) {
    offsets.push(uintWord(offset));
    offset += tail.length;
  }
  const at = (index: number): Uint8Array => offsets[index] as Uint8Array;
  return joinBytes([
    addressWord(op.sender),
    uintWord(op.nonce),
    at(0),
    at(1),
    bytes32Word(op.accountGasLimits),
    uintWord(op.preVerificationGas),
    bytes32Word(op.gasFees),
    at(2),
    at(3),
    ...tails,
  ]);
}

/** The inputs of `encodeClassicalPolicyOperationDigestCalldata`. */
export interface ClassicalPolicyOperationDigestQueryParams {
  readonly userOp: PackedUserOperation;
  readonly validAfter: UintLike;
  readonly validUntil: UintLike;
}

/** `operationDigest(op, validAfter, validUntil)`. */
export function encodeClassicalPolicyOperationDigestCalldata(params: ClassicalPolicyOperationDigestQueryParams): Hex {
  const record = readPlainObject(params, ["userOp", "validAfter", "validUntil"], "params", "operationDigest");
  const op = readUserOperation(record["userOp"], "params.userOp");
  return bytesToHex(
    joinBytes([
      selectorBytes(CLASSICAL_POLICY_SELECTORS.operationDigest),
      uintWord(3 * WORD_LENGTH),
      uintWord(toUint(record["validAfter"], UINT48_BITS, "params.validAfter")),
      uintWord(toUint(record["validUntil"], UINT48_BITS, "params.validUntil")),
      userOpTuple(op),
    ]),
  );
}

/** The inputs of `encodeClassicalPolicyValidateUserOpCalldata`. */
export interface ClassicalPolicyValidateUserOpParams {
  readonly userOp: PackedUserOperation;
  readonly userOpHash: BytesLike;
  readonly missingAccountFunds: UintLike;
}

/** `validateUserOp(op, userOpHash, missingAccountFunds)`, as the EntryPoint calls it. */
export function encodeClassicalPolicyValidateUserOpCalldata(params: ClassicalPolicyValidateUserOpParams): Hex {
  const record = readPlainObject(params, ["userOp", "userOpHash", "missingAccountFunds"], "params", "validateUserOp");
  const op = readUserOperation(record["userOp"], "params.userOp");
  return bytesToHex(
    joinBytes([
      selectorBytes(CLASSICAL_POLICY_SELECTORS.validateUserOp),
      uintWord(3 * WORD_LENGTH),
      bytes32Word(requireWord(record["userOpHash"], "params.userOpHash")),
      uintWord(toUint(record["missingAccountFunds"], 256, "params.missingAccountFunds")),
      userOpTuple(op),
    ]),
  );
}

/** `executeUserOp(op, userOpHash)`, as the EntryPoint calls it. */
export function encodeClassicalPolicyExecuteUserOpCalldata(params: { readonly userOp: PackedUserOperation; readonly userOpHash: BytesLike }): Hex {
  const record = readPlainObject(params, ["userOp", "userOpHash"], "params", "executeUserOp");
  const op = readUserOperation(record["userOp"], "params.userOp");
  return bytesToHex(
    joinBytes([
      selectorBytes(CLASSICAL_POLICY_SELECTORS.executeUserOp),
      uintWord(2 * WORD_LENGTH),
      bytes32Word(requireWord(record["userOpHash"], "params.userOpHash")),
      userOpTuple(op),
    ]),
  );
}

/** `hashPolicyOperation(o)`: the selector and the eleven static words of the struct. */
export function encodeClassicalPolicyHashOperationCalldata(operation: ClassicalPolicyOperationParams): Hex {
  return bytesToHex(joinBytes([selectorBytes(CLASSICAL_POLICY_SELECTORS.hashPolicyOperation), operationWords(readOperation(operation, "operation"))]));
}

/** `policyKey(role)`. */
export function encodeClassicalPolicyKeyQueryCalldata(role: UintLike): Hex {
  return bytesToHex(joinBytes([selectorBytes(CLASSICAL_POLICY_SELECTORS.policyKey), uintWord(toUint(role, 256, "role"))]));
}

/** `dailyCap(asset, counterparty)`. */
export function encodeClassicalPolicyDailyCapQueryCalldata(params: { readonly asset: string; readonly counterparty: string }): Hex {
  const record = readPlainObject(params, ["asset", "counterparty"], "params", "dailyCap");
  return bytesToHex(
    joinBytes([
      selectorBytes(CLASSICAL_POLICY_SELECTORS.dailyCap),
      addressWord(requireAddress(record["asset"], "params.asset")),
      addressWord(requireAddress(record["counterparty"], "params.counterparty")),
    ]),
  );
}

/** `largeSpend(id)`. */
export function encodeClassicalPolicyLargeSpendQueryCalldata(id: UintLike): Hex {
  return bytesToHex(joinBytes([selectorBytes(CLASSICAL_POLICY_SELECTORS.largeSpend), uintWord(toUint(id, 256, "id"))]));
}

/** The answer of `policyState()`. */
export interface ClassicalPolicyState {
  readonly moduleEpoch: number;
  readonly authorityGeneration: bigint;
  readonly frozen: boolean;
}

/** Decode the three canonical words of `policyState()`. */
export function decodeClassicalPolicyState(returnData: BytesLike): ClassicalPolicyState {
  const reader = new AbiReader(requireBytes(returnData, "returnData", 3 * WORD_LENGTH), "returnData");
  return deepFreeze({
    moduleEpoch: Number(reader.uint(0, UINT32_BITS, "moduleEpoch")),
    authorityGeneration: reader.big(WORD_LENGTH),
    frozen: reader.uint(2 * WORD_LENGTH, 1, "frozen") === 1n,
  });
}

/** Decode the three canonical words of `policyKey(role)`: the all-zero key when the role has none. */
export function decodeClassicalPolicyKey(returnData: BytesLike): ClassicalPolicyKey {
  const reader = new AbiReader(requireBytes(returnData, "returnData", 3 * WORD_LENGTH), "returnData");
  return deepFreeze({
    kind: Number(reader.uint(0, UINT8_BITS, "kind")),
    x: reader.bytes32(WORD_LENGTH),
    y: reader.bytes32(2 * WORD_LENGTH),
  });
}

/** Decode the word of `dailyCap(asset, counterparty)`. */
export function decodeClassicalPolicyDailyCap(returnData: BytesLike): bigint {
  return bytesToUint(requireBytes(returnData, "returnData", WORD_LENGTH));
}

/** Decode the two words of `largeSpend(id)`. */
export function decodeClassicalPolicyLargeSpend(returnData: BytesLike): ClassicalLargeSpend {
  const reader = new AbiReader(requireBytes(returnData, "returnData", 2 * WORD_LENGTH), "returnData");
  return deepFreeze({ callsHash: reader.bytes32(0), eta: reader.big(WORD_LENGTH) });
}

/** Decode the word of `operationDigest` or `hashPolicyOperation`. */
export function decodeClassicalPolicyDigest(returnData: BytesLike): Hex32 {
  return requireWord(returnData, "returnData");
}

/** A decoded custom error of the module. */
export interface ClassicalPolicyRevert {
  readonly error: ClassicalPolicyError;
  /** The call index of `CallFailed(uint256)`. */
  readonly index?: bigint;
}

const ERROR_NAMES = Object.keys(CLASSICAL_POLICY_ERROR_SIGNATURES) as ClassicalPolicyError[];

/** The custom error of revert data of the module, or `undefined` when it is not exactly one of its errors. */
export function decodeClassicalPolicyRevert(data: BytesLike): ClassicalPolicyRevert | undefined {
  const bytes = requireBytes(data, "data");
  if (bytes.length < 4) return undefined;
  const selector = bytesToHex(bytes.subarray(0, 4));
  const error = ERROR_NAMES.find((name) => CLASSICAL_POLICY_ERROR_SELECTORS[name] === selector);
  if (error === undefined) return undefined;
  if (error === "CallFailed") {
    return bytes.length === 4 + WORD_LENGTH ? deepFreeze({ error, index: bytesToUint(bytes.subarray(4)) }) : undefined;
  }
  return bytes.length === 4 ? deepFreeze({ error }) : undefined;
}

// ---------------------------------------------------------------------------------------------------------------
// Events.
// ---------------------------------------------------------------------------------------------------------------

/** A log of the module, as given by a node. */
export interface ClassicalPolicyLogParams {
  readonly topics: readonly BytesLike[];
  readonly data: BytesLike;
}

/** One decoded event of the module. */
export type ClassicalPolicyEvent =
  | {
      readonly event: "PolicyKeySet";
      readonly moduleEpoch: number;
      readonly authorityGeneration: bigint;
      readonly role: bigint;
      readonly key: ClassicalPolicyKey;
    }
  | { readonly event: "RuleSet"; readonly moduleEpoch: number; readonly asset: Address; readonly counterparty: Address; readonly dailyCap: bigint }
  | { readonly event: "FreezeSet"; readonly moduleEpoch: number; readonly frozen: boolean }
  | { readonly event: "LargeSpendProposed"; readonly moduleEpoch: number; readonly id: bigint; readonly callsHash: Hex32; readonly eta: bigint }
  | { readonly event: "LargeSpendExecuted"; readonly moduleEpoch: number; readonly id: bigint }
  | { readonly event: "LargeSpendCancelled"; readonly moduleEpoch: number; readonly id: bigint };

const EVENT_NAMES = Object.keys(CLASSICAL_POLICY_EVENT_SIGNATURES) as ClassicalPolicyEventName[];

/**
 * Decode a log of the module, or `undefined` when its topic0 is not one of `CLASSICAL_POLICY_EVENT_TOPICS`. A log
 * with the topic of the module but a wrong topic count, data length or non-canonical word is `CodecError`.
 */
export function decodeClassicalPolicyLog(log: ClassicalPolicyLogParams): ClassicalPolicyEvent | undefined {
  const record = readPlainObject(log, ["topics", "data"], "log", "a log");
  const topics = readPlainArray(record["topics"], "log.topics", 4).map((topic, index) => requireBytes(topic, `log.topics[${index}]`, WORD_LENGTH));
  const data = requireBytes(record["data"], "log.data");
  const first = topics[0];
  if (first === undefined) return undefined;
  const topic0 = bytesToHex(first);
  const event = EVENT_NAMES.find((name) => CLASSICAL_POLICY_EVENT_TOPICS[name] === topic0);
  if (event === undefined) return undefined;
  const shape = (topicCount: number, dataWords: number): void => {
    if (topics.length !== topicCount) {
      throw new CodecError(`log: ${event} must have ${topicCount} topics, got ${topics.length}`);
    }
    if (data.length !== dataWords * WORD_LENGTH) {
      throw new CodecError(`log: ${event} must have ${dataWords * WORD_LENGTH} bytes of data, got ${data.length}`);
    }
  };
  const topic = (index: number): AbiReader => new AbiReader(topics[index] as Uint8Array, `log.topics[${index}]`);
  const words = new AbiReader(data, "log.data");
  const epoch = (): number => Number(topic(1).uint(0, UINT32_BITS, "moduleEpoch"));
  const done = (decoded: ClassicalPolicyEvent): ClassicalPolicyEvent => deepFreeze(decoded);
  switch (event) {
    case "PolicyKeySet":
      shape(2, 5);
      return done({
        event,
        moduleEpoch: epoch(),
        authorityGeneration: words.big(0),
        role: words.big(WORD_LENGTH),
        key: {
          kind: Number(words.uint(2 * WORD_LENGTH, UINT8_BITS, "key.kind")),
          x: words.bytes32(3 * WORD_LENGTH),
          y: words.bytes32(4 * WORD_LENGTH),
        },
      });
    case "RuleSet":
      shape(4, 1);
      return done({
        event,
        moduleEpoch: epoch(),
        asset: topic(2).address(0, "asset"),
        counterparty: topic(3).address(0, "counterparty"),
        dailyCap: words.big(0),
      });
    case "FreezeSet":
      shape(2, 1);
      return done({ event, moduleEpoch: epoch(), frozen: words.uint(0, 1, "frozen") === 1n });
    case "LargeSpendProposed":
      shape(3, 2);
      return done({ event, moduleEpoch: epoch(), id: topic(2).big(0), callsHash: words.bytes32(0), eta: words.big(WORD_LENGTH) });
    case "LargeSpendExecuted":
    case "LargeSpendCancelled":
      shape(3, 0);
      return done({ event, moduleEpoch: epoch(), id: topic(2).big(0) });
  }
}

/** The word of a value, for callers that compare storage reads with this module's outputs. */
export function classicalPolicyWord(value: UintLike): Hex32 {
  return wordHex(toUint(value, 256, "value"));
}
