// SPDX-License-Identifier: MIT

/**
 * Preflight safety guards for transfers and EIP-7702 sweeps into a Glaux account.
 *
 * Adapted from MIT-licensed preflight guards by Sirius (@siriusthemaster).
 * - erc8441-ts (poisoning.ts) — Copyright (c) 2026 SiriusTheMaster
 * - ephemeral-client (guards.ts) — Copyright (c) 2026 ephemeral
 * - 7702-receive (delegateGuard.ts) — Copyright (c) 2026 Sirius
 * See the SDK's LICENSE for the MIT permission notice and disclaimer.
 *
 * Three guards, all pure and synchronous. The caller reads chain state (code, balances, the receipt) and passes it in,
 * so nothing here performs a request and every input is checked strictly before it is used.
 *
 * 1. `checkAddressPoisoning` / `assertNotPoisonedAddress`: refuse an address that copies the leading and trailing hex
 *    digits of an expected address or of a recent counterparty without being that address, and refuse sentinels.
 * 2. `checkSafeDestination` / `assertSafeDestination`: refuse destinations that cannot spend what they receive: the
 *    zero address, the precompiles `0x01` through `0x100` inclusive, burn and placeholder addresses, EIP-7702
 *    designator traps, and the L1-to-L2 alias of a known L1 contract (`applyL1ToL2Alias` / `undoL1ToL2Alias`).
 * 3. `verifyEip7702DelegatePin` pins the code hash of the delegate named by an EIP-7702 designator, and
 *    `checkPostSweepState` / `verifyPostSweepState` check the state after a sweep: receipt status, residual
 *    delegation, the recipient balance delta and ERC-20, ERC-721 and ERC-1155 transfer logs.
 *
 * Every structured input is read with `readPlainObject` and `readPlainArray`: an unknown key, an accessor, a foreign
 * prototype or a sparse array is refused, and a polluted `Object.prototype` cannot supply a field. An optional field
 * whose value is `undefined` is treated as absent. A malformed input throws `CodecError`. A `check*` function returns
 * a frozen verdict listing every reason it found; the asserting variant throws `CommitmentError` with those reasons.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BytesLike,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  bytesToUint,
  toUint,
} from "./bytes.js";
import { hasDelegationPrefix } from "./commitment.js";
import { CodecError, CommitmentError } from "./errors.js";
import {
  AbiReader,
  hashText,
  readPlainArray,
  readPlainObject,
  type Snapshot,
  requireAddress,
  requireBytes,
  requireSmallUint,
  requireWord,
} from "./strict.js";

// ---------------------------------------------------------------------------------------------------------------
// Shared constants and helpers.
// ---------------------------------------------------------------------------------------------------------------

const ZERO_ADDRESS: Address = `0x${"00".repeat(ADDRESS_LENGTH)}`;
const ZERO_WORD: Hex32 = `0x${"00".repeat(WORD_LENGTH)}`;
/** keccak256 of empty code. A pin equal to it pins nothing. */
const EMPTY_CODE_HASH: Hex32 = bytesToHex(keccak_256(new Uint8Array(0)));

const ADDRESS_NIBBLES = 2 * ADDRESS_LENGTH;
const ADDRESS_SPACE = 1n << 160n;
/** The highest precompile address in use: `0x100`, the P-256 verifier (RIP-7212, EIP-7951). Inclusive. */
const HIGHEST_PRECOMPILE = 0x100n;

/** Largest address list read by a guard. */
const MAX_ADDRESS_LIST = 4096;
/** Largest number of logs read from a receipt. */
const MAX_RECEIPT_LOGS = 4096;
/** The EVM emits at most four topics per log. */
const MAX_LOG_TOPICS = 4;
/** Largest number of ERC-20 expectations in one post-sweep check. */
const MAX_TOKEN_EXPECTATIONS = 256;

/** EIP-7702 delegation retains the original ECDSA root. */
export const EIP7702_DELEGATION_PREFIX = "0xef0100";
/** Draft EIP-7851 delegation retires the original ECDSA root when activated. */
export const EIP7851_DELEGATION_PREFIX = "0xef0101";
/** Either designator is a three-byte prefix followed by an address. */
export const DELEGATION_DESIGNATOR_LENGTH = 3 + ADDRESS_LENGTH;
/** EIP-7708 emits native ETH transfer logs from this address. */
export const EIP7708_SYSTEM_ADDRESS: Address = "0xfffffffffffffffffffffffffffffffffffffffe";
const ZERO_PADDED_NATIVE_TRANSFER_EMITTER: Address = "0x000000000000000000000000000000000000fffe";
// Apply the same native outflow checks to the zero-padded 0xfffe emitter.
const NATIVE_TRANSFER_EMITTERS = new Set<Address>([
  EIP7708_SYSTEM_ADDRESS, ZERO_PADDED_NATIVE_TRANSFER_EMITTER,
]);

const TRANSFER_TOPIC = hashText("Transfer(address,address,uint256)");
const TRANSFER_SINGLE_TOPIC = hashText("TransferSingle(address,address,address,uint256,uint256)");
const TRANSFER_BATCH_TOPIC = hashText("TransferBatch(address,address,address,uint256[],uint256[])");
const ADDRESS_TOPIC_PADDING = `0x${"00".repeat(WORD_LENGTH - ADDRESS_LENGTH)}`;

/** Addresses above the precompile range that are never a spendable destination. Lowercase. */
const SENTINEL_ADDRESSES: ReadonlyMap<string, string> = new Map([
  [`0x${"0".repeat(36)}dead`, "the conventional 0x...dead burn address"],
  [`0xdead${"0".repeat(16)}42069420694206942069`, "a well-known burn address"],
  [`0x${"f".repeat(40)}`, "the all-ones sentinel address"],
  [EIP7708_SYSTEM_ADDRESS, "the EIP-7708 system address"],
  [ZERO_PADDED_NATIVE_TRANSFER_EMITTER, "the zero-padded EIP-7708 system address"],
  [`0x${"e".repeat(40)}`, "the native-asset placeholder used by token routers, not an account"],
  [`0x7702${"0".repeat(36)}`, "the ERC-4337 EIP-7702 initCode marker, not an account"],
]);

/** Why `address` can never be a spendable destination, or `undefined`. `address` is canonical lowercase. */
function reservedAddressReason(address: Address): string | undefined {
  const value = BigInt(address);
  if (value === 0n) {
    return "the zero address";
  }
  if (value <= HIGHEST_PRECOMPILE) {
    return "a precompile address (0x01 through 0x100 inclusive)";
  }
  return SENTINEL_ADDRESSES.get(address);
}

/** @internal Read a sweep record without exposing unknown keys or errors from reflection traps. */
export function readSweepObject(value: unknown, allowed: readonly string[], name: string, owner: string): Snapshot {
  try {
    return readPlainObject(value, allowed, name, owner);
  } catch (error) {
    if (error instanceof CodecError) {
      const suffix = ` is not a field of ${owner}`;
      if (error.message.endsWith(suffix) && error.message !== `${name}.__proto__${suffix}`) {
        throw new CodecError(`${name} contains a key that${suffix}`);
      }
      if (Object.hasOwn(error, "cause")) throw new CodecError(error.message);
    }
    throw error;
  }
}

/** @internal Read a sweep array without attaching errors from reflection traps. */
export function readSweepArray(value: unknown, name: string, maxLength: number): readonly unknown[] {
  try {
    return readPlainArray(value, name, maxLength);
  } catch (error) {
    if (error instanceof CodecError && Object.hasOwn(error, "cause")) throw new CodecError(error.message);
    throw error;
  }
}

/** @internal Require canonical bytes and distinguish empty views from detached or out-of-bounds views. */
export function readSweepBytes(value: unknown, name: string): Uint8Array {
  const bytes = requireBytes(value, name);
  if (bytes.length === 0 && ArrayBuffer.isView(value)) {
    try {
      Uint8Array.prototype.values.call(value);
    } catch {
      throw new CodecError(`${name} must be a readable Uint8Array`);
    }
  }
  return bytes;
}

function addressFromValue(value: bigint): Address {
  return `0x${value.toString(16).padStart(ADDRESS_NIBBLES, "0")}`;
}

function optionalBoolean(value: unknown, name: string): boolean {
  if (value === undefined) {
    return false;
  }
  if (typeof value !== "boolean") {
    throw new CodecError(`${name} must be a boolean`);
  }
  return value;
}

function optionalAddress(value: unknown, name: string): Address | undefined {
  return value === undefined ? undefined : requireAddress(value, name);
}

function readAddressList(value: unknown, name: string): Address[] {
  if (value === undefined) {
    return [];
  }
  return readSweepArray(value, name, MAX_ADDRESS_LIST).map((item, index) => requireAddress(item, `${name}[${index}]`));
}

/** What is wrong with `code` as an EIP-7702 delegation designator, as a verb phrase, or `undefined`. */
function designatorFault(code: Uint8Array): string | undefined {
  if (code.length !== DELEGATION_DESIGNATOR_LENGTH) {
    return `is ${code.length} bytes, not ${DELEGATION_DESIGNATOR_LENGTH}`;
  }
  if (code[0] !== 0xef || code[1] !== 0x01 || code[2] !== 0x00) {
    return "does not start with 0xef0100";
  }
  if (code.subarray(3).every(byte => byte === 0)) {
    return "delegates to the zero address";
  }
  return undefined;
}

// ---------------------------------------------------------------------------------------------------------------
// Guard 1: address poisoning and visual similarity.
// ---------------------------------------------------------------------------------------------------------------

/** Leading hex digits compared by `checkAddressPoisoning` by default. */
export const DEFAULT_POISONING_PREFIX_NIBBLES = 4;
/** Trailing hex digits compared by `checkAddressPoisoning` by default. */
export const DEFAULT_POISONING_SUFFIX_NIBBLES = 4;

export interface AddressPoisoningParams {
  /** The address about to receive funds. */
  readonly candidate: Address;
  /** Recent counterparties and saved addresses. Sentinel entries, such as the zero address, are ignored. */
  readonly references?: readonly Address[];
  /** The one address the caller means to pay. When set, any other candidate is refused. */
  readonly expected?: Address;
  /** Leading hex digits compared, after `0x`. 0 to 20. Defaults to 4. */
  readonly prefixNibbles?: number;
  /** Trailing hex digits compared. 0 to 20. Defaults to 4. Their sum must be between 1 and 39. */
  readonly suffixNibbles?: number;
}

export interface AddressPoisoningVerdict {
  readonly safe: boolean;
  readonly reasons: readonly string[];
  /** References that the candidate imitates, in input order, without duplicates. */
  readonly matchedReferences: readonly Address[];
}

const POISONING_FIELDS: readonly string[] = ["candidate", "references", "expected", "prefixNibbles", "suffixNibbles"];

function readNibbleCount(value: unknown, fallback: number, name: string): number {
  if (value === undefined) {
    return fallback;
  }
  const count = requireSmallUint(value, 8, name);
  if (count > ADDRESS_NIBBLES / 2) {
    throw new CodecError(`${name} must be at most ${ADDRESS_NIBBLES / 2}, got ${count}`);
  }
  return count;
}

/** True when two lowercase addresses agree on their first `prefix` and last `suffix` hex digits. */
function sharesEnds(left: Address, right: Address, prefix: number, suffix: number): boolean {
  const end = 2 + ADDRESS_NIBBLES;
  // Explicit bounds: `slice(-0)` would compare the whole string, not an empty suffix.
  return left.slice(2, 2 + prefix) === right.slice(2, 2 + prefix) && left.slice(end - suffix, end) === right.slice(end - suffix, end);
}

/**
 * Check `candidate` for address poisoning.
 *
 * The candidate is refused when it is a reserved or sentinel address, when `expected` is set and the candidate is
 * not it, or when it shares its first `prefixNibbles` and last `suffixNibbles` hex digits with a reference without
 * being that reference. Comparison ignores case: checksummed input is accepted and normalized.
 *
 * An exact match with one reference does not clear the candidate: when the list holds both a poisoned address
 * (from an earlier mistaken payment, say) and the address it imitates, the candidate is still refused.
 */
export function checkAddressPoisoning(params: AddressPoisoningParams): AddressPoisoningVerdict {
  return evaluatePoisoning(params).verdict;
}

/** `checkAddressPoisoning`, throwing `CommitmentError` on refusal. Returns the candidate in lowercase. */
export function assertNotPoisonedAddress(params: AddressPoisoningParams): Address {
  // The candidate comes from the strict snapshot: `params` is never read a second time.
  const { candidate, verdict } = evaluatePoisoning(params);
  if (!verdict.safe) {
    throw new CommitmentError(`address poisoning guard refused the candidate: ${verdict.reasons.join("; ")}`);
  }
  return candidate;
}

function evaluatePoisoning(params: unknown): { readonly candidate: Address; readonly verdict: AddressPoisoningVerdict } {
  const record = readSweepObject(params, POISONING_FIELDS, "params", "address poisoning parameters");
  const candidate = requireAddress(record["candidate"], "params.candidate");
  const references = readAddressList(record["references"], "params.references");
  const expected = optionalAddress(record["expected"], "params.expected");
  const prefix = readNibbleCount(record["prefixNibbles"], DEFAULT_POISONING_PREFIX_NIBBLES, "params.prefixNibbles");
  const suffix = readNibbleCount(record["suffixNibbles"], DEFAULT_POISONING_SUFFIX_NIBBLES, "params.suffixNibbles");
  const compared = prefix + suffix;
  if (compared < 1 || compared >= ADDRESS_NIBBLES) {
    throw new CodecError(
      `params.prefixNibbles + params.suffixNibbles must be between 1 and ${ADDRESS_NIBBLES - 1}, got ${compared}`,
    );
  }
  if (expected !== undefined) {
    references.push(expected);
  }

  const reasons: string[] = [];
  const reserved = reservedAddressReason(candidate);
  if (reserved !== undefined) {
    reasons.push(`candidate ${candidate} is ${reserved}`);
  }
  if (expected !== undefined && candidate !== expected) {
    reasons.push(`candidate ${candidate} is not the expected address ${expected}`);
  }
  const matched: Address[] = [];
  const seen = new Set<Address>();
  for (const reference of references) {
    if (reference === candidate || seen.has(reference) || reservedAddressReason(reference) !== undefined) {
      continue;
    }
    seen.add(reference);
    if (sharesEnds(candidate, reference, prefix, suffix)) {
      matched.push(reference);
      reasons.push(
        `candidate ${candidate} shares its first ${prefix} and last ${suffix} hex digits with ${reference} but is a different address`,
      );
    }
  }
  const verdict: AddressPoisoningVerdict = Object.freeze({
    safe: reasons.length === 0,
    reasons: Object.freeze(reasons),
    matchedReferences: Object.freeze(matched),
  });
  return { candidate, verdict };
}

// ---------------------------------------------------------------------------------------------------------------
// Guard 2: unspendable, precompile and L2-alias destinations.
// ---------------------------------------------------------------------------------------------------------------

/** The OP Stack and Arbitrum L1-to-L2 address alias offset. */
export const L1_TO_L2_ALIAS_OFFSET: Address = `0x1111${"0".repeat(32)}1111`;
const ALIAS_OFFSET = BigInt(L1_TO_L2_ALIAS_OFFSET);

/** The L2 sender seen for a message from the L1 contract `l1Address`: `(l1Address + offset) mod 2^160`. */
export function applyL1ToL2Alias(l1Address: Address): Address {
  const value = BigInt(requireAddress(l1Address, "l1Address"));
  return addressFromValue((value + ALIAS_OFFSET) % ADDRESS_SPACE);
}

/** The L1 contract behind the aliased L2 sender `l2Address`: `(l2Address - offset) mod 2^160`, never negative. */
export function undoL1ToL2Alias(l2Address: Address): Address {
  const value = BigInt(requireAddress(l2Address, "l2Address"));
  // `%` keeps the sign of a negative bigint; add the modulus first.
  return addressFromValue((value - ALIAS_OFFSET + ADDRESS_SPACE) % ADDRESS_SPACE);
}

export interface SafeDestinationParams {
  readonly destination: Address;
  /** L1 contracts whose L2 alias is refused as a destination. No private key controls an alias. */
  readonly knownL1Contracts?: readonly Address[];
  /** The live code of the destination, when read. Enables the EIP-7702 designator checks. */
  readonly destinationCode?: BytesLike;
  /** Accept a destination that is a well-formed EIP-7702 delegated account. Defaults to false. */
  readonly allowDelegated?: boolean;
}

export interface SafeDestinationVerdict {
  readonly safe: boolean;
  readonly reasons: readonly string[];
  /** The known L1 contract whose L2 alias the destination is, when it is one. */
  readonly aliasedL1Contract?: Address;
}

const DESTINATION_FIELDS: readonly string[] = ["destination", "knownL1Contracts", "destinationCode", "allowDelegated"];

/**
 * Check that `destination` can spend what it receives.
 *
 * Refused: the zero address; the precompiles `0x01` through `0x100` inclusive; the burn, all-ones, native-asset
 * placeholder and EIP-7702 initCode marker addresses; the L1-to-L2 alias of the zero address; and the alias of any
 * address in `knownL1Contracts`. When `destinationCode` is given, code that starts with `0xef` but is not a
 * well-formed 23-byte designator is refused, as is a designator naming the destination itself or a reserved address.
 * A well-formed delegated destination is refused unless `allowDelegated` is set.
 */
export function checkSafeDestination(params: SafeDestinationParams): SafeDestinationVerdict {
  return evaluateDestination(params).verdict;
}

/** `checkSafeDestination`, throwing `CommitmentError` on refusal. Returns the destination in lowercase. */
export function assertSafeDestination(params: SafeDestinationParams): Address {
  const { destination, verdict } = evaluateDestination(params);
  if (!verdict.safe) {
    throw new CommitmentError(`destination guard refused the destination: ${verdict.reasons.join("; ")}`);
  }
  return destination;
}

function evaluateDestination(params: unknown): { readonly destination: Address; readonly verdict: SafeDestinationVerdict } {
  const record = readSweepObject(params, DESTINATION_FIELDS, "params", "safe destination parameters");
  const destination = requireAddress(record["destination"], "params.destination");
  const knownL1Contracts = readAddressList(record["knownL1Contracts"], "params.knownL1Contracts");
  const code = record["destinationCode"] === undefined
    ? undefined
    : readSweepBytes(record["destinationCode"], "params.destinationCode");
  const allowDelegated = optionalBoolean(record["allowDelegated"], "params.allowDelegated");

  const reasons: string[] = [];
  const reserved = reservedAddressReason(destination);
  if (reserved !== undefined) {
    reasons.push(`destination ${destination} is ${reserved}`);
  }

  const l1Source = undoL1ToL2Alias(destination);
  let aliasedL1Contract: Address | undefined;
  if (l1Source === ZERO_ADDRESS) {
    reasons.push(`destination ${destination} is the L1-to-L2 alias of the zero address`);
  } else if (knownL1Contracts.includes(l1Source)) {
    aliasedL1Contract = l1Source;
    reasons.push(`destination ${destination} is the L1-to-L2 alias of the known L1 contract ${l1Source}`);
  }

  if (code?.[0] === 0xef && code[2] === 0x01 && parseDelegationDesignator(code).kind === "eip7851") {
    reasons.push("destination is a draft EIP-7851 delegation (0xef0101) and requires dedicated verification");
  } else if (code?.[0] === 0xef) {
    const fault = designatorFault(code);
    if (fault !== undefined) {
      reasons.push(`destination code starts with 0xef but is not a valid EIP-7702 delegation designator: it ${fault}`);
    } else {
      const delegate = bytesToHex(code.slice(3));
      if (!allowDelegated) {
        reasons.push(
          `destination ${destination} is an EIP-7702 delegated account (delegate ${delegate}); set allowDelegated to accept it`,
        );
      }
      if (delegate === destination) {
        reasons.push(`destination ${destination} delegates to itself`);
      }
      const delegateFault = sweepAddressFault(delegate, knownL1Contracts);
      if (delegateFault !== undefined) reasons.push(`destination ${destination} delegates to ${delegate}, which is ${delegateFault}`);
    }
  }

  const verdict: SafeDestinationVerdict = Object.freeze({
    safe: reasons.length === 0,
    reasons: Object.freeze(reasons),
    ...(aliasedL1Contract === undefined ? {} : { aliasedL1Contract }),
  });
  return { destination, verdict };
}

// ---------------------------------------------------------------------------------------------------------------
// Guard 3: the pinned EIP-7702 delegate and the post-sweep state.
// ---------------------------------------------------------------------------------------------------------------

export type DelegationPrefix = "none" | "eip7702" | "eip7851" | "malformed";
export type DelegationDesignator =
  | { readonly kind: "none" | "malformed"; readonly delegate: null }
  | { readonly kind: "eip7702" | "eip7851"; readonly delegate: Address };

/** Classify raw account code and extract the nonzero delegate of an exact 23-byte designator. */
export function parseDelegationDesignator(code: BytesLike): DelegationDesignator {
  const bytes = readSweepBytes(code, "code");
  if (bytes[0] !== 0xef) return Object.freeze({ kind: "none", delegate: null });
  if (!hasDelegationPrefix(bytes) || bytes.length !== DELEGATION_DESIGNATOR_LENGTH ||
      (bytes[2] !== 0x00 && bytes[2] !== 0x01)) {
    return Object.freeze({ kind: "malformed", delegate: null });
  }
  const delegate = bytesToHex(bytes.subarray(3));
  if (delegate === ZERO_ADDRESS) return Object.freeze({ kind: "malformed", delegate: null });
  return Object.freeze({ kind: bytes[2] === 0x00 ? "eip7702" : "eip7851", delegate });
}

/** Recognize EIP-7702 and draft EIP-7851 without assuming activation on the network. */
export function classifyDelegationPrefix(code: BytesLike): DelegationPrefix {
  return parseDelegationDesignator(code).kind;
}

/**
 * The delegate named by an EIP-7702 delegation designator.
 *
 * `code` must be exactly `0xef0100 || address`, 23 bytes, naming a non-zero address. Anything else, truncated or
 * oversized code included, throws `CodecError`.
 */
export function parseEip7702Designator(code: BytesLike, name = "code"): Address {
  const field = name === "params.accountCode" || name === "params.sourceCode" ? name : "code";
  const bytes = readSweepBytes(code, field);
  const fault = designatorFault(bytes);
  if (fault !== undefined) {
    throw new CodecError(`${field} is not an EIP-7702 delegation designator: it ${fault}`);
  }
  return bytesToHex(bytes.subarray(3));
}

function sweepAddressFault(address: Address, knownL1Contracts: readonly Address[] = []): string | undefined {
  const reserved = reservedAddressReason(address);
  if (reserved !== undefined) return reserved;
  const l1Source = undoL1ToL2Alias(address);
  if (l1Source === ZERO_ADDRESS) return "the L1-to-L2 alias of the zero address";
  if (knownL1Contracts.includes(l1Source)) return "the L1-to-L2 alias of a known L1 contract";
  return undefined;
}

export interface Eip7702DelegatePinParams {
  /** `eth_getCode(account)`: the designator of the delegated account. */
  readonly accountCode: BytesLike;
  /** `eth_getCode(delegate)`, read at the same block as `accountCode`. */
  readonly delegateCode: BytesLike;
  /** keccak256 of the delegate runtime code that the caller has audited. Required. */
  readonly expectedDelegateCodeHash: Hex32;
  /** The delegate the caller expects, when known. */
  readonly expectedDelegate?: Address;
}

export interface Eip7702DelegatePin {
  readonly delegate: Address;
  readonly delegateCodeHash: Hex32;
}

const PIN_FIELDS: readonly string[] = ["accountCode", "delegateCode", "expectedDelegateCodeHash", "expectedDelegate"];

/**
 * Verify that an EIP-7702 delegated account runs the pinned delegate code.
 *
 * Throws `CodecError` for a missing pin, a pin equal to the zero word or to the hash of empty code, or account code
 * that is not exactly one designator. Throws `CommitmentError` when the account is not delegated, the delegate is
 * not `expectedDelegate`, the delegate has no code, the delegate is itself delegated (a call does not follow a
 * chain of designators), or the delegate code does not hash to the pin.
 *
 * Read both codes at one pinned block: reads at `latest` may straddle a re-delegation.
 */
export function verifyEip7702DelegatePin(params: Eip7702DelegatePinParams): Eip7702DelegatePin {
  const record = readSweepObject(params, PIN_FIELDS, "params", "an EIP-7702 delegate pin");
  if (record["expectedDelegateCodeHash"] === undefined) {
    throw new CodecError("params.expectedDelegateCodeHash is required: an unpinned delegate is refused");
  }
  const pin = requireWord(record["expectedDelegateCodeHash"], "params.expectedDelegateCodeHash");
  if (pin === ZERO_WORD || pin === EMPTY_CODE_HASH) {
    throw new CodecError("params.expectedDelegateCodeHash must pin non-empty code, not the zero word or the empty code hash");
  }
  const accountCode = readSweepBytes(record["accountCode"], "params.accountCode");
  const delegateCode = readSweepBytes(record["delegateCode"], "params.delegateCode");
  const expectedDelegate = optionalAddress(record["expectedDelegate"], "params.expectedDelegate");

  if (accountCode.length === 0) {
    throw new CommitmentError("account is not delegated: its code is empty");
  }
  const delegate = parseEip7702Designator(accountCode, "params.accountCode");
  const fault = sweepAddressFault(delegate);
  if (fault !== undefined) throw new CommitmentError(`delegate ${delegate} is ${fault}`);
  if (expectedDelegate !== undefined && delegate !== expectedDelegate) {
    throw new CommitmentError(`account delegates to ${delegate}, not the expected delegate ${expectedDelegate}`);
  }
  if (delegateCode.length === 0) {
    throw new CommitmentError(`delegate ${delegate} has no code`);
  }
  if (hasDelegationPrefix(delegateCode)) {
    throw new CommitmentError(`delegate ${delegate} has a delegation prefix (0xef01): chained delegation is refused`);
  }
  if (delegateCode.length === 1 && delegateCode[0] === 0xef) {
    throw new CommitmentError(`delegate ${delegate} has truncated code beginning with 0xef`);
  }
  const delegateCodeHash = bytesToHex(keccak_256(delegateCode));
  if (delegateCodeHash !== pin) {
    throw new CommitmentError(`delegate ${delegate} code hash does not match the pinned code hash`);
  }
  return Object.freeze({ delegate, delegateCodeHash });
}

/** A receipt log, normalized by the caller. */
export interface PostSweepLog {
  readonly address: Address;
  readonly topics: readonly Hex32[];
  readonly data: BytesLike;
  readonly removed?: boolean;
}

/** The fields of a transaction receipt that the post-sweep check reads. Pass no other field. */
export interface PostSweepReceipt {
  /** 1 for success, 0 for a revert. */
  readonly status: UintLike;
  readonly logs: readonly PostSweepLog[];
}

export interface PostSweepNativeExpectation {
  /** Recipient balance at the block before the sweep. */
  readonly recipientBalanceBefore: UintLike;
  /** Recipient balance at the block of the receipt. */
  readonly recipientBalanceAfter: UintLike;
  /** Least increase of the recipient balance, in wei. At least 1. */
  readonly minAmount: UintLike;
  /** Account balance at the block of the receipt. Give it with `maxAccountResidual`. */
  readonly accountBalanceAfter?: UintLike;
  /** Largest balance the account may keep, such as dust below the cost of one more transfer. */
  readonly maxAccountResidual?: UintLike;
}

export interface PostSweepTokenExpectation {
  readonly token: Address;
  /** Least total of the `Transfer` logs of `token` from the account to the recipient. At least 1. */
  readonly minAmount: UintLike;
}

export interface PostSweepStateParams {
  readonly receipt: PostSweepReceipt;
  /** The swept EOA. */
  readonly account: Address;
  /** The Glaux vault that receives the sweep. */
  readonly recipient: Address;
  /** `eth_getCode(account)` at the block of the receipt. */
  readonly finalAccountCode: BytesLike;
  /** The delegate the account must still name after the sweep. When absent, the delegation must be cleared. */
  readonly expectedFinalDelegate?: Address;
  /** Additional destinations for native ETH from the account, such as a self-funded EntryPoint prefund. */
  readonly allowedNativeSinks?: readonly Address[];
  readonly native?: PostSweepNativeExpectation;
  readonly erc20?: readonly PostSweepTokenExpectation[];
}

export interface PostSweepTokenReceipt {
  readonly token: Address;
  /** Total of the matching `Transfer` logs. */
  readonly amount: bigint;
}

export interface PostSweepVerdict {
  readonly safe: boolean;
  readonly reasons: readonly string[];
  /** One entry per ERC-20 expectation, in input order. */
  readonly tokensReceived: readonly PostSweepTokenReceipt[];
  /** `recipientBalanceAfter - recipientBalanceBefore`, which may be negative. Present when `native` is given. */
  readonly nativeDelta?: bigint;
  /** The delegate named by the final account code, when it is a designator. */
  readonly finalDelegate?: Address;
}

const SWEEP_FIELDS: readonly string[] = [
  "receipt",
  "account",
  "recipient",
  "finalAccountCode",
  "expectedFinalDelegate",
  "allowedNativeSinks",
  "native",
  "erc20",
];
const RECEIPT_FIELDS: readonly string[] = ["status", "logs"];
const LOG_FIELDS: readonly string[] = ["address", "topics", "data", "removed"];
const NATIVE_FIELDS: readonly string[] = [
  "recipientBalanceBefore",
  "recipientBalanceAfter",
  "minAmount",
  "accountBalanceAfter",
  "maxAccountResidual",
];
const TOKEN_FIELDS: readonly string[] = ["token", "minAmount"];

interface ReadLog {
  readonly address: Address;
  readonly topics: readonly Hex32[];
  readonly data: Uint8Array;
  readonly removed: boolean;
}

interface NativeExpectation {
  readonly before: bigint;
  readonly after: bigint;
  readonly minAmount: bigint;
  readonly residual: { readonly balance: bigint; readonly max: bigint } | undefined;
}

function readMinAmount(value: unknown, name: string): bigint {
  const amount = toUint(value, 256, name);
  if (amount === 0n) {
    throw new CodecError(`${name} must be at least 1: a zero minimum proves nothing`);
  }
  return amount;
}

function readLog(value: unknown, name: string): ReadLog {
  const record = readSweepObject(value, LOG_FIELDS, name, "a receipt log");
  return {
    address: requireAddress(record["address"], `${name}.address`),
    topics: readSweepArray(record["topics"], `${name}.topics`, MAX_LOG_TOPICS).map((topic, index) =>
      requireWord(topic, `${name}.topics[${index}]`),
    ),
    data: readSweepBytes(record["data"], `${name}.data`),
    removed: optionalBoolean(record["removed"], `${name}.removed`),
  };
}

function readNative(value: unknown, name: string): NativeExpectation {
  const record = readSweepObject(value, NATIVE_FIELDS, name, "a native sweep expectation");
  const before = toUint(record["recipientBalanceBefore"], 256, `${name}.recipientBalanceBefore`);
  const after = toUint(record["recipientBalanceAfter"], 256, `${name}.recipientBalanceAfter`);
  const minAmount = readMinAmount(record["minAmount"], `${name}.minAmount`);
  const hasBalance = record["accountBalanceAfter"] !== undefined;
  const hasMax = record["maxAccountResidual"] !== undefined;
  if (hasBalance !== hasMax) {
    throw new CodecError(`${name}.accountBalanceAfter and ${name}.maxAccountResidual must be given together`);
  }
  if (!hasBalance) {
    return { before, after, minAmount, residual: undefined };
  }
  return {
    before,
    after,
    minAmount,
    residual: {
      balance: toUint(record["accountBalanceAfter"], 256, `${name}.accountBalanceAfter`),
      max: toUint(record["maxAccountResidual"], 256, `${name}.maxAccountResidual`),
    },
  };
}

function requireSweepAddress(value: unknown, name: string): Address {
  const address = requireAddress(value, name);
  const fault = sweepAddressFault(address);
  if (fault !== undefined) throw new CodecError(`${name} is ${fault}`);
  return address;
}

function readTokenExpectations(value: unknown, account: Address, recipient: Address): Map<Address, bigint> {
  const out = new Map<Address, bigint>();
  if (value === undefined) {
    return out;
  }
  readSweepArray(value, "params.erc20", MAX_TOKEN_EXPECTATIONS).forEach((item, index) => {
    const label = `params.erc20[${index}]`;
    const record = readSweepObject(item, TOKEN_FIELDS, label, "an ERC-20 sweep expectation");
    const token = requireSweepAddress(record["token"], `${label}.token`);
    if (token === account || token === recipient) {
      throw new CodecError(`${label}.token must differ from the account and recipient`);
    }
    if (out.has(token)) {
      throw new CodecError(`${label}.token ${token} is listed twice`);
    }
    out.set(token, readMinAmount(record["minAmount"], `${label}.minAmount`));
  });
  return out;
}

/** Two ABI offsets and two equally sized uint256 arrays. Derive all positions from the actual byte count. */
function isCanonicalTransferBatch(data: Uint8Array): boolean {
  const overhead = 4 * WORD_LENGTH; // Two offsets and two length words.
  if (data.length < overhead || (data.length - overhead) % (2 * WORD_LENGTH) !== 0) {
    return false;
  }
  const count = (data.length - overhead) / (2 * WORD_LENGTH);
  const idsOffset = 2 * WORD_LENGTH;
  const valuesOffset = idsOffset + (1 + count) * WORD_LENGTH;
  const reader = new AbiReader(data, "TransferBatch");
  return reader.big(0) === BigInt(idsOffset) && reader.big(WORD_LENGTH) === BigInt(valuesOffset)
    && reader.big(idsOffset) === BigInt(count) && reader.big(valuesOffset) === BigInt(count);
}

function topicAddress(topic: Hex32): Address | undefined {
  return topic.startsWith(ADDRESS_TOPIC_PADDING) ? `0x${topic.slice(ADDRESS_TOPIC_PADDING.length)}` : undefined;
}

interface Transfer {
  readonly from: Address;
  readonly to: Address;
  readonly kind: "native" | "erc20" | "erc721" | "erc1155";
}

/** Unrelated logs return undefined. A recognized but malformed transfer returns a refusal reason. */
function parseTransfer({ address, topics, data }: ReadLog): Transfer | string | undefined {
  const [signature, first, second, third] = topics;
  let from: Address | undefined;
  let to: Address | undefined;
  let kind: Transfer["kind"];
  const badAddress = "is a transfer event with a non-canonical address topic";
  if (signature === TRANSFER_TOPIC) {
    const native = NATIVE_TRANSFER_EMITTERS.has(address);
    if (native && (topics.length !== 3 || data.length !== WORD_LENGTH)) {
      return "is an EIP-7708 Transfer that requires three topics and one value word";
    }
    if (first === undefined || second === undefined) {
      return "is a Transfer that requires three or four topics";
    }
    // ERC-721 indexes the token ID. ERC-20 puts the amount in data.
    if (third === undefined && data.length !== WORD_LENGTH) {
      return `is an ERC-20 Transfer whose data is ${data.length} bytes, not ${WORD_LENGTH}`;
    }
    if (third !== undefined && data.length !== 0) {
      return "is an ERC-721 Transfer with non-empty data";
    }
    kind = native ? "native" : third === undefined ? "erc20" : "erc721";
    from = topicAddress(first);
    to = topicAddress(second);
  } else if (signature === TRANSFER_SINGLE_TOPIC || signature === TRANSFER_BATCH_TOPIC) {
    if (first === undefined || second === undefined || third === undefined) {
      return "is an ERC-1155 transfer that requires four topics";
    }
    if (topicAddress(first) === undefined) {
      return badAddress;
    }
    if (signature === TRANSFER_SINGLE_TOPIC && data.length !== 2 * WORD_LENGTH) {
      return "is an ERC-1155 TransferSingle with invalid data length";
    }
    if (signature === TRANSFER_BATCH_TOPIC && !isCanonicalTransferBatch(data)) {
      return "is an ERC-1155 TransferBatch with non-canonical data";
    }
    kind = "erc1155";
    from = topicAddress(second);
    to = topicAddress(third);
  } else {
    return undefined;
  }
  if (from === undefined || to === undefined) {
    return badAddress;
  }
  return { from, to, kind };
}

/**
 * Check the state after a sweep of `account` into `recipient`.
 *
 * Status 1 alone proves nothing: a batched call can swallow an inner revert. At least one of `native` or a non-empty
 * `erc20` is required, and the verdict is unsafe when any of these holds:
 *
 * - the receipt status is 0;
 * - the final account code is a designator while `expectedFinalDelegate` is absent, names another delegate, is
 *   empty while a delegate is expected, or is any other code;
 * - the recipient balance rose by less than `native.minAmount`, or fell;
 * - the account keeps more than `native.maxAccountResidual`;
 * - a log was removed by a reorganization;
 * - an EIP-7708 Transfer moves ETH from the account to neither the recipient nor an allowed native sink,
 *   even on a token-only sweep;
 * - an ERC-20, ERC-721 or ERC-1155 transfer event moves assets from the account to any address but the recipient,
 *   or a recognized transfer signature has malformed topics or data;
 * - the ERC-20 `Transfer` logs emitted by an expected token from the account to the recipient total less than its
 *   `minAmount`. Logs emitted by any other contract are not counted.
 *
 * Logs are only as honest as the token contract that emits them. Pin the token addresses.
 */
export function checkPostSweepState(params: PostSweepStateParams): PostSweepVerdict {
  return evaluatePostSweepState(params);
}

function evaluatePostSweepState(
  params: PostSweepStateParams, evidenceRange?: { readonly start: number; readonly end: number },
  nativeSinkCeiling?: bigint,
): PostSweepVerdict {
  const record = readSweepObject(params, SWEEP_FIELDS, "params", "post-sweep state parameters");
  const account = requireSweepAddress(record["account"], "params.account");
  const recipient = requireSweepAddress(record["recipient"], "params.recipient");
  if (account === recipient) {
    throw new CodecError("params.recipient must differ from params.account");
  }
  const receipt = readSweepObject(record["receipt"], RECEIPT_FIELDS, "params.receipt", "a transaction receipt");
  const status = toUint(receipt["status"], 8, "params.receipt.status");
  if (status > 1n) {
    throw new CodecError(`params.receipt.status must be 0 or 1, got ${status}`);
  }
  const logs = readSweepArray(receipt["logs"], "params.receipt.logs", MAX_RECEIPT_LOGS).map((log, index) =>
    readLog(log, `params.receipt.logs[${index}]`),
  );
  const finalCode = readSweepBytes(record["finalAccountCode"], "params.finalAccountCode");
  const expectedFinalDelegate = record["expectedFinalDelegate"] === undefined ? undefined
    : requireSweepAddress(record["expectedFinalDelegate"], "params.expectedFinalDelegate");
  if (expectedFinalDelegate === account) throw new CodecError("params.expectedFinalDelegate must differ from params.account");
  const sinks = record["allowedNativeSinks"];
  const allowedNativeSinks = new Set(sinks === undefined ? [] :
    readSweepArray(sinks, "params.allowedNativeSinks", MAX_ADDRESS_LIST)
      .map((sink, index) => requireSweepAddress(sink, `params.allowedNativeSinks[${index}]`)));
  allowedNativeSinks.add(recipient);
  const native = record["native"] === undefined ? undefined : readNative(record["native"], "params.native");
  const tokens = readTokenExpectations(record["erc20"], account, recipient);
  if (native === undefined && tokens.size === 0) {
    throw new CodecError("params.native or a non-empty params.erc20 is required: receipt status alone does not prove a sweep");
  }

  const reasons: string[] = [];
  if (status !== 1n) {
    reasons.push("receipt status is 0: the transaction reverted");
  }

  let finalDelegate: Address | undefined;
  if (finalCode.length === 0) {
    if (expectedFinalDelegate !== undefined) {
      reasons.push(`account delegation was cleared, but a delegation to ${expectedFinalDelegate} was expected`);
    }
  } else {
    const fault = designatorFault(finalCode);
    if (fault !== undefined) {
      reasons.push(`account code is neither empty nor a valid EIP-7702 delegation designator: it ${fault}`);
    } else {
      finalDelegate = bytesToHex(finalCode.subarray(3));
      const delegateFault = sweepAddressFault(finalDelegate);
      if (finalDelegate === account) {
        reasons.push("account delegates to itself");
      } else if (delegateFault !== undefined) {
        reasons.push(`account delegates to ${finalDelegate}, which is ${delegateFault}`);
      } else if (expectedFinalDelegate === undefined) {
        reasons.push(`account still delegates to ${finalDelegate}: the delegation was not cleared`);
      } else if (finalDelegate !== expectedFinalDelegate) {
        reasons.push(`account delegates to ${finalDelegate}, not the expected final delegate ${expectedFinalDelegate}`);
      }
    }
  }

  let nativeDelta: bigint | undefined;
  if (native !== undefined) {
    nativeDelta = native.after - native.before;
    if (nativeDelta < 0n) {
      reasons.push(`recipient native balance fell by ${-nativeDelta} wei`);
    } else if (nativeDelta < native.minAmount) {
      reasons.push(`recipient native balance rose by ${nativeDelta} wei, below the minimum ${native.minAmount}`);
    }
    if (native.residual !== undefined && native.residual.balance > native.residual.max) {
      reasons.push(
        `account keeps ${native.residual.balance} wei, above the allowed residual ${native.residual.max}: the sweep is partial`,
      );
    }
  }

  const received = new Map<Address, bigint>();
  let sentToSinks = 0n;
  logs.forEach((log, index) => {
    const label = `receipt log ${index}`;
    if (log.removed) {
      reasons.push(`${label} was removed by a chain reorganization`);
      return;
    }
    const transfer = parseTransfer(log);
    if (transfer === undefined) {
      return;
    }
    if (typeof transfer === "string") {
      reasons.push(`${label} ${transfer}`);
      return;
    }
    if (transfer.from !== account) {
      return;
    }
    if (transfer.kind === "native") {
      // Only the supplied balance delta proves receipt of ETH.
      if (!allowedNativeSinks.has(transfer.to)) {
        reasons.push(`${label} shows an unauthorized native outflow of ${bytesToUint(log.data)} wei to ${transfer.to}`);
      } else if (transfer.to !== recipient) {
        sentToSinks += bytesToUint(log.data);
      }
      return;
    }
    if (transfer.to !== recipient) {
      reasons.push(`${label} moves assets from the account to ${transfer.to}, not to the recipient ${recipient}`);
      return;
    }
    if (transfer.kind !== "erc20" || !tokens.has(log.address)) {
      return;
    }
    if (evidenceRange !== undefined && (index < evidenceRange.start || index >= evidenceRange.end)) return;
    received.set(log.address, (received.get(log.address) ?? 0n) + bytesToUint(log.data));
  });

  if (nativeSinkCeiling !== undefined && sentToSinks > nativeSinkCeiling) {
    reasons.push(`the account sent ${sentToSinks} wei to allowed native sinks, above the planned fee ceiling ${nativeSinkCeiling}`);
  }

  const tokensReceived: PostSweepTokenReceipt[] = [];
  for (const [token, minAmount] of tokens) {
    const amount = received.get(token) ?? 0n;
    tokensReceived.push(Object.freeze({ token, amount }));
    if (amount === 0n) {
      reasons.push(`the receipt has no Transfer of ${token} from the account to the recipient`);
    } else if (amount < minAmount) {
      reasons.push(`the recipient received ${amount} of ${token}, below the minimum ${minAmount}`);
    }
  }

  return Object.freeze({
    safe: reasons.length === 0,
    reasons: Object.freeze(reasons),
    tokensReceived: Object.freeze(tokensReceived),
    ...(nativeDelta === undefined ? {} : { nativeDelta }),
    ...(finalDelegate === undefined ? {} : { finalDelegate }),
  });
}

/** `checkPostSweepState`, throwing `CommitmentError` when the sweep did not land as expected. */
export function verifyPostSweepState(params: PostSweepStateParams): PostSweepVerdict {
  return verifySweepEvidence(params);
}

/**
 * @internal Limit token delivery evidence to the execution range while checking all supplied logs for outflows.
 * `nativeSinkCeiling` bounds the total ETH sent to allowed sinks other than the recipient. An EntryPoint deposit
 * can credit any account, so a prefund above the planned fee ceiling is an outflow.
 */
export function verifySweepEvidence(
  params: PostSweepStateParams, evidenceRange?: { readonly start: number; readonly end: number },
  nativeSinkCeiling?: bigint,
): PostSweepVerdict {
  const verdict = evaluatePostSweepState(params, evidenceRange, nativeSinkCeiling);
  if (!verdict.safe) {
    throw new CommitmentError(`post-sweep state check failed: ${verdict.reasons.join("; ")}`);
  }
  return verdict;
}
