// SPDX-License-Identifier: MIT

/**
 * The policy of `GlauxPqPolicyModule`, the proposed post-quantum daily spending module, and the calldata of its
 * entry points.
 *
 * The policy bounds what daily keys may move without the reserve:
 *
 * - a rolling 24-hour cap per asset, native ether under the zero address and each ERC-20 by its token address;
 * - an allowlist of counterparties per `(token, action)`, each with its own rolling 24-hour cap, where the action is
 *   `0x00000000` for native ether, `transfer(address,uint256)` for an ERC-20 payment or `approve(address,uint256)`
 *   for an ERC-20 allowance;
 * - a fee ceiling `maxFeeWei` on `(verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas`;
 * - a timelock `largeSpendDelay` for spends above the daily caps, proposed, then executed or cancelled.
 *
 * The module is not part of the frozen `v0.6.0` contracts: this file defines its canonical ABI and commitments for
 * the SDK and for the qualification of an implementation. Errors of shape or width are `CodecError`; well-formed
 * values that the policy refuses are `CommitmentError`.
 *
 * Nothing here signs, sends or reads the chain.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import { type Address, type BytesLike, type Hex, type Hex32, type UintLike, WORD_LENGTH, bytesToHex, concatBytes, toUint } from "./bytes.js";
import { ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import type { PackedUserOperation } from "./erc4337.js";
import { CodecError, CommitmentError } from "./errors.js";
import {
  AbiReader,
  addressWord,
  bytes32Word,
  bytes4Word,
  compareBytes,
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
// Constants.
// ---------------------------------------------------------------------------------------------------------------

/** The version of the policy commitment. */
export const PQ_POLICY_VERSION = 1;
/** The length of the rolling window of every daily cap, in seconds. */
export const PQ_POLICY_WINDOW_SECONDS = 86_400;
/** The token address of native ether. */
export const PQ_POLICY_NATIVE_TOKEN: Address = ZERO_ADDRESS;
/** The action of a native ether payment. */
export const PQ_POLICY_ACTION_NATIVE: Hex = "0x00000000";
/** The action of an ERC-20 payment: `transfer(address,uint256)`. */
export const PQ_POLICY_ACTION_TRANSFER: Hex = selectorOf("transfer(address,uint256)");
/** The action of an ERC-20 allowance: `approve(address,uint256)`. */
export const PQ_POLICY_ACTION_APPROVE: Hex = selectorOf("approve(address,uint256)");
/** `keccak256("glaux.pq-policy.config.v1")`: the type tag of the policy commitment. */
export const PQ_POLICY_TAG: Hex32 = hashText("glaux.pq-policy.config.v1");
/** `keccak256("glaux.pq-policy.large-spend.v1")`: the type tag of a large spend proposal. */
export const PQ_LARGE_SPEND_TAG: Hex32 = hashText("glaux.pq-policy.large-spend.v1");
/** The scheme of the daily keys: Pure SLH-DSA-SHA2-128s, the only admitted one. */
export const PQ_POLICY_SCHEME_SLH_DSA_SHA2_128S = 1;
/** The most asset caps of one policy. */
export const PQ_POLICY_MAX_ASSETS = 32;
/** The most counterparties of one policy. */
export const PQ_POLICY_MAX_COUNTERPARTIES = 256;
/** The most spend records read by the rolling-window evaluator. */
export const PQ_POLICY_MAX_HISTORY = 4_096;

/** The canonical signatures of the entry points of `GlauxPqPolicyModule`. */
export const PQ_POLICY_SIGNATURES = Object.freeze({
  dailySpend: "dailySpend(address,bytes4,address,uint256,uint64,uint40)",
  proposeLargeSpend: "proposeLargeSpend(address,bytes4,address,uint256,uint40,uint40,bytes32)",
  executeLargeSpend: "executeLargeSpend(bytes32)",
  cancelLargeSpend: "cancelLargeSpend(bytes32)",
  emergencyFreeze: "emergencyFreeze(uint40)",
  revokeDailyAllowance: "revokeDailyAllowance(address,address)",
} as const);

/** The name of an entry point of `GlauxPqPolicyModule`. */
export type PqPolicyMethod = keyof typeof PQ_POLICY_SIGNATURES;

/** The selector of each entry point. */
export const PQ_POLICY_SELECTORS: Readonly<Record<PqPolicyMethod, Hex>> = Object.freeze({
  dailySpend: selectorOf(PQ_POLICY_SIGNATURES.dailySpend),
  proposeLargeSpend: selectorOf(PQ_POLICY_SIGNATURES.proposeLargeSpend),
  executeLargeSpend: selectorOf(PQ_POLICY_SIGNATURES.executeLargeSpend),
  cancelLargeSpend: selectorOf(PQ_POLICY_SIGNATURES.cancelLargeSpend),
  emergencyFreeze: selectorOf(PQ_POLICY_SIGNATURES.emergencyFreeze),
  revokeDailyAllowance: selectorOf(PQ_POLICY_SIGNATURES.revokeDailyAllowance),
});

const UINT40_BITS = 40;
const UINT64_BITS = 64;
const UINT128_BITS = 128;
const UINT256_MAX = (1n << 256n) - 1n;

// ---------------------------------------------------------------------------------------------------------------
// Shared readers.
// ---------------------------------------------------------------------------------------------------------------

/** A timestamp or deadline: a `uint40` that is not zero. */
function requireDeadline(value: unknown, name: string): bigint {
  const deadline = toUint(value, UINT40_BITS, name);
  if (deadline === 0n) {
    throw new CommitmentError(`${name} must not be zero`);
  }
  return deadline;
}

function requireNonZeroAddress(value: unknown, name: string): Address {
  const address = requireAddress(value, name);
  if (address === ZERO_ADDRESS) {
    throw new CommitmentError(`${name} must not be the zero address`);
  }
  return address;
}

function requireAction(value: unknown, name: string): Hex {
  return bytesToHex(requireBytes(value, name, 4));
}

/** Native ether with the zero token and action, or an ERC-20 `transfer` or `approve` of a non-zero token. */
function checkTokenAction(token: Address, action: Hex, name: string): void {
  if (action === PQ_POLICY_ACTION_NATIVE) {
    if (token !== PQ_POLICY_NATIVE_TOKEN) {
      throw new CommitmentError(`${name}: the native action requires the zero token address`);
    }
  } else if (action === PQ_POLICY_ACTION_TRANSFER || action === PQ_POLICY_ACTION_APPROVE) {
    if (token === PQ_POLICY_NATIVE_TOKEN) {
      throw new CommitmentError(`${name}: an ERC-20 action requires a non-zero token address`);
    }
  } else {
    throw new CommitmentError(`${name}.action must be native (0x00000000), transfer or approve, got ${action}`);
  }
}

/** The options that carry the current time; `now` is the `block.timestamp` that a call is expected to land at. */
export interface PqTimeOptions {
  readonly now?: UintLike;
}

function readNow(options: unknown, allowed: readonly string[]): Snapshot {
  return options === undefined ? Object.create(null) as Snapshot : readPlainObject(options, allowed, "options", "the options");
}

function optionalTime(record: Snapshot, field: string): bigint | undefined {
  return record[field] === undefined ? undefined : toUint(record[field], UINT64_BITS, `options.${field}`);
}

// ---------------------------------------------------------------------------------------------------------------
// The spend.
// ---------------------------------------------------------------------------------------------------------------

/** One movement of an asset, as given by a caller. */
export interface PqPolicySpendParams {
  /** The token, or `PQ_POLICY_NATIVE_TOKEN` for native ether. */
  readonly token: string;
  /** `PQ_POLICY_ACTION_NATIVE`, `PQ_POLICY_ACTION_TRANSFER` or `PQ_POLICY_ACTION_APPROVE`. */
  readonly action: BytesLike;
  /** The recipient, or the spender of an approval: not the zero address. */
  readonly counterparty: string;
  /** The amount moved or approved: a `uint256` greater than zero. */
  readonly amount: UintLike;
}

/** The canonical form of a spend. */
export interface PqPolicySpend {
  readonly token: Address;
  readonly action: Hex;
  readonly counterparty: Address;
  readonly amount: bigint;
}

const SPEND_FIELDS: readonly string[] = ["token", "action", "counterparty", "amount"];

function spendOf(record: Snapshot, name: string, allowZeroAmount: boolean): PqPolicySpend {
  const token = requireAddress(record["token"], `${name}.token`);
  const action = requireAction(record["action"], `${name}.action`);
  checkTokenAction(token, action, name);
  const counterparty = requireNonZeroAddress(record["counterparty"], `${name}.counterparty`);
  const amount = toUint(record["amount"], 256, `${name}.amount`);
  if (amount === 0n && !allowZeroAmount) {
    throw new CommitmentError(`${name}.amount must be greater than zero (use revokeDailyAllowance to clear an allowance)`);
  }
  return { token, action, counterparty, amount };
}

/** The inputs of `classifyPqPolicyCall`: one call of the account. */
export interface PqPolicyCallParams {
  readonly target: string;
  readonly value: UintLike;
  readonly data: BytesLike;
}

/**
 * The spend that one call makes, classified as `GlauxPqDailyModule._classify` does.
 *
 * Empty calldata with a non-zero value is a native payment to the target. Calldata of exactly 68 bytes with no value
 * and the `transfer` or `approve` selector is an ERC-20 payment or allowance of the target token, whose counterparty
 * is the canonical address word of the first argument. Anything else is `CommitmentError` (`CallNotAllowed`).
 */
export function classifyPqPolicyCall(call: PqPolicyCallParams): PqPolicySpend {
  const record = readPlainObject(call, ["target", "value", "data"], "call", "a call");
  const target = requireNonZeroAddress(record["target"], "call.target");
  const value = toUint(record["value"], 256, "call.value");
  const data = requireBytes(record["data"], "call.data");
  if (data.length === 0) {
    if (value === 0n) {
      throw new CommitmentError("call moves nothing: no calldata and no value (CallNotAllowed)");
    }
    return { token: PQ_POLICY_NATIVE_TOKEN, action: PQ_POLICY_ACTION_NATIVE, counterparty: target, amount: value };
  }
  if (value !== 0n || data.length !== 4 + 2 * WORD_LENGTH) {
    throw new CommitmentError("call is neither a native payment nor a 68-byte ERC-20 transfer or approve (CallNotAllowed)");
  }
  const action = bytesToHex(data.subarray(0, 4));
  if (action !== PQ_POLICY_ACTION_TRANSFER && action !== PQ_POLICY_ACTION_APPROVE) {
    throw new CommitmentError(`call selector ${action} is neither transfer nor approve (CallNotAllowed)`);
  }
  const reader = new AbiReader(data.subarray(4), "call.data");
  const counterparty = reader.address(0, "counterparty");
  if (counterparty === ZERO_ADDRESS) {
    throw new CommitmentError("call.data names the zero address as counterparty (CallNotAllowed)");
  }
  return { token: target, action, counterparty, amount: reader.big(WORD_LENGTH) };
}

// ---------------------------------------------------------------------------------------------------------------
// The policy.
// ---------------------------------------------------------------------------------------------------------------

/** A rolling 24-hour cap on every movement of one asset. */
export interface PqPolicyAssetCapParams {
  /** The token, or `PQ_POLICY_NATIVE_TOKEN` for native ether. */
  readonly token: string;
  /** The most that may move in any 24-hour window: a `uint256` greater than zero. */
  readonly dailyCap: UintLike;
}

/** The canonical form of an asset cap. */
export interface PqPolicyAssetCap {
  readonly token: Address;
  readonly dailyCap: bigint;
}

/** An allowlisted counterparty of one `(token, action)`, with its own rolling 24-hour cap. */
export interface PqPolicyCounterpartyParams {
  readonly token: string;
  readonly action: BytesLike;
  readonly counterparty: string;
  /** At most the asset cap of `token`, greater than zero; an approval cap must not be `2 ** 256 - 1`. */
  readonly dailyCap: UintLike;
}

/** The canonical form of an allowlisted counterparty. */
export interface PqPolicyCounterparty {
  readonly token: Address;
  readonly action: Hex;
  readonly counterparty: Address;
  readonly dailyCap: bigint;
}

/** The policy of `GlauxPqPolicyModule`, as given by a caller. */
export interface PqPolicyConfigParams {
  /** The pinned EntryPoint, not the zero address. */
  readonly entryPoint: string;
  /** The pinned `StarkBatchAggregator`, not the zero address and not the EntryPoint. */
  readonly aggregator: string;
  /** `PQ_POLICY_SCHEME_SLH_DSA_SHA2_128S`. */
  readonly schemeId: UintLike;
  /** 1 or 2 daily keys per operation. */
  readonly signerCount: UintLike;
  /** The fee ceiling in wei, greater than zero. */
  readonly maxFeeWei: UintLike;
  /** The timelock of a large spend, in seconds: a `uint40` greater than zero. */
  readonly largeSpendDelay: UintLike;
  /** 1 to 32 asset caps, strictly ascending by token. */
  readonly assetCaps: readonly PqPolicyAssetCapParams[];
  /** Up to 256 counterparties, strictly ascending by `(token, action, counterparty)`. */
  readonly counterparties: readonly PqPolicyCounterpartyParams[];
}

/** The canonical form of a policy. */
export interface PqPolicyConfig {
  readonly entryPoint: Address;
  readonly aggregator: Address;
  readonly schemeId: number;
  readonly signerCount: number;
  readonly maxFeeWei: bigint;
  readonly largeSpendDelay: bigint;
  readonly assetCaps: readonly PqPolicyAssetCap[];
  readonly counterparties: readonly PqPolicyCounterparty[];
}

/** The outcome of `buildPqPolicyConfig`. */
export interface PqPolicyBuild {
  readonly config: PqPolicyConfig;
  /** `keccak256(abi.encode(AssetCap[]))`. */
  readonly assetCapsHash: Hex32;
  /** `keccak256(abi.encode(Counterparty[]))`. */
  readonly counterpartiesHash: Hex32;
  /** The eleven words of the policy commitment. */
  readonly encoding: Hex;
  /** `keccak256(encoding)`. */
  readonly policyHash: Hex32;
}

const POLICY_FIELDS: readonly string[] = [
  "entryPoint",
  "aggregator",
  "schemeId",
  "signerCount",
  "maxFeeWei",
  "largeSpendDelay",
  "assetCaps",
  "counterparties",
];

function readAssetCaps(value: unknown, name: string): PqPolicyAssetCap[] {
  const items = readPlainArray(value, name, PQ_POLICY_MAX_ASSETS);
  if (items.length === 0) {
    throw new CommitmentError(`${name} must have at least one asset cap`);
  }
  const caps: PqPolicyAssetCap[] = [];
  items.forEach((item, index) => {
    const label = `${name}[${index}]`;
    const record = readPlainObject(item, ["token", "dailyCap"], label, "an asset cap");
    const token = requireAddress(record["token"], `${label}.token`);
    const dailyCap = toUint(record["dailyCap"], 256, `${label}.dailyCap`);
    if (dailyCap === 0n) {
      throw new CommitmentError(`${label}.dailyCap must be greater than zero`);
    }
    const previous = caps[caps.length - 1];
    if (previous !== undefined && previous.token >= token) {
      throw new CommitmentError(`${name} must be strictly ascending by token: ${label} is out of order or a duplicate`);
    }
    caps.push({ token, dailyCap });
  });
  return caps;
}

function counterpartyKey(entry: { readonly token: Address; readonly action: Hex; readonly counterparty: Address }): Uint8Array {
  return concatBytes(requireBytes(entry.token, "token"), requireBytes(entry.action, "action"), requireBytes(entry.counterparty, "counterparty"));
}

function readCounterparties(value: unknown, name: string, caps: readonly PqPolicyAssetCap[]): PqPolicyCounterparty[] {
  const items = readPlainArray(value, name, PQ_POLICY_MAX_COUNTERPARTIES);
  const entries: PqPolicyCounterparty[] = [];
  let previous: Uint8Array | undefined;
  items.forEach((item, index) => {
    const label = `${name}[${index}]`;
    const record = readPlainObject(item, ["token", "action", "counterparty", "dailyCap"], label, "a counterparty");
    const token = requireAddress(record["token"], `${label}.token`);
    const action = requireAction(record["action"], `${label}.action`);
    checkTokenAction(token, action, label);
    const counterparty = requireNonZeroAddress(record["counterparty"], `${label}.counterparty`);
    const dailyCap = toUint(record["dailyCap"], 256, `${label}.dailyCap`);
    if (dailyCap === 0n) {
      throw new CommitmentError(`${label}.dailyCap must be greater than zero`);
    }
    if (action === PQ_POLICY_ACTION_APPROVE && dailyCap === UINT256_MAX) {
      throw new CommitmentError(`${label}.dailyCap must not be an unlimited approval`);
    }
    const asset = caps.find((cap) => cap.token === token);
    if (asset === undefined) {
      throw new CommitmentError(`${label}.token has no asset cap`);
    }
    if (dailyCap > asset.dailyCap) {
      throw new CommitmentError(`${label}.dailyCap is above the asset cap of its token`);
    }
    const entry = { token, action, counterparty, dailyCap };
    const key = counterpartyKey(entry);
    if (previous !== undefined && compareBytes(previous, key) >= 0) {
      throw new CommitmentError(
        `${name} must be strictly ascending by (token, action, counterparty): ${label} is out of order or a duplicate`,
      );
    }
    previous = key;
    entries.push(entry);
  });
  return entries;
}

/**
 * The canonical form of a policy, after every rule.
 *
 * Refused with `CommitmentError`: a zero or equal EntryPoint and aggregator; a scheme other than SLH-DSA; a signer
 * count other than 1 or 2; a zero fee ceiling or timelock; no asset cap; an unsorted or duplicated asset or
 * counterparty; a zero cap; a counterparty that is the zero address, whose token has no asset cap, whose cap is above
 * the asset cap, or whose `(token, action)` pair is neither native nor an ERC-20 `transfer` or `approve`; and an
 * unlimited approval cap.
 */
export function validatePqPolicyConfig(params: PqPolicyConfigParams): PqPolicyConfig {
  const record = readPlainObject(params, POLICY_FIELDS, "policy", "a post-quantum policy");
  const entryPoint = requireNonZeroAddress(record["entryPoint"], "policy.entryPoint");
  const aggregator = requireNonZeroAddress(record["aggregator"], "policy.aggregator");
  if (entryPoint === aggregator) {
    throw new CommitmentError("policy.aggregator must not be the EntryPoint");
  }
  const schemeId = requireSmallUint(record["schemeId"], 8, "policy.schemeId");
  if (schemeId !== PQ_POLICY_SCHEME_SLH_DSA_SHA2_128S) {
    throw new CommitmentError(`policy.schemeId must be ${PQ_POLICY_SCHEME_SLH_DSA_SHA2_128S}, got ${schemeId}`);
  }
  const signerCount = requireSmallUint(record["signerCount"], 8, "policy.signerCount");
  if (signerCount !== 1 && signerCount !== 2) {
    throw new CommitmentError(`policy.signerCount must be 1 or 2, got ${signerCount}`);
  }
  const maxFeeWei = toUint(record["maxFeeWei"], 256, "policy.maxFeeWei");
  if (maxFeeWei === 0n) {
    throw new CommitmentError("policy.maxFeeWei must be greater than zero");
  }
  const largeSpendDelay = requireDeadline(record["largeSpendDelay"], "policy.largeSpendDelay");
  const assetCaps = readAssetCaps(record["assetCaps"], "policy.assetCaps");
  const counterparties = readCounterparties(record["counterparties"], "policy.counterparties", assetCaps);
  return { entryPoint, aggregator, schemeId, signerCount, maxFeeWei, largeSpendDelay, assetCaps, counterparties };
}

function assetCapsHashOf(caps: readonly PqPolicyAssetCap[]): Hex32 {
  const words = caps.flatMap((cap) => [addressWord(cap.token), uintWord(cap.dailyCap)]);
  return bytesToHex(keccak_256(concatBytes(uintWord(0x20), uintWord(caps.length), ...words)));
}

function counterpartiesHashOf(entries: readonly PqPolicyCounterparty[]): Hex32 {
  const words = entries.flatMap((entry) => [
    addressWord(entry.token),
    bytes4Word(entry.action),
    addressWord(entry.counterparty),
    uintWord(entry.dailyCap),
  ]);
  return bytesToHex(keccak_256(concatBytes(uintWord(0x20), uintWord(entries.length), ...words)));
}

/** `keccak256(abi.encode(AssetCap[] caps))` with `AssetCap(address token, uint256 dailyCap)`, after the policy rules. */
export function hashPqPolicyAssetCaps(caps: readonly PqPolicyAssetCapParams[]): Hex32 {
  return assetCapsHashOf(readAssetCaps(caps, "caps"));
}

/**
 * `keccak256(abi.encode(Counterparty[] entries))` with `Counterparty(address token, bytes4 action, address
 * counterparty, uint256 dailyCap)`. Each entry's token must have a cap in `assetCaps`.
 */
export function hashPqPolicyCounterparties(
  entries: readonly PqPolicyCounterpartyParams[],
  assetCaps: readonly PqPolicyAssetCapParams[],
): Hex32 {
  return counterpartiesHashOf(readCounterparties(entries, "entries", readAssetCaps(assetCaps, "assetCaps")));
}

/**
 * Build the policy commitment:
 *
 *     policyHash = keccak256(abi.encode(PQ_POLICY_TAG, uint32 version, address entryPoint, address aggregator,
 *                                       uint8 schemeId, uint8 signerCount, uint256 maxFeeWei,
 *                                       uint40 largeSpendDelay, uint32 windowSeconds,
 *                                       bytes32 assetCapsHash, bytes32 counterpartiesHash))
 */
export function buildPqPolicyConfig(params: PqPolicyConfigParams): PqPolicyBuild {
  const config = validatePqPolicyConfig(params);
  const assetCapsHash = assetCapsHashOf(config.assetCaps);
  const counterpartiesHash = counterpartiesHashOf(config.counterparties);
  const encoding = concatBytes(
    bytes32Word(PQ_POLICY_TAG),
    uintWord(PQ_POLICY_VERSION),
    addressWord(config.entryPoint),
    addressWord(config.aggregator),
    uintWord(config.schemeId),
    uintWord(config.signerCount),
    uintWord(config.maxFeeWei),
    uintWord(config.largeSpendDelay),
    uintWord(PQ_POLICY_WINDOW_SECONDS),
    bytes32Word(assetCapsHash),
    bytes32Word(counterpartiesHash),
  );
  return {
    config,
    assetCapsHash,
    counterpartiesHash,
    encoding: bytesToHex(encoding),
    policyHash: bytesToHex(keccak_256(encoding)),
  };
}

/** `buildPqPolicyConfig(params).policyHash`. */
export function hashPqPolicyConfig(params: PqPolicyConfigParams): Hex32 {
  return buildPqPolicyConfig(params).policyHash;
}

// ---------------------------------------------------------------------------------------------------------------
// The rolling 24-hour caps.
// ---------------------------------------------------------------------------------------------------------------

/** A past spend of the account, at the `block.timestamp` it landed at. */
export interface PqPolicySpendRecordParams extends PqPolicySpendParams {
  readonly timestamp: UintLike;
}

/** The inputs of `evaluatePqPolicySpend`. */
export interface EvaluatePqPolicySpendParams {
  readonly policy: PqPolicyConfigParams;
  readonly spend: PqPolicySpendParams;
  /** Past spends, in any order; spends outside the window are ignored. At most `PQ_POLICY_MAX_HISTORY`. */
  readonly history: readonly PqPolicySpendRecordParams[];
  /** The `block.timestamp` the spend is expected to land at. */
  readonly now: UintLike;
  /** The end of an emergency freeze, inclusive; none when omitted. */
  readonly frozenUntil?: UintLike;
}

/** Why a daily spend is refused. */
export type PqPolicySpendReason =
  | "FROZEN"
  | "ASSET_NOT_ALLOWED"
  | "COUNTERPARTY_NOT_ALLOWED"
  | "ASSET_CAP_EXCEEDED"
  | "COUNTERPARTY_CAP_EXCEEDED";

/** The outcome of `evaluatePqPolicySpend`. */
export interface PqPolicySpendEvaluation {
  readonly allowed: boolean;
  /** Absent when the spend is allowed. */
  readonly reason?: PqPolicySpendReason;
  /** The earliest timestamp that counts: `max(0, now - PQ_POLICY_WINDOW_SECONDS + 1)`. */
  readonly windowStart: bigint;
  /** Everything moved or approved of the token within the window, before this spend. */
  readonly assetSpent: bigint;
  /** The asset cap of the token; zero when it has none. */
  readonly assetCap: bigint;
  readonly assetRemaining: bigint;
  /** Everything moved or approved to this `(token, action, counterparty)` within the window, before this spend. */
  readonly counterpartySpent: bigint;
  /** The counterparty cap; zero when it is not allowlisted. */
  readonly counterpartyCap: bigint;
  readonly counterpartyRemaining: bigint;
  /** True when the spend is refused only for a cap, so that it may go through `proposeLargeSpend`. */
  readonly requiresLargeSpend: boolean;
}

/**
 * Test one daily spend against the rolling 24-hour caps of a policy, exactly.
 *
 * A past spend at `timestamp` counts while `now - PQ_POLICY_WINDOW_SECONDS < timestamp <= now`; a record after `now`
 * is refused. The asset cap counts every movement of the token, approvals included, since an allowance can be pulled
 * at once; the counterparty cap counts its own `(token, action, counterparty)`. A spend exactly at a cap is allowed.
 * Checks run in order: freeze, asset, counterparty, asset cap, counterparty cap.
 */
export function evaluatePqPolicySpend(params: EvaluatePqPolicySpendParams): PqPolicySpendEvaluation {
  const record = readPlainObject(params, ["policy", "spend", "history", "now", "frozenUntil"], "params", "evaluatePqPolicySpend");
  const policy = validatePqPolicyConfig(record["policy"] as PqPolicyConfigParams);
  const spend = spendOf(readPlainObject(record["spend"], SPEND_FIELDS, "params.spend", "a spend"), "params.spend", false);
  const now = toUint(record["now"], UINT64_BITS, "params.now");
  const frozenUntil = record["frozenUntil"] === undefined ? undefined : toUint(record["frozenUntil"], UINT40_BITS, "params.frozenUntil");
  const window = BigInt(PQ_POLICY_WINDOW_SECONDS);
  const windowStart = now >= window ? now - window + 1n : 0n;

  let assetSpent = 0n;
  let counterpartySpent = 0n;
  readPlainArray(record["history"], "params.history", PQ_POLICY_MAX_HISTORY).forEach((item, index) => {
    const label = `params.history[${index}]`;
    const entry = readPlainObject(item, [...SPEND_FIELDS, "timestamp"], label, "a spend record");
    const past = spendOf(entry, label, true);
    const timestamp = toUint(entry["timestamp"], UINT64_BITS, `${label}.timestamp`);
    if (timestamp > now) {
      throw new CommitmentError(`${label}.timestamp is after params.now`);
    }
    if (timestamp < windowStart || past.token !== spend.token) {
      return;
    }
    assetSpent += past.amount;
    if (past.action === spend.action && past.counterparty === spend.counterparty) {
      counterpartySpent += past.amount;
    }
  });

  const asset = policy.assetCaps.find((cap) => cap.token === spend.token);
  const entry = policy.counterparties.find(
    (item) => item.token === spend.token && item.action === spend.action && item.counterparty === spend.counterparty,
  );
  const assetCap = asset?.dailyCap ?? 0n;
  const counterpartyCap = entry?.dailyCap ?? 0n;
  const remaining = (cap: bigint, spent: bigint): bigint => (cap > spent ? cap - spent : 0n);
  const base = {
    windowStart,
    assetSpent,
    assetCap,
    assetRemaining: remaining(assetCap, assetSpent),
    counterpartySpent,
    counterpartyCap,
    counterpartyRemaining: remaining(counterpartyCap, counterpartySpent),
  };
  let reason: PqPolicySpendReason | undefined;
  if (frozenUntil !== undefined && now <= frozenUntil) reason = "FROZEN";
  else if (asset === undefined) reason = "ASSET_NOT_ALLOWED";
  else if (entry === undefined) reason = "COUNTERPARTY_NOT_ALLOWED";
  else if (assetSpent + spend.amount > assetCap) reason = "ASSET_CAP_EXCEEDED";
  else if (counterpartySpent + spend.amount > counterpartyCap) reason = "COUNTERPARTY_CAP_EXCEEDED";
  if (reason === undefined) {
    return { allowed: true, ...base, requiresLargeSpend: false };
  }
  return {
    allowed: false,
    reason,
    ...base,
    requiresLargeSpend: reason === "ASSET_CAP_EXCEEDED" || reason === "COUNTERPARTY_CAP_EXCEEDED",
  };
}

// ---------------------------------------------------------------------------------------------------------------
// The fee ceiling.
// ---------------------------------------------------------------------------------------------------------------

/** The inputs of `evaluatePqPolicyFee`. */
export interface PqPolicyFeeParams {
  /** The high half of `accountGasLimits`: a `uint128`. */
  readonly verificationGasLimit: UintLike;
  /** The low half of `accountGasLimits`: a `uint128`. */
  readonly callGasLimit: UintLike;
  /** A `uint256`. */
  readonly preVerificationGas: UintLike;
  /** The low half of `gasFees`: a `uint128`. */
  readonly maxFeePerGas: UintLike;
  /** The ceiling of the policy, greater than zero. */
  readonly maxFeeWei: UintLike;
}

/** The outcome of the fee test. */
export interface PqPolicyFeeEvaluation {
  /** `(verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas`, exactly, unbounded. */
  readonly requiredFeeWei: bigint;
  readonly maxFeeWei: bigint;
  /** True when `requiredFeeWei <= maxFeeWei`: a fee exactly at the ceiling is allowed. */
  readonly allowed: boolean;
  readonly reason?: "FEE_CAP_EXCEEDED";
}

function feeOf(verificationGasLimit: bigint, callGasLimit: bigint, preVerificationGas: bigint, maxFeePerGas: bigint, maxFeeWei: bigint): PqPolicyFeeEvaluation {
  if (maxFeeWei === 0n) {
    throw new CommitmentError("maxFeeWei must be greater than zero");
  }
  const requiredFeeWei = (verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas;
  return requiredFeeWei <= maxFeeWei
    ? { requiredFeeWei, maxFeeWei, allowed: true }
    : { requiredFeeWei, maxFeeWei, allowed: false, reason: "FEE_CAP_EXCEEDED" };
}

/**
 * Test the most that an operation may pay against the fee ceiling: `(verificationGasLimit + callGasLimit +
 * preVerificationGas) * maxFeePerGas <= maxFeeWei`, on unbounded integers, so no overflow can allow a fee.
 */
export function evaluatePqPolicyFee(params: PqPolicyFeeParams): PqPolicyFeeEvaluation {
  const record = readPlainObject(
    params,
    ["verificationGasLimit", "callGasLimit", "preVerificationGas", "maxFeePerGas", "maxFeeWei"],
    "params",
    "the fee test",
  );
  return feeOf(
    toUint(record["verificationGasLimit"], UINT128_BITS, "params.verificationGasLimit"),
    toUint(record["callGasLimit"], UINT128_BITS, "params.callGasLimit"),
    toUint(record["preVerificationGas"], 256, "params.preVerificationGas"),
    toUint(record["maxFeePerGas"], UINT128_BITS, "params.maxFeePerGas"),
    toUint(record["maxFeeWei"], 256, "params.maxFeeWei"),
  );
}

/** The inputs of `evaluatePqPolicyUserOpFee`. */
export interface EvaluatePqPolicyUserOpFeeParams {
  readonly userOp: PackedUserOperation;
  readonly maxFeeWei: UintLike;
}

/**
 * `evaluatePqPolicyFee` over the packed limits of a user operation. An operation with a paymaster is refused with
 * `CommitmentError` (`PaymasterNotAllowed`): the account pays its own fee, so the ceiling bounds it.
 */
export function evaluatePqPolicyUserOpFee(params: EvaluatePqPolicyUserOpFeeParams): PqPolicyFeeEvaluation {
  const record = readPlainObject(params, ["userOp", "maxFeeWei"], "params", "the fee test");
  const op = readUserOperation(record["userOp"], "params.userOp");
  if (op.paymasterAndData !== "0x") {
    throw new CommitmentError("params.userOp must not use a paymaster (PaymasterNotAllowed)");
  }
  const limits = new AbiReader(requireBytes(op.accountGasLimits, "accountGasLimits", WORD_LENGTH), "accountGasLimits").big(0);
  const fees = new AbiReader(requireBytes(op.gasFees, "gasFees", WORD_LENGTH), "gasFees").big(0);
  const mask = (1n << 128n) - 1n;
  return feeOf(limits >> 128n, limits & mask, op.preVerificationGas, fees & mask, toUint(record["maxFeeWei"], 256, "params.maxFeeWei"));
}

// ---------------------------------------------------------------------------------------------------------------
// Large spends.
// ---------------------------------------------------------------------------------------------------------------

/** The arguments of `proposeLargeSpend`, as given by a caller. */
export interface PqProposeLargeSpendParams extends PqPolicySpendParams {
  /** The first second at which the spend may execute: a `uint40`, not zero. */
  readonly executeAfter: UintLike;
  /** The last second at which it may execute: a `uint40` above `executeAfter`. */
  readonly expiresAt: UintLike;
  /** Distinguishes otherwise equal proposals, 32 bytes. */
  readonly salt: BytesLike;
}

/** The canonical arguments of `proposeLargeSpend`. */
export interface PqProposeLargeSpend extends PqPolicySpend {
  readonly executeAfter: bigint;
  readonly expiresAt: bigint;
  readonly salt: Hex32;
}

/** The options of a proposal: the current time and the timelock of the policy. */
export interface PqLargeSpendOptions extends PqTimeOptions {
  /** When given with `now`, `executeAfter` must be at least `now + largeSpendDelay`. */
  readonly largeSpendDelay?: UintLike;
}

const PROPOSE_FIELDS: readonly string[] = [...SPEND_FIELDS, "executeAfter", "expiresAt", "salt"];

function proposalOf(record: Snapshot, name: string): PqProposeLargeSpend {
  const spend = spendOf(record, name, false);
  const executeAfter = requireDeadline(record["executeAfter"], `${name}.executeAfter`);
  const expiresAt = requireDeadline(record["expiresAt"], `${name}.expiresAt`);
  if (expiresAt <= executeAfter) {
    throw new CommitmentError(`${name}.expiresAt must be after ${name}.executeAfter`);
  }
  return { ...spend, executeAfter, expiresAt, salt: requireWord(record["salt"], `${name}.salt`) };
}

function checkProposalTime(proposal: PqProposeLargeSpend, options: unknown): void {
  const record = readNow(options, ["now", "largeSpendDelay"]);
  const now = optionalTime(record, "now");
  const delay = record["largeSpendDelay"] === undefined ? undefined : toUint(record["largeSpendDelay"], UINT40_BITS, "options.largeSpendDelay");
  if (delay !== undefined && now === undefined) {
    throw new CodecError("options.largeSpendDelay requires options.now");
  }
  if (now === undefined) {
    return;
  }
  if (proposal.executeAfter <= now) {
    throw new CommitmentError("executeAfter must be in the future");
  }
  if (delay !== undefined && proposal.executeAfter < now + delay) {
    throw new CommitmentError("executeAfter is earlier than now + largeSpendDelay");
  }
}

/** The inputs of `hashPqLargeSpendProposal`: the proposal and the account and chain it is bound to. */
export interface PqLargeSpendProposalParams extends PqProposeLargeSpendParams {
  readonly account: string;
  readonly chainId: UintLike;
}

/**
 * The identifier of a proposal:
 *
 *     keccak256(abi.encode(PQ_LARGE_SPEND_TAG, account, chainId, token, action, counterparty, amount,
 *                          executeAfter, expiresAt, salt))
 */
export function hashPqLargeSpendProposal(params: PqLargeSpendProposalParams): Hex32 {
  const record = readPlainObject(params, [...PROPOSE_FIELDS, "account", "chainId"], "params", "a large spend proposal");
  const account = requireNonZeroAddress(record["account"], "params.account");
  const chainId = toUint(record["chainId"], 256, "params.chainId");
  if (chainId === 0n) {
    throw new CommitmentError("params.chainId must be at least 1");
  }
  const proposal = proposalOf(record, "params");
  return bytesToHex(
    keccak_256(
      concatBytes(
        bytes32Word(PQ_LARGE_SPEND_TAG),
        addressWord(account),
        uintWord(chainId),
        addressWord(proposal.token),
        bytes4Word(proposal.action),
        addressWord(proposal.counterparty),
        uintWord(proposal.amount),
        uintWord(proposal.executeAfter),
        uintWord(proposal.expiresAt),
        bytes32Word(proposal.salt),
      ),
    ),
  );
}

/** The state of a proposal at a given time. */
export type PqLargeSpendStatus = "pending" | "executable" | "expired";

/** `pending` before `executeAfter`, `executable` while `executeAfter <= now <= expiresAt`, `expired` after. */
export function pqLargeSpendStatus(params: { readonly executeAfter: UintLike; readonly expiresAt: UintLike; readonly now: UintLike }): PqLargeSpendStatus {
  const record = readPlainObject(params, ["executeAfter", "expiresAt", "now"], "params", "a proposal window");
  const executeAfter = requireDeadline(record["executeAfter"], "params.executeAfter");
  const expiresAt = requireDeadline(record["expiresAt"], "params.expiresAt");
  if (expiresAt <= executeAfter) {
    throw new CommitmentError("params.expiresAt must be after params.executeAfter");
  }
  const now = toUint(record["now"], UINT64_BITS, "params.now");
  if (now < executeAfter) return "pending";
  return now <= expiresAt ? "executable" : "expired";
}

// ---------------------------------------------------------------------------------------------------------------
// Calldata.
// ---------------------------------------------------------------------------------------------------------------

/** The arguments of `dailySpend`, as given by a caller. */
export interface PqDailySpendParams extends PqPolicySpendParams {
  /** The position of the spend in its sequence: a `uint64`. */
  readonly nonce: UintLike;
  /** The last second at which the spend holds: a `uint40`, not zero. */
  readonly validUntil: UintLike;
}

/** The canonical arguments of `dailySpend`. */
export interface PqDailySpend extends PqPolicySpend {
  readonly nonce: bigint;
  readonly validUntil: bigint;
}

/** One decoded call of `GlauxPqPolicyModule`. */
export type PqPolicyCall =
  | { readonly method: "dailySpend"; readonly args: PqDailySpend }
  | { readonly method: "proposeLargeSpend"; readonly args: PqProposeLargeSpend }
  | { readonly method: "executeLargeSpend"; readonly args: { readonly proposalId: Hex32 } }
  | { readonly method: "cancelLargeSpend"; readonly args: { readonly proposalId: Hex32 } }
  | { readonly method: "emergencyFreeze"; readonly args: { readonly frozenUntil: bigint } }
  | { readonly method: "revokeDailyAllowance"; readonly args: { readonly token: Address; readonly spender: Address } };

function calldata(method: PqPolicyMethod, words: readonly Uint8Array[]): Hex {
  return bytesToHex(concatBytes(requireBytes(PQ_POLICY_SELECTORS[method], "selector", 4), ...words));
}

function spendWords(spend: PqPolicySpend): Uint8Array[] {
  return [addressWord(spend.token), bytes4Word(spend.action), addressWord(spend.counterparty), uintWord(spend.amount)];
}

function dailySpendOf(record: Snapshot, name: string): PqDailySpend {
  return {
    ...spendOf(record, name, false),
    nonce: toUint(record["nonce"], UINT64_BITS, `${name}.nonce`),
    validUntil: requireDeadline(record["validUntil"], `${name}.validUntil`),
  };
}

/**
 * `dailySpend(token, action, counterparty, amount, nonce, validUntil)`. With `options.now`, a spend whose
 * `validUntil` is before `now` is refused as expired (`validUntil` itself is still valid).
 */
export function encodePqDailySpendCalldata(params: PqDailySpendParams, options?: PqTimeOptions): Hex {
  const spend = dailySpendOf(readPlainObject(params, [...SPEND_FIELDS, "nonce", "validUntil"], "params", "dailySpend"), "params");
  const now = optionalTime(readNow(options, ["now"]), "now");
  if (now !== undefined && spend.validUntil < now) {
    throw new CommitmentError("params.validUntil is in the past (Expired)");
  }
  return calldata("dailySpend", [...spendWords(spend), uintWord(spend.nonce), uintWord(spend.validUntil)]);
}

/**
 * `proposeLargeSpend(token, action, counterparty, amount, executeAfter, expiresAt, salt)`. With `options.now`, the
 * spend must start in the future, and with `options.largeSpendDelay` too, no earlier than `now + largeSpendDelay`.
 */
export function encodePqProposeLargeSpendCalldata(params: PqProposeLargeSpendParams, options?: PqLargeSpendOptions): Hex {
  const proposal = proposalOf(readPlainObject(params, PROPOSE_FIELDS, "params", "proposeLargeSpend"), "params");
  checkProposalTime(proposal, options);
  return calldata("proposeLargeSpend", [
    ...spendWords(proposal),
    uintWord(proposal.executeAfter),
    uintWord(proposal.expiresAt),
    bytes32Word(proposal.salt),
  ]);
}

function requireProposalId(value: unknown, name: string): Hex32 {
  const id = requireWord(value, name);
  if (id === ZERO_WORD) {
    throw new CommitmentError(`${name} must not be zero`);
  }
  return id;
}

/** `executeLargeSpend(proposalId)`; the identifier must not be zero. */
export function encodePqExecuteLargeSpendCalldata(proposalId: BytesLike): Hex {
  return calldata("executeLargeSpend", [bytes32Word(requireProposalId(proposalId, "proposalId"))]);
}

/** `cancelLargeSpend(proposalId)`; the identifier must not be zero. */
export function encodePqCancelLargeSpendCalldata(proposalId: BytesLike): Hex {
  return calldata("cancelLargeSpend", [bytes32Word(requireProposalId(proposalId, "proposalId"))]);
}

/** `emergencyFreeze(frozenUntil)`: a `uint40`, not zero, and after `options.now` when it is given. */
export function encodePqEmergencyFreezeCalldata(frozenUntil: UintLike, options?: PqTimeOptions): Hex {
  const until = requireDeadline(frozenUntil, "frozenUntil");
  const now = optionalTime(readNow(options, ["now"]), "now");
  if (now !== undefined && until <= now) {
    throw new CommitmentError("frozenUntil must be in the future");
  }
  return calldata("emergencyFreeze", [uintWord(until)]);
}

/** The arguments of `revokeDailyAllowance`. */
export interface PqRevokeDailyAllowanceParams {
  /** The ERC-20 token, not the zero address. */
  readonly token: string;
  /** The spender whose allowance is cleared, not the zero address. */
  readonly spender: string;
}

function revokeOf(record: Snapshot, name: string): { readonly token: Address; readonly spender: Address } {
  return {
    token: requireNonZeroAddress(record["token"], `${name}.token`),
    spender: requireNonZeroAddress(record["spender"], `${name}.spender`),
  };
}

/** `revokeDailyAllowance(token, spender)`: sets the allowance of `spender` over `token` to zero. */
export function encodePqRevokeDailyAllowanceCalldata(params: PqRevokeDailyAllowanceParams): Hex {
  const args = revokeOf(readPlainObject(params, ["token", "spender"], "params", "revokeDailyAllowance"), "params");
  return calldata("revokeDailyAllowance", [addressWord(args.token), addressWord(args.spender)]);
}

const ARGUMENT_WORDS: Readonly<Record<PqPolicyMethod, number>> = Object.freeze({
  dailySpend: 6,
  proposeLargeSpend: 7,
  executeLargeSpend: 1,
  cancelLargeSpend: 1,
  emergencyFreeze: 1,
  revokeDailyAllowance: 2,
});

/**
 * Decode calldata of `GlauxPqPolicyModule`.
 *
 * The selector must be one of `PQ_POLICY_SELECTORS`, the length exactly that of its static arguments, and every word
 * canonical (clean high bits of addresses and integers, clean low bytes of `bytes4`). The decoded arguments are held
 * to the same rules as the encoders, without a time context.
 */
export function decodePqPolicyCalldata(data: BytesLike): PqPolicyCall {
  const bytes = requireBytes(data, "calldata");
  if (bytes.length < 4) {
    throw new CodecError("calldata is shorter than a selector");
  }
  const selector = bytesToHex(bytes.subarray(0, 4));
  const method = (Object.keys(PQ_POLICY_SELECTORS) as PqPolicyMethod[]).find((name) => PQ_POLICY_SELECTORS[name] === selector);
  if (method === undefined) {
    throw new CodecError(`calldata selector ${selector} is not an entry point of GlauxPqPolicyModule`);
  }
  const expected = 4 + WORD_LENGTH * ARGUMENT_WORDS[method];
  if (bytes.length !== expected) {
    throw new CodecError(`calldata of ${method} must be ${expected} bytes, got ${bytes.length}`);
  }
  const reader = new AbiReader(bytes.subarray(4), "calldata");
  const at = (index: number): number => WORD_LENGTH * index;
  const spendRecord = (): Record<string, unknown> => ({
    token: reader.address(at(0), "token"),
    action: reader.bytes4(at(1), "action"),
    counterparty: reader.address(at(2), "counterparty"),
    amount: reader.big(at(3)),
  });
  switch (method) {
    case "dailySpend":
      return {
        method,
        args: dailySpendOf(
          { ...spendRecord(), nonce: reader.uint(at(4), UINT64_BITS, "nonce"), validUntil: reader.uint(at(5), UINT40_BITS, "validUntil") },
          "calldata",
        ),
      };
    case "proposeLargeSpend":
      return {
        method,
        args: proposalOf(
          {
            ...spendRecord(),
            executeAfter: reader.uint(at(4), UINT40_BITS, "executeAfter"),
            expiresAt: reader.uint(at(5), UINT40_BITS, "expiresAt"),
            salt: reader.bytes32(at(6)),
          },
          "calldata",
        ),
      };
    case "executeLargeSpend":
    case "cancelLargeSpend":
      return { method, args: { proposalId: requireProposalId(reader.bytes32(0), "calldata.proposalId") } };
    case "emergencyFreeze":
      return { method, args: { frozenUntil: requireDeadline(reader.uint(0, UINT40_BITS, "frozenUntil"), "calldata.frozenUntil") } };
    case "revokeDailyAllowance":
      return { method, args: revokeOf({ token: reader.address(at(0), "token"), spender: reader.address(at(1), "spender") }, "calldata") };
  }
}
