// SPDX-License-Identifier: MIT

/**
 * The daily authorization of `GlauxPqDailyModule` and the fee ceiling that a wallet applies before it asks for one.
 *
 * Every encoding follows `GlauxPqDailyModule` byte for byte:
 *
 *     gasHash       = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))
 *     paymasterHash = keccak256(paymasterAndData)
 *     callsHash  = keccak256(abi.encode(DailyCall[] calls))
 *     limitsHash = keccak256(abi.encode(DailyAssetLimit[] limits))
 *     structHash = keccak256(abi.encode(DAILY_AUTH_TYPEHASH, account, chainId, moduleEpoch, signerGeneration, nonce,
 *                                       callsHash, limitsHash, policyHash, gasHash, paymasterHash, maxFeeWei, validUntil))
 *     digest     = keccak256(0x19 || 0x01 || DAILY_DOMAIN_SEPARATOR || structHash)
 *     callData   = executeDaily(DailyPayload(nonce, validUntil, maxFeeWei, calls, limits))
 *
 * The digest binds the packed gas fields and final paymaster data. The account gas fields must fit `maxFeeWei`
 * in either funding mode. Self-funded operations debit that worst-case fee against the fixed-period budget.
 *
 * `encodeDailyAuthorization` and `hashDailyAuthorization` give the struct encoding and the EIP-712 digest, under a
 * domain of their own, so a signature over it cannot be replayed as any other Glaux message. `evaluateFeeCap` is the
 * exact fee test of the wallet: a transaction whose estimated fee is above the ceiling, three US dollars by default,
 * is deferred.
 *
 * Nothing here signs, sends or reads the chain.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  WORD_LENGTH,
  bytesToHex,
  bytesToUint,
  concatBytes,
  toUint,
} from "./bytes.js";
import { ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { CodecError, CommitmentError, GlauxError } from "./errors.js";
import {
  type Snapshot,
  addressWord,
  bytes32Word,
  bytes4Word,
  bytesTail,
  gasHashOf,
  hashText,
  maxOperationFeeOf,
  readPaymasterAndData,
  readPlainArray,
  readPlainObject,
  requireAddress,
  requireBytes,
  requireSmallUint,
  requireWord,
  selectorOf,
  uintWord,
} from "./strict.js";
import { requireChainId, requireValidUntil } from "./support.js";

/** The largest `uint256`. */
const UINT256_MAX = (1n << 256n) - 1n;

/** The longest array read before its length is judged: a bound on work, not a rule of the module. */
const READ_BOUND = 64;

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------

/** Name of the EIP-712 domain of a daily authorization. */
export const DAILY_AUTHORIZATION_DOMAIN_NAME = "GlauxDailyAuthorization";
/** Version of the EIP-712 domain of a daily authorization. */
export const DAILY_AUTHORIZATION_DOMAIN_VERSION = "1";
/** The EIP-712 type string of a daily authorization: the preimage of `DAILY_AUTH_TYPEHASH` of the module. */
export const DAILY_AUTHORIZATION_TYPE =
  "DailyAuthorization(address account,uint256 chainId,uint32 moduleEpoch,uint64 signerGeneration,uint256 nonce," +
  "bytes32 callsHash,bytes32 limitsHash,bytes32 policyHash,bytes32 gasHash,bytes32 paymasterHash," +
  "uint256 maxFeeWei,uint48 validUntil)";

/** `keccak256` of `DAILY_AUTHORIZATION_TYPE`: `DAILY_AUTH_TYPEHASH` of the module. */
export const DAILY_AUTHORIZATION_TYPEHASH: Hex32 = hashText(DAILY_AUTHORIZATION_TYPE);

/**
 * `keccak256(abi.encode(keccak256("EIP712Domain(string name,string version)"), keccak256(name), keccak256(version)))`:
 * `DAILY_DOMAIN_SEPARATOR` of the module.
 *
 * The domain carries neither a chain nor a contract: `account` and `chainId` are members of the struct, so every
 * commitment is bound to them whatever the wallet that shows it.
 */
export const DAILY_AUTHORIZATION_DOMAIN_SEPARATOR: Hex32 = bytesToHex(
  keccak_256(
    concatBytes(
      bytes32Word(hashText("EIP712Domain(string name,string version)")),
      bytes32Word(hashText(DAILY_AUTHORIZATION_DOMAIN_NAME)),
      bytes32Word(hashText(DAILY_AUTHORIZATION_DOMAIN_VERSION)),
    ),
  ),
);

/** `MAX_SIGNERS`: the most key ids of a signer set. */
export const DAILY_MAX_SIGNERS = 4;
/** `MAX_RULES`: the most installed rules, and so the most signed limits of one authorization. */
export const DAILY_MAX_RULES = 16;
/** `MAX_CALLS`: the most calls of one authorization. */
export const DAILY_MAX_CALLS = 8;

/** The action of a native ether leg: the zero selector, with the zero token. */
export const DAILY_NATIVE_ACTION: Hex = "0x00000000";
/** `transfer(address,uint256)`. */
export const DAILY_TRANSFER_SELECTOR: Hex = "0xa9059cbb";
/** `approve(address,uint256)`. */
export const DAILY_APPROVE_SELECTOR: Hex = "0x095ea7b3";

/** The ABI tuple of `DailyCall`. */
export const DAILY_CALL_ABI = "(address,uint256,bytes)";
/** The ABI tuple of `DailyAssetLimit`. */
export const DAILY_ASSET_LIMIT_ABI = "(address,bytes4,address,uint256)";
/** The ABI tuple of `DailyRule`. */
export const DAILY_RULE_ABI = "(address,bytes4,address,uint256,uint256)";
/** The ABI tuple of `DailyPayload`. */
export const DAILY_PAYLOAD_ABI = `(uint64,uint40,uint256,${DAILY_CALL_ABI}[],${DAILY_ASSET_LIMIT_ABI}[])`;
/** The ABI tuple of `DailyAuthorization`. */
export const DAILY_AUTHORIZATION_ABI = "(address,uint256,uint32,uint64,uint256,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,uint48)";
/** The ABI tuple of `DailyConfig`. */
export const DAILY_CONFIG_ABI = "(address,address,uint32,uint256,uint256,uint256,uint256)";

/** The functions of `GlauxPqDailyModule` that a wallet, a prover or an indexer calls. */
export const DAILY_SIGNATURES = Object.freeze({
  executeDaily: `executeDaily(${DAILY_PAYLOAD_ABI})`,
  setDailySigners: "setDailySigners(bytes32[])",
  dailyAuthorization: "dailyAuthorization(bytes,bytes32,uint256,bytes32,bytes)",
  policyHash: "policyHash()",
  hashDailyAuthorization: `hashDailyAuthorization(${DAILY_AUTHORIZATION_ABI})`,
  installedRules: "installedRules()",
  DAILY_AUTH_TYPEHASH: "DAILY_AUTH_TYPEHASH()",
  DAILY_DOMAIN_SEPARATOR: "DAILY_DOMAIN_SEPARATOR()",
  MAX_FEE_WEI: "MAX_FEE_WEI()",
  MAX_PERIOD_FEE_WEI: "MAX_PERIOD_FEE_WEI()",
} as const);

/** The selector of each function of `DAILY_SIGNATURES`. */
export const DAILY_SELECTORS: Readonly<Record<keyof typeof DAILY_SIGNATURES, Hex>> = Object.freeze(
  Object.fromEntries(Object.entries(DAILY_SIGNATURES).map(([name, signature]) => [name, selectorOf(signature)])) as Record<
    keyof typeof DAILY_SIGNATURES,
    Hex
  >,
);

/** The custom errors of `GlauxPqDailyModule`. */
export const DAILY_ERROR_SIGNATURES = Object.freeze({
  Unauthorized: "Unauthorized()",
  InvalidConfig: "InvalidConfig()",
  InvalidOperation: "InvalidOperation()",
  NotConfigured: "NotConfigured()",
  FeeCapExceeded: "FeeCapExceeded()",
  InvalidLimits: "InvalidLimits()",
  UnsupportedCall: "UnsupportedCall()",
  NotAllowed: "NotAllowed()",
  LimitExceeded: "LimitExceeded()",
  InvalidTicket: "InvalidTicket()",
  PeriodLimitExceeded: "PeriodLimitExceeded()",
  ApprovalOutstanding: "ApprovalOutstanding()",
  CallFailed: "CallFailed(uint256)",
  InvalidSignerSet: "InvalidSignerSet()",
  Overflow: "Overflow()",
  NoModule: "NoModule()",
} as const);

/** The selector of each custom error of `GlauxPqDailyModule`. */
export const DAILY_ERROR_SELECTORS: Readonly<Record<keyof typeof DAILY_ERROR_SIGNATURES, Hex>> = Object.freeze(
  Object.fromEntries(
    Object.entries(DAILY_ERROR_SIGNATURES).map(([name, signature]) => [name, selectorOf(signature)]),
  ) as Record<keyof typeof DAILY_ERROR_SIGNATURES, Hex>,
);

// ---------------------------------------------------------------------------------------------------------------
// The gas fields.
// ---------------------------------------------------------------------------------------------------------------

/** The packed gas fields of a user operation, which the digest binds. */
export interface DailyGasParams {
  /** `verificationGasLimit (high 128 bits) || callGasLimit (low 128 bits)`, 32 bytes. */
  readonly accountGasLimits: BytesLike;
  /** `preVerificationGas`: a `uint256`. */
  readonly preVerificationGas: UintLike;
  /** `maxPriorityFeePerGas (high 128 bits) || maxFeePerGas (low 128 bits)`, 32 bytes. */
  readonly gasFees: BytesLike;
}

interface DailyGas {
  readonly accountGasLimits: Hex32;
  readonly preVerificationGas: bigint;
  readonly gasFees: Hex32;
}

const GAS_FIELDS: readonly string[] = ["accountGasLimits", "preVerificationGas", "gasFees"];

function readGas(record: Snapshot, name: string): DailyGas {
  return {
    accountGasLimits: requireWord(record["accountGasLimits"], `${name}.accountGasLimits`),
    preVerificationGas: toUint(record["preVerificationGas"], 256, `${name}.preVerificationGas`),
    gasFees: requireWord(record["gasFees"], `${name}.gasFees`),
  };
}

/**
 * `gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))`: the commitment of a daily
 * authorization to the gas fields of its user operation, exactly as they stand in the `PackedUserOperation`.
 */
export function hashDailyGas(params: DailyGasParams): Hex32 {
  const gas = readGas(readPlainObject(params, GAS_FIELDS, "params", "the gas fields"), "params");
  return gasHashOf(gas.accountGasLimits, gas.preVerificationGas, gas.gasFees);
}

// ---------------------------------------------------------------------------------------------------------------
// The daily authorization.
// ---------------------------------------------------------------------------------------------------------------

/** The fields of a daily authorization, in the order of the `DailyAuthorization` struct. */
export interface DailyAuthorizationParams {
  /** The account that the authorization spends from: 20 bytes of hex text, lowercase or with a valid EIP-55 checksum. */
  readonly account: string;
  /** The chain of the account: at least 1. */
  readonly chainId: UintLike;
  /** The module epoch of the account: a `uint32`. */
  readonly moduleEpoch: UintLike;
  /** The authority generation of the signer set: a `uint64`, advanced by every `setDailySigners`. */
  readonly signerGeneration: UintLike;
  /** The EntryPoint nonce of the operation. The payload carries it as a `uint64`, so its nonce key is zero. */
  readonly nonce: UintLike;
  /** `hashDailyCalls(calls)`, 32 bytes. */
  readonly callsHash: BytesLike;
  /** `hashDailyAssetLimits(limits)`, 32 bytes. */
  readonly limitsHash: BytesLike;
  /** `policyHash()` of the module: its pinned identities and rules under the current generation, 32 bytes. */
  readonly policyHash: BytesLike;
  /** `hashDailyGas(...)` of the user operation, 32 bytes. */
  readonly gasHash: BytesLike;
  /** Keccak-256 of the full packed paymaster data, including the hash of empty bytes for self-funded operations. */
  readonly paymasterHash: BytesLike;
  /** The most that the operation may pay in fees, in wei: a `uint256`, at most `MAX_FEE_WEI` of the module. */
  readonly maxFeeWei: UintLike;
  /** The last second at which the authorization holds. The payload carries it as a `uint40` that is not zero. */
  readonly validUntil: UintLike;
}

const DAILY_AUTHORIZATION_FIELDS: readonly string[] = [
  "account",
  "chainId",
  "moduleEpoch",
  "signerGeneration",
  "nonce",
  "callsHash",
  "limitsHash",
  "policyHash",
  "gasHash",
  "paymasterHash",
  "maxFeeWei",
  "validUntil",
];

/** The thirteen words of `abi.encode(DAILY_AUTH_TYPEHASH, authorization)`. */
function authorizationWords(params: unknown): Uint8Array {
  const record = readPlainObject(params, DAILY_AUTHORIZATION_FIELDS, "params", "a daily authorization");
  const word = (field: string): Uint8Array => bytes32Word(requireWord(record[field], `params.${field}`));
  return concatBytes(
    bytes32Word(DAILY_AUTHORIZATION_TYPEHASH),
    addressWord(requireAddress(record["account"], "params.account")),
    uintWord(requireChainId(record["chainId"], "params.chainId")),
    uintWord(toUint(record["moduleEpoch"], 32, "params.moduleEpoch")),
    uintWord(toUint(record["signerGeneration"], 64, "params.signerGeneration")),
    uintWord(toUint(record["nonce"], 64, "params.nonce")),
    word("callsHash"),
    word("limitsHash"),
    word("policyHash"),
    word("gasHash"),
    word("paymasterHash"),
    uintWord(toUint(record["maxFeeWei"], 256, "params.maxFeeWei")),
    uintWord(requireValidUntil(record["validUntil"], "params.validUntil")),
  );
}

/**
 * The struct encoding of a daily authorization: `abi.encode(DAILY_AUTH_TYPEHASH, account, chainId, moduleEpoch,
 * signerGeneration, nonce, callsHash, limitsHash, policyHash, gasHash, paymasterHash, maxFeeWei, validUntil)`.
 *
 * Every field is checked before anything is encoded, and a field that the struct does not have is refused. Anything
 * out of range is a `CodecError`. The input must be a plain object: an instance of a class, an object with a foreign
 * prototype, an accessor and an inherited field are refused.
 */
export function encodeDailyAuthorization(params: DailyAuthorizationParams): Hex {
  return bytesToHex(authorizationWords(params));
}

/**
 * The digest that the signers approve: `keccak256(0x19 || 0x01 || DAILY_AUTHORIZATION_DOMAIN_SEPARATOR ||
 * keccak256(encodeDailyAuthorization(params)))`, as `hashDailyAuthorization` of the module answers it.
 */
export function hashDailyAuthorization(params: DailyAuthorizationParams): Hex32 {
  const structHash = keccak_256(authorizationWords(params));
  return bytesToHex(
    keccak_256(concatBytes(new Uint8Array([0x19, 0x01]), bytes32Word(DAILY_AUTHORIZATION_DOMAIN_SEPARATOR), structHash)),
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

const FEE_CAP_FIELDS: readonly string[] = ["maxFeeUsd", "ethUsd", "executionGas", "gasPriceGwei", "l1DataFeeWei"];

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
  const record = readPlainObject(params, FEE_CAP_FIELDS, "params", "the fee test");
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

/** One call of a daily authorization (`DailyCall` of the module), in execution order. */
export interface DailyAuthorizedCall {
  /** The callee: 20 bytes of hex text, lowercase or with a valid EIP-55 checksum. */
  readonly target: string;
  /** The value sent with the call, in wei: a `uint256`. */
  readonly value: UintLike;
  /** The calldata of the call: empty for native ether, or exactly `transfer` or `approve` of an ERC-20 token. */
  readonly data: BytesLike;
}

/** One signed limit of a daily authorization (`DailyAssetLimit` of the module). */
export interface DailyAssetLimit {
  /** The token, or the zero address for native ether. */
  readonly token: string;
  /** `DAILY_NATIVE_ACTION` with the zero token; `DAILY_TRANSFER_SELECTOR` or `DAILY_APPROVE_SELECTOR` with a token. */
  readonly action: BytesLike;
  /** The recipient of a transfer or the spender of an approval: not the zero address. */
  readonly counterparty: string;
  /** The most that the calls of the authorization may move under this limit: a `uint256` above zero. */
  readonly maxAmount: UintLike;
}

interface Call {
  readonly target: Hex;
  readonly value: bigint;
  readonly data: Uint8Array;
}

interface Limit {
  readonly token: Hex;
  readonly action: Hex;
  readonly counterparty: Hex;
  readonly maxAmount: bigint;
}

function readSignerSet(keyIds: unknown, name: string): readonly Hex32[] {
  const items = readPlainArray(keyIds, name, READ_BOUND);
  if (items.length < 1 || items.length > DAILY_MAX_SIGNERS) {
    throw new CodecError(`${name} must have 1 to ${DAILY_MAX_SIGNERS} entries, got ${items.length} (InvalidSignerSet)`);
  }
  const words = items.map((item, index) => requireWord(item, `${name}[${index}]`));
  if (words[0] === ZERO_WORD) {
    throw new CommitmentError(`${name}[0] must not be zero (InvalidSignerSet)`);
  }
  for (let index = 1; index < words.length; index++) {
    if ((words[index - 1] as Hex32) >= (words[index] as Hex32)) {
      throw new CodecError(
        `${name} must be strictly ascending: ${name}[${index}] is not above ${name}[${index - 1}] (InvalidSignerSet)`,
      );
    }
  }
  return words;
}

function wordArray(words: readonly Hex32[]): Uint8Array {
  return concatBytes(uintWord(words.length), ...words.map(bytes32Word));
}

/**
 * The signer-set root that `setDailySigners` stores: `keccak256(abi.encode(bytes32[] keyIds))` of 1 to 4 key ids in
 * strictly ascending order, the first one not zero. With the order, a zero first id is the only way for any id to be
 * zero.
 *
 * The module also requires at least `THRESHOLD` key ids; the threshold is a deployment parameter that this function
 * does not know.
 */
export function hashDailySignerSet(keyIds: readonly BytesLike[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(uintWord(0x20), wordArray(readSignerSet(keyIds, "keyIds")))));
}

const ASSET_LIMIT_FIELDS: readonly string[] = ["token", "action", "counterparty", "maxAmount"];

/** True for the two shapes of an installed rule: native ether, or `transfer` or `approve` of a token. */
function isDailyAsset(token: Hex, action: Hex): boolean {
  if (token === ZERO_ADDRESS) return action === DAILY_NATIVE_ACTION;
  return action === DAILY_TRANSFER_SELECTOR || action === DAILY_APPROVE_SELECTOR;
}

/** The sort key of a limit: `(token, action, counterparty)`, compared as bytes. */
function limitKey(limit: Pick<Limit, "token" | "action" | "counterparty">): string {
  return `${limit.token.slice(2)}${limit.action.slice(2)}${limit.counterparty.slice(2)}`;
}

function readLimits(value: unknown, name: string): readonly Limit[] {
  const items = readPlainArray(value, name, READ_BOUND);
  if (items.length < 1 || items.length > DAILY_MAX_RULES) {
    throw new CodecError(`${name} must have 1 to ${DAILY_MAX_RULES} entries, got ${items.length}`);
  }
  let previous: string | undefined;
  return items.map((item, index) => {
    const at = `${name}[${index}]`;
    const record = readPlainObject(item, ASSET_LIMIT_FIELDS, at, "an asset limit");
    const limit: Limit = {
      token: requireAddress(record["token"], `${at}.token`),
      action: bytesToHex(requireBytes(record["action"], `${at}.action`, 4)),
      counterparty: requireAddress(record["counterparty"], `${at}.counterparty`),
      maxAmount: toUint(record["maxAmount"], 256, `${at}.maxAmount`),
    };
    if (!isDailyAsset(limit.token, limit.action)) {
      throw new CommitmentError(
        `${at} must be native ether (the zero token with action ${DAILY_NATIVE_ACTION}) or a token with action ` +
          `${DAILY_TRANSFER_SELECTOR} (transfer) or ${DAILY_APPROVE_SELECTOR} (approve): no rule can match it (NotAllowed)`,
      );
    }
    if (limit.counterparty === ZERO_ADDRESS) {
      throw new CommitmentError(`${at}.counterparty must not be the zero address: no rule can match it (NotAllowed)`);
    }
    if (limit.maxAmount === 0n) {
      throw new CommitmentError(`${at}.maxAmount must be greater than zero`);
    }
    const key = limitKey(limit);
    if (previous !== undefined && previous >= key) {
      throw new CodecError(
        `${name} must be strictly ascending by (token, action, counterparty): ${at} is out of order or a duplicate (InvalidLimits)`,
      );
    }
    previous = key;
    return limit;
  });
}

/** The ABI array of `DailyAssetLimit`: its length, then four static words for each limit. */
function limitsArray(limits: readonly Limit[]): Uint8Array {
  return concatBytes(
    uintWord(limits.length),
    ...limits.flatMap((limit) => [
      addressWord(limit.token),
      bytes4Word(limit.action),
      addressWord(limit.counterparty),
      uintWord(limit.maxAmount),
    ]),
  );
}

/**
 * `limitsHash = keccak256(abi.encode(DailyAssetLimit[] limits))` with `DailyAssetLimit(address token, bytes4 action,
 * address counterparty, uint256 maxAmount)`.
 *
 * The limits are held to the rules that the module and its installed table impose: 1 to 16 limits, strictly
 * ascending and unique by `(token, action, counterparty)`; each one native ether (`(0, 0x00000000)`) or a token with
 * `transfer` or `approve`; a counterparty that is not the zero address; an amount above zero.
 */
export function hashDailyAssetLimits(limits: readonly DailyAssetLimit[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(uintWord(0x20), limitsArray(readLimits(limits, "limits")))));
}

const AUTHORIZED_CALL_FIELDS: readonly string[] = ["target", "value", "data"];

function readCalls(value: unknown, name: string): readonly Call[] {
  const items = readPlainArray(value, name, READ_BOUND);
  if (items.length < 1 || items.length > DAILY_MAX_CALLS) {
    throw new CodecError(`${name} must have 1 to ${DAILY_MAX_CALLS} entries, got ${items.length} (InvalidOperation)`);
  }
  return items.map((item, index) => {
    const at = `${name}[${index}]`;
    const record = readPlainObject(item, AUTHORIZED_CALL_FIELDS, at, "an authorized call");
    return {
      target: requireAddress(record["target"], `${at}.target`),
      value: toUint(record["value"], 256, `${at}.value`),
      data: requireBytes(record["data"], `${at}.data`),
    };
  });
}

/** The ABI array of `DailyCall`: its length, the offsets of its elements, then the elements. */
function callsArray(calls: readonly Call[]): Uint8Array {
  const tuples = calls.map((call) =>
    concatBytes(addressWord(call.target), uintWord(call.value), uintWord(3 * WORD_LENGTH), bytesTail(call.data)),
  );
  const offsets: Uint8Array[] = [];
  let offset = tuples.length * WORD_LENGTH;
  for (const tuple of tuples) {
    offsets.push(uintWord(offset));
    offset += tuple.length;
  }
  return concatBytes(uintWord(tuples.length), ...offsets, ...tuples);
}

/**
 * `callsHash = keccak256(abi.encode(DailyCall[] calls))` with `DailyCall(address target, uint256 value, bytes data)`,
 * 1 to 8 calls in execution order.
 *
 * This is the commitment alone. `buildDailyAuthorization` also holds every call to the shapes that the module
 * executes and to the signed limits.
 */
export function hashDailyCalls(calls: readonly DailyAuthorizedCall[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(uintWord(0x20), callsArray(readCalls(calls, "calls")))));
}

// ---------------------------------------------------------------------------------------------------------------
// The payload and the view.
// ---------------------------------------------------------------------------------------------------------------

/** The `DailyPayload` struct: the argument of `executeDaily`, and so the whole `callData` of a daily operation. */
export interface DailyPayloadParams {
  /** The EntryPoint nonce of the operation: a `uint64`, so its nonce key is zero. */
  readonly nonce: UintLike;
  /** The last second at which the authorization holds: a `uint40` that is not zero. */
  readonly validUntil: UintLike;
  /** The most that the operation may pay in fees, in wei: a `uint256`. */
  readonly maxFeeWei: UintLike;
  /** 1 to 8 calls, in execution order. */
  readonly calls: readonly DailyAuthorizedCall[];
  /** 1 to 16 signed limits, strictly ascending by `(token, action, counterparty)`. */
  readonly limits: readonly DailyAssetLimit[];
}

const PAYLOAD_FIELDS: readonly string[] = ["nonce", "validUntil", "maxFeeWei", "calls", "limits"];

/** `executeDaily(payload)`: the selector, the offset of the payload, its five head words and its two arrays. */
function executeCalldata(nonce: bigint, validUntil: bigint, maxFeeWei: bigint, calls: readonly Call[], limits: readonly Limit[]): Hex {
  const callsTail = callsArray(calls);
  const headLength = 5 * WORD_LENGTH;
  return bytesToHex(
    concatBytes(
      requireBytes(DAILY_SELECTORS.executeDaily, "selector", 4),
      uintWord(WORD_LENGTH),
      uintWord(nonce),
      uintWord(validUntil),
      uintWord(maxFeeWei),
      uintWord(headLength),
      uintWord(headLength + callsTail.length),
      callsTail,
      limitsArray(limits),
    ),
  );
}

/**
 * `userOp.callData` of a daily operation: `abi.encodeWithSelector(executeDaily.selector, payload)`.
 *
 * The module accepts only this canonical encoding (`InvalidOperation` otherwise), and compares `payload.nonce` with
 * the nonce of the user operation.
 */
export function encodeDailyExecuteCalldata(payload: DailyPayloadParams): Hex {
  const record = readPlainObject(payload, PAYLOAD_FIELDS, "payload", "a daily payload");
  return executeCalldata(
    toUint(record["nonce"], 64, "payload.nonce"),
    requireValidUntil(record["validUntil"], "payload.validUntil"),
    toUint(record["maxFeeWei"], 256, "payload.maxFeeWei"),
    readCalls(record["calls"], "payload.calls"),
    readLimits(record["limits"], "payload.limits"),
  );
}

/** The arguments of the `dailyAuthorization` view. */
export interface DailyAuthorizationQueryParams extends DailyGasParams {
  /** `userOp.callData`: `encodeDailyExecuteCalldata(payload)`. */
  readonly callData: BytesLike;
  /** Final packed paymaster data, empty when omitted. */
  readonly paymasterAndData?: BytesLike;
}

/**
 * `dailyAuthorization(callData, accountGasLimits, preVerificationGas, gasFees, paymasterAndData)` returns the digest to
 * sign and the signer-set root, from the live epoch, generation and policy of the account.
 */
export function encodeDailyAuthorizationQueryCalldata(params: DailyAuthorizationQueryParams): Hex {
  const record = readPlainObject(params, ["callData", ...GAS_FIELDS, "paymasterAndData"], "params", "the dailyAuthorization view");
  const callData = bytesTail(requireBytes(record["callData"], "params.callData"));
  const paymaster = readPaymasterAndData(record["paymasterAndData"], "params.paymasterAndData");
  const gas = readGas(record, "params");
  return bytesToHex(
    concatBytes(
      requireBytes(DAILY_SELECTORS.dailyAuthorization, "selector", 4),
      uintWord(5 * WORD_LENGTH),
      bytes32Word(gas.accountGasLimits),
      uintWord(gas.preVerificationGas),
      bytes32Word(gas.gasFees),
      uintWord(5 * WORD_LENGTH + callData.length),
      callData,
      bytesTail(paymaster),
    ),
  );
}

/** The answer of the `dailyAuthorization` view: exactly two words, `(bytes32 digest, bytes32 root)`. */
export function decodeDailyAuthorizationQueryResult(returnData: BytesLike): { readonly digest: Hex32; readonly root: Hex32 } {
  const bytes = requireBytes(returnData, "returnData", 2 * WORD_LENGTH);
  return { digest: bytesToHex(bytes.subarray(0, WORD_LENGTH)), root: bytesToHex(bytes.subarray(WORD_LENGTH)) };
}

// ---------------------------------------------------------------------------------------------------------------
// The deployment configuration.
// ---------------------------------------------------------------------------------------------------------------

/** The `DailyConfig` struct of the constructor, as given by a caller. */
export interface DailyConfigParams {
  /** The direct verifier of a signature quorum (`IDailyPqVerifier`): not the zero address. */
  readonly verifier: string;
  /** The ERC-7766 aggregator, or the zero address when the module has none. */
  readonly aggregator: string;
  /** The post-quantum scheme passed to the verifier: a `uint32`. */
  readonly schemeId: UintLike;
  /** The quorum: 1 to `DAILY_MAX_SIGNERS`. */
  readonly threshold: UintLike;
  /** The length of a budget period in seconds: at least 1. */
  readonly period: UintLike;
  /** `MAX_FEE_WEI`: the most that one operation may pay, above zero. */
  readonly maxFeeWei: UintLike;
  /** `MAX_PERIOD_FEE_WEI`: the most that all operations of one period may pay, at least `maxFeeWei`. */
  readonly maxPeriodFeeWei: UintLike;
}

/** The canonical form of a `DailyConfig`. */
export interface DailyConfig {
  readonly verifier: Hex;
  readonly aggregator: Hex;
  readonly schemeId: number;
  readonly threshold: number;
  readonly period: bigint;
  readonly maxFeeWei: bigint;
  readonly maxPeriodFeeWei: bigint;
}

const CONFIG_FIELDS: readonly string[] = ["verifier", "aggregator", "schemeId", "threshold", "period", "maxFeeWei", "maxPeriodFeeWei"];

/**
 * The canonical form of a `DailyConfig`, after every check of the constructor that needs no chain state
 * (`InvalidConfig` otherwise): a verifier, a threshold of 1 to 4, a period of at least one second, a fee ceiling
 * above zero and a period fee ceiling that is not below it.
 *
 * The constructor also requires the verifier, and the aggregator when there is one, to hold plain code.
 */
export function validateDailyConfig(config: DailyConfigParams): DailyConfig {
  const record = readPlainObject(config, CONFIG_FIELDS, "config", "a daily configuration");
  const verifier = requireAddress(record["verifier"], "config.verifier");
  const aggregator = requireAddress(record["aggregator"], "config.aggregator");
  const schemeId = requireSmallUint(record["schemeId"], 32, "config.schemeId");
  const threshold = toUint(record["threshold"], 256, "config.threshold");
  const period = toUint(record["period"], 256, "config.period");
  const maxFeeWei = toUint(record["maxFeeWei"], 256, "config.maxFeeWei");
  const maxPeriodFeeWei = toUint(record["maxPeriodFeeWei"], 256, "config.maxPeriodFeeWei");
  const fail = (message: string): never => {
    throw new CommitmentError(`config.${message} (InvalidConfig)`);
  };
  if (verifier === ZERO_ADDRESS) fail("verifier must not be the zero address");
  if (threshold === 0n || threshold > BigInt(DAILY_MAX_SIGNERS)) fail(`threshold must be 1 to ${DAILY_MAX_SIGNERS}`);
  if (period === 0n) fail("period must be at least one second");
  if (maxFeeWei === 0n) fail("maxFeeWei must be greater than zero");
  if (maxPeriodFeeWei < maxFeeWei) fail("maxPeriodFeeWei must not be below maxFeeWei");
  return { verifier, aggregator, schemeId, threshold: Number(threshold), period, maxFeeWei, maxPeriodFeeWei };
}

/** `abi.encode(DailyConfig)`: seven static words, in the order of the struct. */
export function encodeDailyConfig(config: DailyConfigParams): Hex {
  const c = validateDailyConfig(config);
  return bytesToHex(
    concatBytes(
      addressWord(c.verifier),
      addressWord(c.aggregator),
      uintWord(c.schemeId),
      uintWord(c.threshold),
      uintWord(c.period),
      uintWord(c.maxFeeWei),
      uintWord(c.maxPeriodFeeWei),
    ),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Building an authorization.
// ---------------------------------------------------------------------------------------------------------------

/** The inputs of `buildDailyAuthorization`. Exactly one of `signerKeyIds` and `signerSetRoot` is given. */
export interface BuildDailyAuthorizationParams extends DailyGasParams {
  readonly account: string;
  readonly chainId: UintLike;
  /** `policyHash()` of the module, read from the account. */
  readonly policyHash: BytesLike;
  readonly moduleEpoch: UintLike;
  /** The authority generation of the signer set, read from the account. */
  readonly signerGeneration: UintLike;
  /** The key ids of the signers, 1 to 4, the first one not zero, strictly ascending. */
  readonly signerKeyIds?: readonly BytesLike[];
  /** The root of the signer set, when it is already known. */
  readonly signerSetRoot?: BytesLike;
  readonly nonce: UintLike;
  readonly validUntil: UintLike;
  /** 1 to 8 calls. None may target the account itself. */
  readonly calls: readonly DailyAuthorizedCall[];
  /** 1 to 16 signed limits; every call must fall under one of them. */
  readonly assetLimits: readonly DailyAssetLimit[];
  /** Final packed paymaster data, empty when omitted. */
  readonly paymasterAndData?: BytesLike;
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
  /** `hashDailyAuthorization(params)`: the digest that the signers approve. */
  readonly digest: Hex32;
  /**
   * The root of the signer set, as the `dailyAuthorization` view answers it beside the digest. The struct has no
   * such member: the digest binds the signer set through `signerGeneration` and `policyHash`.
   */
  readonly signerSetRoot: Hex32;
  readonly callsHash: Hex32;
  readonly limitsHash: Hex32;
  readonly gasHash: Hex32;
  /** `userOp.callData`: `executeDaily` of the payload that the digest covers. */
  readonly callData: Hex;
  /** The native fee reserved from the account's period budget, zero for sponsored operations. */
  readonly maxOperationFeeWei: bigint;
  readonly fee: FeeCapEvaluation;
}

interface Leg {
  readonly token: Hex;
  readonly action: Hex;
  readonly counterparty: Hex;
  readonly amount: bigint;
}

/**
 * `_classify` of the module. Native ether is a call with empty data; a token call is exactly `transfer` or `approve`
 * with a clean address word and no value.
 *
 * A call to the account itself is refused in both shapes. The module refuses it for a token call
 * (`UnsupportedCall`); for native ether it is a rule of this builder, since such a leg moves nothing and still
 * spends a period budget.
 */
function classifyCall(call: Call, account: Hex, name: string): Leg {
  if (call.target === account) {
    throw new CommitmentError(
      call.data.length === 0
        ? `${name}.target must not be the account itself: a self-call is never authorized`
        : `${name}.target must not be the account itself (UnsupportedCall)`,
    );
  }
  if (call.data.length === 0) {
    return { token: ZERO_ADDRESS, action: DAILY_NATIVE_ACTION, counterparty: call.target, amount: call.value };
  }
  const action = bytesToHex(call.data.subarray(0, Math.min(4, call.data.length)));
  if (call.data.length !== 4 + 2 * WORD_LENGTH || (action !== DAILY_TRANSFER_SELECTOR && action !== DAILY_APPROVE_SELECTOR)) {
    throw new CommitmentError(
      `${name}.data must be empty (native ether) or exactly transfer(address,uint256) or approve(address,uint256) (UnsupportedCall)`,
    );
  }
  if (call.value !== 0n) {
    throw new CommitmentError(`${name}.value must be zero for a token call (UnsupportedCall)`);
  }
  if (call.data.subarray(4, 16).some((byte) => byte !== 0)) {
    throw new CommitmentError(`${name}.data carries an address word with dirty high bits (UnsupportedCall)`);
  }
  return {
    token: call.target,
    action,
    counterparty: bytesToHex(call.data.subarray(16, 4 + WORD_LENGTH)),
    amount: bytesToUint(call.data.subarray(4 + WORD_LENGTH)),
  };
}

/** `_checkLimits` of the module, for the part that needs no installed table: one limit per call, and its sum. */
function checkCalls(calls: readonly Call[], limits: readonly Limit[], account: Hex, name: string): void {
  const used = limits.map(() => 0n);
  calls.forEach((call, index) => {
    const at = `${name}[${index}]`;
    const leg = classifyCall(call, account, at);
    const key = limitKey(leg);
    const position = limits.findIndex((limit) => limitKey(limit) === key);
    if (position < 0) {
      throw new CommitmentError(`${at} falls under no signed limit (NotAllowed)`);
    }
    const spent = used[position] as bigint;
    if (leg.amount > (limits[position] as Limit).maxAmount - spent) {
      throw new CommitmentError(`${at} takes its limit above maxAmount (LimitExceeded)`);
    }
    used[position] = spent + leg.amount;
  });
}

const BUILD_DAILY_AUTHORIZATION_FIELDS: readonly string[] = [
  "account",
  "chainId",
  "policyHash",
  "moduleEpoch",
  "signerGeneration",
  "signerKeyIds",
  "signerSetRoot",
  "nonce",
  "validUntil",
  "calls",
  "assetLimits",
  "accountGasLimits",
  "preVerificationGas",
  "gasFees",
  "paymasterAndData",
  "feeCap",
  "allowExceededFee",
];

/**
 * Build a daily authorization from its parts: the commitments over the calls, the limits and the gas fields, the fee
 * ceiling, the struct encoding, the digest to sign and the `callData` of the user operation.
 *
 * The parts are held to the rules of the module that need no chain state:
 *
 * - 1 to 8 calls, none to the account itself, each native ether or exactly `transfer` or `approve` of a token;
 * - 1 to 16 limits, canonical and ordered, each call under one limit and within its amount;
 * - 1 to 4 signer key ids, the first one not zero, strictly ascending;
 * - gas fields that cannot pay more than `maxFeeWei`:
 *   `(verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas <= maxFeeWei` (`FeeCapExceeded`).
 *
 * The installed rule table, the period budgets, `MAX_FEE_WEI` and `MAX_PERIOD_FEE_WEI` are chain state: the module
 * checks them, this function cannot.
 *
 * Fails closed: when the estimated fee is above the ceiling a `GlauxError` is thrown, unless `allowExceededFee` is
 * `true`. That switch never lifts the bound on the gas fields, which the module enforces. Exactly one of
 * `signerKeyIds` and `signerSetRoot` must be given.
 */
export function buildDailyAuthorization(params: BuildDailyAuthorizationParams): DailyAuthorizationBuild {
  const record = readPlainObject(params, BUILD_DAILY_AUTHORIZATION_FIELDS, "params", "a daily authorization build");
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

  const account = requireAddress(record["account"], "params.account");
  const signerSetRoot = hasKeyIds
    ? bytesToHex(keccak_256(concatBytes(uintWord(0x20), wordArray(readSignerSet(record["signerKeyIds"], "params.signerKeyIds")))))
    : requireWord(record["signerSetRoot"], "params.signerSetRoot");
  if (signerSetRoot === ZERO_WORD) {
    throw new CommitmentError("params.signerSetRoot must not be zero: the account has no signer set (NotConfigured)");
  }
  const calls = readCalls(record["calls"], "params.calls");
  const limits = readLimits(record["assetLimits"], "params.assetLimits");
  checkCalls(calls, limits, account, "params.calls");

  const nonce = toUint(record["nonce"], 64, "params.nonce");
  const validUntil = requireValidUntil(record["validUntil"], "params.validUntil");
  const gas = readGas(record, "params");
  const paymaster = readPaymasterAndData(record["paymasterAndData"], "params.paymasterAndData");
  const maxOperationFeeWei = maxOperationFeeOf(gas.accountGasLimits, gas.preVerificationGas, gas.gasFees);
  if (maxOperationFeeWei > fee.maxFeeWei) {
    throw new CommitmentError(
      `the gas fields let the operation pay ${maxOperationFeeWei} wei, above maxFeeWei ${fee.maxFeeWei} (FeeCapExceeded)`,
    );
  }

  const callsHash = bytesToHex(keccak_256(concatBytes(uintWord(0x20), callsArray(calls))));
  const limitsHash = bytesToHex(keccak_256(concatBytes(uintWord(0x20), limitsArray(limits))));
  const gasHash = gasHashOf(gas.accountGasLimits, gas.preVerificationGas, gas.gasFees);
  const resolved: DailyAuthorizationParams = {
    account,
    chainId: requireChainId(record["chainId"], "params.chainId"),
    moduleEpoch: toUint(record["moduleEpoch"], 32, "params.moduleEpoch"),
    signerGeneration: toUint(record["signerGeneration"], 64, "params.signerGeneration"),
    nonce,
    callsHash,
    limitsHash,
    policyHash: requireWord(record["policyHash"], "params.policyHash"),
    gasHash,
    paymasterHash: bytesToHex(keccak_256(paymaster)),
    maxFeeWei: fee.maxFeeWei,
    validUntil,
  };
  return {
    params: resolved,
    encoding: encodeDailyAuthorization(resolved),
    digest: hashDailyAuthorization(resolved),
    signerSetRoot,
    callsHash,
    limitsHash,
    gasHash,
    callData: executeCalldata(nonce, validUntil, fee.maxFeeWei, calls, limits),
    maxOperationFeeWei: paymaster.length === 0 ? maxOperationFeeWei : 0n,
    fee,
  };
}
