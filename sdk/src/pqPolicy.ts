// SPDX-License-Identifier: MIT

/**
 * The interface of `GlauxPqPolicyModule`, the opt-in anti-theft policy of a personal self-custody account in
 * post-quantum mode: its constants, rule table, calldata, EIP-712 operation digest, storage layout, validation data,
 * fee cap and an exact replay of its rolling 24-hour caps.
 *
 * The module runs by DELEGATECALL from the account's module route. EntryPoint v0.7 reaches it through
 * `validateUserOp` and `executeUserOp`. A policy operation is a user operation of the account with
 *
 *     callData  = executeUserOp.selector || action
 *     signature = validUntil (6 bytes, not zero) || proof
 *
 * where `action` is the calldata of `spend`, `proposeLargeSpend`, `executeLargeSpend`, `cancelLargeSpend` or
 * `emergencyFreeze` of `IGlauxPqPolicyActions`, and `proof` authenticates the EIP-712 digest of `PolicyOperation`
 * under the operating key committed to by `authority`. The operation carries no `initCode`. The digest binds
 * these commitments:
 *
 *     gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))
 *     paymasterHash = keccak256(paymasterAndData)
 *
 * so a bundler cannot raise a gas limit or a fee of a signed operation. Validation caps the worst-case fee of one
 * operation's account gas fields by `MAX_FEE_WEI`. Self-funded operations debit a rolling 24-hour budget of
 * `MAX_PERIOD_FEE_WEI` over `RING` entries. Cancellations debit a second ring of the same size. Validation reads no
 * clock: a fee entry carries the `validUntil` of its operation and is releasable `WINDOW` later. An operation that
 * needs the room of an entry is valid only from that release, through `validAfter`.
 * A freeze takes effect during validation and costs at most one `MAX_FEE_WEI` per unfreeze.
 * Sponsored and zero-price operations debit neither ring.
 *
 * Execution enforces, per module epoch:
 *
 * - a rolling 24-hour cap per asset (its aggregate row, `counterparty = 0`) and per allowlisted counterparty, over
 *   ring buffers of `RING` entries;
 * - zero-first ERC-20 approvals: a capped approval stays reserved against both caps until `approve(spender, 0)`
 *   revokes it, and is then charged for a full window from the revocation;
 * - a delay queue for transfers above the caps, executable from `eta` through `eta + EXPIRY`, with `DELAY` of at
 *   least `MIN_DELAY`. A queued spend carries no approval, and every leg of it must name an allowlisted
 *   counterparty of an asset of the table;
 * - `emergencyFreeze`, which blocks every spend until the reserve lifts it with `unfreeze`.
 *
 * The reserve calls `setAuthority`, `emergencyFreeze`, `unfreeze` and `cancelLargeSpend` on the account itself from a
 * reserve spend.
 *
 * Errors of shape or width are `CodecError`. Well-formed values that the module refuses are `CommitmentError`, and
 * the message names the custom error of the module in parentheses. Nothing here signs, sends or reads the chain.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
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
import { PACKED_USER_OPERATION_ABI, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import type { PackedUserOperation } from "./erc4337.js";
import { CodecError, CommitmentError } from "./errors.js";
import {
  AbiReader,
  addressWord,
  bytes32Word,
  bytesTail,
  calldataBody,
  gasHashOf,
  hashText,
  readPlainArray,
  readPlainObject,
  readPaymasterAndData,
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

/** `WINDOW`: the length of every rolling cap, in seconds. */
export const PQ_POLICY_WINDOW = 86_400;
/** `RESERVED_TIMESTAMP`: the timestamp of a ring entry that reserves a capped approval: `type(uint64).max`. */
export const PQ_POLICY_RESERVED_TIMESTAMP = (1n << 64n) - 1n;
/** `RING`: the entries of each rolling window. */
export const PQ_POLICY_RING = 8;
/** `MAX_RULES`: the most rows of a rule table. */
export const PQ_POLICY_MAX_RULES = 32;
/** `MAX_CALLS`: the most calls of a spend or a proposal. */
export const PQ_POLICY_MAX_CALLS = 8;
/** `MIN_DELAY`: the shortest queue delay, in seconds: 1 hour. */
export const PQ_POLICY_MIN_DELAY = 3_600;
/** `MAX_DELAY`: the longest queue delay and execution window, in seconds: 30 days. */
export const PQ_POLICY_MAX_DELAY = 30 * 86_400;
/** The largest daily cap of a rule: `type(uint192).max`. */
export const PQ_POLICY_MAX_CAP = (1n << 192n) - 1n;
/** The asset of native ether. */
export const PQ_POLICY_NATIVE_ASSET: Address = ZERO_ADDRESS;
/** `transfer(address,uint256)`: the only ERC-20 payment call. */
export const PQ_POLICY_TRANSFER_SELECTOR: Hex = selectorOf("transfer(address,uint256)");
/** `approve(address,uint256)`: the only ERC-20 allowance call. */
export const PQ_POLICY_APPROVE_SELECTOR: Hex = selectorOf("approve(address,uint256)");
/** The length of the `validUntil` prefix of a policy operation signature. */
export const PQ_POLICY_VALID_UNTIL_LENGTH = 6;

/** The name of the EIP-712 domain of a policy operation. */
export const PQ_POLICY_DOMAIN_NAME = "GlauxPqPolicy";
/** The version of the EIP-712 domain of a policy operation. */
export const PQ_POLICY_DOMAIN_VERSION = "1";
/**
 * `POLICY_DOMAIN_SEPARATOR`: `keccak256(abi.encode(keccak256("EIP712Domain(string name,string version)"),
 * keccak256("GlauxPqPolicy"), keccak256("1")))`. The domain names neither a chain nor a contract: `account` and
 * `chainId` are members of the struct.
 */
export const PQ_POLICY_DOMAIN_SEPARATOR: Hex32 = bytesToHex(
  keccak_256(
    concatBytes(
      bytes32Word(hashText("EIP712Domain(string name,string version)")),
      bytes32Word(hashText(PQ_POLICY_DOMAIN_NAME)),
      bytes32Word(hashText(PQ_POLICY_DOMAIN_VERSION)),
    ),
  ),
);
/** The EIP-712 type of a policy operation: the preimage of `POLICY_OP_TYPEHASH` of the module. */
export const PQ_POLICY_OPERATION_TYPE =
  "PolicyOperation(address account,uint256 chainId,uint32 moduleEpoch,uint64 authorityGeneration," +
  "uint256 nonce,bytes32 callDataHash,bytes32 gasHash,bytes32 paymasterHash,uint48 validUntil)";
/** `POLICY_OP_TYPEHASH`. */
export const PQ_POLICY_OPERATION_TYPEHASH: Hex32 = hashText(PQ_POLICY_OPERATION_TYPE);

/** `keccak256("glaux.pqPolicy.authority")`: the namespace of the operating key of an epoch. */
export const PQ_POLICY_AUTHORITY_TAG: Hex32 = hashText("glaux.pqPolicy.authority");
/** `keccak256("glaux.pqPolicy.authorityGeneration")`: the namespace of the authority generation of an epoch. */
export const PQ_POLICY_GENERATION_TAG: Hex32 = hashText("glaux.pqPolicy.authorityGeneration");
/** `keccak256("glaux.pqPolicy.frozen")`: the namespace of the freeze flag of an epoch. */
export const PQ_POLICY_FROZEN_TAG: Hex32 = hashText("glaux.pqPolicy.frozen");
/** `keccak256("glaux.pqPolicy.feeRing")`: the namespace of the rolling fee budget of an epoch. */
export const PQ_POLICY_FEE_RING_TAG: Hex32 = hashText("glaux.pqPolicy.feeRing");
/** `keccak256("glaux.pqPolicy.window")`: the namespace of the rolling windows. */
export const PQ_POLICY_WINDOW_TAG: Hex32 = hashText("glaux.pqPolicy.window");
/** `keccak256("glaux.pqPolicy.queue")`: the namespace of the delay queue. */
export const PQ_POLICY_QUEUE_TAG: Hex32 = hashText("glaux.pqPolicy.queue");
/** `keccak256("glaux.pqPolicy.ticket")`: the namespace of the transient validation tickets. */
export const PQ_POLICY_TICKET_TAG: Hex32 = hashText("glaux.pqPolicy.ticket");

/** The ABI tuple of `PolicyCall(address target, uint256 value, bytes data)`. */
export const PQ_POLICY_CALL_ABI = "(address,uint256,bytes)";
/** The ABI tuple of `PolicyRule(address asset, address counterparty, uint256 dailyCap)`. */
export const PQ_POLICY_RULE_ABI = "(address,address,uint256)";
/** The ABI tuple of `PolicyConfig(address verifier, uint256 maxFeeWei, uint256 maxPeriodFeeWei, uint256 delay, uint256 expiry)`. */
export const PQ_POLICY_CONFIG_ABI = "(address,uint256,uint256,uint256,uint256)";
/** The ABI tuple of `PolicyOperation`. */
export const PQ_POLICY_OPERATION_ABI = "(address,uint256,uint32,uint64,uint256,bytes32,bytes32,bytes32,uint48)";

function selectorsOf<K extends string>(signatures: Readonly<Record<K, string>>): Readonly<Record<K, Hex>> {
  const out = {} as Record<K, Hex>;
  for (const key of Object.keys(signatures) as K[]) {
    out[key] = selectorOf(signatures[key]);
  }
  return Object.freeze(out);
}

/** The actions of `IGlauxPqPolicyActions`: the payload after the `executeUserOp` selector. */
export const PQ_POLICY_ACTION_SIGNATURES = Object.freeze({
  spend: `spend(${PQ_POLICY_CALL_ABI}[])`,
  proposeLargeSpend: `proposeLargeSpend(${PQ_POLICY_CALL_ABI}[])`,
  executeLargeSpend: `executeLargeSpend(uint256,${PQ_POLICY_CALL_ABI}[])`,
  cancelLargeSpend: "cancelLargeSpend(uint256)",
  emergencyFreeze: "emergencyFreeze()",
} as const);

/** The name of an action of a policy operation. */
export type PqPolicyAction = keyof typeof PQ_POLICY_ACTION_SIGNATURES;

/** The selector of each action. */
export const PQ_POLICY_ACTION_SELECTORS: Readonly<Record<PqPolicyAction, Hex>> = selectorsOf(PQ_POLICY_ACTION_SIGNATURES);

/** The external functions of `GlauxPqPolicyModule`: the ERC-4337 entry points, the reserve routes and the views. */
export const PQ_POLICY_SIGNATURES = Object.freeze({
  validateUserOp: `validateUserOp(${PACKED_USER_OPERATION_ABI},bytes32,uint256)`,
  executeUserOp: `executeUserOp(${PACKED_USER_OPERATION_ABI},bytes32)`,
  setAuthority: "setAuthority(bytes32)",
  emergencyFreeze: "emergencyFreeze()",
  unfreeze: "unfreeze()",
  cancelLargeSpend: "cancelLargeSpend(uint256)",
  operationDigest: "operationDigest(uint256,bytes,bytes32,uint256,bytes32,bytes,uint48)",
  hashPolicyOperation: `hashPolicyOperation(${PQ_POLICY_OPERATION_ABI})`,
  policyState: "policyState()",
  largeSpend: "largeSpend(uint256)",
  installedRules: "installedRules()",
  WINDOW: "WINDOW()",
  RING: "RING()",
  MAX_RULES: "MAX_RULES()",
  MAX_CALLS: "MAX_CALLS()",
  MIN_DELAY: "MIN_DELAY()",
  MAX_DELAY: "MAX_DELAY()",
  POLICY_OP_TYPEHASH: "POLICY_OP_TYPEHASH()",
  POLICY_DOMAIN_SEPARATOR: "POLICY_DOMAIN_SEPARATOR()",
  VERIFIER: "VERIFIER()",
  MAX_FEE_WEI: "MAX_FEE_WEI()",
  MAX_PERIOD_FEE_WEI: "MAX_PERIOD_FEE_WEI()",
  DELAY: "DELAY()",
  EXPIRY: "EXPIRY()",
  RULES: "RULES()",
} as const);

/** The name of an external function of `GlauxPqPolicyModule`. */
export type PqPolicyMethod = keyof typeof PQ_POLICY_SIGNATURES;

/** The selector of each external function of `GlauxPqPolicyModule`. */
export const PQ_POLICY_SELECTORS: Readonly<Record<PqPolicyMethod, Hex>> = selectorsOf(PQ_POLICY_SIGNATURES);

/** `IPqPolicyVerifier.verifyPolicyOperation(bytes32,bytes32,bytes)`. */
export const PQ_POLICY_VERIFIER_SIGNATURE = "verifyPolicyOperation(bytes32,bytes32,bytes)";
/** The selector of `verifyPolicyOperation`, which a verifier also returns to accept a proof. */
export const PQ_POLICY_VERIFIER_SELECTOR: Hex = selectorOf(PQ_POLICY_VERIFIER_SIGNATURE);

/** The custom errors of `GlauxPqPolicyModule`. `Overflow()` and `NoModule()` come from the core constants. */
export const PQ_POLICY_ERROR_SIGNATURES = Object.freeze({
  Unauthorized: "Unauthorized()",
  InvalidConfig: "InvalidConfig()",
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
  InvalidAuthority: "InvalidAuthority()",
  Overflow: "Overflow()",
  NoModule: "NoModule()",
} as const);

/** The name of a custom error of `GlauxPqPolicyModule`. */
export type PqPolicyError = keyof typeof PQ_POLICY_ERROR_SIGNATURES;

/** The selector of each custom error. */
export const PQ_POLICY_ERROR_SELECTORS: Readonly<Record<PqPolicyError, Hex>> = selectorsOf(PQ_POLICY_ERROR_SIGNATURES);

/** The events of `GlauxPqPolicyModule`. */
export const PQ_POLICY_EVENT_SIGNATURES = Object.freeze({
  AuthoritySet: "AuthoritySet(uint32,uint256,bytes32)",
  FreezeSet: "FreezeSet(uint32,bool)",
  LargeSpendProposed: "LargeSpendProposed(uint32,uint256,bytes32,uint256)",
  LargeSpendExecuted: "LargeSpendExecuted(uint32,uint256)",
  LargeSpendCancelled: "LargeSpendCancelled(uint32,uint256)",
} as const);

/** The topic0 of each event. */
export const PQ_POLICY_EVENT_TOPICS: Readonly<Record<keyof typeof PQ_POLICY_EVENT_SIGNATURES, Hex32>> = Object.freeze({
  AuthoritySet: hashText(PQ_POLICY_EVENT_SIGNATURES.AuthoritySet),
  FreezeSet: hashText(PQ_POLICY_EVENT_SIGNATURES.FreezeSet),
  LargeSpendProposed: hashText(PQ_POLICY_EVENT_SIGNATURES.LargeSpendProposed),
  LargeSpendExecuted: hashText(PQ_POLICY_EVENT_SIGNATURES.LargeSpendExecuted),
  LargeSpendCancelled: hashText(PQ_POLICY_EVENT_SIGNATURES.LargeSpendCancelled),
});

const UINT32_BITS = 32;
const UINT48_BITS = 48;
const UINT64_BITS = 64;
const UINT128_BITS = 128;
const UINT48_MAX = (1n << 48n) - 1n;
const UINT128_MASK = (1n << 128n) - 1n;
const RING = BigInt(PQ_POLICY_RING);
const WINDOW = BigInt(PQ_POLICY_WINDOW);
/** The largest reservation word that the module writes: `1 + (RING - 1) * RING + (RING - 1)`. */
const MAX_RESERVATION = RING * RING;
/** The longest array read before its length is judged: a bound on work, not a rule of the module. */
const READ_BOUND = 256;

// ---------------------------------------------------------------------------------------------------------------
// Shared readers.
// ---------------------------------------------------------------------------------------------------------------

function refuse(message: string, error: PqPolicyError): never {
  throw new CommitmentError(`${message} (${error})`);
}

function readOptions(options: unknown, allowed: readonly string[]): Snapshot {
  return options === undefined ? (Object.create(null) as Snapshot) : readPlainObject(options, allowed, "options", "the options");
}

/** The options of a call encoder or decoder. */
export interface PqPolicyAccountOptions {
  /** The account that runs the module: a call that targets it is refused (`UnsupportedCall`). */
  readonly account?: string;
}

function accountOption(options: unknown): Address | undefined {
  const record = readOptions(options, ["account"]);
  return record["account"] === undefined ? undefined : requireAddress(record["account"], "options.account");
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

/** `EXPIRY`, the execution window of a queued spend: `1..MAX_DELAY` seconds. */
function requireExpiry(value: unknown, name: string): bigint {
  const period = toUint(value, 256, name);
  if (period === 0n || period > BigInt(PQ_POLICY_MAX_DELAY)) {
    refuse(`${name} must be 1 to ${PQ_POLICY_MAX_DELAY} seconds, got ${period}`, "InvalidConfig");
  }
  return period;
}

/** `DELAY`, the queue delay of a large spend: `MIN_DELAY..MAX_DELAY` seconds. */
function requireDelay(value: unknown, name: string): bigint {
  const delay = toUint(value, 256, name);
  if (delay < BigInt(PQ_POLICY_MIN_DELAY) || delay > BigInt(PQ_POLICY_MAX_DELAY)) {
    refuse(`${name} must be ${PQ_POLICY_MIN_DELAY} to ${PQ_POLICY_MAX_DELAY} seconds, got ${delay}`, "InvalidConfig");
  }
  return delay;
}

function requireValidUntil(value: unknown, name: string): bigint {
  const validUntil = toUint(value, UINT48_BITS, name);
  if (validUntil === 0n) {
    throw new CommitmentError(`${name} must not be zero: the module fails a signature with no expiry`);
  }
  return validUntil;
}

function hashBytes(bytes: Uint8Array): Hex32 {
  return bytesToHex(keccak_256(bytes));
}

function selectorBytes(selector: Hex): Uint8Array {
  return requireBytes(selector, "selector", 4);
}

// ---------------------------------------------------------------------------------------------------------------
// The rule table and the deployment.
// ---------------------------------------------------------------------------------------------------------------

/** One row of the rule table, as given by a caller. */
export interface PqPolicyRuleParams {
  /** The token, or `PQ_POLICY_NATIVE_ASSET` for native ether. A token must have code when the module is deployed. */
  readonly asset: string;
  /** The zero address for the aggregate row of `asset`; otherwise an allowlisted payee or spender. */
  readonly counterparty: string;
  /** The rolling 24-hour cap: `1..PQ_POLICY_MAX_CAP`. */
  readonly dailyCap: UintLike;
}

/** The canonical form of a rule. */
export interface PqPolicyRule {
  readonly asset: Address;
  readonly counterparty: Address;
  readonly dailyCap: bigint;
}

const RULE_FIELDS: readonly string[] = ["asset", "counterparty", "dailyCap"];

function ruleKey(rule: PqPolicyRule): string {
  return `${rule.asset}${rule.counterparty.slice(2)}`;
}

/**
 * `_checkRules` of the constructor, for the part that needs no chain state: 1 to `MAX_RULES` rows, each cap in
 * `1..2^192 - 1`, strictly ascending by `(asset, counterparty)`, and the aggregate row (`counterparty = 0`) first in
 * the group of each asset.
 */
function checkRules(rules: readonly PqPolicyRule[], name: string): readonly PqPolicyRule[] {
  if (rules.length === 0 || rules.length > PQ_POLICY_MAX_RULES) {
    refuse(`${name} must have 1 to ${PQ_POLICY_MAX_RULES} rules, got ${rules.length}`, "InvalidConfig");
  }
  rules.forEach((rule, index) => {
    const label = `${name}[${index}]`;
    if (rule.dailyCap === 0n || rule.dailyCap > PQ_POLICY_MAX_CAP) {
      refuse(`${label}.dailyCap must be 1 to 2^192 - 1`, "InvalidConfig");
    }
    const previous = index === 0 ? undefined : rules[index - 1];
    if (previous !== undefined && ruleKey(previous) >= ruleKey(rule)) {
      refuse(`${name} must be strictly ascending by (asset, counterparty): ${label} is out of order or a duplicate`, "InvalidConfig");
    }
    if (previous?.asset !== rule.asset && rule.counterparty !== ZERO_ADDRESS) {
      refuse(`${label}: the first row of asset ${rule.asset} must be its aggregate row (counterparty 0)`, "InvalidConfig");
    }
  });
  return rules;
}

function readRules(value: unknown, name: string): readonly PqPolicyRule[] {
  const items = readPlainArray(value, name, READ_BOUND);
  const rules = items.map((item, index) => {
    const label = `${name}[${index}]`;
    const record = readPlainObject(item, RULE_FIELDS, label, "a policy rule");
    return {
      asset: requireAddress(record["asset"], `${label}.asset`),
      counterparty: requireAddress(record["counterparty"], `${label}.counterparty`),
      dailyCap: toUint(record["dailyCap"], 256, `${label}.dailyCap`),
    };
  });
  return checkRules(rules, name);
}

/**
 * The canonical form of a rule table, held to the constructor of the module.
 *
 * Refused with `CommitmentError` (`InvalidConfig`): no rule or more than `PQ_POLICY_MAX_RULES`; a cap of zero or
 * above `2^192 - 1`; rows that are not strictly ascending by `(asset, counterparty)`; an asset whose first row is not
 * its aggregate row (`counterparty = 0`). The constructor also requires every token asset to have code, which only
 * the chain can tell.
 */
export function validatePqPolicyRules(rules: readonly PqPolicyRuleParams[]): readonly PqPolicyRule[] {
  return readRules(rules, "rules");
}

/** The deployment parameters of a policy module, as given by a caller: the `PolicyConfig` struct. */
export interface PqPolicyConfigParams {
  /** The verifier of the operating key (`IPqPolicyVerifier`), pinned by code hash: not the zero address. */
  readonly verifier: string;
  /** `MAX_FEE_WEI`: the most that one operation may pay, in wei, greater than zero. */
  readonly maxFeeWei: UintLike;
  /** `MAX_PERIOD_FEE_WEI`: the most that the operations of any 24 hours may pay, in wei, at least `maxFeeWei`. */
  readonly maxPeriodFeeWei: UintLike;
  /** The queue delay of a large spend: `PQ_POLICY_MIN_DELAY..PQ_POLICY_MAX_DELAY` seconds. */
  readonly delay: UintLike;
  /** The execution window of a queued spend after its `eta`: `1..PQ_POLICY_MAX_DELAY` seconds. */
  readonly expiry: UintLike;
}

/** The canonical form of `PolicyConfig`. */
export interface PqPolicyConfig {
  readonly verifier: Address;
  readonly maxFeeWei: bigint;
  readonly maxPeriodFeeWei: bigint;
  readonly delay: bigint;
  readonly expiry: bigint;
}

const CONFIG_FIELDS: readonly string[] = ["verifier", "maxFeeWei", "maxPeriodFeeWei", "delay", "expiry"];

function readConfig(value: unknown, name: string): PqPolicyConfig {
  const record = readPlainObject(value, CONFIG_FIELDS, name, "a policy configuration");
  const verifier = requireAddress(record["verifier"], `${name}.verifier`);
  if (verifier === ZERO_ADDRESS) {
    refuse(`${name}.verifier must be a deployed contract, not the zero address`, "InvalidConfig");
  }
  const maxFeeWei = toUint(record["maxFeeWei"], 256, `${name}.maxFeeWei`);
  if (maxFeeWei === 0n) {
    refuse(`${name}.maxFeeWei must be greater than zero`, "InvalidConfig");
  }
  const maxPeriodFeeWei = toUint(record["maxPeriodFeeWei"], 256, `${name}.maxPeriodFeeWei`);
  if (maxPeriodFeeWei < maxFeeWei) {
    refuse(`${name}.maxPeriodFeeWei must not be below maxFeeWei`, "InvalidConfig");
  }
  return {
    verifier,
    maxFeeWei,
    maxPeriodFeeWei,
    delay: requireDelay(record["delay"], `${name}.delay`),
    expiry: requireExpiry(record["expiry"], `${name}.expiry`),
  };
}

/**
 * The canonical form of `PolicyConfig`, after every check of the constructor that needs no chain state: a non-zero
 * verifier (the constructor also pins its code hash), a fee cap above zero, a rolling fee cap that is not below it, a
 * delay of `PQ_POLICY_MIN_DELAY..PQ_POLICY_MAX_DELAY` seconds and an expiry of `1..PQ_POLICY_MAX_DELAY` seconds.
 * Refusals are `CommitmentError` (`InvalidConfig`).
 */
export function validatePqPolicyConfig(config: PqPolicyConfigParams): PqPolicyConfig {
  return readConfig(config, "config");
}

function rulesArray(rules: readonly PqPolicyRule[]): Uint8Array {
  return concatBytes(
    uintWord(rules.length),
    ...rules.flatMap((rule) => [addressWord(rule.asset), addressWord(rule.counterparty), uintWord(rule.dailyCap)]),
  );
}

/** `abi.encode(PolicyRule[] rules)`: the answer of `installedRules()`, for a table that the constructor accepts. */
export function encodePqPolicyRules(rules: readonly PqPolicyRuleParams[]): Hex {
  return bytesToHex(concatBytes(uintWord(WORD_LENGTH), rulesArray(readRules(rules, "rules"))));
}

/** The inputs of `buildPqPolicyDeployment`: the two constructor arguments. */
export interface PqPolicyDeploymentParams {
  readonly config: PqPolicyConfigParams;
  readonly rules: readonly PqPolicyRuleParams[];
}

/** The outcome of `buildPqPolicyDeployment`. */
export interface PqPolicyDeployment {
  readonly config: PqPolicyConfig;
  readonly rules: readonly PqPolicyRule[];
  /** `abi.encode(PolicyConfig config, PolicyRule[] rules)`: the constructor arguments appended to the creation code. */
  readonly constructorArgs: Hex;
  /** `abi.encode(PolicyRule[] rules)`. */
  readonly rulesEncoding: Hex;
  /** `0x00 || abi.encode(rules)`: the runtime code of the inert `PolicyVaultRulesCode` table at `RULES`. */
  readonly rulesCode: Hex;
  /** `keccak256(rulesCode)`: the `EXTCODEHASH` of `RULES`, the on-chain commitment to the rule table. */
  readonly rulesCodeHash: Hex32;
}

/** Validate the constructor arguments of `GlauxPqPolicyModule` and give their encodings and the rule table code. */
export function buildPqPolicyDeployment(params: PqPolicyDeploymentParams): PqPolicyDeployment {
  const record = readPlainObject(params, ["config", "rules"], "params", "a policy deployment");
  const config = readConfig(record["config"], "params.config");
  const rules = readRules(record["rules"], "params.rules");
  const array = rulesArray(rules);
  const rulesEncoding = concatBytes(uintWord(WORD_LENGTH), array);
  const rulesCode = concatBytes(new Uint8Array([0x00]), rulesEncoding);
  return {
    config,
    rules,
    constructorArgs: bytesToHex(
      concatBytes(
        addressWord(config.verifier),
        uintWord(config.maxFeeWei),
        uintWord(config.maxPeriodFeeWei),
        uintWord(config.delay),
        uintWord(config.expiry),
        uintWord(6 * WORD_LENGTH),
        array,
      ),
    ),
    rulesEncoding: bytesToHex(rulesEncoding),
    rulesCode: bytesToHex(rulesCode),
    rulesCodeHash: hashBytes(rulesCode),
  };
}

function decodeRulesBytes(bytes: Uint8Array, name: string): readonly PqPolicyRule[] {
  const reader = new AbiReader(bytes, name);
  if (reader.big(0) !== BigInt(WORD_LENGTH)) {
    throw new CodecError(`${name}: the rule array has a non-canonical offset`);
  }
  const count = reader.big(WORD_LENGTH);
  const rowLength = 3 * WORD_LENGTH;
  if (count > BigInt(Math.floor((bytes.length - 2 * WORD_LENGTH) / rowLength))) {
    throw new CodecError(`${name}: the rule array is longer than the data`);
  }
  if (bytes.length !== 2 * WORD_LENGTH + rowLength * Number(count)) {
    throw new CodecError(`${name} must be exactly ${2 * WORD_LENGTH + rowLength * Number(count)} bytes, got ${bytes.length}`);
  }
  const rules = Array.from({ length: Number(count) }, (_, index) => {
    const at = 2 * WORD_LENGTH + rowLength * index;
    return {
      asset: reader.address(at, `rules[${index}].asset`),
      counterparty: reader.address(at + WORD_LENGTH, `rules[${index}].counterparty`),
      dailyCap: reader.big(at + 2 * WORD_LENGTH),
    };
  });
  return checkRules(rules, name);
}

/** Decode the canonical `abi.encode(PolicyRule[])` returned by `installedRules()`, held to every rule of the table. */
export function decodePqPolicyRules(returnData: BytesLike): readonly PqPolicyRule[] {
  return decodeRulesBytes(requireBytes(returnData, "returnData"), "returnData");
}

/** Decode the runtime code of `RULES`: a leading `0x00` (STOP), then `abi.encode(PolicyRule[])`. */
export function decodePqPolicyRulesCode(code: BytesLike): readonly PqPolicyRule[] {
  const bytes = requireBytes(code, "code");
  if (bytes.length === 0 || bytes[0] !== 0x00) {
    throw new CodecError("code must start with 0x00 (STOP)");
  }
  return decodeRulesBytes(bytes.subarray(1), "code");
}

// ---------------------------------------------------------------------------------------------------------------
// Calls and their legs.
// ---------------------------------------------------------------------------------------------------------------

/** One call of a policy operation, as given by a caller. */
export interface PqPolicyCallParams {
  readonly target: string;
  readonly value: UintLike;
  readonly data: BytesLike;
}

/** The canonical form of `PolicyCall`. */
export interface PqPolicyCall {
  readonly target: Address;
  readonly value: bigint;
  readonly data: Hex;
}

/** The movement of one call, as `_classify` reads it. */
export interface PqPolicyLeg {
  /** The token, or `PQ_POLICY_NATIVE_ASSET`. */
  readonly asset: Address;
  /** The recipient, or the spender of an approval. */
  readonly counterparty: Address;
  /** The amount moved or approved. An approval of zero is a revocation, which is never capped. */
  readonly amount: bigint;
  readonly approval: boolean;
}

function readCall(value: unknown, name: string): PqPolicyCall {
  const record = readPlainObject(value, ["target", "value", "data"], name, "a policy call");
  return {
    target: requireAddress(record["target"], `${name}.target`),
    value: toUint(record["value"], 256, `${name}.value`),
    data: bytesToHex(requireBytes(record["data"], `${name}.data`)),
  };
}

/** `_classify`: the leg of a call, or the reason that the module refuses it with `UnsupportedCall`. */
function legOf(call: PqPolicyCall, account: Address | undefined): PqPolicyLeg | string {
  const data = requireBytes(call.data, "data");
  let leg: PqPolicyLeg;
  if (data.length === 0) {
    leg = { asset: PQ_POLICY_NATIVE_ASSET, counterparty: call.target, amount: call.value, approval: false };
  } else {
    if (call.target === ZERO_ADDRESS) return "targets the zero address, which has no code";
    if (call.value !== 0n) return "sends value with calldata";
    if (data.length !== 4 + 2 * WORD_LENGTH) return "is neither a native payment (no calldata) nor a 68-byte transfer or approve";
    const selector = bytesToHex(data.subarray(0, 4));
    if (selector !== PQ_POLICY_TRANSFER_SELECTOR && selector !== PQ_POLICY_APPROVE_SELECTOR) {
      return `has the selector ${selector}, neither transfer nor approve`;
    }
    if (bytesToUint(data.subarray(4, 36)) >> 160n !== 0n) return "has dirty high bits in its address word";
    leg = {
      asset: call.target,
      counterparty: bytesToHex(data.subarray(16, 36)),
      amount: bytesToUint(data.subarray(36, 68)),
      approval: selector === PQ_POLICY_APPROVE_SELECTOR,
    };
  }
  if (account !== undefined && call.target === account) return "targets the account itself";
  if (leg.counterparty === ZERO_ADDRESS) return "names the zero address as counterparty";
  return leg;
}

function requireLeg(call: PqPolicyCall, account: Address | undefined, name: string): PqPolicyLeg {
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
 * exactly 68 bytes of `transfer` or `approve`, send no value, and carry a clean address word; its target is the token,
 * which must have code on chain. No call may target the account (`options.account`, when given) or name a zero
 * counterparty. Refusals are `CommitmentError` (`UnsupportedCall`).
 */
export function classifyPqPolicyCall(call: PqPolicyCallParams, options?: PqPolicyAccountOptions): PqPolicyLeg {
  return requireLeg(readCall(call, "call"), accountOption(options), "call");
}

function readCalls(value: unknown, name: string, account: Address | undefined, transfersOnly = false): readonly PqPolicyCall[] {
  const items = readPlainArray(value, name, READ_BOUND);
  requireCallCount(items, name);
  const calls = items.map((item, index) => readCall(item, `${name}[${index}]`));
  return checkLegs(calls, name, account, transfersOnly);
}

function requireCallCount(calls: readonly unknown[], name: string): void {
  if (calls.length === 0 || calls.length > PQ_POLICY_MAX_CALLS) {
    refuse(`${name} must have 1 to ${PQ_POLICY_MAX_CALLS} calls, got ${calls.length}`, "InvalidCalls");
  }
}

function checkLegs(calls: readonly PqPolicyCall[], name: string, account: Address | undefined, transfersOnly: boolean): readonly PqPolicyCall[] {
  calls.forEach((call, index) => {
    const label = `${name}[${index}]`;
    const leg = requireLeg(call, account, label);
    if (transfersOnly && leg.approval) refuse(`${label} must be a transfer in the large-spend queue`, "UnsupportedCall");
  });
  return calls;
}

/** The ABI array of `PolicyCall`: its length, the offsets of its elements, then the elements. */
function callsArray(calls: readonly PqPolicyCall[]): Uint8Array {
  const tuples = calls.map((call) =>
    concatBytes(addressWord(call.target), uintWord(call.value), uintWord(3 * WORD_LENGTH), bytesTail(requireBytes(call.data, "data"))),
  );
  const offsets: Uint8Array[] = [];
  let offset = WORD_LENGTH * tuples.length;
  for (const tuple of tuples) {
    offsets.push(uintWord(offset));
    offset += tuple.length;
  }
  return concatBytes(uintWord(tuples.length), ...offsets, ...tuples);
}

function callsEncoding(calls: readonly PqPolicyCall[]): Uint8Array {
  return concatBytes(uintWord(WORD_LENGTH), callsArray(calls));
}

/** `abi.encode(PolicyCall[] calls)` of 1 to `PQ_POLICY_MAX_CALLS` supported calls. */
export function encodePqPolicyCalls(calls: readonly PqPolicyCallParams[], options?: PqPolicyAccountOptions): Hex {
  return bytesToHex(callsEncoding(readCalls(calls, "calls", accountOption(options))));
}

/** `callsHash = keccak256(abi.encode(calls))`: the commitment that `proposeLargeSpend` queues and `largeSpend` returns. */
export function hashPqPolicyCalls(calls: readonly PqPolicyCallParams[], options?: PqPolicyAccountOptions): Hex32 {
  return hashBytes(callsEncoding(readCalls(calls, "calls", accountOption(options))));
}

/** Decode a canonical `PolicyCall[]` whose length word sits at `start` of `body`. */
function decodeCallsAt(body: Uint8Array, start: number, name: string): { readonly calls: PqPolicyCall[]; readonly end: number } {
  const reader = new AbiReader(body, name);
  const count = reader.big(start);
  const head = start + WORD_LENGTH;
  if (count > BigInt(Math.floor((body.length - head) / WORD_LENGTH))) {
    throw new CodecError(`${name}: the call array is longer than the data`);
  }
  const calls: PqPolicyCall[] = [];
  let expected = WORD_LENGTH * Number(count);
  for (let index = 0; index < Number(count); index++) {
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
export type PqPolicyActionCall =
  | { readonly action: "spend"; readonly calls: readonly PqPolicyCall[] }
  | { readonly action: "proposeLargeSpend"; readonly calls: readonly PqPolicyCall[] }
  | { readonly action: "executeLargeSpend"; readonly id: bigint; readonly calls: readonly PqPolicyCall[] }
  | { readonly action: "cancelLargeSpend"; readonly id: bigint }
  | { readonly action: "emergencyFreeze" };

function actionCalldata(action: PqPolicyAction, ...parts: readonly Uint8Array[]): Hex {
  return bytesToHex(concatBytes(selectorBytes(PQ_POLICY_ACTION_SELECTORS[action]), ...parts));
}

/** `spend(calls)`: 1 to 8 supported calls, each debited against the rolling caps. */
export function encodePqPolicySpendCalldata(calls: readonly PqPolicyCallParams[], options?: PqPolicyAccountOptions): Hex {
  return actionCalldata("spend", callsEncoding(readCalls(calls, "calls", accountOption(options))));
}

/**
 * `proposeLargeSpend(calls)`: queue 1 to 8 allowlisted transfers above the caps. The queue id is the EntryPoint nonce of
 * the proposing operation, and the spend becomes executable at `block.timestamp + DELAY`.
 */
export function encodePqPolicyProposeLargeSpendCalldata(calls: readonly PqPolicyCallParams[], options?: PqPolicyAccountOptions): Hex {
  return actionCalldata("proposeLargeSpend", callsEncoding(readCalls(calls, "calls", accountOption(options), true)));
}

/** `executeLargeSpend(id, calls)`: the calls must be exactly those queued under `id`, the proposing nonce. */
export function encodePqPolicyExecuteLargeSpendCalldata(
  id: UintLike,
  calls: readonly PqPolicyCallParams[],
  options?: PqPolicyAccountOptions,
): Hex {
  const queueId = toUint(id, 256, "id");
  return actionCalldata(
    "executeLargeSpend",
    uintWord(queueId),
    uintWord(2 * WORD_LENGTH),
    callsArray(readCalls(calls, "calls", accountOption(options), true)),
  );
}

/** `cancelLargeSpend(id)`: as an action of the operating key, or as a reserve call of the account to itself. */
export function encodePqPolicyCancelLargeSpendCalldata(id: UintLike): Hex {
  return actionCalldata("cancelLargeSpend", uintWord(toUint(id, 256, "id")));
}

/** `emergencyFreeze()`: as an action of the operating key, or as a reserve call of the account to itself. */
export function encodePqPolicyEmergencyFreezeCalldata(): Hex {
  return actionCalldata("emergencyFreeze");
}

/** The reserve route `setAuthority(authority)`: the commitment to the new operating key, not zero (`InvalidAuthority`). */
export function encodePqPolicySetAuthorityCalldata(authority: BytesLike): Hex {
  const word = requireWord(authority, "authority");
  if (word === ZERO_WORD) {
    refuse("authority must not be zero", "InvalidAuthority");
  }
  return bytesToHex(concatBytes(selectorBytes(PQ_POLICY_SELECTORS.setAuthority), bytes32Word(word)));
}

/** The reserve route `unfreeze()`. */
export function encodePqPolicyUnfreezeCalldata(): Hex {
  return PQ_POLICY_SELECTORS.unfreeze;
}

function actionOfSelector(selector: Hex): PqPolicyAction | undefined {
  return (Object.keys(PQ_POLICY_ACTION_SELECTORS) as PqPolicyAction[]).find((name) => PQ_POLICY_ACTION_SELECTORS[name] === selector);
}

function decodeAction(bytes: Uint8Array, name: string, account: Address | undefined): PqPolicyActionCall {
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
  const callsFrom = (offsetAt: number): readonly PqPolicyCall[] => {
    const offset = offsetAt + WORD_LENGTH;
    if (reader.big(offsetAt) !== BigInt(offset)) {
      throw new CodecError(`${name}: the call array has a non-canonical offset`);
    }
    const { calls, end } = decodeCallsAt(body, offset, name);
    if (end !== body.length) {
      throw new CodecError(`${name} has trailing bytes`);
    }
    requireCallCount(calls, `${name}.calls`);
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
 * The SDK accepts only the canonical ABI encoding: exact offsets, exact length, zero padding and clean address words.
 * The decoded calls are held to `InvalidCalls` and `UnsupportedCall`, and an unknown selector is `UnsupportedAction`.
 */
export function decodePqPolicyActionCalldata(data: BytesLike, options?: PqPolicyAccountOptions): PqPolicyActionCall {
  return decodeAction(requireBytes(data, "calldata"), "calldata", accountOption(options));
}

/** `executeUserOp.selector || action`: the call data of a policy user operation. The action must decode canonically. */
export function encodePqPolicyUserOpCallData(action: BytesLike, options?: PqPolicyAccountOptions): Hex {
  const bytes = requireBytes(action, "action");
  decodeAction(bytes, "action", accountOption(options));
  return bytesToHex(concatBytes(selectorBytes(PQ_POLICY_SELECTORS.executeUserOp), bytes));
}

/** Decode the call data of a policy user operation: the `executeUserOp` selector, then one canonical action. */
export function decodePqPolicyUserOpCallData(callData: BytesLike, options?: PqPolicyAccountOptions): PqPolicyActionCall {
  const body = calldataBody(callData, PQ_POLICY_SELECTORS.executeUserOp, "callData");
  return decodeAction(body, "callData.action", accountOption(options));
}

// ---------------------------------------------------------------------------------------------------------------
// The operation digest and the signature.
// ---------------------------------------------------------------------------------------------------------------

/** The packed gas fields of a user operation, which the digest binds. */
export interface PqPolicyGasParams {
  /** `verificationGasLimit (high 128 bits) || callGasLimit (low 128 bits)`, 32 bytes. */
  readonly accountGasLimits: BytesLike;
  /** `preVerificationGas`: a `uint256`. */
  readonly preVerificationGas: UintLike;
  /** `maxPriorityFeePerGas (high 128 bits) || maxFeePerGas (low 128 bits)`, 32 bytes. */
  readonly gasFees: BytesLike;
}

const GAS_FIELDS: readonly string[] = ["accountGasLimits", "preVerificationGas", "gasFees"];

function gasHashOfRecord(record: Snapshot, name: string): Hex32 {
  return gasHashOf(
    requireWord(record["accountGasLimits"], `${name}.accountGasLimits`),
    toUint(record["preVerificationGas"], 256, `${name}.preVerificationGas`),
    requireWord(record["gasFees"], `${name}.gasFees`),
  );
}

/**
 * `gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))`: the commitment of a policy
 * operation to the gas fields of its user operation, exactly as they stand in the `PackedUserOperation`.
 */
export function hashPqPolicyGas(params: PqPolicyGasParams): Hex32 {
  return gasHashOfRecord(readPlainObject(params, GAS_FIELDS, "params", "the gas fields"), "params");
}

/** The `PolicyOperation` struct, as given by a caller. */
export interface PqPolicyOperationParams {
  readonly account: string;
  readonly chainId: UintLike;
  /** A `uint32`. */
  readonly moduleEpoch: UintLike;
  /** A `uint64`. */
  readonly authorityGeneration: UintLike;
  /** The EntryPoint nonce: a `uint256`. */
  readonly nonce: UintLike;
  /** `keccak256(userOp.callData)`. */
  readonly callDataHash: BytesLike;
  /** `hashPqPolicyGas(...)` of the user operation. */
  readonly gasHash: BytesLike;
  /** Keccak-256 of the full packed paymaster data, including the hash of empty bytes for self-funded operations. */
  readonly paymasterHash: BytesLike;
  /** A `uint48`. */
  readonly validUntil: UintLike;
}

/** The canonical form of `PolicyOperation`. */
export interface PqPolicyOperation {
  readonly account: Address;
  readonly chainId: bigint;
  readonly moduleEpoch: number;
  readonly authorityGeneration: bigint;
  readonly nonce: bigint;
  readonly callDataHash: Hex32;
  readonly gasHash: Hex32;
  readonly paymasterHash: Hex32;
  readonly validUntil: bigint;
}

const OPERATION_FIELDS: readonly string[] = [
  "account",
  "chainId",
  "moduleEpoch",
  "authorityGeneration",
  "nonce",
  "callDataHash",
  "gasHash",
  "paymasterHash",
  "validUntil",
];

function readOperation(value: unknown, name: string): PqPolicyOperation {
  const record = readPlainObject(value, OPERATION_FIELDS, name, "a policy operation");
  return {
    account: requireAddress(record["account"], `${name}.account`),
    chainId: toUint(record["chainId"], 256, `${name}.chainId`),
    moduleEpoch: requireSmallUint(record["moduleEpoch"], UINT32_BITS, `${name}.moduleEpoch`),
    authorityGeneration: toUint(record["authorityGeneration"], UINT64_BITS, `${name}.authorityGeneration`),
    nonce: toUint(record["nonce"], 256, `${name}.nonce`),
    callDataHash: requireWord(record["callDataHash"], `${name}.callDataHash`),
    gasHash: requireWord(record["gasHash"], `${name}.gasHash`),
    paymasterHash: requireWord(record["paymasterHash"], `${name}.paymasterHash`),
    validUntil: toUint(record["validUntil"], UINT48_BITS, `${name}.validUntil`),
  };
}

/** The nine static words of the struct, in its declared order. */
function operationWords(operation: PqPolicyOperation): Uint8Array {
  return concatBytes(
    addressWord(operation.account),
    uintWord(operation.chainId),
    uintWord(operation.moduleEpoch),
    uintWord(operation.authorityGeneration),
    uintWord(operation.nonce),
    bytes32Word(operation.callDataHash),
    bytes32Word(operation.gasHash),
    bytes32Word(operation.paymasterHash),
    uintWord(operation.validUntil),
  );
}

function structHashOf(operation: PqPolicyOperation): Hex32 {
  return hashBytes(concatBytes(bytes32Word(PQ_POLICY_OPERATION_TYPEHASH), operationWords(operation)));
}

function digestOf(structHash: Hex32): Hex32 {
  return hashBytes(concatBytes(new Uint8Array([0x19, 0x01]), bytes32Word(PQ_POLICY_DOMAIN_SEPARATOR), bytes32Word(structHash)));
}

/** `keccak256(abi.encode(POLICY_OP_TYPEHASH, operation))`. */
export function hashPqPolicyOperationStruct(operation: PqPolicyOperationParams): Hex32 {
  return structHashOf(readOperation(operation, "operation"));
}

/**
 * `hashPolicyOperation(o)`: `keccak256("\x19\x01" || POLICY_DOMAIN_SEPARATOR || structHash)`. Like the view, it checks
 * widths only.
 */
export function hashPqPolicyOperation(operation: PqPolicyOperationParams): Hex32 {
  return digestOf(structHashOf(readOperation(operation, "operation")));
}

/**
 * The inputs of `buildPqPolicyOperation`: the struct with the call data and the packed gas fields of the user
 * operation in place of their hashes.
 */
export interface BuildPqPolicyOperationParams extends PqPolicyGasParams {
  readonly account: string;
  /** `block.chainid`: at least 1. */
  readonly chainId: UintLike;
  /** The live module epoch of the account. */
  readonly moduleEpoch: UintLike;
  /** The live authority generation of the epoch: at least 1, since only `setAuthority` installs a key. */
  readonly authorityGeneration: UintLike;
  readonly nonce: UintLike;
  /** The full call data of the user operation: `executeUserOp.selector || action`. */
  readonly callData: BytesLike;
  /** Final packed paymaster data, empty when omitted. */
  readonly paymasterAndData?: BytesLike;
  /** The last second of the signature: a `uint48`, not zero. */
  readonly validUntil: UintLike;
}

/** The outcome of `buildPqPolicyOperation`. */
export interface PqPolicyOperationBuild {
  readonly operation: PqPolicyOperation;
  readonly action: PqPolicyActionCall;
  readonly structHash: Hex32;
  /**
   * What the operating key signs: equal to `operationDigest(nonce, callData, accountGasLimits, preVerificationGas,
   * gasFees, paymasterAndData, validUntil)` under the live state.
   */
  readonly digest: Hex32;
}

/**
 * The digest that the operating key signs for a policy operation, as `operationDigest` computes it under the live
 * epoch and generation. The call data must decode as a canonical policy action for the given account, and the gas
 * fields and paymaster data must match the user operation that the module validates.
 * Self-targeted calls and a zero chain id, generation or `validUntil` are refused with `CommitmentError`.
 */
export function buildPqPolicyOperation(params: BuildPqPolicyOperationParams): PqPolicyOperationBuild {
  const record = readPlainObject(
    params,
    ["account", "chainId", "moduleEpoch", "authorityGeneration", "nonce", "callData", ...GAS_FIELDS, "paymasterAndData", "validUntil"],
    "params",
    "a policy operation",
  );
  const callData = requireBytes(record["callData"], "params.callData");
  const operation = readOperation(
    {
      account: record["account"],
      chainId: record["chainId"],
      moduleEpoch: record["moduleEpoch"],
      authorityGeneration: record["authorityGeneration"],
      nonce: record["nonce"],
      callDataHash: hashBytes(callData),
      gasHash: gasHashOfRecord(record, "params"),
      paymasterHash: hashBytes(readPaymasterAndData(record["paymasterAndData"], "params.paymasterAndData")),
      validUntil: record["validUntil"],
    },
    "params",
  );
  const action = decodePqPolicyUserOpCallData(callData, { account: operation.account });
  if (operation.chainId === 0n) {
    throw new CommitmentError("params.chainId must be at least 1");
  }
  if (operation.authorityGeneration === 0n) {
    refuse("params.authorityGeneration must be at least 1: no operating key is installed at generation 0", "NotConfigured");
  }
  requireValidUntil(operation.validUntil, "params.validUntil");
  const structHash = structHashOf(operation);
  return { operation, action, structHash, digest: digestOf(structHash) };
}

/** `validUntil (6 bytes, big-endian) || proof`: the signature of a policy user operation. */
export interface PqPolicySignatureParams {
  /** A `uint48`, not zero. */
  readonly validUntil: UintLike;
  /** The proof that the verifier checks against the digest and `authority`. */
  readonly proof: BytesLike;
}

/** The canonical form of a policy signature. */
export interface PqPolicySignature {
  readonly validUntil: bigint;
  readonly proof: Hex;
}

/** Encode the signature of a policy user operation. */
export function encodePqPolicySignature(params: PqPolicySignatureParams): Hex {
  const record = readPlainObject(params, ["validUntil", "proof"], "params", "a policy signature");
  const validUntil = requireValidUntil(record["validUntil"], "params.validUntil");
  const prefix = new Uint8Array(PQ_POLICY_VALID_UNTIL_LENGTH);
  for (let index = 0; index < PQ_POLICY_VALID_UNTIL_LENGTH; index++) {
    prefix[index] = Number((validUntil >> BigInt(8 * (PQ_POLICY_VALID_UNTIL_LENGTH - 1 - index))) & 0xffn);
  }
  return bytesToHex(concatBytes(prefix, requireBytes(record["proof"], "params.proof")));
}

/**
 * Decode the signature of a policy user operation. Shorter than 6 bytes is a `CodecError`; a zero `validUntil` is a
 * `CommitmentError`. The module answers both with `SIG_VALIDATION_FAILED` (1).
 */
export function decodePqPolicySignature(signature: BytesLike): PqPolicySignature {
  const bytes = requireBytes(signature, "signature");
  if (bytes.length < PQ_POLICY_VALID_UNTIL_LENGTH) {
    throw new CodecError(`signature must have at least ${PQ_POLICY_VALID_UNTIL_LENGTH} bytes, got ${bytes.length}`);
  }
  const validUntil = requireValidUntil(bytesToUint(bytes.subarray(0, PQ_POLICY_VALID_UNTIL_LENGTH)), "signature.validUntil");
  return { validUntil, proof: bytesToHex(bytes.subarray(PQ_POLICY_VALID_UNTIL_LENGTH)) };
}

/** The arguments of `IPqPolicyVerifier.verifyPolicyOperation`. */
export interface PqPolicyVerifierCallParams {
  readonly digest: BytesLike;
  /** The installed commitment to the operating key: not zero (`NotConfigured`). */
  readonly authority: BytesLike;
  readonly proof: BytesLike;
}

/** `verifyPolicyOperation(digest, authority, proof)`: the staticcall that `_verify` makes. */
export function encodePqPolicyVerifierCalldata(params: PqPolicyVerifierCallParams): Hex {
  const record = readPlainObject(params, ["digest", "authority", "proof"], "params", "verifyPolicyOperation");
  const authority = requireWord(record["authority"], "params.authority");
  if (authority === ZERO_WORD) {
    refuse("params.authority must not be zero", "NotConfigured");
  }
  return bytesToHex(
    concatBytes(
      selectorBytes(PQ_POLICY_VERIFIER_SELECTOR),
      bytes32Word(requireWord(record["digest"], "params.digest")),
      bytes32Word(authority),
      uintWord(3 * WORD_LENGTH),
      bytesTail(requireBytes(record["proof"], "params.proof")),
    ),
  );
}

/** True only for the answer that `_verify` accepts: exactly one word, the verifier selector left-aligned. */
export function isPqPolicyVerifierAcceptance(returnData: BytesLike): boolean {
  const bytes = requireBytes(returnData, "returnData");
  if (bytes.length !== WORD_LENGTH) return false;
  const expected = new Uint8Array(WORD_LENGTH);
  expected.set(selectorBytes(PQ_POLICY_VERIFIER_SELECTOR), 0);
  return expected.every((byte, index) => bytes[index] === byte);
}

// ---------------------------------------------------------------------------------------------------------------
// Validation: the operation check, the fee cap and the validation data.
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
  /** `MAX_FEE_WEI` of the module: greater than zero. */
  readonly maxFeeWei: UintLike;
}

/** The outcome of the fee cap. */
export interface PqPolicyFeeEvaluation {
  readonly maxFeeWei: bigint;
  readonly maxFeePerGas: bigint;
  /** `verificationGasLimit + callGasLimit + preVerificationGas`. */
  readonly gas: bigint;
  /** `MAX_FEE_WEI / maxFeePerGas`, rounded down; absent when `maxFeePerGas` is zero, which the module never caps. */
  readonly gasBudget?: bigint;
  /**
   * `gas * maxFeePerGas`: the account gas bound in wei. A self-funded operation with a nonzero fee debits it from
   * a rolling budget except on freeze. Only cancellations use the emergency ring.
   */
  readonly maxOperationFeeWei: bigint;
  readonly allowed: boolean;
  readonly reason?: "FeeCapExceeded";
}

function feeOf(
  verificationGasLimit: bigint,
  callGasLimit: bigint,
  preVerificationGas: bigint,
  maxFeePerGas: bigint,
  maxFeeWei: bigint,
): PqPolicyFeeEvaluation {
  if (maxFeeWei === 0n) {
    refuse("maxFeeWei must be greater than zero", "InvalidConfig");
  }
  const limits = verificationGasLimit + callGasLimit;
  const gas = limits + preVerificationGas;
  const maxOperationFeeWei = gas * maxFeePerGas;
  if (maxFeePerGas === 0n) {
    return { maxFeeWei, maxFeePerGas, gas, maxOperationFeeWei, allowed: true };
  }
  const gasBudget = maxFeeWei / maxFeePerGas;
  const exceeded = limits > gasBudget || preVerificationGas > gasBudget - limits;
  return exceeded
    ? { maxFeeWei, maxFeePerGas, gas, gasBudget, maxOperationFeeWei, allowed: false, reason: "FeeCapExceeded" }
    : { maxFeeWei, maxFeePerGas, gas, gasBudget, maxOperationFeeWei, allowed: true };
}

/**
 * The fee cap of `_checkOperation`, exactly: with `price = maxFeePerGas` not zero and `budget = MAX_FEE_WEI / price`
 * rounded down, the operation passes when `verificationGasLimit + callGasLimit <= budget` and `preVerificationGas <=
 * budget - (verificationGasLimit + callGasLimit)`. A zero price is never capped. An operation that passes can pay at
 * most `maxOperationFeeWei <= MAX_FEE_WEI`.
 */
export function evaluatePqPolicyFee(params: PqPolicyFeeParams): PqPolicyFeeEvaluation {
  const record = readPlainObject(
    params,
    ["verificationGasLimit", "callGasLimit", "preVerificationGas", "maxFeePerGas", "maxFeeWei"],
    "params",
    "the fee cap",
  );
  return feeOf(
    toUint(record["verificationGasLimit"], UINT128_BITS, "params.verificationGasLimit"),
    toUint(record["callGasLimit"], UINT128_BITS, "params.callGasLimit"),
    toUint(record["preVerificationGas"], 256, "params.preVerificationGas"),
    toUint(record["maxFeePerGas"], UINT128_BITS, "params.maxFeePerGas"),
    toUint(record["maxFeeWei"], 256, "params.maxFeeWei"),
  );
}

function userOpFee(op: PackedUserOperation, maxFeeWei: bigint): PqPolicyFeeEvaluation {
  const limits = bytesToUint(requireBytes(op.accountGasLimits, "accountGasLimits", WORD_LENGTH));
  const fees = bytesToUint(requireBytes(op.gasFees, "gasFees", WORD_LENGTH));
  return feeOf(limits >> 128n, limits & UINT128_MASK, op.preVerificationGas, fees & UINT128_MASK, maxFeeWei);
}

/** The inputs of `evaluatePqPolicyUserOpFee`. */
export interface EvaluatePqPolicyUserOpFeeParams {
  readonly userOp: PackedUserOperation;
  readonly maxFeeWei: UintLike;
}

/** `evaluatePqPolicyFee` over the packed gas fields of a user operation. */
export function evaluatePqPolicyUserOpFee(params: EvaluatePqPolicyUserOpFeeParams): PqPolicyFeeEvaluation {
  const record = readPlainObject(params, ["userOp", "maxFeeWei"], "params", "the fee cap");
  return userOpFee(readUserOperation(record["userOp"], "params.userOp"), toUint(record["maxFeeWei"], 256, "params.maxFeeWei"));
}

// ---------------------------------------------------------------------------------------------------------------
// The rolling fee budget: an exact replay of `_debitFee` over the fee ring.
// ---------------------------------------------------------------------------------------------------------------

/** One entry of the fee ring, as read from storage: the fee at `base + i` and its timestamp at `base + RING + i`. */
export interface PqPolicyFeeEntryParams {
  /** The fee in wei: a full word. Zero for an empty entry. */
  readonly amount: UintLike | BytesLike;
  /** The `validUntil` of the operation that wrote the entry: a full word. The entry is releasable `WINDOW` later. */
  readonly timestamp: UintLike | BytesLike;
}

/** The canonical form of a fee ring entry. */
export interface PqPolicyFeeEntry {
  readonly amount: bigint;
  readonly timestamp: bigint;
}

/** The rolling fee budget of the live epoch, as validation reads it. */
export interface PqPolicyFeeRingParams {
  /** `MAX_PERIOD_FEE_WEI` of the module. */
  readonly maxPeriodFeeWei: UintLike;
  /**
   * The `validUntil` that validation debits with: that of the signature, ended at `eta + EXPIRY` for a queued
   * execution (`pqPolicyValidationData` gives it). A `uint48`, not zero.
   */
  readonly validUntil: UintLike;
  /** Exactly `RING` entries, in slot order. An empty ring when omitted. */
  readonly ring?: readonly PqPolicyFeeEntryParams[];
}

/** The inputs of `simulatePqPolicyFeeDebit`. */
export interface SimulatePqPolicyFeeDebitParams extends PqPolicyFeeRingParams {
  /** The worst-case fee of the operation: `maxOperationFeeWei` of its fee evaluation. */
  readonly fee: UintLike;
}

/** The outcome of `simulatePqPolicyFeeDebit`. */
export type PqPolicyFeeDebit =
  | {
      readonly ok: true;
      /** The slot that the debit wrote; absent when the fee is zero, which debits nothing. */
      readonly slot?: number;
      /** The sum of the occupied entries before the debit. */
      readonly used: bigint;
      /**
       * The latest release time of the entries that the debit evicted, which the operation takes as a lower bound of
       * `validAfter`; zero when it evicted none.
       */
      readonly release: bigint;
      /** `MAX_PERIOD_FEE_WEI` less the sum of the entries after the debit. */
      readonly remaining: bigint;
      /** The ring after the debit. */
      readonly ring: readonly PqPolicyFeeEntry[];
    }
  | {
      readonly ok: false;
      readonly error: "FeeCapExceeded" | "WindowFull";
      /** The sum of the occupied entries. */
      readonly used: bigint;
    };

const FEE_RING_FIELDS: readonly string[] = ["maxPeriodFeeWei", "validUntil", "ring"];

interface FeeRing {
  readonly maxPeriodFeeWei: bigint;
  readonly validUntil: bigint;
  readonly ring: PqPolicyFeeEntry[];
}

function readFeeRing(record: Snapshot, name: string): FeeRing {
  let ring: PqPolicyFeeEntry[];
  if (record["ring"] === undefined) {
    ring = Array.from({ length: PQ_POLICY_RING }, () => ({ amount: 0n, timestamp: 0n }));
  } else {
    const items = readPlainArray(record["ring"], `${name}.ring`, PQ_POLICY_RING);
    if (items.length !== PQ_POLICY_RING) {
      throw new CodecError(`${name}.ring must have exactly ${PQ_POLICY_RING} entries, got ${items.length}`);
    }
    ring = items.map((item, index) => {
      const label = `${name}.ring[${index}]`;
      const entry = readPlainObject(item, ["amount", "timestamp"], label, "a fee ring entry");
      return {
        amount: readWordValue(entry["amount"], `${label}.amount`),
        timestamp: readWordValue(entry["timestamp"], `${label}.timestamp`),
      };
    });
  }
  return {
    maxPeriodFeeWei: toUint(record["maxPeriodFeeWei"], 256, `${name}.maxPeriodFeeWei`),
    validUntil: requireValidUntil(record["validUntil"], `${name}.validUntil`),
    ring,
  };
}

/** `_debitFee(base, fee, validUntil)`, guarded by `maxOpFee != 0` as validation calls it. */
function debitFeeRing(state: FeeRing, fee: bigint): PqPolicyFeeDebit {
  const ring = state.ring.map((entry) => ({ amount: entry.amount, timestamp: entry.timestamp }));
  const used = ring.reduce((sum, entry) => sum + entry.amount, 0n);
  if (fee === 0n) {
    return { ok: true, used, release: 0n, remaining: used > state.maxPeriodFeeWei ? 0n : state.maxPeriodFeeWei - used, ring };
  }
  if (used > state.maxPeriodFeeWei) return { ok: false, error: "FeeCapExceeded", used };
  let remaining = state.maxPeriodFeeWei - used;
  let free = PQ_POLICY_RING;
  // The release time of each occupied entry; zero marks an empty one.
  const expires = ring.map((entry, index) => {
    if (entry.amount !== 0n) return entry.timestamp + WINDOW;
    free = index;
    return 0n;
  });
  let release = 0n;
  while (free === PQ_POLICY_RING || fee > remaining) {
    let earliest: bigint | undefined;
    for (let index = 0; index < PQ_POLICY_RING; index++) {
      const expiry = expires[index] as bigint;
      if (expiry !== 0n && (earliest === undefined || expiry < earliest)) {
        earliest = expiry;
        free = index;
      }
    }
    if (earliest === undefined || earliest > state.validUntil) {
      return { ok: false, error: fee > remaining ? "FeeCapExceeded" : "WindowFull", used };
    }
    const evicted = ring[free] as PqPolicyFeeEntry;
    release = earliest;
    expires[free] = 0n;
    remaining += evicted.amount;
    ring[free] = { amount: 0n, timestamp: evicted.timestamp };
  }
  ring[free] = { amount: fee, timestamp: state.validUntil };
  return { ok: true, slot: free, used, release, remaining: remaining - fee, ring };
}

/**
 * Replay the debit of the rolling fee budget that validation makes for an operation whose signature verifies.
 *
 * The ring has `RING` entries, and every entry that holds a fee is subtracted from `MAX_PERIOD_FEE_WEI`, however old.
 * A fee that fits the remainder takes the highest empty slot. With no empty slot, or a fee above the remainder,
 * entries are evicted one by one, the earliest release `timestamp + WINDOW` first (the lowest slot on a tie), and the
 * new entry takes the slot evicted last. An entry is evicted only when its release is at or before `validUntil`;
 * otherwise a fee above the remainder is `FeeCapExceeded` and a full ring is `WindowFull`. A zero fee, the result of
 * a zero `maxFeePerGas`, debits nothing.
 *
 * A ring whose entries already exceed the budget is not a state that the module writes; it is answered with
 * `FeeCapExceeded`. Malformed input is a `CodecError` and a zero `validUntil` a `CommitmentError`.
 */
export function simulatePqPolicyFeeDebit(params: SimulatePqPolicyFeeDebitParams): PqPolicyFeeDebit {
  const record = readPlainObject(params, [...FEE_RING_FIELDS, "fee"], "params", "simulatePqPolicyFeeDebit");
  return debitFeeRing(readFeeRing(record, "params"), toUint(record["fee"], 256, "params.fee"));
}

/** The inputs of `checkPqPolicyOperation`. */
export interface CheckPqPolicyOperationParams {
  readonly userOp: PackedUserOperation;
  /** The account that runs the module: `address(this)`. */
  readonly account: string;
  /** `MAX_FEE_WEI` of the module. */
  readonly maxFeeWei: UintLike;
  /** The freeze flag of the live epoch; false when omitted. */
  readonly frozen?: boolean;
  /**
   * `cancelLargeSpend` only, and required for it: whether a spend is queued under the id of the action, that is
   * whether `largeSpend(id)` answers a `callsHash` that is not zero.
   */
  readonly queued?: boolean;
  /**
   * The regular rolling fee budget (`pqPolicyFeeRingSlots`), which a spend, a proposal and a queued execution debit.
   * When given, the debit is replayed after the fee cap.
   */
  readonly period?: PqPolicyFeeRingParams;
  /**
   * The emergency rolling fee budget (`pqPolicyEmergencyFeeRingSlots`), which `cancelLargeSpend` debits. When given, the debit is replayed after the fee cap.
   */
  readonly emergencyPeriod?: PqPolicyFeeRingParams;
}

/** The outcome of `checkPqPolicyOperation`. */
export interface PqPolicyOperationCheck {
  readonly action: PqPolicyAction;
  readonly fee: PqPolicyFeeEvaluation;
  /** The regular fee ring after this operation; present when `period` was given. */
  readonly feeRing?: readonly PqPolicyFeeEntry[];
  /** The emergency fee ring after this operation; present when `emergencyPeriod` was given. */
  readonly emergencyFeeRing?: readonly PqPolicyFeeEntry[];
  /**
   * The release time of the debit, for `pqPolicyValidationData`: zero when it evicted no entry. Present when the ring
   * that the action debits was given (`emergencyPeriod` for `cancelLargeSpend`, `period` otherwise).
   */
  readonly feeRelease?: bigint;
}

/**
 * The checks of `_checkOperation` and `_admit`, in their order: the sender is the account and the operation has no
 * `initCode`. It must have the `executeUserOp` selector and valid packed paymaster data (`InvalidOperation`).
 * The following checks apply by action:
 *
 * - `emergencyFreeze` is refused while the policy is already frozen (`Frozen`);
 * - `cancelLargeSpend` must be exactly its selector and one word (`InvalidOperation`) and name a queued spend
 *   (`UnknownSpend`); it stays open while frozen;
 * - `spend`, `proposeLargeSpend` and `executeLargeSpend` are refused while frozen (`Frozen`);
 * - any other selector is `UnsupportedAction`.
 *
 * The fee cap applies to every action (`FeeCapExceeded`). When `period` is given, a self-funded spend, proposal
 * or queued execution must also fit the regular rolling budget (`FeeCapExceeded`, `WindowFull`). When
 * `emergencyPeriod` is given, a self-funded cancellation must fit the emergency rolling budget in the same
 * way. Freezes, sponsored operations and zero-price operations debit neither ring.
 *
 * Like validation, this reads only the action selector, and the id of a cancellation: the other arguments are decoded
 * at execution. The module debits the rolling budget only once the signature has verified.
 */
export function checkPqPolicyOperation(params: CheckPqPolicyOperationParams): PqPolicyOperationCheck {
  const record = readPlainObject(
    params,
    ["userOp", "account", "maxFeeWei", "frozen", "queued", "period", "emergencyPeriod"],
    "params",
    "checkPqPolicyOperation",
  );
  const op = readUserOperation(record["userOp"], "params.userOp");
  const account = requireAddress(record["account"], "params.account");
  const maxFeeWei = toUint(record["maxFeeWei"], 256, "params.maxFeeWei");
  const frozen = readBoolean(record["frozen"], "params.frozen");
  const queued = record["queued"];
  if (queued !== undefined && typeof queued !== "boolean") {
    throw new CodecError("params.queued must be a boolean");
  }
  const readBudget = (field: "period" | "emergencyPeriod", owner: string): FeeRing | undefined =>
    record[field] === undefined
      ? undefined
      : readFeeRing(readPlainObject(record[field], FEE_RING_FIELDS, `params.${field}`, owner), `params.${field}`);
  const period = readBudget("period", "the rolling fee budget");
  const emergencyPeriod = readBudget("emergencyPeriod", "the emergency rolling fee budget");
  const callData = requireBytes(op.callData, "params.userOp.callData");
  const head = new Uint8Array(8);
  head.set(callData.subarray(0, 8));
  if (
    op.sender !== account ||
    op.initCode !== "0x" ||
    bytesToHex(head.subarray(0, 4)) !== PQ_POLICY_SELECTORS.executeUserOp
  ) {
    refuse("params.userOp must be sent by the account with no initCode and the executeUserOp selector", "InvalidOperation");
  }
  const sponsored = readPaymasterAndData(op.paymasterAndData, "params.userOp.paymasterAndData").length !== 0;
  const action = actionOfSelector(bytesToHex(head.subarray(4, 8)));
  if (action === undefined) {
    refuse("params.userOp names no action of the policy", "UnsupportedAction");
  }
  if (action === "cancelLargeSpend") {
    if (callData.length !== 8 + WORD_LENGTH) {
      refuse("params.userOp: cancelLargeSpend must carry exactly one word, the id", "InvalidOperation");
    }
    if (queued === undefined) {
      throw new CodecError("params.queued is required for cancelLargeSpend");
    }
    if (!queued) {
      refuse("params.userOp: no spend is queued under the id of cancelLargeSpend", "UnknownSpend");
    }
  } else if (frozen) {
    refuse(
      action === "emergencyFreeze"
        ? "params.userOp: the policy is already frozen"
        : `params.userOp: ${action} is blocked while the policy is frozen`,
      "Frozen",
    );
  }
  const fee = userOpFee(op, maxFeeWei);
  if (!fee.allowed) {
    refuse("params.userOp may pay more than MAX_FEE_WEI", "FeeCapExceeded");
  }
  const emergency = action === "cancelLargeSpend";
  const owed = sponsored || action === "emergencyFreeze" ? 0n : fee.maxOperationFeeWei;
  const replay = (budget: FeeRing | undefined, amount: bigint, label: string) => {
    if (budget === undefined) return undefined;
    const debit = debitFeeRing(budget, amount);
    if (!debit.ok) {
      refuse(
        debit.error === "WindowFull"
          ? `params.userOp: the ${label} has no entry that it can release by validUntil`
          : `params.userOp may take the fees of the ${label} above MAX_PERIOD_FEE_WEI`,
        debit.error,
      );
    }
    return debit;
  };
  const regularDebit = replay(period, emergency ? 0n : owed, "rolling fee ring");
  const emergencyDebit = replay(emergencyPeriod, emergency ? owed : 0n, "emergency fee ring");
  const debited = emergency ? emergencyDebit : regularDebit;
  return {
    action,
    fee,
    ...(regularDebit === undefined ? {} : { feeRing: regularDebit.ring }),
    ...(emergencyDebit === undefined ? {} : { emergencyFeeRing: emergencyDebit.ring }),
    ...(debited === undefined ? {} : { feeRelease: debited.release }),
  };
}

/** The inputs of `pqPolicyValidationData`. */
export interface PqPolicyValidationParams {
  readonly action: PqPolicyAction;
  /** The `validUntil` of the signature: a `uint48`, not zero. */
  readonly validUntil: UintLike;
  /** `executeLargeSpend` only: the `eta` of the queued spend, as `largeSpend(id)` returns it. */
  readonly eta?: UintLike;
  /** `executeLargeSpend` only: `EXPIRY` of the module. */
  readonly expiry?: UintLike;
  /**
   * The release time of the fee debit (`feeRelease` of `checkPqPolicyOperation`); zero when omitted. Not after the
   * resulting `validUntil`, and zero for `emergencyFreeze`, which debits no ring.
   */
  readonly feeRelease?: UintLike;
}

/** The validation data that `validateUserOp` returns for a valid signature. */
export interface PqPolicyValidationData {
  readonly validAfter: bigint;
  readonly validUntil: bigint;
  /** `(validAfter << 208) | (validUntil << 160)`, with no aggregator. */
  readonly validationData: bigint;
}

/**
 * The validation data of a policy operation whose signature verifies.
 *
 * For `executeLargeSpend` the EntryPoint enforces the intersection of the signed interval and the queue window:
 * `validAfter = eta` and `validUntil = min(validUntil, eta + EXPIRY)`. An unknown spend (`eta = 0`) reverts
 * `UnknownSpend`, and a signature ending before `eta` reverts `NotExecutable`. The queue must satisfy the proposal
 * bound `eta + EXPIRY <= 2^48 - 1`. Every other action starts at `validAfter = 0` with the signed `validUntil`.
 * A fee debit that evicted entries raises `validAfter` to `feeRelease` when that is later.
 */
export function pqPolicyValidationData(params: PqPolicyValidationParams): PqPolicyValidationData {
  const record = readPlainObject(params, ["action", "validUntil", "eta", "expiry", "feeRelease"], "params", "the validation data");
  const action = record["action"];
  if (typeof action !== "string" || !Object.hasOwn(PQ_POLICY_ACTION_SELECTORS, action)) {
    throw new CodecError("params.action must be an action of the policy");
  }
  let validUntil = requireValidUntil(record["validUntil"], "params.validUntil");
  let validAfter = 0n;
  if (action === "executeLargeSpend") {
    if (record["eta"] === undefined || record["expiry"] === undefined) {
      throw new CodecError("params.eta and params.expiry are required for executeLargeSpend");
    }
    validAfter = toUint(record["eta"], UINT48_BITS, "params.eta");
    if (validAfter === 0n) {
      refuse("params.eta is zero: no spend is queued under this id", "UnknownSpend");
    }
    const end = queueEnd(validAfter, requireExpiry(record["expiry"], "params.expiry"));
    if (end < validUntil) validUntil = end;
    if (validAfter > validUntil) {
      refuse("params.validUntil is before params.eta", "NotExecutable");
    }
  } else if (record["eta"] !== undefined || record["expiry"] !== undefined) {
    throw new CodecError("params.eta and params.expiry apply to executeLargeSpend only");
  }
  const release = record["feeRelease"] === undefined ? 0n : toUint(record["feeRelease"], UINT48_BITS, "params.feeRelease");
  if (action === "emergencyFreeze" && release !== 0n) {
    throw new CodecError("params.feeRelease must be zero for emergencyFreeze, which debits no ring");
  }
  if (release > validUntil) {
    throw new CommitmentError("params.feeRelease must not be after validUntil: the module releases no entry that late");
  }
  if (release > validAfter) validAfter = release;
  return { validAfter, validUntil, validationData: (validAfter << 208n) | (validUntil << 160n) };
}

// ---------------------------------------------------------------------------------------------------------------
// The delay queue.
// ---------------------------------------------------------------------------------------------------------------

/** Every stored queue interval must fit both time fields of EntryPoint validation data. */
function queueEnd(eta: bigint, expiry: bigint): bigint {
  const end = eta + expiry;
  if (end > UINT48_MAX) {
    refuse("eta + EXPIRY must fit a uint48", "Overflow");
  }
  return end;
}

/** The inputs of `pqPolicyLargeSpendEta`. */
export interface PqPolicyLargeSpendEtaParams {
  /** The `block.timestamp` of the proposal. */
  readonly now: UintLike;
  readonly delay: UintLike;
  readonly expiry: UintLike;
}

/**
 * `eta = now + DELAY` of a proposal, with `DELAY` of `PQ_POLICY_MIN_DELAY..PQ_POLICY_MAX_DELAY` seconds; refused
 * (`Overflow`) when `now > 2^48 - 1 - DELAY - EXPIRY`.
 */
export function pqPolicyLargeSpendEta(params: PqPolicyLargeSpendEtaParams): bigint {
  const record = readPlainObject(params, ["now", "delay", "expiry"], "params", "a proposal time");
  const now = toUint(record["now"], 256, "params.now");
  const delay = requireDelay(record["delay"], "params.delay");
  const expiry = requireExpiry(record["expiry"], "params.expiry");
  const eta = now + delay;
  queueEnd(eta, expiry);
  return eta;
}

/** The state of a queued spend at a given time. */
export type PqLargeSpendStatus = "none" | "pending" | "executable" | "expired";

/** `none` when `eta` is zero, `pending` before `eta`, `executable` while `eta <= now <= eta + EXPIRY`, then `expired`. */
export function pqLargeSpendStatus(params: { readonly eta: UintLike; readonly expiry: UintLike; readonly now: UintLike }): PqLargeSpendStatus {
  const record = readPlainObject(params, ["eta", "expiry", "now"], "params", "a queued spend");
  const eta = toUint(record["eta"], UINT48_BITS, "params.eta");
  const expiry = requireExpiry(record["expiry"], "params.expiry");
  const now = toUint(record["now"], 256, "params.now");
  if (eta === 0n) return "none";
  const end = queueEnd(eta, expiry);
  if (now < eta) return "pending";
  return now <= end ? "executable" : "expired";
}

// ---------------------------------------------------------------------------------------------------------------
// Views.
// ---------------------------------------------------------------------------------------------------------------

/** The arguments of the `operationDigest` view. */
export interface PqPolicyOperationDigestQueryParams extends PqPolicyGasParams {
  readonly nonce: UintLike;
  /** `userOp.callData`: `executeUserOp.selector || action`. */
  readonly callData: BytesLike;
  /** Final packed paymaster data, empty when omitted. */
  readonly paymasterAndData?: BytesLike;
  /** A `uint48`. */
  readonly validUntil: UintLike;
}

/**
 * `operationDigest(nonce, callData, accountGasLimits, preVerificationGas, gasFees, paymasterAndData, validUntil)`
 * returns the digest to sign under the live epoch and generation.
 */
export function encodePqPolicyOperationDigestCalldata(params: PqPolicyOperationDigestQueryParams): Hex {
  const record = readPlainObject(params, ["nonce", "callData", ...GAS_FIELDS, "paymasterAndData", "validUntil"], "params", "operationDigest");
  const callData = bytesTail(requireBytes(record["callData"], "params.callData"));
  const paymaster = readPaymasterAndData(record["paymasterAndData"], "params.paymasterAndData");
  return bytesToHex(
    concatBytes(
      selectorBytes(PQ_POLICY_SELECTORS.operationDigest),
      uintWord(toUint(record["nonce"], 256, "params.nonce")),
      uintWord(7 * WORD_LENGTH),
      bytes32Word(requireWord(record["accountGasLimits"], "params.accountGasLimits")),
      uintWord(toUint(record["preVerificationGas"], 256, "params.preVerificationGas")),
      bytes32Word(requireWord(record["gasFees"], "params.gasFees")),
      uintWord(7 * WORD_LENGTH + callData.length),
      uintWord(toUint(record["validUntil"], UINT48_BITS, "params.validUntil")),
      callData,
      bytesTail(paymaster),
    ),
  );
}

/** `hashPolicyOperation(o)`: the selector and the nine static words of the struct. */
export function encodePqPolicyHashOperationCalldata(operation: PqPolicyOperationParams): Hex {
  return bytesToHex(concatBytes(selectorBytes(PQ_POLICY_SELECTORS.hashPolicyOperation), operationWords(readOperation(operation, "operation"))));
}

/** `largeSpend(id)`. */
export function encodePqPolicyLargeSpendQueryCalldata(id: UintLike): Hex {
  return bytesToHex(concatBytes(selectorBytes(PQ_POLICY_SELECTORS.largeSpend), uintWord(toUint(id, 256, "id"))));
}

/** The answer of `policyState()`. */
export interface PqPolicyState {
  readonly moduleEpoch: number;
  readonly authorityGeneration: bigint;
  readonly authority: Hex32;
  readonly frozen: boolean;
}

/** Decode the four canonical words of `policyState()`. */
export function decodePqPolicyState(returnData: BytesLike): PqPolicyState {
  const reader = new AbiReader(requireBytes(returnData, "returnData", 4 * WORD_LENGTH), "returnData");
  return {
    moduleEpoch: Number(reader.uint(0, UINT32_BITS, "moduleEpoch")),
    authorityGeneration: reader.uint(WORD_LENGTH, UINT64_BITS, "authorityGeneration"),
    authority: reader.bytes32(2 * WORD_LENGTH),
    frozen: reader.uint(3 * WORD_LENGTH, 1, "frozen") === 1n,
  };
}

/** The answer of `largeSpend(id)`: all zero when nothing is queued under `id` in the live epoch and generation. */
export interface PqLargeSpend {
  readonly callsHash: Hex32;
  readonly eta: bigint;
}

/** Decode the two words of `largeSpend(id)`. */
export function decodePqPolicyLargeSpend(returnData: BytesLike): PqLargeSpend {
  const reader = new AbiReader(requireBytes(returnData, "returnData", 2 * WORD_LENGTH), "returnData");
  return { callsHash: reader.bytes32(0), eta: reader.big(WORD_LENGTH) };
}

/** A decoded custom error of the module. */
export interface PqPolicyRevert {
  readonly error: PqPolicyError;
  /** The call index of `CallFailed(uint256)`. */
  readonly index?: bigint;
}

/** The custom error of revert data of the module, or `undefined` when it is not one of `PQ_POLICY_ERROR_SIGNATURES`. */
export function decodePqPolicyRevert(data: BytesLike): PqPolicyRevert | undefined {
  const bytes = requireBytes(data, "data");
  if (bytes.length < 4) return undefined;
  const selector = bytesToHex(bytes.subarray(0, 4));
  const error = (Object.keys(PQ_POLICY_ERROR_SELECTORS) as PqPolicyError[]).find((name) => PQ_POLICY_ERROR_SELECTORS[name] === selector);
  if (error === undefined) return undefined;
  if (error === "CallFailed") {
    return bytes.length === 4 + WORD_LENGTH ? { error, index: bytesToUint(bytes.subarray(4)) } : undefined;
  }
  return bytes.length === 4 ? { error } : undefined;
}

// ---------------------------------------------------------------------------------------------------------------
// Storage.
// ---------------------------------------------------------------------------------------------------------------

function slotOf(...words: readonly Uint8Array[]): Hex32 {
  return hashBytes(concatBytes(...words));
}

function offsetSlot(slot: Hex32, offset: bigint): Hex32 {
  return bytesToHex(uintWord(bytesToUint(bytes32Word(slot)) + offset));
}

function epochWord(value: unknown, name: string): Uint8Array {
  return uintWord(toUint(value, UINT32_BITS, name));
}

/** `keccak256(abi.encode(AUTHORITY_TAG, moduleEpoch))`: the operating key commitment of an epoch. */
export function pqPolicyAuthoritySlot(moduleEpoch: UintLike): Hex32 {
  return slotOf(bytes32Word(PQ_POLICY_AUTHORITY_TAG), epochWord(moduleEpoch, "moduleEpoch"));
}

/** `keccak256(abi.encode(GENERATION_TAG, moduleEpoch))`: the authority generation of an epoch. */
export function pqPolicyGenerationSlot(moduleEpoch: UintLike): Hex32 {
  return slotOf(bytes32Word(PQ_POLICY_GENERATION_TAG), epochWord(moduleEpoch, "moduleEpoch"));
}

/** `keccak256(abi.encode(FROZEN_TAG, moduleEpoch))`: the freeze flag of an epoch. */
export function pqPolicyFrozenSlot(moduleEpoch: UintLike): Hex32 {
  return slotOf(bytes32Word(PQ_POLICY_FROZEN_TAG), epochWord(moduleEpoch, "moduleEpoch"));
}

/**
 * The slots of one rolling fee budget of an epoch. With `base = keccak256(abi.encode(FEE_RING_TAG, moduleEpoch))`, the
 * regular ring starts at `base` and the emergency ring at `base + 2 * RING`.
 */
export interface PqPolicyFeeRingSlots {
  /** The first `RING` words of the ring: the fees, one full word each. */
  readonly amounts: readonly Hex32[];
  /** The next `RING` words: the timestamp of each fee. */
  readonly timestamps: readonly Hex32[];
}

function feeRingSlots(moduleEpoch: UintLike, offset: bigint): PqPolicyFeeRingSlots {
  const base = slotOf(bytes32Word(PQ_POLICY_FEE_RING_TAG), epochWord(moduleEpoch, "moduleEpoch"));
  return {
    amounts: Array.from({ length: PQ_POLICY_RING }, (_, index) => offsetSlot(base, offset + BigInt(index))),
    timestamps: Array.from({ length: PQ_POLICY_RING }, (_, index) => offsetSlot(base, offset + RING + BigInt(index))),
  };
}

/**
 * The slots of the regular rolling fee budget, which a spend, a proposal and a queued execution debit: a fee and its
 * timestamp take one word each, so a fee keeps the full `uint256` range.
 */
export function pqPolicyFeeRingSlots(moduleEpoch: UintLike): PqPolicyFeeRingSlots {
  return feeRingSlots(moduleEpoch, 0n);
}

/**
 * The slots of the emergency rolling fee budget, which `cancelLargeSpend` debits: the same layout
 * as the regular ring, `2 * RING` words after it.
 */
export function pqPolicyEmergencyFeeRingSlots(moduleEpoch: UintLike): PqPolicyFeeRingSlots {
  return feeRingSlots(moduleEpoch, 2n * RING);
}

/** The queue slots of a large spend. */
export interface PqPolicyQueueSlots {
  /** `keccak256(abi.encode(QUEUE_TAG, moduleEpoch, authorityGeneration, id))`. */
  readonly callsHash: Hex32;
  /** The next slot. */
  readonly eta: Hex32;
}

/** The queue slots of `id` under an epoch and an authority generation: a new generation drops the queue. */
export function pqPolicyQueueSlots(params: { readonly moduleEpoch: UintLike; readonly authorityGeneration: UintLike; readonly id: UintLike }): PqPolicyQueueSlots {
  const record = readPlainObject(params, ["moduleEpoch", "authorityGeneration", "id"], "params", "a queue slot");
  const base = slotOf(
    bytes32Word(PQ_POLICY_QUEUE_TAG),
    epochWord(record["moduleEpoch"], "params.moduleEpoch"),
    uintWord(toUint(record["authorityGeneration"], UINT64_BITS, "params.authorityGeneration")),
    uintWord(toUint(record["id"], 256, "params.id")),
  );
  return { callsHash: base, eta: offsetSlot(base, 1n) };
}

/** The slots of one rolling window. */
export interface PqPolicyWindowSlots {
  /** `base + 0 .. base + RING - 1`, with `base = keccak256(abi.encode(WINDOW_TAG, moduleEpoch, asset, counterparty))`. */
  readonly ring: readonly Hex32[];
  /** `base + RING`: the reservation word of a counterparty window. */
  readonly reservation: Hex32;
}

/** The slots of the window of `(asset, counterparty)`; `counterparty = 0` is the aggregate window of `asset`. */
export function pqPolicyWindowSlots(params: { readonly moduleEpoch: UintLike; readonly asset: string; readonly counterparty: string }): PqPolicyWindowSlots {
  const record = readPlainObject(params, ["moduleEpoch", "asset", "counterparty"], "params", "a window slot");
  const base = slotOf(
    bytes32Word(PQ_POLICY_WINDOW_TAG),
    epochWord(record["moduleEpoch"], "params.moduleEpoch"),
    addressWord(requireAddress(record["asset"], "params.asset")),
    addressWord(requireAddress(record["counterparty"], "params.counterparty")),
  );
  return {
    ring: Array.from({ length: PQ_POLICY_RING }, (_, index) => offsetSlot(base, BigInt(index))),
    reservation: offsetSlot(base, RING),
  };
}

/** The inputs of `pqPolicyTicketSlot`. */
export interface PqPolicyTicketParams {
  readonly account: string;
  readonly moduleEpoch: UintLike;
  readonly authorityGeneration: UintLike;
  readonly nonce: UintLike;
  readonly callDataHash: BytesLike;
}

/**
 * The transient slot of the one-use validation ticket:
 * `keccak256(abi.encode(TICKET_TAG, account, moduleEpoch, authorityGeneration, nonce, keccak256(callData)))`.
 */
export function pqPolicyTicketSlot(params: PqPolicyTicketParams): Hex32 {
  const record = readPlainObject(params, ["account", "moduleEpoch", "authorityGeneration", "nonce", "callDataHash"], "params", "a ticket");
  return slotOf(
    bytes32Word(PQ_POLICY_TICKET_TAG),
    addressWord(requireAddress(record["account"], "params.account")),
    epochWord(record["moduleEpoch"], "params.moduleEpoch"),
    uintWord(toUint(record["authorityGeneration"], UINT64_BITS, "params.authorityGeneration")),
    uintWord(toUint(record["nonce"], 256, "params.nonce")),
    bytes32Word(requireWord(record["callDataHash"], "params.callDataHash")),
  );
}

/** One ring entry: the high 64 bits hold a timestamp or `RESERVED_TIMESTAMP`, the low 192 bits the amount. */
export interface PqPolicyWindowEntry {
  readonly timestamp: bigint;
  readonly amount: bigint;
  /** True for a capped approval that is still reserved: it never expires until revoked. */
  readonly reserved: boolean;
}

/** Split a ring word into its timestamp and amount. */
export function decodePqPolicyWindowEntry(word: UintLike | BytesLike): PqPolicyWindowEntry {
  const value = readWordValue(word, "word");
  const timestamp = value >> 192n;
  return { timestamp, amount: value & PQ_POLICY_MAX_CAP, reserved: timestamp === PQ_POLICY_RESERVED_TIMESTAMP };
}

/** `(timestamp << 192) | amount`, with a `uint64` timestamp and a `uint192` amount. */
export function packPqPolicyWindowEntry(entry: { readonly timestamp: UintLike; readonly amount: UintLike }): bigint {
  const record = readPlainObject(entry, ["timestamp", "amount"], "entry", "a window entry");
  return (toUint(record["timestamp"], UINT64_BITS, "entry.timestamp") << 192n) | toUint(record["amount"], 192, "entry.amount");
}

// ---------------------------------------------------------------------------------------------------------------
// The rolling windows: an exact replay of `_run`, `_charge`, `_debit` and `_revoke`.
// ---------------------------------------------------------------------------------------------------------------

/** One rolling window as read from storage. */
export interface PqPolicyWindowParams {
  readonly asset: string;
  /** The zero address for the aggregate window of `asset`. */
  readonly counterparty: string;
  /** Exactly `RING` words, `base + 0 .. base + 7`. */
  readonly ring: readonly (UintLike | BytesLike)[];
  /** The word at `base + RING`: zero, or `1 + aggregateIndex * RING + counterpartyIndex`. Zero when omitted. */
  readonly reservation?: UintLike | BytesLike;
}

/** The canonical form of a window. */
export interface PqPolicyWindow {
  readonly asset: Address;
  readonly counterparty: Address;
  readonly ring: readonly bigint[];
  readonly reservation: bigint;
}

/** A live ERC-20 allowance of the account. */
export interface PqPolicyAllowanceParams {
  readonly asset: string;
  readonly spender: string;
  readonly amount: UintLike;
}

/** The canonical form of an allowance. */
export interface PqPolicyAllowance {
  readonly asset: Address;
  readonly spender: Address;
  readonly amount: bigint;
}

/** The state that a run reads. Windows and allowances that are not listed are zero. */
export interface PqPolicyStateParams {
  /** `block.timestamp`: a `uint64`. */
  readonly now: UintLike;
  /** The freeze flag of the live epoch; false when omitted. */
  readonly frozen?: boolean;
  readonly windows?: readonly PqPolicyWindowParams[];
  readonly allowances?: readonly PqPolicyAllowanceParams[];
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
  readonly windows: Map<string, WindowState>;
  readonly allowances: Map<string, PqPolicyAllowance>;
}

const pairKey = (asset: Address, other: Address): string => `${asset}${other.slice(2)}`;

function readState(value: unknown, name: string): RunState {
  const record = readPlainObject(value, ["now", "frozen", "windows", "allowances"], name, "a policy state");
  const windows = new Map<string, WindowState>();
  const windowItems: readonly unknown[] =
    record["windows"] === undefined ? [] : readPlainArray(record["windows"], `${name}.windows`, READ_BOUND);
  windowItems.forEach((item, index) => {
    const label = `${name}.windows[${index}]`;
    const entry = readPlainObject(item, ["asset", "counterparty", "ring", "reservation"], label, "a window");
    const asset = requireAddress(entry["asset"], `${label}.asset`);
    const counterparty = requireAddress(entry["counterparty"], `${label}.counterparty`);
    const words = readPlainArray(entry["ring"], `${label}.ring`, PQ_POLICY_RING);
    if (words.length !== PQ_POLICY_RING) {
      throw new CodecError(`${label}.ring must have exactly ${PQ_POLICY_RING} words, got ${words.length}`);
    }
    const reservation = entry["reservation"] === undefined ? 0n : readWordValue(entry["reservation"], `${label}.reservation`);
    if (reservation > MAX_RESERVATION) {
      throw new CodecError(`${label}.reservation is not a word that the module writes: at most ${MAX_RESERVATION}`);
    }
    const key = pairKey(asset, counterparty);
    if (windows.has(key)) {
      throw new CodecError(`${label} repeats the window of an earlier entry`);
    }
    windows.set(key, {
      asset,
      counterparty,
      ring: words.map((word, slot) => readWordValue(word, `${label}.ring[${slot}]`)),
      reservation,
    });
  });
  const allowances = new Map<string, PqPolicyAllowance>();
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
  return {
    now: toUint(record["now"], UINT64_BITS, `${name}.now`),
    frozen: readBoolean(record["frozen"], `${name}.frozen`),
    windows,
    allowances,
  };
}

function isLive(entry: bigint, now: bigint): boolean {
  if (entry === 0n) return false;
  const timestamp = entry >> 192n;
  return timestamp === PQ_POLICY_RESERVED_TIMESTAMP || timestamp + WINDOW > now;
}

function findRule(rules: readonly PqPolicyRule[], asset: Address, counterparty: Address): PqPolicyRule | undefined {
  return rules.find((rule) => rule.asset === asset && rule.counterparty === counterparty);
}

function windowOf(state: RunState, asset: Address, counterparty: Address): WindowState {
  const key = pairKey(asset, counterparty);
  let window = state.windows.get(key);
  if (window === undefined) {
    window = { asset, counterparty, ring: Array.from({ length: PQ_POLICY_RING }, () => 0n), reservation: 0n };
    state.windows.set(key, window);
  }
  return window;
}

type DebitError = "WindowCapExceeded" | "WindowFull";

/**
 * `_debitRing` over an asset ring: the slot written, or the error. The live entries are subtracted from the cap, the
 * amount must fit the remainder, and the highest free slot is written. A ring whose live entries already exceed the
 * cap is not a state that the module writes; it is answered with `WindowCapExceeded`.
 */
function debit(window: WindowState, cap: bigint, leg: PqPolicyLeg, now: bigint): number | DebitError {
  let used = 0n;
  let free = PQ_POLICY_RING;
  window.ring.forEach((entry, index) => {
    if (isLive(entry, now)) {
      used += entry & PQ_POLICY_MAX_CAP;
    } else {
      free = index;
    }
  });
  if (used > cap || leg.amount > cap - used) return "WindowCapExceeded";
  if (free === PQ_POLICY_RING) return "WindowFull";
  const stamp = leg.approval ? PQ_POLICY_RESERVED_TIMESTAMP : now;
  window.ring[free] = (stamp << 192n) | leg.amount;
  return free;
}

/** `_checkAllowed`: the asset has its aggregate row and the counterparty has its own row. */
function isAllowed(rules: readonly PqPolicyRule[], leg: PqPolicyLeg): boolean {
  return findRule(rules, leg.asset, ZERO_ADDRESS) !== undefined && findRule(rules, leg.asset, leg.counterparty) !== undefined;
}

/** `_charge`: debit the aggregate row, then the counterparty row; a capped approval records its reservation. */
function charge(state: RunState, rules: readonly PqPolicyRule[], leg: PqPolicyLeg): PqPolicyRunError | undefined {
  const aggregateRule = findRule(rules, leg.asset, ZERO_ADDRESS);
  if (aggregateRule === undefined) return "NotAllowed";
  const a = debit(windowOf(state, leg.asset, ZERO_ADDRESS), aggregateRule.dailyCap, leg, state.now);
  if (typeof a === "string") return a;
  const pairRule = findRule(rules, leg.asset, leg.counterparty);
  if (pairRule === undefined) return "NotAllowed";
  const pair = windowOf(state, leg.asset, leg.counterparty);
  const b = debit(pair, pairRule.dailyCap, leg, state.now);
  if (typeof b === "string") return b;
  if (leg.approval) pair.reservation = 1n + BigInt(a) * RING + BigInt(b);
  return undefined;
}

/** `_revoke`: convert both reserved entries in place to entries stamped now, and clear the reservation. */
function revoke(state: RunState, leg: PqPolicyLeg): void {
  const pair = state.windows.get(pairKey(leg.asset, leg.counterparty));
  if (pair === undefined || pair.reservation === 0n) return;
  const location = pair.reservation - 1n;
  const local = Number(location % RING);
  const aggregate = windowOf(state, leg.asset, ZERO_ADDRESS);
  const entry = (state.now << 192n) | ((pair.ring[local] as bigint) & PQ_POLICY_MAX_CAP);
  pair.ring[local] = entry;
  aggregate.ring[Number(location / RING)] = entry;
  pair.reservation = 0n;
}

/** The custom error that a replayed run would raise. */
export type PqPolicyRunError =
  | "Frozen"
  | "InvalidCalls"
  | "UnknownSpend"
  | "NotExecutable"
  | "UnsupportedCall"
  | "NotAllowed"
  | "ApprovalOutstanding"
  | "WindowCapExceeded"
  | "WindowFull";

/** The queued spend that `executeLargeSpend` matches. */
export interface PqPolicyQueueParams {
  /** As returned by `largeSpend(id)`. */
  readonly callsHash: BytesLike;
  /** As returned by `largeSpend(id)`. */
  readonly eta: UintLike;
  /** `EXPIRY` of the module. */
  readonly expiry: UintLike;
}

/** The inputs of `simulatePqPolicyCalls`. */
export interface SimulatePqPolicyCallsParams {
  readonly rules: readonly PqPolicyRuleParams[];
  /**
   * `spend` runs capped; `proposeLargeSpend` checks the calls that it queues and runs none of them;
   * `executeLargeSpend` runs uncapped after the queue checks.
   */
  readonly action: "spend" | "proposeLargeSpend" | "executeLargeSpend";
  readonly calls: readonly PqPolicyCallParams[];
  readonly state: PqPolicyStateParams;
  /** The account that runs the module; a call that targets it is `UnsupportedCall`. */
  readonly account?: string;
  /** Required for `executeLargeSpend`, refused for the other actions. */
  readonly queue?: PqPolicyQueueParams;
}

/** The outcome of `simulatePqPolicyCalls`. */
export type PqPolicySimulation =
  | {
      readonly ok: true;
      readonly legs: readonly PqPolicyLeg[];
      /** Every window of the input state and every window that the run wrote, after the run. */
      readonly windows: readonly PqPolicyWindow[];
      /** Every allowance of the input state and every allowance that the run set, after the run. */
      readonly allowances: readonly PqPolicyAllowance[];
    }
  | {
      readonly ok: false;
      readonly error: PqPolicyRunError;
      /** The index of the failing call, for the errors of one call. */
      readonly index?: number;
    };

/**
 * Replay the execution of `spend(calls)`, `proposeLargeSpend(calls)` or `executeLargeSpend(id, calls)` off chain, in
 * the module's exact order.
 *
 * The three actions are blocked while frozen. A spend and a proposal must have 1 to `MAX_CALLS` calls
 * (`InvalidCalls`). A large spend must match the queued `callsHash` (`UnknownSpend`) and run within
 * `[eta, eta + EXPIRY]` (`NotExecutable`). Then each call, in order, is classified (`UnsupportedCall`).
 *
 * A leg of a proposal or of a queued execution is a transfer only: any approval, a revocation included, is
 * `UnsupportedCall`, and the asset must have its aggregate row and the counterparty its own row (`NotAllowed`). The
 * queue lifts the caps, never the allowlist. A proposal runs no call and changes no window.
 *
 * A leg of a spend is capped:
 *
 * - `approve(spender, 0)` revokes, for an allowlisted spender only (`NotAllowed`): a reservation of the pair is
 *   converted in place, in both rings, to an entry stamped `now`, which counts for a full `WINDOW` from the
 *   revocation, and the reservation word is cleared;
 * - any other approval is refused while the pair holds a reservation or a live allowance (`ApprovalOutstanding`);
 * - the leg debits the aggregate row of its asset, then its counterparty row (`NotAllowed`, `WindowCapExceeded`,
 *   `WindowFull`). Each ring sums its live entries: reserved ones always, timestamped ones while
 *   `timestamp + WINDOW > now`. The new entry takes the highest free slot, stamped `RESERVED_TIMESTAMP` for an
 *   approval, which also records `1 + aggregateSlot * RING + counterpartySlot` as the pair's reservation.
 *
 * An executed approval sets the modelled allowance. The replay assumes every call succeeds and that every token
 * target has code; the module reverts `CallFailed(i)` when a call fails or a token call returns data other than
 * exactly one word equal to 1. A token that returns nothing is accepted. Malformed input is a `CodecError` and an
 * invalid rule table a `CommitmentError`.
 */
export function simulatePqPolicyCalls(params: SimulatePqPolicyCallsParams): PqPolicySimulation {
  const record = readPlainObject(params, ["rules", "action", "calls", "state", "account", "queue"], "params", "simulatePqPolicyCalls");
  const rules = readRules(record["rules"], "params.rules");
  const action = record["action"];
  if (action !== "spend" && action !== "proposeLargeSpend" && action !== "executeLargeSpend") {
    throw new CodecError('params.action must be "spend", "proposeLargeSpend" or "executeLargeSpend"');
  }
  const account = record["account"] === undefined ? undefined : requireAddress(record["account"], "params.account");
  const calls = readPlainArray(record["calls"], "params.calls", READ_BOUND).map((item, index) => readCall(item, `params.calls[${index}]`));
  const state = readState(record["state"], "params.state");
  let queue: { readonly callsHash: Hex32; readonly eta: bigint; readonly expiry: bigint } | undefined;
  if (action === "executeLargeSpend") {
    if (record["queue"] === undefined) {
      throw new CodecError("params.queue is required to execute a large spend");
    }
    const entry = readPlainObject(record["queue"], ["callsHash", "eta", "expiry"], "params.queue", "a queued spend");
    queue = {
      callsHash: requireWord(entry["callsHash"], "params.queue.callsHash"),
      eta: toUint(entry["eta"], UINT48_BITS, "params.queue.eta"),
      expiry: requireExpiry(entry["expiry"], "params.queue.expiry"),
    };
  } else if (record["queue"] !== undefined) {
    throw new CodecError("params.queue applies to executeLargeSpend only");
  }

  if (state.frozen) return { ok: false, error: "Frozen" };
  if (queue === undefined) {
    if (calls.length === 0 || calls.length > PQ_POLICY_MAX_CALLS) return { ok: false, error: "InvalidCalls" };
  } else {
    if (queue.eta === 0n || queue.callsHash !== hashBytes(callsEncoding(calls))) return { ok: false, error: "UnknownSpend" };
    const end = queueEnd(queue.eta, queue.expiry);
    if (state.now < queue.eta || state.now > end) return { ok: false, error: "NotExecutable" };
  }

  const capped = action === "spend";
  const legs: PqPolicyLeg[] = [];
  for (let index = 0; index < calls.length; index++) {
    const leg = legOf(calls[index] as PqPolicyCall, account);
    if (typeof leg === "string") return { ok: false, error: "UnsupportedCall", index };
    if (!capped) {
      // `_checkLargeLeg`: a queued leg is a transfer to an allowlisted counterparty.
      if (leg.approval) return { ok: false, error: "UnsupportedCall", index };
      if (!isAllowed(rules, leg)) return { ok: false, error: "NotAllowed", index };
    } else if (leg.approval && leg.amount === 0n) {
      if (!isAllowed(rules, leg)) return { ok: false, error: "NotAllowed", index };
      revoke(state, leg);
    } else {
      if (leg.approval) {
        const key = pairKey(leg.asset, leg.counterparty);
        const reservation = state.windows.get(key)?.reservation ?? 0n;
        const allowance = state.allowances.get(key)?.amount ?? 0n;
        if (reservation !== 0n || allowance !== 0n) return { ok: false, error: "ApprovalOutstanding", index };
      }
      const error = charge(state, rules, leg);
      if (error !== undefined) return { ok: false, error, index };
    }
    if (leg.approval) {
      state.allowances.set(pairKey(leg.asset, leg.counterparty), { asset: leg.asset, spender: leg.counterparty, amount: leg.amount });
    }
    legs.push(leg);
  }
  return {
    ok: true,
    legs,
    windows: [...state.windows.values()].map((window) => ({
      asset: window.asset,
      counterparty: window.counterparty,
      ring: [...window.ring],
      reservation: window.reservation,
    })),
    allowances: [...state.allowances.values()],
  };
}

/** The inputs of `pqPolicyHeadroom`. */
export interface PqPolicyHeadroomParams {
  readonly rules: readonly PqPolicyRuleParams[];
  /** Only `now` and `windows` are read. */
  readonly state: PqPolicyStateParams;
  readonly asset: string;
  /** The allowlisted counterparty, not zero. */
  readonly counterparty: string;
}

/** What one capped leg of `(asset, counterparty)` may still move. */
export interface PqPolicyHeadroom {
  readonly aggregateCap: bigint;
  /** The sum of the live entries of the aggregate ring, reserved approvals included. */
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
 * The headroom of `(asset, counterparty)` under the rolling caps. A revocation does not raise it: the revoked amount
 * stays charged for a full `WINDOW` from the revocation. A missing row is `CommitmentError` (`NotAllowed`).
 */
export function pqPolicyHeadroom(params: PqPolicyHeadroomParams): PqPolicyHeadroom {
  const record = readPlainObject(params, ["rules", "state", "asset", "counterparty"], "params", "pqPolicyHeadroom");
  const rules = readRules(record["rules"], "params.rules");
  const state = readState(record["state"], "params.state");
  const asset = requireAddress(record["asset"], "params.asset");
  const counterparty = requireAddress(record["counterparty"], "params.counterparty");
  if (counterparty === ZERO_ADDRESS) {
    refuse("params.counterparty must not be the zero address", "UnsupportedCall");
  }
  const aggregateRule = findRule(rules, asset, ZERO_ADDRESS);
  const pairRule = findRule(rules, asset, counterparty);
  if (aggregateRule === undefined || pairRule === undefined) {
    refuse(`(${asset}, ${counterparty}) has no rule`, "NotAllowed");
  }
  const measure = (other: Address): { readonly used: bigint; readonly free: number; readonly reservation: bigint } => {
    const window = state.windows.get(pairKey(asset, other));
    if (window === undefined) return { used: 0n, free: PQ_POLICY_RING, reservation: 0n };
    let used = 0n;
    let free = 0;
    for (const entry of window.ring) {
      if (isLive(entry, state.now)) used += entry & PQ_POLICY_MAX_CAP;
      else free++;
    }
    return { used, free, reservation: window.reservation };
  };
  const aggregate = measure(ZERO_ADDRESS);
  const pair = measure(counterparty);
  const remaining = (cap: bigint, used: bigint): bigint => (cap > used ? cap - used : 0n);
  const aggregateLeft = remaining(aggregateRule.dailyCap, aggregate.used);
  const pairLeft = remaining(pairRule.dailyCap, pair.used);
  return {
    aggregateCap: aggregateRule.dailyCap,
    aggregateUsed: aggregate.used,
    aggregateFreeSlots: aggregate.free,
    counterpartyCap: pairRule.dailyCap,
    counterpartyUsed: pair.used,
    counterpartyFreeSlots: pair.free,
    reservation: pair.reservation,
    maxAmount: aggregate.free === 0 || pair.free === 0 ? 0n : aggregateLeft < pairLeft ? aggregateLeft : pairLeft,
  };
}
