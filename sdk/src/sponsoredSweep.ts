// SPDX-License-Identifier: MIT

/**
 * Inspired by MIT-licensed ERC-4337 sponsored sweep planning patterns by Sirius (@siriusthemaster) in 7702-receive (ts/src/exit4337.ts).
 * Copyright (c) 2026 Sirius. See the SDK's LICENSE for the MIT permission notice and disclaimer.
 *
 * The source must implement BaseAccount's executeBatch((address,uint256,bytes)[]). Glaux only receives.
 * A plain EOA plan is a draft until compatible code is installed. Replan against the pinned delegation
 * before signing. This module never signs, authorizes or revokes delegation, or contacts a provider.
 */

import {
  type Address, type BytesLike, type Hex, type Hex32, type UintLike,
  ADDRESS_LENGTH, WORD_LENGTH, bytesToHex, bytesToUint, concatBytes, toUint,
} from "./bytes.js";
import { type EntryPointVersion, entryPointAddress } from "./constants.js";
import {
  type PackedUserOperation, INITCODE_EIP7702_MARKER, packAccountGasLimits, packGasFees,
  unpackAccountGasLimits, userOpHashForVersion,
} from "./erc4337.js";
import { CodecError, CommitmentError } from "./errors.js";
import {
  type Eip7702DelegatePin, type PostSweepReceipt, type PostSweepVerdict,
  assertNotPoisonedAddress, assertSafeDestination, parseEip7702Designator, readSweepArray, readSweepBytes,
  readSweepObject, verifyEip7702DelegatePin, verifySweepEvidence,
} from "./preflightGuards.js";
import {
  type Snapshot, addressWord, bytesTail, hashText, requireAddress,
  requireBytes, requireWord, selectorOf, uintWord,
} from "./strict.js";
import { requireChainId } from "./support.js";

/** A quoted reserve in one swept asset. Omit token for ETH. */
export type SponsoredSweepFee = { readonly token?: Address } & (
  | { readonly amount: UintLike; readonly feeBps?: never }
  | { readonly feeBps: UintLike; readonly amount?: never }
);

export interface PlanSponsoredVaultSweepParams {
  readonly source: Address;
  /** Read both codes at one pinned block. Use 0x for a plain EOA. */
  readonly sourceCode: BytesLike;
  readonly delegateCode?: BytesLike;
  readonly expectedDelegateCodeHash?: Hex32;
  readonly expectedDelegate?: Address;
  /** Omit to require cleared delegation. Only the pinned delegate can be preserved. */
  readonly expectedFinalDelegate?: Address;
  readonly destination: Address;
  /** Independent PreparedVault.address, e.g. after GlauxVault.verify and persist. */
  readonly expectedDestination: Address;
  readonly destinationCode?: BytesLike;
  readonly references?: readonly Address[];
  readonly knownL1Contracts?: readonly Address[];
  readonly chainId: UintLike;
  readonly entryPointVersion: EntryPointVersion;
  readonly nonce: UintLike;
  /** Gross native budget. Self-funded sweeps reserve the full gas ceiling from this amount. */
  readonly nativeAmountWei?: UintLike;
  readonly erc20Transfers?: readonly { readonly token: Address; readonly amount: UintLike }[];
  readonly verificationGasLimit: UintLike;
  readonly callGasLimit: UintLike;
  readonly preVerificationGas: UintLike;
  readonly maxFeePerGas: UintLike;
  readonly maxPriorityFeePerGas: UintLike;
  readonly maxFeeWei: UintLike;
  /** Relative cap on deductions from each asset, required for a paymaster fee. At most 2000. */
  readonly maxFeeBps?: UintLike;
  /** Optional independent pin for the address in the packed paymaster header. */
  readonly paymaster?: Address;
  /** Address, two uint128 gas limits and optional data. Omit or use 0x for self-funding. */
  readonly paymasterAndData?: BytesLike;
  /** Reserve only. Verify the quote and opaque paymaster data independently. No allowance or third-party
   * transfer is encoded. Percentage quotes round up to a whole unit. */
  readonly paymasterFee?: SponsoredSweepFee;
}

export type SponsoredSweepTransfer =
  | { readonly kind: "native"; readonly amount: bigint }
  | { readonly kind: "erc20"; readonly token: Address; readonly amount: bigint };

export interface SponsoredSweepPlan {
  readonly source: Address;
  readonly destination: Address;
  readonly sourceDelegatePin: Eip7702DelegatePin | null;
  readonly chainId: bigint;
  readonly entryPoint: Address;
  readonly entryPointVersion: EntryPointVersion;
  readonly userOp: PackedUserOperation;
  readonly userOpHash: Hex32;
  /** EntryPoint prefund ceiling, including both paymaster gas limits even when sponsored. */
  readonly worstCaseFeeWei: bigint;
  readonly netExpectedTransfers: readonly SponsoredSweepTransfer[];
  /** Static fields of verifyPostSweepState. Add receipt, finalAccountCode and the two native balances. */
  readonly postSweepExpectations: {
    readonly account: Address;
    readonly recipient: Address;
    readonly expectedFinalDelegate?: Address;
    readonly native?: { readonly minAmount: bigint };
    readonly erc20: readonly { readonly token: Address; readonly minAmount: bigint }[];
  };
}

export interface SponsoredSweepReceiptParams {
  /** From the landed operation receipt. Use the outer receipt status. */
  readonly userOpHash: Hex32;
  readonly success: boolean;
  /**
   * Keep receipt logs in chain order with their EntryPoint events. When those events are absent, supply only
   * logs authenticated for this operation. Native balance evidence is supplied separately.
   */
  readonly receipt: PostSweepReceipt;
  readonly finalAccountCode: BytesLike;
  /** Required together for ETH. Read plan.destination immediately before and after the sweep. */
  readonly recipientBalanceBefore?: UintLike;
  readonly recipientBalanceAfter?: UintLike;
}

const PLAN_FIELDS = [
  "source", "sourceCode", "delegateCode", "expectedDelegateCodeHash", "expectedDelegate", "expectedFinalDelegate",
  "destination", "expectedDestination", "destinationCode", "references", "knownL1Contracts",
  "chainId", "entryPointVersion", "nonce", "nativeAmountWei", "erc20Transfers",
  "verificationGasLimit", "callGasLimit", "preVerificationGas", "maxFeePerGas", "maxPriorityFeePerGas",
  "maxFeeWei", "maxFeeBps", "paymaster", "paymasterAndData", "paymasterFee",
] satisfies readonly (keyof PlanSponsoredVaultSweepParams)[];
const RECEIPT_FIELDS = [
  "userOpHash", "success", "receipt", "finalAccountCode", "recipientBalanceBefore", "recipientBalanceAfter",
] satisfies readonly (keyof SponsoredSweepReceiptParams)[];
const BPS = 10_000n;
const BATCH = requireBytes(selectorOf("executeBatch((address,uint256,bytes)[])"), "executeBatch");
const TRANSFER = requireBytes(selectorOf("transfer(address,uint256)"), "transfer");
/** Identical in EntryPoint v0.7, v0.8 and v0.9. The data is nonce, success, actualGasCost, actualGasUsed. */
const USER_OP_EVENT = hashText("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
const BEFORE_EXECUTION = hashText("BeforeExecution()");
/** The limits verifyPostSweepState applies to a receipt. */
const MAX_RECEIPT_LOGS = 4096;
const MAX_LOG_TOPICS = 4;
// A copied object cannot silently replace the plan's frozen expectations.
const plans = new WeakSet<SponsoredSweepPlan>();

function positive(value: unknown, name: string, bits = 256): bigint {
  const amount = toUint(value, bits, name);
  if (amount === 0n) throw new CodecError(`${name} must be positive`);
  return amount;
}

function sourcePin(fields: Snapshot, source: Address, knownL1Contracts: readonly Address[]): Eip7702DelegatePin | null {
  const accountCode = readSweepBytes(fields.sourceCode, "params.sourceCode");
  if (accountCode.length === 0) {
    if (fields.delegateCode !== undefined || fields.expectedDelegateCodeHash !== undefined ||
        fields.expectedDelegate !== undefined) {
      throw new CodecError("A plain EOA cannot have delegate parameters");
    }
    return null;
  }
  const delegate = parseEip7702Designator(accountCode, "params.sourceCode");
  if (delegate === source) throw new CommitmentError("Source delegates to itself");
  assertSafeDestination({ destination: delegate, knownL1Contracts });
  return verifyEip7702DelegatePin({
    accountCode,
    delegateCode: fields.delegateCode as BytesLike,
    expectedDelegateCodeHash: fields.expectedDelegateCodeHash as Hex32,
    ...(fields.expectedDelegate === undefined ? {} : { expectedDelegate: fields.expectedDelegate as Address }),
  });
}

function funding(fields: Snapshot, knownL1Contracts: readonly Address[]) {
  const data = fields.paymasterAndData === undefined
    ? new Uint8Array(0) : readSweepBytes(fields.paymasterAndData, "params.paymasterAndData");
  if (data.length === 0) {
    if (fields.paymaster !== undefined || fields.paymasterFee !== undefined) {
      throw new CodecError("A paymaster requires non-empty paymasterAndData");
    }
    return { paymasterAndData: "0x" as const, gas: 0n };
  }
  const end = ADDRESS_LENGTH + WORD_LENGTH;
  if (data.length < end) throw new CodecError("paymasterAndData must contain a 52-byte header");
  const paymaster = assertSafeDestination({ destination: bytesToHex(data.subarray(0, ADDRESS_LENGTH)), knownL1Contracts });
  if (fields.paymaster !== undefined && requireAddress(fields.paymaster, "params.paymaster") !== paymaster) {
    throw new CommitmentError("paymasterAndData does not name the expected paymaster");
  }
  const limits = unpackAccountGasLimits(data.subarray(ADDRESS_LENGTH, end));
  const verification = positive(limits.verificationGasLimit, "paymasterVerificationGasLimit", 120);
  const postOp = toUint(limits.callGasLimit, 120, "paymasterPostOpGasLimit");
  return { paymasterAndData: bytesToHex(data), gas: verification + postOp };
}

function netTransfers(
  fields: Snapshot, source: Address, destination: Address, gasReserve: bigint, cap: bigint,
  knownL1Contracts: readonly Address[],
): readonly SponsoredSweepTransfer[] {
  const maxBps = fields.maxFeeBps === undefined ? undefined : toUint(fields.maxFeeBps, 16, "params.maxFeeBps");
  if (maxBps !== undefined && maxBps > 2000n) throw new CodecError("maxFeeBps must be at most 2000");
  const quote = fields.paymasterFee === undefined ? undefined
    : readSweepObject(fields.paymasterFee, ["token", "amount", "feeBps"], "params.paymasterFee", "a paymaster fee");
  const feeToken = quote?.token === undefined ? undefined : requireAddress(quote.token, "params.paymasterFee.token");
  if (quote !== undefined) {
    if (maxBps === undefined) throw new CodecError("A paymaster fee requires maxFeeBps");
    if ((quote.amount === undefined) === (quote.feeBps === undefined)) {
      throw new CodecError("Supply exactly one of paymasterFee.amount and paymasterFee.feeBps");
    }
  }

  const feeAmount = quote?.amount === undefined ? 0n : toUint(quote.amount, 256, "params.paymasterFee.amount");
  const feeBps = quote?.feeBps === undefined ? undefined : toUint(quote.feeBps, 16, "params.paymasterFee.feeBps");
  function net(gross: bigint, name: string, token?: Address): bigint {
    let fee = token === undefined ? gasReserve : 0n;
    if (quote !== undefined && token === feeToken) {
      fee = feeBps === undefined ? feeAmount : (gross * feeBps + BPS - 1n) / BPS;
    }
    if (fee >= gross) throw new CommitmentError(`${name} fee must be below the swept amount`);
    if (token === undefined && fee > cap) throw new CommitmentError("Native fee exceeds maxFeeWei");
    if (maxBps !== undefined && fee * BPS > gross * maxBps) throw new CommitmentError(`${name} fee exceeds maxFeeBps`);
    return gross - fee;
  }

  const seen = new Set<Address>();
  const items = fields.erc20Transfers === undefined ? [] : readSweepArray(fields.erc20Transfers, "params.erc20Transfers", 256);
  const transfers: SponsoredSweepTransfer[] = items.map((item, index) => {
    const name = `params.erc20Transfers[${index}]`;
    const entry = readSweepObject(item, ["token", "amount"], name, "an ERC-20 transfer");
    const token = assertSafeDestination({ destination: requireAddress(entry.token, `${name}.token`), knownL1Contracts });
    if (token === source || token === destination) throw new CommitmentError("Token must differ from source and vault");
    if (seen.has(token)) throw new CodecError(`${name}.token is listed twice`);
    seen.add(token);
    return Object.freeze({ kind: "erc20" as const, token, amount: net(positive(entry.amount, `${name}.amount`), name, token) });
  });
  if (fields.nativeAmountWei !== undefined) {
    const name = "params.nativeAmountWei";
    transfers.push(Object.freeze({ kind: "native", amount: net(positive(fields.nativeAmountWei, name), name) }));
  }
  if (!transfers.length) throw new CodecError("At least one transfer is required");
  if (quote !== undefined && (feeToken === undefined ? fields.nativeAmountWei === undefined : !seen.has(feeToken))) {
    throw new CodecError("The paymaster fee asset must be swept");
  }
  return Object.freeze(transfers);
}

/** ABI offsets for dynamic tuples are relative to the first offset word after the array length. */
function sweepCalldata(destination: Address, transfers: readonly SponsoredSweepTransfer[]): Hex {
  const recipient = addressWord(destination);
  const tuples = transfers.map(transfer => {
    const native = transfer.kind === "native";
    const target = native ? recipient : addressWord(transfer.token);
    const data = native ? new Uint8Array(0) : concatBytes(TRANSFER, recipient, uintWord(transfer.amount));
    return concatBytes(target, uintWord(native ? transfer.amount : 0n), uintWord(3 * WORD_LENGTH), bytesTail(data));
  });
  let offset = WORD_LENGTH * tuples.length;
  const offsets = tuples.map(tuple => {
    const word = uintWord(offset);
    offset += tuple.length;
    return word;
  });
  return bytesToHex(concatBytes(BATCH, uintWord(WORD_LENGTH), uintWord(tuples.length), ...offsets, ...tuples));
}

/**
 * Plan an unsigned source operation offline. Verify the vault independently and pin token contracts.
 * For a self-funded token-only sweep provide gas separately at the source or in its EntryPoint deposit.
 * EntryPoint v0.7 cannot bind the delegate in its hash. Recheck code before submission.
 */
export function planSponsoredVaultSweep(params: PlanSponsoredVaultSweepParams): SponsoredSweepPlan {
  const fields = readSweepObject(params, PLAN_FIELDS, "params", "a sponsored vault sweep");
  const knownL1Contracts = fields.knownL1Contracts === undefined ? [] :
    readSweepArray(fields.knownL1Contracts, "params.knownL1Contracts", 4096)
      .map((item, index) => requireAddress(item, `params.knownL1Contracts[${index}]`));
  const source = assertSafeDestination({ destination: requireAddress(fields.source, "params.source"), knownL1Contracts });
  const destination = assertNotPoisonedAddress({
    candidate: requireAddress(fields.destination, "params.destination"),
    expected: requireAddress(fields.expectedDestination, "params.expectedDestination"),
    ...(fields.references === undefined ? {} : { references: fields.references as readonly Address[] }),
  });
  assertSafeDestination({
    destination, knownL1Contracts,
    ...(fields.destinationCode === undefined ? {} : { destinationCode: fields.destinationCode as BytesLike }),
  });
  if (destination === source) throw new CommitmentError("Refusing a self-sweep");
  const sourceDelegatePin = sourcePin(fields, source, knownL1Contracts);
  const expectedFinalDelegate = fields.expectedFinalDelegate === undefined ? undefined
    : requireAddress(fields.expectedFinalDelegate, "params.expectedFinalDelegate");
  if (expectedFinalDelegate !== undefined && expectedFinalDelegate !== sourceDelegatePin?.delegate) {
    throw new CommitmentError("Only the pinned delegate may be preserved");
  }

  const chainId = requireChainId(fields.chainId, "params.chainId");
  const entryPointVersion = fields.entryPointVersion as EntryPointVersion;
  const entryPoint = entryPointAddress(entryPointVersion);
  // EntryPoint checks uint120 even for fields packed in uint128 halves.
  const verification = positive(fields.verificationGasLimit, "params.verificationGasLimit", 120);
  const call = positive(fields.callGasLimit, "params.callGasLimit", 120);
  const preVerificationGas = positive(fields.preVerificationGas, "params.preVerificationGas", 120);
  const maxFee = positive(fields.maxFeePerGas, "params.maxFeePerGas", 120);
  const priority = toUint(fields.maxPriorityFeePerGas, 120, "params.maxPriorityFeePerGas");
  if (priority > maxFee) throw new CommitmentError("maxPriorityFeePerGas exceeds maxFeePerGas");
  const cap = positive(fields.maxFeeWei, "params.maxFeeWei");
  const { paymasterAndData, gas } = funding(fields, knownL1Contracts);
  const worstCaseFeeWei = (verification + call + preVerificationGas + gas) * maxFee;
  if (worstCaseFeeWei > cap) throw new CommitmentError("worstCaseFeeWei exceeds maxFeeWei");
  const gasReserve = paymasterAndData === "0x" ? worstCaseFeeWei : 0n;
  const transfers = netTransfers(fields, source, destination, gasReserve, cap, knownL1Contracts);
  const delegate = entryPointVersion === "0.7" ? undefined : sourceDelegatePin?.delegate;
  const userOp: PackedUserOperation = Object.freeze({
    sender: source,
    nonce: toUint(fields.nonce, 256, "params.nonce"),
    initCode: delegate === undefined ? "0x" : INITCODE_EIP7702_MARKER,
    callData: sweepCalldata(destination, transfers),
    accountGasLimits: packAccountGasLimits(verification, call),
    preVerificationGas,
    gasFees: packGasFees(priority, maxFee),
    paymasterAndData,
    signature: "0x",
  });
  // Keep the hash helper's optional delegate isolated from inherited properties.
  const options = Object.create(null) as { entryPoint: Address; eip7702Delegate?: Address };
  options.entryPoint = entryPoint;
  if (delegate !== undefined) options.eip7702Delegate = delegate;
  const userOpHash = userOpHashForVersion(userOp, chainId, entryPointVersion, options);
  const native = transfers.find(transfer => transfer.kind === "native");
  const erc20 = transfers.flatMap(transfer => transfer.kind === "native" ? []
    : [Object.freeze({ token: transfer.token, minAmount: transfer.amount })]);
  const postSweepExpectations = Object.freeze({
    account: source, recipient: destination, erc20: Object.freeze(erc20),
    ...(expectedFinalDelegate === undefined ? {} : { expectedFinalDelegate }),
    ...(native === undefined ? {} : { native: Object.freeze({ minAmount: native.amount }) }),
  });
  const plan = Object.freeze({
    source, destination, sourceDelegatePin, chainId, entryPoint, entryPointVersion, userOp, userOpHash,
    worstCaseFeeWei, netExpectedTransfers: transfers, postSweepExpectations,
  });
  plans.add(plan);
  return plan;
}

interface ReceiptLog {
  readonly address: Address;
  readonly topics: readonly Hex32[];
  readonly data: Uint8Array;
}

/** Read the receipt once into a plain copy, so the event binding and the post-sweep guard see the same logs. */
function readReceipt(value: unknown): { readonly status: UintLike; readonly logs: readonly ReceiptLog[] } {
  const name = "receiptParams.receipt";
  const receipt = readSweepObject(value, ["status", "logs"], name, "a transaction receipt");
  const logs = readSweepArray(receipt.logs, `${name}.logs`, MAX_RECEIPT_LOGS).map((item, index) => {
    const label = `${name}.logs[${index}]`;
    const log = readSweepObject(item, ["address", "topics", "data", "removed"], label, "a receipt log");
    if (log.removed !== undefined && typeof log.removed !== "boolean") {
      throw new CodecError(`${label}.removed must be a boolean`);
    }
    if (log.removed === true) throw new CommitmentError(`${label} was removed by a chain reorganization`);
    return {
      address: requireAddress(log.address, `${label}.address`),
      topics: readSweepArray(log.topics, `${label}.topics`, MAX_LOG_TOPICS)
        .map((topic, at) => requireWord(topic, `${label}.topics[${at}]`)),
      data: readSweepBytes(log.data, `${label}.data`),
    };
  });
  return { status: receipt.status as UintLike, logs };
}

function topicWord(hex: string): Hex32 {
  return `0x${hex.padStart(2 * WORD_LENGTH, "0")}`;
}

/**
 * The planned execution ends at its UserOperationEvent. Its logs start after the previous operation's event
 * or after BeforeExecution for the first operation. Some bundlers supply operation-scoped logs without these
 * markers, in which case the caller authenticates the scope.
 */
function operationLogRange(
  plan: SponsoredSweepPlan, logs: readonly ReceiptLog[],
): { readonly start: number; readonly end: number } | undefined {
  let start = 0;
  let end: number | undefined;
  let started = false;
  let marked = false;
  for (const [index, log] of logs.entries()) {
    const name = `receiptParams.receipt.logs[${index}]`;
    if (log.address === plan.entryPoint && log.topics[0] === BEFORE_EXECUTION) {
      if (log.topics.length !== 1 || log.data.length !== 0) {
        throw new CodecError(`${name} is a malformed BeforeExecution event`);
      }
      if (end !== undefined) {
        // A later handleOps call in the same transaction emits its own marker. It cannot be the first marker.
        if (!started) throw new CommitmentError(`${name} follows the planned UserOperationEvent`);
        continue;
      }
      start = index + 1;
      started = true;
      marked = true;
      continue;
    }
    if (log.topics[0] !== USER_OP_EVENT) continue;
    marked = true;
    if (log.address !== plan.entryPoint) continue;
    if (log.topics.length !== MAX_LOG_TOPICS || log.data.length !== 4 * WORD_LENGTH) {
      throw new CodecError(`${name} is a malformed UserOperationEvent`);
    }
    const success = bytesToUint(log.data.subarray(WORD_LENGTH, 2 * WORD_LENGTH));
    if (success > 1n) throw new CodecError(`${name} has a UserOperationEvent success word that is not a boolean`);
    if (log.topics[1] !== plan.userOpHash) {
      if (end === undefined) start = index + 1;
      continue;
    }
    if (end !== undefined) throw new CommitmentError(`${name} repeats the UserOperationEvent of the planned operation`);
    const nonce = bytesToUint(log.data.subarray(0, WORD_LENGTH));
    // An empty paymasterAndData yields the zero word, which the EntryPoint emits for a self-funded operation.
    const paymaster = topicWord(plan.userOp.paymasterAndData.slice(2, 2 + 2 * ADDRESS_LENGTH));
    if (log.topics[2] !== topicWord(plan.source.slice(2)) || log.topics[3] !== paymaster ||
        nonce !== plan.userOp.nonce) {
      throw new CommitmentError(`${name} is a UserOperationEvent that contradicts the planned sender, paymaster or nonce`);
    }
    if (success !== 1n) throw new CommitmentError("User operation failed according to its UserOperationEvent");
    const actualGasCost = bytesToUint(log.data.subarray(2 * WORD_LENGTH, 3 * WORD_LENGTH));
    if (actualGasCost > plan.worstCaseFeeWei) {
      throw new CommitmentError(`${name} reports a gas cost above the planned fee ceiling`);
    }
    end = index;
  }
  if (end !== undefined) return { start, end };
  if (marked) {
    throw new CommitmentError("Receipt logs carry EntryPoint markers or the UserOperationEvent of another operation and lack the planned event");
  }
  return undefined;
}

/**
 * Use the original frozen plan, or rebuild it from trusted inputs. The caller supplies authenticated
 * operation-scoped evidence. As with verifyPostSweepState, unrelated ETH inflows can affect balance deltas.
 * A UserOperationEvent among the logs must agree with the plan. See SponsoredSweepReceiptParams.receipt.
 */
export function verifySponsoredSweepReceipt(
  plan: SponsoredSweepPlan, receiptParams: SponsoredSweepReceiptParams,
): PostSweepVerdict {
  if (!plans.has(plan)) throw new CommitmentError("Unknown sponsored sweep plan");
  const fields = readSweepObject(receiptParams, RECEIPT_FIELDS, "receiptParams", "sweep receipt evidence");
  if (requireWord(fields.userOpHash, "receiptParams.userOpHash") !== plan.userOpHash) {
    throw new CommitmentError("Receipt userOpHash differs from the planned operation");
  }
  if (typeof fields.success !== "boolean") throw new CodecError("receiptParams.success must be a boolean");
  if (!fields.success) throw new CommitmentError("User operation failed");
  const receipt = readReceipt(fields.receipt);
  const evidenceRange = operationLogRange(plan, receipt.logs);
  const { account, recipient, erc20 } = plan.postSweepExpectations;
  const expected = plan.postSweepExpectations;
  const before = fields.recipientBalanceBefore;
  const after = fields.recipientBalanceAfter;
  const native = Object.hasOwn(expected, "native") ? expected.native : undefined;
  if (!native && (before !== undefined || after !== undefined)) {
    throw new CodecError("Unexpected native balances for a token-only sweep");
  }
  return verifySweepEvidence({
    account, recipient, erc20,
    allowedNativeSinks: plan.userOp.paymasterAndData === "0x" ? [plan.entryPoint] : [],
    ...(Object.hasOwn(expected, "expectedFinalDelegate") ? { expectedFinalDelegate: expected.expectedFinalDelegate! } : {}),
    receipt,
    finalAccountCode: fields.finalAccountCode as BytesLike,
    ...(native === undefined ? {} : { native: {
      minAmount: native.minAmount,
      recipientBalanceBefore: toUint(before, 256, "receiptParams.recipientBalanceBefore"),
      recipientBalanceAfter: toUint(after, 256, "receiptParams.recipientBalanceAfter"),
    } }),
  }, evidenceRange, plan.worstCaseFeeWei);
}
