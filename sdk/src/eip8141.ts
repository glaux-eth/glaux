// SPDX-License-Identifier: MIT

/** Per-frame checks for an EIP-8141 JSON-RPC transaction receipt. */
import { type Hex, type Hex32, WORD_LENGTH, assertHex } from "./bytes.js";
import { CodecError } from "./errors.js";
import { readPlainArray, readPlainObject } from "./strict.js";

/** Execution status 1 includes frames whose effects were later rolled back. */
export type Eip8141FrameStatus = 0 | 1 | 2;

type Quantity = `0x${string}`;

export interface Eip8141FrameLog {
  readonly transactionHash: Hex32;
  readonly address: Hex;
  readonly data: Hex;
  readonly topics: readonly Hex32[];
  readonly removed?: boolean;
  readonly logIndex?: Quantity;
  readonly transactionIndex?: Quantity;
  readonly blockHash?: Hex32;
  readonly blockNumber?: Quantity;
  readonly blockTimestamp?: Quantity;
}

export type Eip8141FrameReceipt = {
  readonly gasUsed: Quantity;
  readonly executionGasUsed: Quantity;
  readonly stateGasUsed: Quantity;
  readonly logs: readonly Eip8141FrameLog[];
} & (
  | { readonly status: "0x1"; readonly outcome: "succeeded" | "rolledBack" }
  | { readonly status: "0x0"; readonly outcome: "failed" }
  | { readonly status: "0x2"; readonly outcome: "skipped" }
);

export type Eip8141FrameOutcome = Eip8141FrameReceipt["outcome"];

export interface Eip8141TransactionReceipt {
  readonly transactionHash: Hex32;
  readonly type: "0x6";
  readonly payer: Hex;
  readonly to: null;
  readonly status?: "0x0" | "0x1";
  readonly frameReceipts: readonly Eip8141FrameReceipt[];
}

export interface Eip8141ReceiptExpectations {
  /** Set this to the submitted frame count to detect missing trailing frames. */
  readonly expectedFrameCount?: number;
  /** When supplied, unlisted positions must have execution status 1. This does not assert persistence. */
  readonly expectedStatuses?: Readonly<Record<number, Eip8141FrameStatus | "0x0" | "0x1" | "0x2" | 0n | 1n | 2n>>;
}

/** Each outcome lists zero-based positions in frameReceipts, including PROOF frames. */
export interface Eip8141ReceiptSummary {
  readonly txHash: Hex32;
  readonly frameCount: number;
  readonly persistedCount: number;
  readonly persistedFrames: readonly number[];
  readonly rolledBackFrames: readonly number[];
  readonly failedFrames: readonly number[];
  readonly skippedFrames: readonly number[];
  readonly totalFrameGasUsed: bigint;
}

/** Parse a frame status without coercing strings, booleans or objects to numbers. */
export function parseFrameStatus(raw: unknown): Eip8141FrameStatus {
  if (raw === 0 || raw === 0n || raw === "0x0") return 0;
  if (raw === 1 || raw === 1n || raw === "0x1") return 1;
  if (raw === 2 || raw === 2n || raw === "0x2") return 2;
  throw new CodecError("frame status must be 0x0 (failed), 0x1 (executed successfully) or 0x2 (skipped)");
}

function quantity(value: unknown, name: string): bigint {
  if (typeof value !== "string" || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/.test(value)) {
    throw new CodecError(`${name} must be a canonical unsigned hex quantity`);
  }
  return BigInt(value);
}

function checkAddress(value: unknown, name: string): void {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value)) {
    throw new CodecError(`${name} must be a 20-byte hex address`);
  }
}

const LOG_QUANTITIES = ["logIndex", "transactionIndex", "blockNumber", "blockTimestamp"] as const;
const LOG_FIELDS = ["transactionHash", "address", "data", "topics", "removed", "blockHash", ...LOG_QUANTITIES];

function checkLog(raw: unknown, name: string): void {
  const log = readPlainObject(raw, LOG_FIELDS, name, "a log");
  assertHex(log.transactionHash, `${name}.transactionHash`, WORD_LENGTH);
  checkAddress(log.address, `${name}.address`);
  assertHex(log.data, `${name}.data`);
  for (const [index, topic] of readPlainArray(log.topics, `${name}.topics`).entries()) {
    assertHex(topic, `${name}.topics[${index}]`, WORD_LENGTH);
  }
  if (Object.hasOwn(log, "removed") && typeof log.removed !== "boolean") {
    throw new CodecError(`${name}.removed must be a boolean`);
  }
  if (Object.hasOwn(log, "blockHash")) assertHex(log.blockHash, `${name}.blockHash`, WORD_LENGTH);
  for (const key of LOG_QUANTITIES) {
    if (Object.hasOwn(log, key)) quantity(log[key], `${name}.${key}`);
  }
}

const FRAME_FIELDS = ["status", "outcome", "gasUsed", "executionGasUsed", "stateGasUsed", "logs"];

function readFrame(raw: unknown, name: string) {
  const frame = readPlainObject(raw, FRAME_FIELDS, name, "a frame receipt");
  const { status, outcome } = frame;
  if (!(
    (status === "0x1" && (outcome === "succeeded" || outcome === "rolledBack")) ||
    (status === "0x0" && outcome === "failed") ||
    (status === "0x2" && outcome === "skipped")
  )) {
    throw new CodecError(`${name} has an invalid status and outcome pair`);
  }

  const gasUsed = quantity(frame.gasUsed, `${name}.gasUsed`);
  const executionGas = quantity(frame.executionGasUsed, `${name}.executionGasUsed`);
  const stateGas = quantity(frame.stateGasUsed, `${name}.stateGasUsed`);
  if (gasUsed !== executionGas + stateGas) {
    throw new CodecError(`${name}.gasUsed must equal executionGasUsed + stateGasUsed`);
  }
  if (outcome === "skipped" && executionGas !== 0n) {
    throw new CodecError(`${name}.executionGasUsed must be zero when skipped`);
  }
  const logs = readPlainArray(frame.logs, `${name}.logs`);
  if (outcome !== "succeeded" && (stateGas !== 0n || logs.length !== 0)) {
    throw new CodecError(`${name} must have zero stateGasUsed and empty logs when ${outcome}`);
  }
  for (const [index, log] of logs.entries()) checkLog(log, `${name}.logs[${index}]`);
  return { status: parseFrameStatus(status), outcome, gasUsed } as const;
}

/**
 * Validate the wire receipt and group frame positions by surviving effects.
 * Valid failures are reported unless they contradict explicit status expectations.
 * To require all effects to persist, compare persistedCount with frameCount.
 */
export function verifyEip8141FrameReceipt(
  receipt: Eip8141TransactionReceipt,
  expectations: Eip8141ReceiptExpectations = {},
): Eip8141ReceiptSummary {
  if (typeof receipt !== "object" || receipt === null) throw new CodecError("receipt must be an object");
  // Providers attach other transaction metadata. Read only own data properties.
  let fields: string[];
  try {
    fields = Object.getOwnPropertyNames(receipt);
  } catch (cause) {
    throw new CodecError("receipt could not be inspected", { cause });
  }
  const tx = readPlainObject(receipt, fields, "receipt", "a transaction receipt");
  if (tx.type !== "0x6") {
    throw new CodecError("EIP-8141 transaction type must be 0x6");
  }
  if (tx.to !== null) throw new CodecError("receipt.to must be null for a frame transaction");
  checkAddress(tx.payer, "receipt.payer");
  const txHash = assertHex(tx.transactionHash, "receipt.transactionHash", WORD_LENGTH);
  const frames = readPlainArray(tx.frameReceipts, "frameReceipts");
  if (frames.length === 0) throw new CodecError("frameReceipts must not be empty");

  const options = readPlainObject(expectations, ["expectedFrameCount", "expectedStatuses"],
    "expectations", "EIP-8141 receipt expectations");
  if (Object.hasOwn(options, "expectedFrameCount") && options.expectedFrameCount !== frames.length) {
    throw new CodecError(`expectedFrameCount does not match the ${frames.length} frame receipts`);
  }
  const expected = Object.hasOwn(options, "expectedStatuses")
    ? readPlainObject(options.expectedStatuses, frames.map((_, index) => String(index)),
      "expectedStatuses", "the supplied frame receipts")
    : undefined;

  const positions: Record<Eip8141FrameOutcome, number[]> = {
    succeeded: [], rolledBack: [], failed: [], skipped: [],
  };
  let totalFrameGasUsed = 0n;
  let aggregateStatus = "0x1";
  for (const [index, raw] of frames.entries()) {
    const name = `frameReceipts[${index}]`;
    const { status, outcome, gasUsed } = readFrame(raw, name);
    if (expected) {
      const required = Object.hasOwn(expected, index) ? parseFrameStatus(expected[index]) : 1;
      if (status !== required) throw new CodecError(`${name}.status was ${status}, expected ${required}`);
    }
    if (status !== 1) aggregateStatus = "0x0";
    positions[outcome].push(index);
    totalFrameGasUsed += gasUsed;
  }
  if (Object.hasOwn(tx, "status") && tx.status !== aggregateStatus) {
    throw new CodecError(`receipt.status must be ${aggregateStatus} for these frame statuses`);
  }

  // Batch boundaries are absent from receipts. Only check the necessary order of failures.
  const { succeeded, rolledBack, failed, skipped } = positions;
  const lastRollback = rolledBack.at(-1);
  if (lastRollback !== undefined && lastRollback > (failed.at(-1) ?? -1)) {
    throw new CodecError("a rolledBack frame requires a later failed frame");
  }
  if (skipped[0] !== undefined && skipped[0] < (failed[0] ?? frames.length)) {
    throw new CodecError("a skipped frame requires an earlier failed frame");
  }

  return Object.freeze({
    txHash, frameCount: frames.length, persistedCount: succeeded.length,
    persistedFrames: Object.freeze(succeeded),
    rolledBackFrames: Object.freeze(rolledBack),
    failedFrames: Object.freeze(failed),
    skippedFrames: Object.freeze(skipped),
    totalFrameGasUsed,
  });
}
