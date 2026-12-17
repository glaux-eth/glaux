// SPDX-License-Identifier: MIT

/** Per-frame checks for a decoded EIP-8141 transaction receipt. */
import { type Hex32, type UintLike, WORD_LENGTH, assertHex, toUint } from "./bytes.js";
import { CodecError } from "./errors.js";
import { readPlainArray, readPlainObject } from "./strict.js";

/** 0 means reverted, 1 succeeded and 2 skipped. */
export type Eip8141FrameStatus = 0 | 1 | 2;

/** An RPC hex quantity or an already decoded unsigned integer. */
type Quantity = string | UintLike;

export interface Eip8141FrameReceipt {
  readonly frameIndex: Quantity;
  readonly status: Quantity;
  /** Total gas attributed to this frame, supplied as a single quantity. */
  readonly gasUsed: Quantity;
  readonly logs: readonly unknown[];
  readonly mode?: string | UintLike;
}

export interface Eip8141TransactionReceipt {
  readonly transactionHash: Hex32;
  readonly type?: Quantity;
  /** A provider's aggregate status cannot establish the outcome of any frame. */
  readonly status?: Quantity;
  readonly frameReceipts?: readonly Eip8141FrameReceipt[];
}

export interface Eip8141ReceiptExpectations {
  /** Set this to the submitted frame count to detect missing trailing frames. */
  readonly expectedFrameCount?: number;
  /** Exact status by zero-based frame index. Every unlisted frame must succeed. */
  readonly expectedStatuses?: Readonly<Record<number, Eip8141FrameStatus | "0x0" | "0x1" | "0x2" | 0n | 1n | 2n>>;
}

export interface Eip8141ReceiptSummary {
  readonly txHash: Hex32;
  readonly frameCount: number;
  readonly succeededFrames: number;
  readonly revertedFrames: number;
  readonly skippedFrames: number;
  readonly totalFrameGasUsed: bigint;
}

/** Parse a frame status without coercing strings, booleans or objects to numbers. */
export function parseFrameStatus(raw: unknown): Eip8141FrameStatus {
  if (raw === 0 || raw === 0n || raw === "0x0") return 0;
  if (raw === 1 || raw === 1n || raw === "0x1") return 1;
  if (raw === 2 || raw === 2n || raw === "0x2") return 2;
  throw new CodecError("frame status must be 0x0 (reverted), 0x1 (succeeded) or 0x2 (skipped)");
}

function quantity(value: unknown, name: string): bigint {
  if (typeof value !== "string") return toUint(value, 256, name);
  if (!/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/.test(value)) {
    throw new CodecError(`${name} must be a canonical uint256 hex quantity`);
  }
  return BigInt(value);
}

const STATUS_NAMES = ["reverted", "succeeded", "skipped"] as const;

/**
 * Check every frame in order, independently of the transaction-level status.
 * The caller supplies the receipt. This checks outcomes and gas, leaving log contents and mode uninterpreted.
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
  if (Object.hasOwn(tx, "type") && quantity(tx.type, "receipt.type") !== 6n) {
    throw new CodecError("EIP-8141 transaction type must be 0x6");
  }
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

  const counts = [0, 0, 0] as [number, number, number];
  let totalFrameGasUsed = 0n;
  for (const [index, raw] of frames.entries()) {
    const name = `frameReceipts[${index}]`;
    const frame = readPlainObject(raw, ["frameIndex", "status", "gasUsed", "logs", "mode"], name, "a frame receipt");
    if (quantity(frame.frameIndex, `${name}.frameIndex`) !== BigInt(index)) {
      throw new CodecError(`${name}.frameIndex must be ${index}`);
    }
    const status = parseFrameStatus(frame.status);
    const required = expected && Object.hasOwn(expected, index) ? parseFrameStatus(expected[index]) : 1;
    if (status !== required) {
      throw new CodecError(`${name}.status was ${STATUS_NAMES[status]}, expected ${STATUS_NAMES[required]}`);
    }
    readPlainArray(frame.logs, `${name}.logs`);
    totalFrameGasUsed += quantity(frame.gasUsed, `${name}.gasUsed`);
    counts[status]++;
  }
  const [revertedFrames, succeededFrames, skippedFrames] = counts;
  return Object.freeze({ txHash, frameCount: frames.length, succeededFrames, revertedFrames, skippedFrames, totalFrameGasUsed });
}
