// SPDX-License-Identifier: MIT

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address, type BytesLike, type Hex, type Hex32, WORD_LENGTH,
  assertHex, bytesToHex, concatBytes, hexToBytes,
} from "./bytes.js";
import { ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { CodecError } from "./errors.js";
import { addressWord, readPlainArray, readPlainObject, requireAddress, requireBytes, requireWord, uintWord } from "./strict.js";

const FRAME_TRANSACTION_TYPE = "0x6";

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
  if (tx.type !== FRAME_TRANSACTION_TYPE) {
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

/**
 * Provisional DEFAULT_ACCOUNT address from open draft PR ethereum/EIPs#13003 (d85abe2).
 * The draft leaves the Keystore address unassigned.
 * @see https://github.com/ethereum/EIPs/pull/13003
 */
export const EIP8141_PR13003_DEFAULT_ACCOUNT = "0x0000000000000000000000000000000000008141";
export const EIP8141_PR13003_KEYSTORE_ROWS_SLOT = 2n;
export const EIP8141_PR13003_SET_DELEGATE_SELECTOR = "0x00";
export const EIP8141_PR13003_VOUCH_SELECTOR = "0x02";
export const EIP8141_PR13003_ERC1271_SELECTOR = "0x1626ba7e";

const KEYSTORE_CONFIG_LENGTH = 12;

export interface Eip8141Pr13003VerifyReference {
  /** Raw key in frame.data. A PROOF claim also names the raw key. */
  readonly key: Hex;
  readonly keyId: Hex32;
  readonly slot: Hex32;
}

export interface Eip8141Pr13003KeystoreRow {
  /** A zero config marks a full key in this draft. */
  readonly config: Hex;
  readonly verifier: Address;
}

/** Storage read made on behalf of the delegated account, at the caller-supplied Keystore address. */
export interface Eip8141Pr13003KeystoreRead {
  readonly account: Address;
  readonly keystore: Address;
  readonly key: BytesLike;
  readonly slot: Hex32;
  readonly word: Hex32;
}

export interface Eip8141Pr13003DefaultAccountCall {
  readonly kind: "erc1271" | "vouch" | "other";
  readonly context: "frame" | "non-frame";
}

function pr13003KeyBytes(key: unknown): Uint8Array {
  const bytes = requireBytes(key, "key");
  if (bytes.length < 32 || bytes.length > 64) throw new CodecError("key must be 32 to 64 bytes");
  return bytes;
}

/** Derive the draft's single storage slot for an account and a Keystore row ID. */
export function deriveEip8141Pr13003KeystoreRowSlot(account: Address, keyId: Hex32): Hex32 {
  const owner = addressWord(requireAddress(account, "account"));
  const innerSlot = keccak_256(concatBytes(
    hexToBytes(keyId, "keyId", WORD_LENGTH), uintWord(EIP8141_PR13003_KEYSTORE_ROWS_SLOT),
  ));
  return bytesToHex(keccak_256(concatBytes(owner, innerSlot)));
}

/** Encode VERIFY frame.data for an account already delegated to DEFAULT_ACCOUNT. */
export function encodeEip8141Pr13003VerifyData(key: BytesLike): Hex {
  return bytesToHex(pr13003KeyBytes(key));
}

/** Decode the raw VERIFY key and locate its row. The row ID hashes keys longer than 32 bytes. */
export function decodeEip8141Pr13003VerifyData(account: Address, data: BytesLike): Eip8141Pr13003VerifyReference {
  const key = pr13003KeyBytes(data);
  const keyId = bytesToHex(key.length === WORD_LENGTH ? key : keccak_256(key));
  return { key: bytesToHex(key), keyId, slot: deriveEip8141Pr13003KeystoreRowSlot(account, keyId) };
}

/** Decode one Keystore storage word. An empty row returns null. */
export function decodeEip8141Pr13003KeystoreRow(word: BytesLike): Eip8141Pr13003KeystoreRow | null {
  const row = requireWord(word, "row");
  if (row === ZERO_WORD) return null;
  const split = 2 + 2 * KEYSTORE_CONFIG_LENGTH;
  return { config: row.slice(0, split) as Hex, verifier: `0x${row.slice(split)}` };
}

/**
 * Encode the key-bearing set-delegate data for a SENDER self-frame to or from DEFAULT_ACCOUNT.
 * Initial delegation also requires the EOA's ECDSA claim and a claim under the named full row.
 * Handover to a wallet requires the claim under the current named full row.
 */
export function encodeEip8141Pr13003SetDelegateData(delegate: Address, key: BytesLike): Hex {
  const address = requireAddress(delegate, "delegate");
  if (address === ZERO_ADDRESS) throw new CodecError("delegate must be nonzero");
  return `${EIP8141_PR13003_SET_DELEGATE_SELECTOR}${address.slice(2)}${encodeEip8141Pr13003VerifyData(key).slice(2)}`;
}

const KEYSTORE_READ_FIELDS = ["account", "keystore", "key", "slot", "word"];

function readPr13003KeystoreRead(raw: Eip8141Pr13003KeystoreRead, name: string) {
  const read = readPlainObject(raw, KEYSTORE_READ_FIELDS, name, "a Keystore read");
  return {
    account: requireAddress(read.account, `${name}.account`),
    keystore: requireAddress(read.keystore, `${name}.keystore`),
    key: bytesToHex(pr13003KeyBytes(read.key)),
    slot: assertHex(read.slot, `${name}.slot`, WORD_LENGTH),
    word: assertHex(read.word, `${name}.word`, WORD_LENGTH),
  };
}

/**
 * Compare the default code's row read with the Glaux wallet's row read for a same-account handover.
 * Supply both reads from the same chain, with the account address used by the wallet during delegation.
 * A true result establishes row and key continuity. The wallet's authorization policy is independent.
 */
export function verifyEip8141Pr13003Handover(
  defaultAccount: Eip8141Pr13003KeystoreRead,
  glauxWallet: Eip8141Pr13003KeystoreRead,
): boolean {
  const before = readPr13003KeystoreRead(defaultAccount, "defaultAccount");
  const after = readPr13003KeystoreRead(glauxWallet, "glauxWallet");
  const reference = decodeEip8141Pr13003VerifyData(before.account, before.key);
  const row = decodeEip8141Pr13003KeystoreRow(before.word);
  return row !== null && BigInt(row.config) === 0n && row.verifier !== ZERO_ADDRESS &&
    before.keystore !== ZERO_ADDRESS && before.keystore === after.keystore &&
    before.account === after.account && before.key === after.key &&
    reference.slot === before.slot && before.slot === after.slot && before.word === after.word;
}

/**
 * Identify the selector and transaction context of a call to an account on DEFAULT_ACCOUNT.
 * Use the enclosing RPC transaction type for direct and nested calls, or null for a standalone call.
 * Classification identifies dispatch by selector. Success also depends on the payload and authorization.
 */
export function classifyEip8141Pr13003DefaultAccountCall(
  transactionType: Hex | null,
  data: BytesLike,
): Eip8141Pr13003DefaultAccountCall {
  if (transactionType !== null && quantity(transactionType, "transactionType") > 0xffn) {
    throw new CodecError("transactionType must fit in one byte");
  }
  const calldata = typeof data === "string" ? assertHex(data, "data") : bytesToHex(requireBytes(data, "data"));
  let kind: Eip8141Pr13003DefaultAccountCall["kind"] = "other";
  if (calldata.startsWith(EIP8141_PR13003_ERC1271_SELECTOR)) kind = "erc1271";
  else if (calldata.startsWith(EIP8141_PR13003_VOUCH_SELECTOR)) kind = "vouch";
  return { kind, context: transactionType === FRAME_TRANSACTION_TYPE ? "frame" : "non-frame" };
}
