// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type Eip8141FrameReceipt, type Eip8141FrameStatus, type Eip8141ReceiptExpectations,
  type Eip8141ReceiptSummary, type Eip8141TransactionReceipt, type Hex32,
  CodecError, parseFrameStatus, verifyEip8141FrameReceipt,
} from "../src/index.js";

const HASH: Hex32 = `0x${"ab".repeat(32)}`;
const verify = { frameIndex: "0x0", status: "0x1", gasUsed: "0x5208", logs: [], mode: "VERIFY" } as const;
const execute = { frameIndex: 1, status: 1, gasUsed: 3000, logs: [{ data: "0x" }] } as const;
const cleanup = { frameIndex: 2n, status: 1n, gasUsed: 19n, logs: [] } as const;
const receipt = {
  transactionHash: HASH, type: "0x6", status: "0x1", frameReceipts: [verify, execute, cleanup],
} as const satisfies Eip8141TransactionReceipt;

test("frame status normalizes only the three defined outcomes", () => {
  for (const status of [0, 1, 2] as const) {
    for (const raw of [status, BigInt(status), `0x${status}`]) {
      const parsed: Eip8141FrameStatus = parseFrameStatus(raw);
      assert.equal(parsed, status);
    }
  }
});

test("frame status rejects malformed encodings and values outside the status range", () => {
  for (const raw of [3, 3n, -1, -1n, 1.5, NaN, Infinity, "0x3", "0xzz", "0x", "0x01", "0X1", "1",
    " 0x1", "0x1\n", "0x1junk", "", true, null, undefined, [1], { valueOf: () => 1 }]) {
    assert.throws(() => parseFrameStatus(raw), CodecError);
  }
});

test("successful frames accept mixed quantity encodings and return exact counts and gas", () => {
  for (const type of ["0x6", 6, 6n] as const) {
    const summary: Eip8141ReceiptSummary = verifyEip8141FrameReceipt({ ...receipt, type }, { expectedFrameCount: 3 });
    assert.deepEqual(summary, {
      txHash: HASH, frameCount: 3, succeededFrames: 3, revertedFrames: 0, skippedFrames: 0, totalFrameGasUsed: 24019n,
    });
    assert.ok(Object.isFrozen(summary));
  }
  const frames = [verify, { ...execute, gasUsed: "0x20000000000001" }] as const;
  const summary = verifyEip8141FrameReceipt({ transactionHash: HASH, frameReceipts: frames });
  assert.equal(summary.totalFrameGasUsed, (1n << 53n) + 1n + 21000n);
});

test("top-level success cannot substitute for a non-empty array of frame receipts", () => {
  const top = { transactionHash: HASH, type: "0x6", status: "0x1" } as const;
  assert.throws(() => verifyEip8141FrameReceipt(top), /frameReceipts/);
  for (const frameReceipts of [[], null, {}, Array(1), [null]]) {
    assert.throws(() => verifyEip8141FrameReceipt({ ...top, frameReceipts } as Eip8141TransactionReceipt), CodecError);
  }
});

test("receipt inspection accepts provider metadata and refuses accessors and revoked proxies", () => {
  const withBlock = { ...receipt, blockNumber: "0x12" };
  assert.equal(verifyEip8141FrameReceipt(withBlock).frameCount, 3);
  const accessor = Object.defineProperty({ ...receipt }, "frameReceipts", { get: () => assert.fail() });
  assert.throws(() => verifyEip8141FrameReceipt(accessor), CodecError);
  const { proxy, revoke } = Proxy.revocable(receipt, {});
  revoke();
  assert.throws(() => verifyEip8141FrameReceipt(proxy), CodecError);
});

test("top-level success cannot hide a reverted, skipped or invalid frame", () => {
  for (const status of ["0x0", "0x2", 0, 2n, "0x3", -1, "0xzz"] as const) {
    const frameReceipts = [verify, { ...execute, status }, cleanup];
    assert.throws(() => verifyEip8141FrameReceipt({ ...receipt, frameReceipts }), CodecError);
  }
});

test("a skipped cleanup expectation applies only to cleanup and requires that exact outcome", () => {
  const expectations = { expectedFrameCount: 3, expectedStatuses: { 2: "0x2" } } as const;
  const skipped = { ...cleanup, status: 2, gasUsed: 0 };
  const tx = { ...receipt, frameReceipts: [verify, execute, skipped] };
  assert.deepEqual(verifyEip8141FrameReceipt(tx, expectations), {
    txHash: HASH, frameCount: 3, succeededFrames: 2, revertedFrames: 0, skippedFrames: 1, totalFrameGasUsed: 24000n,
  });
  assert.throws(() => verifyEip8141FrameReceipt(receipt, expectations), CodecError);
  const frameReceipts = [verify, { ...execute, status: 2 }, skipped];
  assert.throws(() => verifyEip8141FrameReceipt({ ...tx, frameReceipts }, expectations), CodecError);
});

test("explicit reverts count toward gas and do not weaken the remaining status checks", () => {
  const frameReceipts = [verify, { ...execute, status: "0x0" }, { ...cleanup, status: 2, gasUsed: 0 }];
  const tx = { ...receipt, frameReceipts } as const;
  assert.throws(() => verifyEip8141FrameReceipt(tx, { expectedStatuses: { 1: 0 } }), CodecError);
  assert.deepEqual(verifyEip8141FrameReceipt(tx, { expectedStatuses: { 1: 0n, 2: 2 } }), {
    txHash: HASH, frameCount: 3, succeededFrames: 1, revertedFrames: 1, skippedFrames: 1, totalFrameGasUsed: 24000n,
  });
});

test("receipt verification rejects wrong transaction types, bad hashes and count mismatches", () => {
  for (const type of ["0x2", 2, 5n, "0x06", "6", "0xzz", 6.1] as const) {
    assert.throws(() => verifyEip8141FrameReceipt({ ...receipt, type }), CodecError);
  }
  assert.throws(() => verifyEip8141FrameReceipt({ ...receipt, transactionHash: "0x12" }), CodecError);
  for (const expectedFrameCount of [0, 2, 4, 3.5]) {
    assert.throws(() => verifyEip8141FrameReceipt(receipt, { expectedFrameCount }), CodecError);
  }
});

test("frame indices must start at zero and be consecutive, unique and in order", () => {
  for (const frameReceipts of [[execute], [verify, verify], [verify, cleanup], [verify, cleanup, execute],
    [verify, { ...execute, frameIndex: "0x0" }], [verify, { ...execute, frameIndex: -1 }]] as const) {
    assert.throws(() => verifyEip8141FrameReceipt({ ...receipt, frameReceipts }), CodecError);
  }
});

test("malformed or unsafe gas quantities fail even on an explicitly skipped frame", () => {
  for (const gasUsed of ["0x", "0x00", "0xgg", "0x1x", "0x1 ", "123", "-0x1", -1, 0.1, NaN, -1n,
    Number.MAX_SAFE_INTEGER + 1, 1n << 256n, `0x1${"0".repeat(64)}`, undefined, null, true]) {
    const frame = { ...cleanup, status: 2, gasUsed } as Eip8141FrameReceipt;
    const tx = { ...receipt, frameReceipts: [verify, execute, frame] };
    assert.throws(() => verifyEip8141FrameReceipt(tx, { expectedStatuses: { 2: 2 } }), /gasUsed/);
  }
});

test("missing required frame fields and non-array logs fail closed", () => {
  for (const field of ["frameIndex", "status", "gasUsed", "logs"]) {
    const frame = { ...verify, [field]: undefined };
    assert.throws(() => verifyEip8141FrameReceipt({ ...receipt, frameReceipts: [frame] }), CodecError);
  }
  const frame = { ...verify, logs: {} } as unknown as Eip8141FrameReceipt;
  assert.throws(() => verifyEip8141FrameReceipt({ ...receipt, frameReceipts: [frame] }), CodecError);
});

test("invalid expectations and expectations for absent frames cannot silently pass", () => {
  for (const expectedStatuses of [{ 3: 1 }, { [-1]: 1 }, { "01": 1 }, { 1: 3 }, { 1: null }, { 1: undefined }]) {
    assert.throws(() => verifyEip8141FrameReceipt(receipt, { expectedStatuses } as Eip8141ReceiptExpectations), CodecError);
  }
  const inherited = Object.create({ 1: 0 });
  const tx = { ...receipt, frameReceipts: [verify, { ...execute, status: 0 }] };
  assert.throws(() => verifyEip8141FrameReceipt(tx, { expectedStatuses: inherited }), CodecError);
});
