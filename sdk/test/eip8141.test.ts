// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type Eip8141FrameReceipt, type Eip8141FrameStatus, type Eip8141ReceiptExpectations,
  type Eip8141ReceiptSummary, type Eip8141TransactionReceipt, type Hex32,
  CodecError, parseFrameStatus, verifyEip8141FrameReceipt,
} from "../src/index.js";

const HASH: Hex32 = `0x${"ab".repeat(32)}`;

// JSON-RPC vectors from ethereum/execution-apis#907. Frame roles are positional.
const log = {
  transactionHash: HASH, blockHash: `0x${"cd".repeat(32)}`, blockNumber: "0x12",
  transactionIndex: "0x1", logIndex: "0x4", address: "0x1111111111111111111111111111111111111111",
  topics: [], data: "0x", removed: false,
} as const;
const proof = {
  status: "0x1", outcome: "succeeded", gasUsed: "0xc1c", executionGasUsed: "0xc1c", stateGasUsed: "0x0", logs: [],
} as const;
const verify = { ...proof, gasUsed: "0x100", executionGasUsed: "0x100" } as const;
const sender = { ...verify, gasUsed: "0x300", stateGasUsed: "0x200", logs: [log] } as const;
const rolledBack = { ...verify, outcome: "rolledBack" } as const;
const failed = { ...verify, status: "0x0", outcome: "failed" } as const;
const skipped = { ...verify, status: "0x2", outcome: "skipped", gasUsed: "0x0", executionGasUsed: "0x0" } as const;
const receipt = {
  transactionHash: HASH, type: "0x6", payer: "0x3333333333333333333333333333333333333333", to: null,
  status: "0x1", frameReceipts: [proof, verify, sender],
} as const satisfies Eip8141TransactionReceipt;
const atomic = {
  ...receipt, status: "0x0", frameReceipts: [proof, rolledBack, failed, skipped, sender],
} as const satisfies Eip8141TransactionReceipt;

function rejects(raw: unknown): void {
  assert.throws(() => verifyEip8141FrameReceipt(raw as Eip8141TransactionReceipt), CodecError);
}

test("frame status normalizes only the three defined execution statuses", () => {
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

test("PROOF, VERIFY and SENDER persist in order and retain block-global log indexes", () => {
  const tx = { ...receipt, logs: [log], blockNumber: "0x12", blobGasUsed: "0x20000", blobGasPrice: "0x3" };
  const summary: Eip8141ReceiptSummary = verifyEip8141FrameReceipt(tx, { expectedFrameCount: 3 });
  assert.deepEqual(summary, {
    txHash: HASH, frameCount: 3, persistedCount: 3, persistedFrames: [0, 1, 2],
    rolledBackFrames: [], failedFrames: [], skippedFrames: [], totalFrameGasUsed: 0x101cn,
  });
  assert.equal(tx.frameReceipts[2].logs[0].logIndex, "0x4");
});

test("atomic rollback retains execution gas but only frames 0 and 4 persist", () => {
  const summary = verifyEip8141FrameReceipt(atomic);
  assert.deepEqual(summary, {
    txHash: HASH, frameCount: 5, persistedCount: 2, persistedFrames: [0, 4],
    rolledBackFrames: [1], failedFrames: [2], skippedFrames: [3], totalFrameGasUsed: 0x111cn,
  });
  assert.ok(Object.isFrozen(summary));
  for (const indices of [summary.persistedFrames, summary.rolledBackFrames, summary.failedFrames, summary.skippedFrames]) {
    assert.ok(Object.isFrozen(indices));
  }
});

test("an independent failure does not invalidate surviving frames when aggregate status is absent", () => {
  const { status, ...tx } = receipt;
  const summary = verifyEip8141FrameReceipt({ ...tx, frameReceipts: [proof, failed, sender] });
  assert.deepEqual(summary.persistedFrames, [0, 2]);
  assert.deepEqual(summary.failedFrames, [1]);
});

test("gas sums stay exact beyond safe integers and across the uint256 boundary", () => {
  const gas = `0x1${"0".repeat(64)}` as const;
  const large = { ...verify, gasUsed: gas, executionGasUsed: `0x${"f".repeat(64)}`, stateGasUsed: "0x1" } as const;
  assert.equal(verifyEip8141FrameReceipt({ ...receipt, frameReceipts: [large, verify] }).totalFrameGasUsed,
    (1n << 256n) + 0x100n);
  rejects({ ...receipt, frameReceipts: [{ ...large, stateGasUsed: "0x2" }] });
});

test("Type 6 requires a canonical type, transaction hash, payer address, null recipient and frames", () => {
  for (const key of ["type", "transactionHash", "payer", "to", "frameReceipts"]) {
    const tx: Record<string, unknown> = { ...receipt };
    delete tx[key];
    rejects(tx);
  }
  for (const type of ["0x2", "0x06", "6", "0xzz", 6, 6n, 6.1]) rejects({ ...receipt, type });
  for (const payer of ["0x12", "0x" + "z".repeat(40), null, 0]) rejects({ ...receipt, payer });
  rejects({ ...receipt, to: receipt.payer });
  rejects({ ...receipt, transactionHash: "0x12" });
  for (const frameReceipts of [[], null, {}, Array(1), [null]]) rejects({ ...receipt, frameReceipts });
});

test("receipt status must match all execution statuses in both directions", () => {
  for (const status of ["0x0", "0x01", "0x2", 1, 1n, null, undefined]) rejects({ ...receipt, status });
  rejects({ ...atomic, status: "0x1" });
  rejects({ ...receipt, frameReceipts: [proof, failed] });
});

test("a rollback needs a later failure and a skip needs an earlier failure", () => {
  rejects({ ...receipt, frameReceipts: [rolledBack] });
  rejects({ ...atomic, frameReceipts: [failed, rolledBack] });
  rejects({ ...atomic, frameReceipts: [skipped, failed] });
});

test("every frame has exactly the six wire fields", () => {
  for (const key of ["status", "outcome", "gasUsed", "executionGasUsed", "stateGasUsed", "logs"]) {
    const frame: Record<string, unknown> = { ...verify };
    delete frame[key];
    rejects({ ...receipt, frameReceipts: [frame] });
  }
  for (const extra of [{ frameIndex: "0x0" }, { mode: "VERIFY" }, { other: true }]) {
    rejects({ ...receipt, frameReceipts: [{ ...verify, ...extra }] });
  }
});

test("only canonical frame statuses and their allowed outcomes pair", () => {
  for (const frame of [proof, rolledBack, failed, skipped]) {
    for (const status of ["0x0", "0x1", "0x2", "0x3", "0x01", 0, 1, 2, 1n, null]) {
      if (status === frame.status) continue;
      rejects({ ...atomic, frameReceipts: [failed, { ...frame, status }, failed] });
    }
  }
  for (const outcome of ["reverted", "success", "toString", "__proto__", null, 1]) {
    rejects({ ...receipt, frameReceipts: [{ ...verify, outcome }] });
  }
});

test("gas fields require canonical unsigned hex and exact addition", () => {
  for (const key of ["gasUsed", "executionGasUsed", "stateGasUsed"] as const) {
    for (const value of ["0x", "0x00", "0xA", "0xgg", "0x1x", "0x1 ", "123", "-0x1", -1, 0.1, NaN,
      0, 0n, 256, 256n, undefined, null, true]) {
      rejects({ ...receipt, frameReceipts: [{ ...verify, [key]: value }] });
    }
  }
  rejects({ ...receipt, frameReceipts: [{ ...sender, gasUsed: "0x301" }] });
  rejects({ ...atomic, frameReceipts: [failed, { ...skipped, gasUsed: "0x1", executionGasUsed: "0x1" }] });
});

for (const index of [1, 2, 3] as const) {
  const frame: Eip8141FrameReceipt = atomic.frameReceipts[index];
  test(`${frame.outcome} cannot retain state gas or logs`, () => {
    for (const change of [{ stateGasUsed: "0x1", gasUsed: frame === skipped ? "0x1" : "0x101" }, { logs: [log] }]) {
      const frameReceipts = atomic.frameReceipts.map((item, i) => i === index ? { ...frame, ...change } : item);
      rejects({ ...atomic, frameReceipts });
    }
  });
}

test("surviving logs must be a dense array of RPC log objects", () => {
  for (const logs of [null, {}, Array(1), [null], [[]], [1], [{}], [{ ...log, frameIndex: "0x1" }],
    [{ ...log, address: "0x12" }], [{ ...log, topics: ["0x12"] }], [{ ...log, data: "0x1" }],
    [{ ...log, transactionHash: null }], [{ ...log, blockHash: 1 }], [{ ...log, logIndex: "0x04" }],
    [{ ...log, removed: 0 }]]) {
    rejects({ ...receipt, frameReceipts: [{ ...sender, logs }] });
  }
});

test("receipt inspection refuses accessors, inherited properties and revoked proxies", () => {
  const accessor = { get: () => assert.fail() };
  rejects(Object.defineProperty({ ...receipt }, "frameReceipts", accessor));
  rejects({ ...receipt, frameReceipts: [Object.defineProperty({ ...verify }, "outcome", accessor)] });
  rejects({ ...receipt, frameReceipts: [Object.create(verify)] });
  rejects({ ...receipt, frameReceipts: [{ ...sender, logs: [Object.defineProperty({ ...log }, "data", accessor)] }] });
  const { proxy, revoke } = Proxy.revocable(receipt, {});
  revoke();
  rejects(proxy);
});

test("explicit expectations constrain execution statuses by position without changing persistence", () => {
  const summary = verifyEip8141FrameReceipt(atomic, { expectedFrameCount: 5, expectedStatuses: { 1: 1, 2: 0n, 3: "0x2" } });
  assert.deepEqual(summary.persistedFrames, [0, 4]);
  for (const expectedStatuses of [{}, { 2: 0 }, { 3: 2 }, { 2: 2, 3: 0 }] as const) {
    assert.throws(() => verifyEip8141FrameReceipt(atomic, { expectedStatuses }), CodecError);
  }
});

test("invalid expectations and expectations for absent frames cannot silently pass", () => {
  for (const expectedFrameCount of [0, 2, 4, 3.5]) {
    assert.throws(() => verifyEip8141FrameReceipt(receipt, { expectedFrameCount }), CodecError);
  }
  for (const expectedStatuses of [{ 3: 1 }, { [-1]: 1 }, { "01": 1 }, { 1: 3 }, { 1: null }, { 1: undefined },
    Object.create({ 1: 0 })]) {
    assert.throws(() => verifyEip8141FrameReceipt(receipt, { expectedStatuses } as Eip8141ReceiptExpectations), CodecError);
  }
});
