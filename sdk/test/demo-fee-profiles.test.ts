// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import { buildFeeProfile, parseFeeProfile, type PackedGasFields } from "../examples/fee-profiles.js";
import { handleOps } from "../examples/multichain-pq-7579-demo.js";
import {
  computeUserOpHash, hexToBytes, packAccountGasLimits, packGasFees, unpackAccountGasLimits, unpackGasFees,
  type Hex, type PackedUserOperation,
} from "../src/index.js";

const unsigned = {
  sender: "0x0000000000000000000000000000000000001234",
  nonce: 1n,
  initCode: "0x",
  callData: "0x12340056",
  paymasterAndData: "0x",
} as const satisfies Omit<PackedUserOperation, keyof PackedGasFields | "signature">;

const serializeWithSignature = (signature: Hex) => (gas: PackedGasFields) =>
  handleOps({ ...unsigned, ...gas, signature });

const realistic = {
  profile: "bundler-realistic",
  baseFeePerGas: 20_000_000_000n,
  estimatedValidationGas: 300_000n,
  serializeHandleOps: serializeWithSignature(`0x${"ff".repeat(92 + 666)}`),
} as const;

test("the default local-zero-fee profile preserves the original session operation fields", () => {
  const fees = buildFeeProfile({ profile: "local-zero-fee" });
  assert.equal(parseFeeProfile(), fees.profile);
  assert.deepEqual(unpackAccountGasLimits(fees.accountGasLimits), {
    verificationGasLimit: 3_000_000n,
    callGasLimit: 500_000n,
  });
  assert.deepEqual(unpackGasFees(fees.gasFees), { maxPriorityFeePerGas: 0n, maxFeePerGas: 0n });
  assert.equal(fees.preVerificationGas, 70_000n);
  assert.equal(fees.requiredPrefund, 0n);
});

test("the realistic profile derives fee caps, packs gas limits and computes the required prefund", () => {
  const fees = buildFeeProfile(realistic);
  assert.deepEqual(unpackGasFees(fees.gasFees), { maxPriorityFeePerGas: 1_000_000_000n, maxFeePerGas: 41_000_000_000n });
  assert.deepEqual(unpackAccountGasLimits(fees.accountGasLimits), {
    verificationGasLimit: 304_000n,
    callGasLimit: 500_000n,
  });
  assert.equal(fees.requiredPrefund, (fees.preVerificationGas + 304_000n + 500_000n) * 41_000_000_000n);

  const custom = buildFeeProfile({ ...realistic, baseFeePerGas: 0n, maxPriorityFeePerGas: 2_000_000_000n, callGasLimit: 90_000n });
  assert.equal(custom.maxFeePerGas, 2_000_000_000n);
  assert.equal(custom.callGasLimit, 90_000n);
  assert.equal(buildFeeProfile({ ...realistic, maxPriorityFeePerGas: 2_000_000_000n }).maxFeePerGas, 42_000_000_000n);
});

test("pre-verification gas prices the ABI payload including signature bytes, padding and a margin", () => {
  const small = buildFeeProfile({ ...realistic, serializeHandleOps: serializeWithSignature(`0x${"ff".repeat(32)}`) });
  const larger = buildFeeProfile({ ...realistic, serializeHandleOps: serializeWithSignature(`0x${"ff".repeat(64)}`) });
  const withZeroes = buildFeeProfile({ ...realistic, serializeHandleOps: serializeWithSignature(`0x${"00".repeat(64)}`) });
  assert.equal(larger.preVerificationGas - small.preVerificationGas, 32n * 16n);
  assert.equal(larger.preVerificationGas - withZeroes.preVerificationGas, 64n * (16n - 4n));

  const falcon = buildFeeProfile(realistic);
  const { accountGasLimits, gasFees } = falcon;
  const calldata = hexToBytes(realistic.serializeHandleOps({ accountGasLimits, gasFees, preVerificationGas: (1n << 256n) - 1n }));
  const calldataGas = calldata.reduce((sum, byte) => sum + (byte === 0 ? 4n : 16n), 0n);
  assert.equal(falcon.preVerificationGas, 21_000n + calldataGas + 29_000n);
  assert.ok(falcon.preVerificationGas > larger.preVerificationGas);
});

test("LIM-030 slack applies before classifying the exclusive LIM-060 boundary", () => {
  const atMax = buildFeeProfile({ ...realistic, estimatedValidationGas: 495_999n, validationGasMargin: 3_999n });
  assert.equal(atMax.verificationGasLimit, 499_999n);
  assert.equal(atMax.mempoolClass, "standard-erc7562");

  const atLimit = buildFeeProfile({ ...realistic, estimatedValidationGas: 496_000n });
  assert.equal(atLimit.verificationGasLimit, 500_000n);
  assert.equal(atLimit.mempoolClass, "non-standard-high-verification-gas");

  const falcon = buildFeeProfile({ ...realistic, estimatedValidationGas: 1_300_000n, validationGasMargin: 100_000n });
  assert.equal(falcon.verificationGasLimit, 1_400_000n);
  assert.equal(falcon.mempoolClass, "non-standard-high-verification-gas");
});

test("the v0.7 UserOperation hash binds the final gas and fee fields and excludes the signature", () => {
  const { accountGasLimits, gasFees, preVerificationGas, maxFeePerGas, maxPriorityFeePerGas } = buildFeeProfile(realistic);
  const op = { ...unsigned, accountGasLimits, gasFees, preVerificationGas, signature: "0x" } as const;
  const hash = computeUserOpHash(op, 31337);
  assert.equal(computeUserOpHash({ ...op }, 31337), hash);
  assert.equal(computeUserOpHash({ ...op, signature: "0xabcd" }, 31337), hash);
  const changed: PackedUserOperation[] = [
    { ...op, gasFees: packGasFees(maxPriorityFeePerGas, maxFeePerGas + 1n) },
    { ...op, gasFees: packGasFees(maxPriorityFeePerGas + 1n, maxFeePerGas) },
    { ...op, preVerificationGas: preVerificationGas + 1n },
    { ...op, accountGasLimits: packAccountGasLimits(304_001n, 500_000n) },
    { ...op, accountGasLimits: packAccountGasLimits(304_000n, 500_001n) },
  ];
  for (const candidate of changed) assert.notEqual(computeUserOpHash(candidate, 31337), hash);
});

test("invalid profiles, gas values, fee values and serialized calldata are rejected", () => {
  assert.equal(parseFeeProfile("bundler-realistic"), "bundler-realistic");
  assert.throws(() => parseFeeProfile("unknown"), /fee profile/);
  assert.throws(() => buildFeeProfile({ ...realistic, baseFeePerGas: -1n }), /baseFeePerGas/);
  assert.throws(() => buildFeeProfile({ ...realistic, baseFeePerGas: 1n << 119n }), /maxFeePerGas/);
  assert.throws(() => buildFeeProfile({ ...realistic, maxPriorityFeePerGas: -1n }), /maxPriorityFeePerGas/);
  assert.throws(() => buildFeeProfile({ ...realistic, maxPriorityFeePerGas: 0n }), /maxPriorityFeePerGas/);
  assert.throws(() => buildFeeProfile({ ...realistic, estimatedValidationGas: 1.5 }), /estimatedValidationGas/);
  assert.throws(() => buildFeeProfile({ ...realistic, estimatedValidationGas: -1n }), /estimatedValidationGas/);
  assert.throws(() => buildFeeProfile({ ...realistic, estimatedValidationGas: (1n << 120n) - 1n }), /verificationGasLimit/);
  assert.throws(() => buildFeeProfile({ ...realistic, validationGasMargin: -1n }), /validationGasMargin/);
  assert.throws(() => buildFeeProfile({ ...realistic, callGasLimit: 0n }), /callGasLimit/);
  assert.throws(() => buildFeeProfile({ ...realistic, callGasLimit: Number.MAX_SAFE_INTEGER + 1 }), /callGasLimit/);
  assert.throws(() => buildFeeProfile({ ...realistic, serializeHandleOps: () => "0x" }), /serialized handleOps calldata/);
  assert.throws(() => buildFeeProfile({ ...realistic, serializeHandleOps: () => "0xg0" }), /serialized handleOps calldata/);
});
