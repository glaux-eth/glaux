// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import { type Address, type Hex, hexToBytes, utf8ToBytes } from "../src/bytes.js";
import { ZERO_ADDRESS, ZERO_WORD, entryPointAddress } from "../src/constants.js";
import { checksumAddress } from "../src/deployments.js";
import {
  INITCODE_EIP7702_MARKER, computeUserOpHash, unpackAccountGasLimits, unpackGasFees, userOpHashV08,
} from "../src/erc4337.js";
import { CodecError, CommitmentError } from "../src/errors.js";
import { type PostSweepLog, EIP7708_SYSTEM_ADDRESS, applyL1ToL2Alias, verifyPostSweepState } from "../src/preflightGuards.js";
import {
  type PlanSponsoredVaultSweepParams, type SponsoredSweepPlan, type SponsoredSweepReceiptParams,
  planSponsoredVaultSweep, verifySponsoredSweepReceipt,
} from "../src/sponsoredSweep.js";
import { hashText } from "../src/strict.js";

const source: Address = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
const vault: Address = "0x5fbdb2315678afecb367f032d93f642f64180aa3";
const delegate: Address = "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512";
const token: Address = `0x${"ab".repeat(20)}`;
const other: Address = `0x${"cd".repeat(20)}`;
const paymaster: Address = `0x${"45".repeat(20)}`;
const designator: Hex = `0xef0100${delegate.slice(2)}`;
const pin = { sourceCode: designator, delegateCode: utf8ToBytes("runtime"), expectedDelegateCodeHash: hashText("runtime") };
const base = {
  source, sourceCode: "0x", destination: vault, expectedDestination: vault,
  chainId: 1, entryPointVersion: "0.8", nonce: 42, verificationGasLimit: 100_000, callGasLimit: 200_000,
  preVerificationGas: 50_000, maxFeePerGas: 10, maxPriorityFeePerGas: 3, maxFeeWei: 4_000_000n,
} as const satisfies PlanSponsoredVaultSweepParams;
const native = { ...base, nativeAmountWei: 20_000_000n };
const tokens = { ...base, erc20Transfers: [{ token, amount: 1000n }] };

function word(n: number | bigint | Address, width = 64): string {
  return BigInt(n).toString(16).padStart(width, "0");
}

function header(address: Address, verification = 30_000n, postOp = 20_000n): Hex {
  return `${address}${word(verification, 32)}${word(postOp, 32)}`;
}

const sponsored = {
  ...native, ...tokens, ...pin, paymaster, paymasterAndData: header(paymaster),
  maxFeeBps: 1000, paymasterFee: { token, feeBps: 500 },
};

function transfer(amount = 950n, to = vault, address = token, from = source): PostSweepLog {
  return {
    address,
    topics: [hashText("Transfer(address,address,uint256)"), `0x${word(from)}`, `0x${word(to)}`],
    data: `0x${word(amount)}`,
  };
}

function evidence(plan: SponsoredSweepPlan): SponsoredSweepReceiptParams {
  return {
    userOpHash: plan.userOpHash, success: true, finalAccountCode: "0x",
    receipt: { status: 1, logs: [transfer()] },
    recipientBalanceBefore: 12n, recipientBalanceAfter: 20_000_012n,
  };
}

/** The EntryPoint's UserOperationEvent for a plan built from `sponsored` unless changed. */
function opEvent(plan: SponsoredSweepPlan, change: {
  readonly address?: Address; readonly sender?: Address; readonly paymaster?: Address;
  readonly nonce?: bigint; readonly success?: bigint; readonly actualGasCost?: bigint;
} = {}): PostSweepLog {
  return {
    address: change.address ?? plan.entryPoint,
    topics: [
      hashText("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"), plan.userOpHash,
      `0x${word(change.sender ?? source)}`, `0x${word(change.paymaster ?? paymaster)}`,
    ],
    data: `0x${[change.nonce ?? 42n, change.success ?? 1n, change.actualGasCost ?? 1_000n, 100n].map(n => word(n)).join("")}`,
  };
}

function withLogs(plan: SponsoredSweepPlan, ...events: PostSweepLog[]): SponsoredSweepReceiptParams {
  return { ...evidence(plan), receipt: { status: 1, logs: [transfer(), ...events] } };
}

function reject(params: unknown, error: RegExp | typeof CodecError | typeof CommitmentError = CodecError): void {
  assert.throws(() => planSponsoredVaultSweep(params as PlanSponsoredVaultSweepParams), error);
}

for (const version of ["0.7", "0.8", "0.9"] as const) {
  for (const delegated of [false, true]) {
    test(`EntryPoint v${version} hashes a ${delegated ? "pinned delegated" : "plain"} source`, () => {
      const plan = planSponsoredVaultSweep({
        ...native, ...(delegated ? pin : {}), entryPointVersion: version,
        source: checksumAddress(source) as Address, destination: checksumAddress(vault) as Address,
      });
      const { userOp } = plan;
      assert.equal(plan.source, source);
      assert.equal(plan.destination, vault);
      assert.equal(plan.entryPointVersion, version);
      assert.equal(plan.entryPoint, entryPointAddress(version));
      assert.equal(userOp.sender, source);
      assert.equal(userOp.nonce, 42n);
      assert.equal(userOp.signature, "0x");
      assert.equal(userOp.paymasterAndData, "0x");
      assert.deepEqual(plan.sourceDelegatePin, delegated ? { delegate, delegateCodeHash: pin.expectedDelegateCodeHash } : null);
      const marker = delegated && version !== "0.7";
      assert.equal(userOp.initCode, marker ? INITCODE_EIP7702_MARKER : "0x");
      const hash = version === "0.7" ? computeUserOpHash(userOp, 1)
        : userOpHashV08(userOp, 1, entryPointAddress(version), marker ? { eip7702Delegate: delegate } : {});
      assert.equal(plan.userOpHash, hash);
      assert.equal(verifySponsoredSweepReceipt(plan, {
        ...evidence(plan), receipt: { status: 1, logs: [] }, recipientBalanceAfter: 16_500_012n,
      }).nativeDelta, 16_500_000n);
    });
  }
}

test("self-funding reserves exactly the gas ceiling and packs high and low halves in order", () => {
  const plan = planSponsoredVaultSweep({ ...native, maxFeeWei: 3_500_000n, paymasterAndData: "0x" });
  assert.equal(plan.worstCaseFeeWei, 3_500_000n);
  assert.equal(plan.userOp.preVerificationGas, 50_000n);
  assert.deepEqual(unpackAccountGasLimits(plan.userOp.accountGasLimits), { verificationGasLimit: 100_000n, callGasLimit: 200_000n });
  assert.deepEqual(unpackGasFees(plan.userOp.gasFees), { maxPriorityFeePerGas: 3n, maxFeePerGas: 10n });
  assert.deepEqual(plan.netExpectedTransfers, [{ kind: "native", amount: 16_500_000n }]);
  assert.equal(plan.userOp.callData, "0x34fcd5be" + [32, 1, 32, vault, 16_500_000, 96, 0].map(n => word(n)).join(""));
});

test("sponsored batch binds both net transfers to the vault, token first, with both paymaster gas limits", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  assert.equal(plan.worstCaseFeeWei, 4_000_000n);
  assert.deepEqual(plan.netExpectedTransfers, [
    { kind: "erc20", token, amount: 950n }, { kind: "native", amount: 20_000_000n },
  ]);
  assert.equal(plan.userOp.callData, "0x34fcd5be" +
    [32, 2, 64, 288, token, 0, 96, 68].map(n => word(n)).join("") +
    "a9059cbb" + word(vault) + word(950) + "00".repeat(28) +
    [vault, 20_000_000, 96, 0].map(n => word(n)).join(""));
  assert.deepEqual(plan.postSweepExpectations, {
    account: source, recipient: vault, native: { minAmount: 20_000_000n }, erc20: [{ token, minAmount: 950n }],
  });
});

test("v0.9 excludes appended paymaster signatures while v0.8 commits to them", () => {
  const hash = (entryPointVersion: "0.8" | "0.9", signature: string) => planSponsoredVaultSweep({
    ...sponsored, entryPointVersion, paymasterAndData: `${header(paymaster)}ff${signature}000222e325a297439656`,
  }).userOpHash;
  assert.equal(hash("0.9", "aabb"), hash("0.9", "ccdd"));
  assert.notEqual(hash("0.8", "aabb"), hash("0.8", "ccdd"));
  reject({ ...sponsored, entryPointVersion: "0.9", paymasterAndData: `${header(paymaster)}000122e325a297439656` }, CommitmentError);
});

test("fee and intent changes affect the operation hash", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  for (const change of [
    { chainId: 2 }, { nonce: 43 }, { destination: other, expectedDestination: other },
    { paymasterFee: { amount: 49n, token } }, { nativeAmountWei: native.nativeAmountWei + 1n },
    { sourceCode: `0xef0100${other.slice(2)}` as Hex },
  ]) assert.notEqual(planSponsoredVaultSweep({ ...sponsored, ...change }).userOpHash, plan.userOpHash);
});

test("plans are deterministic, deeply frozen and independent of mutable byte inputs", () => {
  const data = hexToBytes(header(paymaster));
  const entries = [{ token, amount: 1000n }];
  const plan = planSponsoredVaultSweep({ ...sponsored, erc20Transfers: entries, paymasterAndData: data });
  entries[0]!.amount = 2n;
  data.fill(0);
  assert.deepEqual(plan, planSponsoredVaultSweep(sponsored));
  function frozen(value: unknown): void {
    if (value && typeof value === "object") {
      assert.ok(Object.isFrozen(value));
      Object.values(value).forEach(frozen);
    }
  }
  frozen(plan);
});

test("token-only self-funding never subtracts wei from token units", () => {
  const plan = planSponsoredVaultSweep(tokens);
  assert.deepEqual(plan.netExpectedTransfers, [{ kind: "erc20", token, amount: 1000n }]);
  assert.ok(verifySponsoredSweepReceipt(plan, {
    userOpHash: plan.userOpHash, success: true, finalAccountCode: "0x", receipt: { status: 1, logs: [transfer(1000n)] },
  }).safe);
  assert.throws(() => verifySponsoredSweepReceipt(plan, evidence(plan)), CodecError);
});

test("native sponsorship reserves only the quoted amount and accepts the exact relative cap", () => {
  const plan = planSponsoredVaultSweep({ ...sponsored, paymasterFee: { amount: 4_000_000n }, maxFeeBps: 2000 });
  assert.deepEqual(plan.netExpectedTransfers, [
    { kind: "erc20", token, amount: 1000n }, { kind: "native", amount: 16_000_000n },
  ]);
});

test("percentage fees round up and the actual rounded deduction must respect the cap", () => {
  const input = { ...sponsored, erc20Transfers: [{ token, amount: 101n }] };
  assert.equal(planSponsoredVaultSweep(input).netExpectedTransfers[0]?.amount, 95n);
  reject({ ...input, maxFeeBps: 500 }, /exceeds maxFeeBps/);
});

test("the independently verified address is mandatory and must match exactly", () => {
  reject({ ...native, expectedDestination: undefined });
  reject({ ...native, expectedDestination: other }, /expected address/);
});

test("a poisoned address is refused even when it also appears as an exact reference", () => {
  reject({ ...native, references: [vault, `0x5fbd${"0".repeat(32)}0aa3`] }, /shares its first/);
});

for (const [label, address] of [
  ["zero", ZERO_ADDRESS], ["burn", `0x${"0".repeat(36)}dead`], ["precompile", `0x${"0".repeat(37)}100`],
  ["L2 alias", applyL1ToL2Alias(other)], ["self-sweep", checksumAddress(source)],
  ["reserved EIP-7708", checksumAddress(EIP7708_SYSTEM_ADDRESS)],
] as const) {
  test(`rejects a ${label} destination`, () => {
    reject({ ...native, destination: address, expectedDestination: address, knownL1Contracts: [other] }, CommitmentError);
  });
}

test("designators cannot stand in for vault runtime code", () => {
  reject({ ...native, destinationCode: designator }, CommitmentError);
  reject({ ...native, destinationCode: "0xef0100" }, CommitmentError);
});

test("requires source code and refuses contradictory or malformed source evidence", () => {
  reject({ ...native, sourceCode: undefined });
  reject({ ...sponsored, sourceCode: "0x" });
  reject({ ...sponsored, sourceCode: "0x6000" });
  reject({ ...sponsored, sourceCode: `0xef0100${source.slice(2)}` }, /delegates to itself/);
});

test("rejects absent and empty delegate pins", () => {
  for (const expectedDelegateCodeHash of [undefined, ZERO_WORD, hashText("")]) {
    reject({ ...sponsored, expectedDelegateCodeHash });
  }
});

test("rejects tampered, empty, missing and chained delegate code", () => {
  for (const delegateCode of ["0x60", "0x", designator]) reject({ ...sponsored, delegateCode }, CommitmentError);
  reject({ ...sponsored, delegateCode: undefined });
  reject({ ...sponsored, expectedDelegate: other }, CommitmentError);
});

test("only the pinned delegate can be retained", () => {
  reject({ ...native, expectedFinalDelegate: delegate }, CommitmentError);
  reject({ ...sponsored, expectedFinalDelegate: other }, CommitmentError);
});

test("requires positive, explicit, bounded gas and fee values", () => {
  for (const name of ["verificationGasLimit", "callGasLimit", "preVerificationGas", "maxFeePerGas", "maxFeeWei"]) {
    for (const value of [undefined, 0, -1, 0.1, 2 ** 53, 1n << 256n]) reject({ ...native, [name]: value });
  }
  reject({ ...native, verificationGasLimit: 1n << 120n });
  reject({ ...native, maxPriorityFeePerGas: undefined });
  reject({ ...native, maxPriorityFeePerGas: -1 });
  assert.equal(planSponsoredVaultSweep({ ...native, maxPriorityFeePerGas: 0 }).worstCaseFeeWei, 3_500_000n);
});

test("rejects priority fees above the price ceiling", () => {
  reject({ ...native, maxPriorityFeePerGas: 11 }, /maxPriorityFeePerGas exceeds/);
});

test("rejects excess prefund even when the paymaster pays", () => {
  reject({ ...native, maxFeeWei: 3_499_999n }, /worstCaseFeeWei/);
  reject({ ...sponsored, maxFeeWei: 3_999_999n }, /worstCaseFeeWei/);
});

test("enforces the absolute and relative fee limits independently", () => {
  reject({ ...native, maxFeeBps: 2001 }, /2000/);
  reject({ ...native, maxFeeBps: 1749 }, /exceeds maxFeeBps/);
  reject({ ...sponsored, maxFeeBps: undefined });
  reject({ ...sponsored, maxFeeBps: 499 }, /exceeds maxFeeBps/);
  reject({ ...sponsored, nativeAmountWei: 100_000_000n, paymasterFee: { amount: 4_000_001n } }, /exceeds maxFeeWei/);
});

test("refuses a gas reserve or quoted fee that consumes the entire amount or more", () => {
  for (const extra of [0n, 1n]) {
    reject({ ...native, nativeAmountWei: 3_500_000n - extra }, /below the swept amount/);
    reject({ ...sponsored, paymasterFee: { token, amount: 1000n + extra } }, /below the swept amount/);
  }
  reject({ ...sponsored, erc20Transfers: [{ token, amount: 1n }] }, /below the swept amount/);
});

test("refuses ambiguous, missing and unrelated fee assets", () => {
  reject({ ...sponsored, paymasterFee: { token, amount: 1, feeBps: 10 } });
  reject({ ...sponsored, paymasterFee: { token } });
  reject({ ...sponsored, paymasterFee: { token: other, amount: 1 } });
  reject({ ...sponsored, nativeAmountWei: undefined, paymasterFee: { amount: 1 } });
});

test("refuses empty, truncated, malformed or oversized paymaster headers", () => {
  for (const paymasterAndData of ["0x", paymaster, header(paymaster).slice(0, -2), header(paymaster, 0n),
    header(paymaster, 1n << 120n), header(paymaster, 1n, 1n << 120n), "0xFf"]) {
    reject({ ...sponsored, paymasterAndData });
  }
  reject({ ...native, paymaster });
  reject({ ...native, paymasterFee: { amount: 1 } });
});

test("checks the actual paymaster address and rejects pins that disagree", () => {
  reject({ ...sponsored, paymaster: other }, /expected paymaster/);
  reject({ ...native, paymasterAndData: header(ZERO_ADDRESS) }, CommitmentError);
  reject({ ...native, knownL1Contracts: [other], paymasterAndData: header(applyL1ToL2Alias(other)) }, CommitmentError);
});

test("refuses empty, duplicate, zero and unsafe token transfers", () => {
  reject(base);
  reject({ ...base, erc20Transfers: [] });
  reject({ ...native, nativeAmountWei: 0 });
  for (const amount of [0, -1, 1n << 256n]) reject({ ...base, erc20Transfers: [{ token, amount }] });
  for (const address of [source, vault, ZERO_ADDRESS]) {
    reject({ ...base, erc20Transfers: [{ token: address, amount: 1 }] }, CommitmentError);
  }
  reject({ ...tokens, erc20Transfers: [...tokens.erc20Transfers, { token: checksumAddress(token), amount: 2 }] }, /twice/);
});

test("rejects unsupported domains, malformed addresses and invalid nonce", () => {
  reject({ ...native, entryPointVersion: "0.6" });
  reject({ ...native, chainId: 0 });
  reject({ ...native, source: "0x1234" });
  reject({ ...native, nonce: 1n << 256n });
});

test("honest mixed receipt agrees with the underlying guard, including split transfer logs", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const receipt = { status: 1, logs: [transfer(300n), transfer(650n)] };
  const verdict = verifySponsoredSweepReceipt(plan, { ...evidence(plan), receipt });
  assert.deepEqual(verdict, verifyPostSweepState({
    ...plan.postSweepExpectations, receipt, finalAccountCode: "0x",
    native: { ...plan.postSweepExpectations.native!, recipientBalanceBefore: 12n, recipientBalanceAfter: 20_000_012n },
  }));
  assert.deepEqual(verdict.tokensReceived, [{ token, amount: 950n }]);
  assert.equal(verdict.nativeDelta, 20_000_000n);
  assert.ok(verdict.safe);
});

test("only self-funded sweeps allow an EIP-7708 prefund to the planned EntryPoint", () => {
  const plan = planSponsoredVaultSweep(tokens);
  const prefund = transfer(200n, plan.entryPoint, checksumAddress(EIP7708_SYSTEM_ADDRESS) as Address);
  const verify = (...logs: PostSweepLog[]) => verifySponsoredSweepReceipt(plan, {
    userOpHash: plan.userOpHash, success: true, finalAccountCode: "0x",
    receipt: { status: 1, logs: [transfer(1000n), prefund, ...logs] },
  });
  assert.ok(verify().safe);
  for (const to of [other, entryPointAddress("0.7")]) {
    assert.throws(() => verify(transfer(9n * 10n ** 18n, to, EIP7708_SYSTEM_ADDRESS)), /unauthorized native outflow/);
  }
  assert.throws(() => verify(transfer(1n, plan.entryPoint)), /moves assets/);
});

test("paymaster-funded sweeps accept native delivery but no prefund from the account", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const proof = withLogs(plan, opEvent(plan),
    transfer(20_000_000n, vault, EIP7708_SYSTEM_ADDRESS),
    transfer(200n, plan.entryPoint, EIP7708_SYSTEM_ADDRESS, paymaster),
  );
  assert.deepEqual(verifySponsoredSweepReceipt(plan, proof), {
    safe: true, reasons: [], tokensReceived: [{ token, amount: 950n }], nativeDelta: 20_000_000n,
  });
  for (const to of [other, plan.entryPoint]) {
    const logs = withLogs(plan, opEvent(plan), transfer(200n, to, EIP7708_SYSTEM_ADDRESS));
    assert.throws(() => verifySponsoredSweepReceipt(plan, logs), /unauthorized native outflow/);
  }
});

test("sponsored sweep rejects an ERC-20 outflow alongside an EIP-7708 transfer", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const proof = withLogs(plan, opEvent(plan),
    transfer(200n, vault, EIP7708_SYSTEM_ADDRESS),
    transfer(200n, plan.entryPoint),
  );
  assert.throws(() => verifySponsoredSweepReceipt(plan, proof), {
    name: "CommitmentError",
    message: /^post-sweep state check failed: receipt log 3 moves assets/,
  });
});

test("every token must arrive regardless of log order", () => {
  const plan = planSponsoredVaultSweep({ ...sponsored, erc20Transfers: [...tokens.erc20Transfers, { token: other, amount: 2 }] });
  assert.throws(() => verifySponsoredSweepReceipt(plan, evidence(plan)), /no Transfer/);
  const receipt = { status: 1, logs: [transfer(2n, vault, other), transfer()] };
  assert.ok(verifySponsoredSweepReceipt(plan, { ...evidence(plan), receipt }).safe);
});

for (const [label, change, reason] of [
  ["outer revert", { receipt: { status: 0, logs: [transfer()] } }, /status is 0/],
  ["inner revert", { success: false }, /operation failed/],
  ["unrelated operation", { userOpHash: ZERO_WORD }, /userOpHash/],
  ["silent token revert", { receipt: { status: 1, logs: [] } }, /no Transfer/],
  ["partial token transfer", { receipt: { status: 1, logs: [transfer(949n)] } }, /below the minimum/],
  ["wrong recipient", { receipt: { status: 1, logs: [transfer(), transfer(1n, other)] } }, /not to the recipient/],
  ["wrong token", { receipt: { status: 1, logs: [transfer(950n, vault, other)] } }, /no Transfer/],
  ["wrong sender", { receipt: { status: 1, logs: [transfer(950n, vault, token, other)] } }, /no Transfer/],
  ["removed log", { receipt: { status: 1, logs: [{ ...transfer(), removed: true }] } }, /removed/],
  ["silent native revert", { recipientBalanceAfter: 12n }, /below the minimum/],
  ["partial native transfer", { recipientBalanceAfter: 20_000_011n }, /below the minimum/],
  ["residual delegation", { finalAccountCode: designator }, /not cleared/],
] as const) {
  test(`receipt rejects ${label}`, () => {
    const plan = planSponsoredVaultSweep(sponsored);
    assert.throws(() => verifySponsoredSweepReceipt(plan, { ...evidence(plan), ...change }), reason);
  });
}

test("logs carrying only another operation's UserOperationEvent cannot stand in for the plan", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  // An earlier sweep of the same account into the same vault: its transfers alone would satisfy the plan.
  const earlier = planSponsoredVaultSweep({ ...sponsored, nonce: 41 });
  assert.notEqual(earlier.userOpHash, plan.userOpHash);
  assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan, opEvent(earlier, { nonce: 41n }))), /another operation/);
  // The planned hash emitted by any contract but the planned EntryPoint binds nothing.
  for (const address of [other, entryPointAddress("0.7")]) {
    assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan, opEvent(plan, { address }))), /another operation/);
  }
  assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan, opEvent(earlier))), CommitmentError);
});

test("the planned UserOperationEvent binds the logs, alone or beside other operations of the bundle", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const earlier = planSponsoredVaultSweep({ ...sponsored, nonce: 41 });
  const bare = verifySponsoredSweepReceipt(plan, evidence(plan));
  assert.deepEqual(verifySponsoredSweepReceipt(plan, withLogs(plan, opEvent(plan))), bare);
  assert.deepEqual(verifySponsoredSweepReceipt(plan, {
    ...evidence(plan), receipt: { status: 1, logs: [opEvent(earlier, { nonce: 41n }), transfer(), opEvent(plan)] },
  }), bare);
  const selfFunded = planSponsoredVaultSweep(native);
  const event = opEvent(selfFunded, { paymaster: ZERO_ADDRESS });
  assert.ok(verifySponsoredSweepReceipt(selfFunded, {
    ...evidence(selfFunded), receipt: { status: 1, logs: [event] }, recipientBalanceAfter: 16_500_012n,
  }).safe);
  assert.throws(() => verifySponsoredSweepReceipt(selfFunded, {
    ...evidence(selfFunded), receipt: { status: 1, logs: [opEvent(selfFunded)] }, recipientBalanceAfter: 16_500_012n,
  }), /contradicts/);
});

for (const [label, change, reason] of [
  ["a failed operation", { success: 0n }, /failed according to/],
  ["a non-boolean success word", { success: 2n }, CodecError],
  ["another sender", { sender: other }, /contradicts/],
  ["another paymaster", { paymaster: other }, /contradicts/],
  ["no paymaster", { paymaster: ZERO_ADDRESS }, /contradicts/],
  ["another nonce", { nonce: 43n }, /contradicts/],
] as const) {
  test(`receipt rejects a planned UserOperationEvent reporting ${label}`, () => {
    const plan = planSponsoredVaultSweep(sponsored);
    assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan, opEvent(plan, change))), reason);
  });
}

test("receipt rejects a malformed, repeated or removed planned UserOperationEvent", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const event = opEvent(plan);
  for (const malformed of [
    { ...event, data: "0x" as Hex }, { ...event, data: `${event.data as Hex}00` as Hex },
    { ...event, topics: event.topics.slice(0, 3) },
  ]) assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan, malformed)), CodecError);
  assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan, event, event)), /repeats/);
  assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan, { ...event, removed: true })), /removed/);
});

test("the receipt is read once: malformed logs are refused before any event is trusted", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const getter = { get() { assert.fail("getter invoked"); } };
  for (const logs of [
    new Array(1), Object.defineProperty([opEvent(plan)], 0, getter), [Object.defineProperty(opEvent(plan), "data", getter)],
    [{ ...opEvent(plan), extra: true }], [{ ...opEvent(plan), topics: new Array(5).fill(ZERO_WORD) }],
    [Object.assign(Object.create({ address: token }), opEvent(plan))],
  ]) {
    const input = { ...evidence(plan), receipt: { status: 1, logs } } as unknown as SponsoredSweepReceiptParams;
    assert.throws(() => verifySponsoredSweepReceipt(plan, input), CodecError);
  }
});

test("preserving the pinned delegation requires exactly the expected final designator", () => {
  const plan = planSponsoredVaultSweep({ ...sponsored, expectedFinalDelegate: delegate });
  assert.equal(verifySponsoredSweepReceipt(plan, { ...evidence(plan), finalAccountCode: designator }).finalDelegate, delegate);
  assert.throws(() => verifySponsoredSweepReceipt(plan, evidence(plan)), /cleared/);
  assert.throws(() => verifySponsoredSweepReceipt(plan, {
    ...evidence(plan), finalAccountCode: `0xef0100${other.slice(2)}`,
  }), /expected final delegate/);
});

test("rejects forged plans and overrides of recipient, amounts or final delegation", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const forged = { ...plan, postSweepExpectations: { ...plan.postSweepExpectations, erc20: [] } };
  assert.throws(() => verifySponsoredSweepReceipt(forged, evidence(plan)), CommitmentError);
  for (const key of ["recipient", "expectedFinalDelegate", "erc20", "native", "minAmount", "__proto__"]) {
    assert.throws(() => verifySponsoredSweepReceipt(plan, { ...evidence(plan), [key]: undefined }), CodecError);
  }
  const input = { ...evidence(plan), receipt: { status: 1, logs: [transfer()], extra: true } };
  assert.throws(() => verifySponsoredSweepReceipt(plan, input), CodecError);
});

test("rejects missing evidence and receipt accessors without invoking them", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  for (const key of ["userOpHash", "success", "receipt", "finalAccountCode", "recipientBalanceBefore", "recipientBalanceAfter"]) {
    assert.throws(() => verifySponsoredSweepReceipt(plan, { ...evidence(plan), [key]: undefined }), CodecError);
  }
  const input = Object.defineProperty(evidence(plan), "receipt", { get() { assert.fail("getter invoked"); } });
  assert.throws(() => verifySponsoredSweepReceipt(plan, input), CodecError);
});

test("rejects foreign prototypes, unknown keys, symbols and own __proto__ at structured boundaries", () => {
  reject(Object.assign(Object.create({ source }), native));
  reject({ ...native, ["__proto__"]: {} });
  reject({ ...native, [Symbol("unknown")]: 1 });
  reject({ ...native, callData: "0x" });
  reject({ ...native, extra: undefined });
  reject({ ...native, erc20Transfers: [{ token, amount: 1, recipient: other }] });
  reject({ ...sponsored, paymasterFee: { token, amount: 1, ["__proto__"]: null } });
  reject({ ...sponsored, paymasterFee: Object.create({ token, amount: 1 }) });
});

test("rejects sparse arrays, extra properties and accessors without reading them", () => {
  const getter = { get() { assert.fail("getter invoked"); } };
  reject(Object.defineProperty({ ...native }, "source", getter));
  reject({ ...tokens, erc20Transfers: new Array(1) });
  reject({ ...tokens, erc20Transfers: Object.defineProperty([{}], 0, getter) });
  reject({ ...tokens, erc20Transfers: [Object.defineProperty({ token }, "amount", getter)] });
  reject({ ...native, references: Object.assign([vault], { extra: true }) });
  reject({ ...native, erc20Transfers: new Array(257) }, /at most 256/);
});

test("polluted Object.prototype cannot supply planning fields or override receipt expectations", () => {
  const clean = planSponsoredVaultSweep(native);
  const plan = planSponsoredVaultSweep(sponsored);
  const { maxFeeWei, ...uncapped } = native;
  const { expectedDelegateCodeHash, ...unpinned } = sponsored;
  const { recipientBalanceAfter, ...incomplete } = evidence(plan);
  const pollution = {
    maxFeeWei, expectedDelegateCodeHash, recipientBalanceAfter, eip7702Delegate: delegate, expectedFinalDelegate: delegate,
    paymasterAndData: header(paymaster), erc20Transfers: tokens.erc20Transfers, native: { minAmount: 1n },
  };
  const prototype = Object.prototype as Record<string, unknown>;
  try {
    Object.assign(prototype, pollution);
    reject(uncapped);
    reject(unpinned);
    assert.deepEqual(planSponsoredVaultSweep(native), clean);
    assert.throws(() => verifySponsoredSweepReceipt(plan, incomplete), CodecError);
    assert.throws(() => verifySponsoredSweepReceipt(plan, { ...evidence(plan), finalAccountCode: designator }), /not cleared/);
  } finally {
    for (const key of Object.keys(pollution)) delete prototype[key];
  }
});

test("chain ID and nonce preserve exact uint256 boundaries", () => {
  const max = (1n << 256n) - 1n;
  const plan = planSponsoredVaultSweep({ ...native, chainId: max, nonce: max });
  assert.equal(plan.chainId, max);
  assert.equal(plan.userOp.nonce, max);
  assert.notEqual(plan.userOpHash, planSponsoredVaultSweep({ ...native, chainId: max - 1n, nonce: max }).userOpHash);
  assert.equal(planSponsoredVaultSweep({ ...native, chainId: Number.MAX_SAFE_INTEGER }).chainId, BigInt(Number.MAX_SAFE_INTEGER));
  for (const chainId of [-1n, 0n, 1.5, Number.MAX_SAFE_INTEGER + 1, max + 1n, "1"]) reject({ ...native, chainId });
  for (const nonce of [-1n, 1.5, Number.MAX_SAFE_INTEGER + 1, max + 1n, "0"]) reject({ ...native, nonce });
});

test("prefund arithmetic preserves all five uint120 gas limits and the full price ceiling", () => {
  const max = (1n << 120n) - 1n;
  const worstCaseFeeWei = 5n * max * max;
  const params = {
    ...native, paymasterAndData: header(paymaster, max, max), verificationGasLimit: max, callGasLimit: max,
    preVerificationGas: max, maxFeePerGas: max, maxPriorityFeePerGas: max, maxFeeWei: worstCaseFeeWei,
  };
  const plan = planSponsoredVaultSweep(params);
  assert.equal(plan.worstCaseFeeWei, worstCaseFeeWei);
  assert.deepEqual(unpackAccountGasLimits(plan.userOp.accountGasLimits), { verificationGasLimit: max, callGasLimit: max });
  assert.equal(plan.userOp.preVerificationGas, max);
  assert.deepEqual(unpackGasFees(plan.userOp.gasFees), { maxFeePerGas: max, maxPriorityFeePerGas: max });
  reject({ ...params, maxFeeWei: worstCaseFeeWei - 1n }, /worstCaseFeeWei/);
  for (const field of ["verificationGasLimit", "callGasLimit", "preVerificationGas", "maxFeePerGas", "maxPriorityFeePerGas"]) {
    reject({ ...params, [field]: max + 1n }, /uint120/);
  }
});

test("batch ABI preserves full-width transfer words, token order and a one-wei native remainder", () => {
  const max = (1n << 256n) - 1n;
  const plan = planSponsoredVaultSweep({
    ...native, nativeAmountWei: 3_500_001n, erc20Transfers: [{ token, amount: max }, { token: other, amount: max - 1n }],
  });
  const tokenData = [token, other].map((address, index) =>
    [address, 0, 96, 68].map(n => word(n)).join("") +
    "a9059cbb" + word(vault) + word(max - BigInt(index)) + "00".repeat(28));
  assert.equal(plan.userOp.callData, "0x34fcd5be" + [32, 3, 96, 320, 544].map(n => word(n)).join("") +
    tokenData.join("") + [vault, 1, 96, 0].map(n => word(n)).join(""));
  assert.equal(plan.postSweepExpectations.native?.minAmount, 1n);
});

test("percentage quotes use exact wide arithmetic and validate the quoted amount width", () => {
  const max = (1n << 256n) - 1n;
  const params = { ...sponsored, erc20Transfers: [{ token, amount: max }], paymasterFee: { token, feeBps: 1 } };
  const fee = (max + 9_999n) / 10_000n;
  assert.equal(planSponsoredVaultSweep(params).netExpectedTransfers[0]?.amount, max - fee);
  reject({ ...params, maxFeeBps: 1 }, /exceeds maxFeeBps/);
  reject({ ...params, paymasterFee: { token, amount: max + 1n } }, /uint256/);
  assert.equal(planSponsoredVaultSweep({
    ...params, maxFeeBps: 0, paymasterFee: { token, amount: 0n },
  }).netExpectedTransfers[0]?.amount, max);
});

test("source, token and delegate roles reject known L1 aliases and native system emitters", () => {
  const alias = applyL1ToL2Alias(other);
  const knownL1Contracts = [checksumAddress(other)];
  reject({ ...native, source: alias, knownL1Contracts }, /alias of the known L1 contract/);
  reject({ ...tokens, erc20Transfers: [{ token: alias, amount: 1 }], knownL1Contracts }, /alias of the known L1 contract/);
  reject({ ...sponsored, sourceCode: `0xef0100${alias.slice(2)}`, knownL1Contracts }, /alias of the known L1 contract/);
  reject({ ...tokens, erc20Transfers: [{ token: "0x000000000000000000000000000000000000fffe", amount: 1 }] }, /EIP-7708/);
});

test("source code and paymaster data reject noncanonical hex and detached byte views", () => {
  const detached = Uint8Array.of(0xef);
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  for (const bytes of ["0xef0", "0xEF01", "0xEf01", "0Xef01", "0x00 ", "0x\n", detached]) {
    reject({ ...native, sourceCode: bytes });
    reject({ ...native, paymasterAndData: bytes });
  }
  for (const sourceCode of ["0xef", "0xef01", "0xef0100", "0x6000", `0xef0100${ZERO_ADDRESS.slice(2)}`]) {
    reject({ ...native, sourceCode }, /params.sourceCode is not an EIP-7702 delegation designator/);
  }
  assert.equal(planSponsoredVaultSweep({ ...native, sourceCode: new Uint8Array(0) }).sourceDelegatePin, null);
});

test("bundle receipt counts only transfer logs between the planned execution boundaries", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const earlier = planSponsoredVaultSweep({ ...sponsored, nonce: 41 });
  const later = planSponsoredVaultSweep({ ...sponsored, nonce: 43 });
  const previous = opEvent(earlier, { nonce: 41n });
  const planned = opEvent(plan);
  const next = opEvent(later, { nonce: 43n });
  const before = { address: plan.entryPoint, topics: [hashText("BeforeExecution()")], data: "0x" as const };
  const verify = (logs: PostSweepLog[]) =>
    verifySponsoredSweepReceipt(plan, { ...evidence(plan), receipt: { status: 1, logs } });
  assert.ok(verify([before, previous, transfer(), planned, transfer(1n, other, token, other), next]).safe);
  assert.throws(() => verify([before, transfer(), previous, planned, next]), /no Transfer/);
  assert.throws(() => verify([before, previous, planned, transfer(), next]), /no Transfer/);
  assert.throws(() => verify([transfer(), before, planned]), /no Transfer/);
  assert.throws(() => verify([before, transfer()]), /lack the planned event/);
  assert.throws(() => verify([before, previous, transfer(1n, other), transfer(), planned]), /not to the recipient/);
  assert.throws(() => verify([transfer(1n, other), before, previous, transfer(), planned]), /not to the recipient/);
  assert.throws(() => verify([before, previous, transfer(), planned, { ...next, removed: true }]), /removed/);
  assert.ok(verify([transfer(), { ...before, address: other }, planned]).safe);
});

test("a later handleOps call in the same transaction neither invalidates nor supplies delivery evidence", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const later = planSponsoredVaultSweep({ ...sponsored, nonce: 43 });
  const planned = opEvent(plan);
  const next = opEvent(later, { nonce: 43n });
  const before = { address: plan.entryPoint, topics: [hashText("BeforeExecution()")], data: "0x" as const };
  const verify = (logs: PostSweepLog[]) =>
    verifySponsoredSweepReceipt(plan, { ...evidence(plan), receipt: { status: 1, logs } });
  assert.deepEqual(verify([before, transfer(), planned, before, next]).tokensReceived, [{ token, amount: 950n }]);
  assert.throws(() => verify([before, planned, before, transfer(), next]), /no Transfer/);
  assert.throws(() => verify([before, transfer(), planned, before, transfer(1n, other), next]), /not to the recipient/);
  // Without an earlier marker, the logs are out of chain order.
  assert.throws(() => verify([transfer(), planned, before]), /follows the planned UserOperationEvent/);
});

test("the self-funded EntryPoint prefund cannot exceed the planned fee ceiling in total", () => {
  const plan = planSponsoredVaultSweep(tokens);
  const verify = (...amounts: bigint[]) => verifySponsoredSweepReceipt(plan, {
    userOpHash: plan.userOpHash, success: true, finalAccountCode: "0x",
    receipt: { status: 1, logs: [
      ...amounts.map(amount => transfer(amount, plan.entryPoint, EIP7708_SYSTEM_ADDRESS)), transfer(1000n),
    ] },
  });
  assert.ok(verify(plan.worstCaseFeeWei).safe);
  assert.throws(() => verify(plan.worstCaseFeeWei + 1n), /above the planned fee ceiling/);
  assert.throws(() => verify(plan.worstCaseFeeWei, 1n), /above the planned fee ceiling/);
  // ETH delivered to the vault does not count toward the prefund.
  const selfFunded = planSponsoredVaultSweep(native);
  assert.ok(verifySponsoredSweepReceipt(selfFunded, {
    ...evidence(selfFunded), recipientBalanceAfter: 16_500_012n,
    receipt: { status: 1, logs: [
      transfer(selfFunded.worstCaseFeeWei, selfFunded.entryPoint, EIP7708_SYSTEM_ADDRESS),
      transfer(16_500_000n, vault, EIP7708_SYSTEM_ADDRESS),
    ] },
  }).safe);
});

test("operation evidence rejects dirty bool words and costs above the planned ceiling", () => {
  const plan = planSponsoredVaultSweep(sponsored);
  const boundary = opEvent(plan, { actualGasCost: plan.worstCaseFeeWei });
  assert.ok(verifySponsoredSweepReceipt(plan, withLogs(plan, boundary)).safe);
  assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan,
    opEvent(plan, { actualGasCost: plan.worstCaseFeeWei + 1n }))), /gas cost above the planned fee ceiling/);
  assert.throws(() => verifySponsoredSweepReceipt(plan, withLogs(plan,
    opEvent(plan, { success: (1n << 248n) | 1n }))), CodecError);
});

test("planner and receipt diagnostics omit unknown keys and reflection errors", () => {
  const marker = "diagnostic-marker";
  const plan = planSponsoredVaultSweep(sponsored);
  const unexpectedField = { [marker]: 1 };
  for (const run of [
    () => planSponsoredVaultSweep({ ...native, ...unexpectedField }),
    () => planSponsoredVaultSweep({ ...sponsored, paymasterFee: { ...sponsored.paymasterFee, ...unexpectedField } }),
    () => verifySponsoredSweepReceipt(plan, withLogs(plan, { ...opEvent(plan), ...unexpectedField })),
    () => planSponsoredVaultSweep(new Proxy(native, { ownKeys() { throw new Error(marker); } })),
  ]) {
    assert.throws(run, (error: unknown) =>
      error instanceof CodecError && !error.message.includes(marker) && !Object.hasOwn(error, "cause"));
  }
});
