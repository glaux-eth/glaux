// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { buildSweepDemo, serializeSweepDemo } from "../examples/eoa-sweep-demo.js";
import {
  type Address, type Hex, V060_CANDIDATE_INIT_HASH, NICK, TESTNET_CANDIDATE_K1_MANIFEST, ZERO_ADDRESS,
  birthCommitment, bytesToHex, checksumAddress, create2Address, decodeGlauxEntryCalldata,
  encodeBirthSegment, packAccountGasLimits, planSponsoredVaultSweep, verifyAddressClaim,
  verifySponsoredSweepReceipt,
} from "../src/index.js";
import { EIP7708_SYSTEM_ADDRESS, verifyPostSweepState } from "../src/preflightGuards.js";

const source: Address = `0x${"ea".repeat(20)}`;
const destination: Address = "0x9aa6a46a0ed45dfcc7e2af171d15a617c4b15b16";
const paymaster: Address = `0x${"45".repeat(20)}`;
const nativeAmountWei = 100_000_000_000_000_001n;
const tokens = [
  { token: `0x${"ab".repeat(20)}`, amount: 25_000_000n },
  { token: `0x${"cd".repeat(20)}`, amount: 3_000_000_000_000_000_000n },
] as const;

test("the dry run returns the exact unsigned sponsored plan without a provider", t => {
  const fetch = t.mock.method(globalThis, "fetch", () => assert.fail("Unexpected network request"));
  const { plan, sponsorship } = buildSweepDemo();
  assert.equal(fetch.mock.callCount(), 0);
  assert.deepEqual(plan, planSponsoredVaultSweep({
    source, sourceCode: "0x", destination, expectedDestination: destination, destinationCode: "0x",
    chainId: 31337, entryPointVersion: "0.8", nonce: 0, nativeAmountWei, erc20Transfers: tokens,
    verificationGasLimit: 100_000, callGasLimit: 200_000, preVerificationGas: 50_000,
    maxFeePerGas: 2_000_000_000, maxPriorityFeePerGas: 100_000_000, maxFeeWei: 1_000_000_000_000_000n,
    paymaster, paymasterAndData: `${paymaster}${packAccountGasLimits(30_000, 20_000).slice(2)}`,
  }));
  assert.equal(plan.sourceDelegatePin, null);
  assert.equal(plan.userOp.signature, "0x");
  assert.equal(plan.userOp.initCode, "0x");
  assert.equal(plan.worstCaseFeeWei, 400_000n * 2_000_000_000n);
  assert.equal(sponsorship.feeHeadroomWei, 200_000_000_000_000n);
  assert.deepEqual(plan.netExpectedTransfers, [
    ...tokens.map(transfer => ({ kind: "erc20", ...transfer })),
    { kind: "native", amount: nativeAmountWei },
  ]);
});

function word(value: Address | bigint | number): string {
  return BigInt(value).toString(16).padStart(64, "0");
}

test("the displayed calls match every byte of executeBatch in token order with ETH last", () => {
  const { calls, plan } = buildSweepDemo({ erc20Transfers: [tokens[1], tokens[0]] });
  const transfers = [tokens[1], tokens[0]].map(({ token, amount }) => ({
    kind: "erc20", to: token, value: 0n, data: "0xa9059cbb" + word(destination) + word(amount),
  }));
  assert.deepEqual(calls, [
    ...transfers, { kind: "native", to: destination, value: nativeAmountWei, data: "0x" },
  ]);
  // Each token tuple occupies seven ABI words including the padded transfer payload.
  const header = [32, 3, 96, 320, 544].map(word).join("");
  const tokenData = transfers.map(({ to, data }) =>
    [to, 0, 96, 68].map(word).join("") + data.slice(2) + "00".repeat(28)).join("");
  const ethData = [destination, nativeAmountWei, 96, 0].map(word).join("");
  assert.equal(plan.userOp.callData, "0x34fcd5be" + header + tokenData + ethData);
});

test("the separate GlauxEntry call initializes the same 2-of-4 CREATE2 vault", () => {
  const { vault, plan } = buildSweepDemo();
  assert.equal(vault.threshold, 2);
  assert.equal(vault.seats, 4);
  assert.equal(vault.deployer, NICK);
  assert.equal(vault.initCodeHash, V060_CANDIDATE_INIT_HASH);
  assert.equal(vault.optionalDeployment.to, TESTNET_CANDIDATE_K1_MANIFEST.addresses.Entry);
  assert.equal(vault.optionalDeployment.value, 0n);
  const { c, birth, accountCallData } = decodeGlauxEntryCalldata(vault.optionalDeployment.data);
  assert.ok(birth);
  assert.equal(accountCallData, "0x");
  assert.equal(birth.opening.n, 4);
  assert.equal(c, birthCommitment(birth));
  assert.equal(c, vault.salt);
  assert.equal(create2Address(c, V060_CANDIDATE_INIT_HASH, NICK), destination);
  assert.equal(vault.address, plan.destination);
  const claim = verifyAddressClaim(bytesToHex(encodeBirthSegment(birth)), {
    address: destination, initHash: V060_CANDIDATE_INIT_HASH, proofs: "all",
  });
  assert.equal(claim.proofs_checked, 4);
});

test("the simulated EIP-7708 log cannot replace a balance delta or a token receipt", () => {
  const { plan, simulatedReceipt: proof, simulatedVerdict } = buildSweepDemo();
  assert.deepEqual(simulatedVerdict, {
    safe: true, reasons: [], nativeDelta: nativeAmountWei, tokensReceived: tokens,
  });
  const { logs } = proof.receipt;
  assert.equal(logs.at(-1)?.address, EIP7708_SYSTEM_ADDRESS);
  assert.throws(() => verifySponsoredSweepReceipt(plan, {
    ...proof, recipientBalanceAfter: nativeAmountWei - 1n,
  }), /below the minimum/);
  assert.throws(() => verifySponsoredSweepReceipt(plan, {
    ...proof, receipt: { status: 1, logs: logs.slice(1) },
  }), /no Transfer/);
});

test("the guard distinguishes a system ETH log from an ERC-20 outflow to the EntryPoint", () => {
  const { plan, simulatedReceipt: proof } = buildSweepDemo();
  const { logs } = proof.receipt;
  const [signature, sender] = logs[0]!.topics;
  const toEntryPoint: Hex[] = [signature!, sender!, `0x${word(plan.entryPoint)}`];
  const toRecipient: Hex[] = [signature!, sender!, `0x${word(destination)}`];
  const checkSponsored = (address: Address, topics: Hex[] = toEntryPoint) => verifySponsoredSweepReceipt(plan, {
    ...proof, receipt: { status: 1, logs: [...logs, { address, topics, data: `0x${word(1)}` }] },
  });
  // On a sponsored sweep, the EOA pays no native prefund to the EntryPoint.
  assert.throws(() => checkSponsored(EIP7708_SYSTEM_ADDRESS), /unauthorized native outflow/);
  assert.ok(checkSponsored(EIP7708_SYSTEM_ADDRESS, toRecipient).safe);
  assert.throws(() => checkSponsored(tokens[0].token), /moves assets/);
  // When the EntryPoint is an allowed native sink (self-funded regime), native ETH is accepted while ERC-20 is rejected.
  const checkSelfFunded = (address: Address) => verifyPostSweepState({
    account: plan.postSweepExpectations.account,
    recipient: plan.postSweepExpectations.recipient,
    erc20: plan.postSweepExpectations.erc20,
    allowedNativeSinks: [plan.entryPoint],
    receipt: { status: 1, logs: [...logs, { address, topics: toEntryPoint, data: `0x${word(1)}` }] },
    finalAccountCode: proof.finalAccountCode,
    native: {
      minAmount: plan.postSweepExpectations.native!.minAmount,
      recipientBalanceBefore: proof.recipientBalanceBefore!,
      recipientBalanceAfter: proof.recipientBalanceAfter!,
    },
  });
  assert.ok(checkSelfFunded(EIP7708_SYSTEM_ADDRESS).safe);
  assert.throws(() => checkSelfFunded(tokens[0].token), /moves assets/);
});

test("sponsorship still enforces the full gas ceiling and priority fee limit", () => {
  const maxFeeWei = 800_000_000_000_000n;
  assert.equal(buildSweepDemo({ maxFeeWei }).sponsorship.feeHeadroomWei, 0n);
  assert.throws(() => buildSweepDemo({ maxFeeWei: maxFeeWei - 1n }), /worstCaseFeeWei/);
  assert.throws(() => buildSweepDemo({ maxPriorityFeePerGas: 2_000_000_001n }), /maxPriorityFeePerGas/);
});

test("rejects zero, malformed and reserved addresses for the source, vault and tokens", () => {
  for (const address of [ZERO_ADDRESS, "0x1234", `0x${"zz".repeat(20)}`, EIP7708_SYSTEM_ADDRESS] as const) {
    const reason = /zero address|40 hex digits|EIP-7708/;
    assert.throws(() => buildSweepDemo({ source: address }), reason);
    assert.throws(() => buildSweepDemo({ destination: address }), reason);
    assert.throws(() => buildSweepDemo({ erc20Transfers: [{ token: address, amount: 1n }] }), reason);
  }
  assert.throws(() => buildSweepDemo({ destination: tokens[0].token }), /expected address/);
  assert.throws(() => buildSweepDemo({ source: checksumAddress(destination) as Address }), /self-sweep/);
});

test("rejects duplicate tokens after normalization and tokens that alias either endpoint", () => {
  const duplicate = { token: checksumAddress(tokens[0].token) as Address, amount: 1n };
  assert.throws(() => buildSweepDemo({ erc20Transfers: [...tokens, duplicate] }), /listed twice/);
  for (const token of [source, destination] as const) {
    assert.throws(() => buildSweepDemo({ erc20Transfers: [{ token, amount: 1n }] }), /must differ/);
  }
});

test("both ETH and token amounts must be positive uint256 values", () => {
  for (const amount of [-1n, 0n, 1n << 256n]) {
    assert.throws(() => buildSweepDemo({ nativeAmountWei: amount }), /positive|uint256/);
    assert.throws(() => buildSweepDemo({ erc20Transfers: [{ ...tokens[0], amount }] }), /positive|uint256/);
  }
});

function run(...args: string[]) {
  return spawnSync(process.execPath, ["--import", "tsx", "examples/eoa-sweep-demo.ts", ...args], {
    cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8", timeout: 15_000,
  });
}

test("the CLI prints reproducible JSON with exact decimal amounts", () => {
  const expected = serializeSweepDemo(buildSweepDemo());
  assert.equal(serializeSweepDemo(buildSweepDemo()), expected);
  const result = run("--dry-run");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
  assert.equal(result.stdout, expected + "\n");
  const report = JSON.parse(result.stdout);
  assert.equal(report.mode, "dry-run");
  assert.equal(report.offline, true);
  assert.equal(report.broadcast, false);
  assert.equal(report.calls[2].value, "100000000000000001");
  assert.equal(report.simulatedVerdict.safe, true);
});

test("only --dry-run is accepted and rejected arguments are never echoed", () => {
  for (const args of [[], ["--dry-run", "--private-key", "redacted-input"], ["--dry-run", "--broadcast"],
    ["--rpc=redacted-input"], ["--dry-run", "redacted-input"]]) {
    const result = run(...args);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /Private keys, RPC and broadcast are refused/);
    assert.doesNotMatch(result.stderr, /redacted-input/);
  }
  for (const field of ["privateKey", "broadcast", "rpc", "expectedDestination"]) {
    assert.throws(() => buildSweepDemo({ [field]: "redacted-input" }), /not a field/);
  }
});
