// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildDailyAuthorization, packAccountGasLimits, packGasFees, type BuildDailyAuthorizationParams } from "../src/index.js";

const sdk = fileURLToPath(new URL("../", import.meta.url));

const SIGNER_A = "0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816";
const SIGNER_B = "0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59";

const PAYEE = `0x${"02".repeat(20)}`;
const TOKEN = `0x${"aa".repeat(20)}`;
const NATIVE = `0x${"00".repeat(20)}`;
/** `transfer(PAYEE, 100)`: the selector, the recipient as one word, the amount as one word. */
const TRANSFER = `0xa9059cbb${"00".repeat(12)}${"02".repeat(20)}${"00".repeat(31)}64` as const;
/** `verificationGasLimit = 60,000 (0xea60)` and `callGasLimit = 30,000 (0x7530)`, each in 16 bytes. */
const ACCOUNT_GAS_LIMITS = `0x${"00".repeat(14)}ea60${"00".repeat(14)}7530` as const;
/** `maxPriorityFeePerGas = 1 gwei (0x3b9aca00)` and `maxFeePerGas = 15 gwei (0x037e11d600)`, each in 16 bytes. */
const GAS_FEES = `0x${"00".repeat(12)}3b9aca00${"00".repeat(11)}037e11d600` as const;

/**
 * A valid input as JSON text: unsigned integers are strings, as a wallet would write them.
 *
 * The gas fields allow 100,000 gas at 15 gwei: exactly the fee cap of three dollars at 2,000 dollars an ether.
 */
function inputOf(patch: Record<string, unknown> = {}, feeCap: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    account: `0x${"ab".repeat(20)}`,
    chainId: "8453",
    policyHash: `0x${"11".repeat(32)}`,
    moduleEpoch: "3",
    signerGeneration: "1",
    signerKeyIds: [SIGNER_A, SIGNER_B],
    nonce: "7",
    validUntil: "1800000000",
    calls: [
      { target: PAYEE, value: "0xde0b6b3a7640000", data: "0x" },
      { target: TOKEN, value: "0", data: TRANSFER },
    ],
    assetLimits: [
      { token: NATIVE, action: "0x00000000", counterparty: PAYEE, maxAmount: "0xde0b6b3a7640000" },
      { token: TOKEN, action: "0xa9059cbb", counterparty: PAYEE, maxAmount: "100" },
    ],
    accountGasLimits: ACCOUNT_GAS_LIMITS,
    preVerificationGas: "10000",
    gasFees: GAS_FEES,
    feeCap: { ethUsd: 2000, executionGas: "100000", gasPriceGwei: "15", l1DataFeeWei: "0", ...feeCap },
    ...patch,
  };
}

/** The same input as the library takes it. */
function libraryParams(): BuildDailyAuthorizationParams {
  return {
    account: `0x${"ab".repeat(20)}`,
    chainId: 8453n,
    policyHash: `0x${"11".repeat(32)}`,
    moduleEpoch: 3n,
    signerGeneration: 1n,
    signerKeyIds: [SIGNER_A, SIGNER_B],
    nonce: 7n,
    validUntil: 1_800_000_000n,
    calls: [
      { target: PAYEE, value: 10n ** 18n, data: "0x" },
      { target: TOKEN, value: 0n, data: TRANSFER },
    ],
    assetLimits: [
      { token: NATIVE, action: "0x00000000", counterparty: PAYEE, maxAmount: 10n ** 18n },
      { token: TOKEN, action: "0xa9059cbb", counterparty: PAYEE, maxAmount: 100n },
    ],
    accountGasLimits: packAccountGasLimits(60_000, 30_000),
    preVerificationGas: 10_000n,
    gasFees: packGasFees(1_000_000_000, 15_000_000_000),
    feeCap: { ethUsd: 2000, executionGas: 100_000n, gasPriceGwei: 15, l1DataFeeWei: 0n },
  };
}

function run(args: readonly string[], input?: string) {
  return spawnSync(process.execPath, ["--import", "tsx", "src/cli/main.ts", ...args], {
    cwd: sdk,
    input,
    encoding: "utf8",
  });
}

function withInputFile<T>(content: string, body: (file: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "daily-auth-"));
  try {
    const file = join(dir, "input.json");
    writeFileSync(file, content);
    return body(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("daily-auth reads --input FILE and prints the commitments", () => {
  const expected = buildDailyAuthorization(libraryParams());
  const result = withInputFile(JSON.stringify(inputOf()), (file) => run(["daily-auth", "--input", file]));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, new RegExp(`digest ${expected.digest}`));
  assert.match(result.stdout, new RegExp(`signerSetRoot ${expected.signerSetRoot}`));
  assert.match(result.stdout, new RegExp(`callsHash ${expected.callsHash}`));
  assert.match(result.stdout, new RegExp(`limitsHash ${expected.limitsHash}`));
  assert.match(result.stdout, new RegExp(`gasHash ${expected.gasHash}`));
  assert.match(result.stdout, new RegExp(`callData ${expected.callData}`));
  assert.match(result.stdout, /fee bound by the gas fields 1500000000000000 wei/);
  assert.match(result.stdout, /daily_auth: ALLOWED/);
});

test("the hand-written gas words of the fixture are the packed words of the library", () => {
  assert.equal(ACCOUNT_GAS_LIMITS, packAccountGasLimits(60_000, 30_000));
  assert.equal(GAS_FEES, packGasFees(1_000_000_000, 15_000_000_000));
});

test("daily-auth takes the input as its argument: a file or - for standard input", () => {
  const expected = buildDailyAuthorization(libraryParams());
  const text = JSON.stringify(inputOf());
  const fromFile = withInputFile(text, (file) => run(["daily-auth", file]));
  assert.equal(fromFile.status, 0, fromFile.stderr);
  assert.match(fromFile.stdout, new RegExp(`digest ${expected.digest}`));

  const fromStdin = run(["daily-auth", "--json", "-"], text);
  assert.equal(fromStdin.status, 0, fromStdin.stderr);
  assert.equal((JSON.parse(fromStdin.stdout) as { digest: string }).digest, expected.digest);

  const withFlag = run(["daily-auth", "--allow-exceeded-fee", "-"], JSON.stringify(inputOf({}, { gasPriceGwei: "16" })));
  assert.equal(withFlag.status, 0, withFlag.stderr);
  assert.match(withFlag.stdout, /daily_auth: ALLOWED_EXCEEDED_FEE/);

  // Exactly one input: two arguments, or an argument beside --input, are a usage error.
  assert.equal(withInputFile(text, (file) => run(["daily-auth", file, file])).status, 2);
  assert.equal(run(["daily-auth", "-", "--input", "-"], text).status, 2);
});

test("daily-auth binds the gas fields and refuses gas that can cost more than the fee cap", () => {
  const args = ["daily-auth", "--input", "-", "--json"];
  const base = JSON.parse(run(args, JSON.stringify(inputOf())).stdout) as Record<string, unknown>;
  assert.equal(base["maxOperationFeeWei"], "1500000000000000");

  // A lower gas price is within the bound and gives another digest.
  const cheaper = `0x${"00".repeat(12)}3b9aca00${"00".repeat(11)}037e11d5ff`;
  const moved = run(args, JSON.stringify(inputOf({ gasFees: cheaper })));
  assert.equal(moved.status, 0, moved.stdout);
  const out = JSON.parse(moved.stdout) as Record<string, unknown>;
  assert.notEqual(out["digest"], base["digest"]);
  assert.notEqual(out["gasHash"], base["gasHash"]);
  assert.equal(out["callsHash"], base["callsHash"]);

  // One more unit of gas, or one more wei of price, is refused, with or without --allow-exceeded-fee.
  const dearer = `0x${"00".repeat(12)}3b9aca00${"00".repeat(11)}037e11d601`;
  for (const patch of [{ preVerificationGas: "10001" }, { gasFees: dearer }]) {
    for (const flags of [args, [...args, "--allow-exceeded-fee"]]) {
      const result = run(flags, JSON.stringify(inputOf(patch)));
      assert.equal(result.status, 2, result.stdout);
      assert.match(result.stdout, /FeeCapExceeded/);
    }
  }

  // The gas fields are required, and the removed schemeId field is refused.
  for (const field of ["accountGasLimits", "preVerificationGas", "gasFees", "signerGeneration"]) {
    const input = inputOf();
    delete input[field];
    assert.equal(run(args, JSON.stringify(input)).status, 2, field);
  }
  const removed = run(args, JSON.stringify(inputOf({ schemeId: 1 })));
  assert.equal(removed.status, 2);
  assert.match(removed.stdout, /schemeId/);
});

test("daily-auth refuses calls that the module would not execute", () => {
  const args = ["daily-auth", "--input", "-", "--json"];
  const refused: Array<[RegExp, Record<string, unknown>]> = [
    [/UnsupportedCall/, { calls: [{ target: TOKEN, value: "0", data: "0xa9059cbb" }] }],
    [/account itself/, { calls: [{ target: `0x${"ab".repeat(20)}`, value: "1", data: "0x" }] }],
    [/NotAllowed/, { calls: [{ target: TOKEN, value: "1", data: "0x" }] }],
    [/LimitExceeded/, { calls: [{ target: PAYEE, value: "0xde0b6b3a7640001", data: "0x" }] }],
    [/NotAllowed/, { assetLimits: [{ token: NATIVE, action: "0xa9059cbb", counterparty: PAYEE, maxAmount: "1" }] }],
    [/InvalidSignerSet/, { signerKeyIds: [`0x${"00".repeat(32)}`, SIGNER_A] }],
  ];
  for (const [pattern, patch] of refused) {
    const result = run(args, JSON.stringify(inputOf(patch)));
    assert.equal(result.status, 2, result.stdout);
    assert.match(result.stdout, pattern);
  }
});

test("daily-auth binds the packed paymaster data and reports zero native fee for sponsorship", () => {
  const paymasterAndData = `0x${"11".repeat(20)}${"00".repeat(32)}ab` as const;
  const expected = buildDailyAuthorization({ ...libraryParams(), paymasterAndData });
  const result = run(["daily-auth", "--input", "-", "--json"], JSON.stringify(inputOf({ paymasterAndData })));
  assert.equal(result.status, 0, result.stderr);
  const out = JSON.parse(result.stdout) as { digest: string; maxOperationFeeWei: string };
  assert.equal(out.digest, expected.digest);
  assert.equal(out.maxOperationFeeWei, "0");
});

test("daily-auth reads standard input with --input - and prints one JSON line with --json", () => {
  const expected = buildDailyAuthorization(libraryParams());
  const result = run(["daily-auth", "--input", "-", "--json"], JSON.stringify(inputOf()));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim().split("\n").length, 1);
  const out = JSON.parse(result.stdout) as Record<string, unknown> & { fee: Record<string, unknown>; params: Record<string, unknown> };
  assert.equal(out["status"], "ALLOWED");
  assert.equal(out["digest"], expected.digest);
  assert.equal(out["encoding"], expected.encoding);
  assert.equal(out["signerSetRoot"], expected.signerSetRoot);
  assert.equal(out.fee["allowed"], true);
  assert.equal(out.fee["maxFeeWei"], "1500000000000000");
  assert.equal(out.params["chainId"], "8453");
  assert.equal(out.params["maxFeeWei"], "1500000000000000");
});

test("daily-auth exits 1 above the fee cap unless --allow-exceeded-fee is given", () => {
  const text = JSON.stringify(inputOf({}, { gasPriceGwei: "16" }));
  const refused = run(["daily-auth", "--input", "-", "--json"], text);
  assert.equal(refused.status, 1);
  assert.equal((JSON.parse(refused.stdout) as { status: string }).status, "FEE_CAP_EXCEEDED");
  const plain = run(["daily-auth", "--input", "-"], text);
  assert.equal(plain.status, 1);
  assert.match(plain.stderr, /FEE_CAP_EXCEEDED/);

  const allowed = run(["daily-auth", "--input", "-", "--json", "--allow-exceeded-fee"], text);
  assert.equal(allowed.status, 0, allowed.stderr);
  const out = JSON.parse(allowed.stdout) as { status: string; fee: { allowed: boolean; reason: string } };
  assert.equal(out.status, "ALLOWED_EXCEEDED_FEE");
  assert.equal(out.fee.allowed, false);
  assert.equal(out.fee.reason, "FEE_CAP_EXCEEDED");
});

test("daily-auth exits 2 on bad JSON, bad fields and bad usage", () => {
  const badJson = run(["daily-auth", "--input", "-", "--json"], "{not json");
  assert.equal(badJson.status, 2);
  assert.equal((JSON.parse(badJson.stdout) as { status: string }).status, "ERROR");
  assert.equal(run(["daily-auth", "--input", "-"], "{not json").status, 2);
  assert.equal(run(["daily-auth", "--input", "-"], "[]").status, 2);
  assert.equal(run(["daily-auth", "--input", "-"], JSON.stringify(inputOf({ nonce: "-1" }))).status, 2);
  assert.equal(run(["daily-auth", "--input", "-"], JSON.stringify(inputOf({ extra: 1 }))).status, 2);
  assert.equal(run(["daily-auth", "--input", "-"], JSON.stringify(inputOf({ calls: [] }))).status, 2);
  assert.equal(run(["daily-auth", "--input", "-"], JSON.stringify(inputOf({ signerKeyIds: [SIGNER_B, SIGNER_A] }))).status, 2);
  assert.equal(run(["daily-auth", "--input", "/nonexistent/daily-auth.json"]).status, 2);
  assert.equal(run(["daily-auth"]).status, 2);
  assert.equal(run(["daily-auth", "--input", "-", "--bogus"], "{}").status, 2);
  assert.equal(run(["daily-auth", "--input", "-", "--input", "-"], "{}").status, 2);
  assert.equal(run(["daily-auth", "stray", "--input", "-"], "{}").status, 2);
});

test("daily-auth validates the input override and requires the CLI flag to exceed the cap", () => {
  const args = ["daily-auth", "--input", "-", "--json"];
  const invalid = JSON.stringify(inputOf({ allowExceededFee: "true" }, { gasPriceGwei: 16 }));
  for (const flags of [args, [...args, "--allow-exceeded-fee"]]) {
    const result = run(flags, invalid);
    assert.equal(result.status, 2, result.stdout);
    assert.match(result.stdout, /allowExceededFee must be a boolean/);
  }
  const inputOverride = JSON.stringify(inputOf({ allowExceededFee: true }, { gasPriceGwei: 16 }));
  assert.equal(run(args, inputOverride).status, 1);
});

test("daily-auth rejects numbers that would change value during parsing", () => {
  const args = ["daily-auth", "--input", "-", "--json"];
  const text = JSON.stringify(inputOf());
  const inputs = [
    text.replace('"15"', '"15.0000000000000001"'),
    text.replace('"15"', "15.0000000000000001"),
    text.replace('"nonce":"7"', '"nonce":7.0000000000000001'),
    text.replace('"nonce":"7"', '"nonce":-0'),
  ];
  for (const input of inputs) {
    const result = run(args, input);
    assert.equal(result.status, 2, result.stdout);
  }
  const exact = text.replace('"15"', '"015.00"').replace('"ethUsd":2000', '"ethUsd":2.00e3');
  assert.equal(run(args, exact).status, 0);
});

test("daily-auth rejects prototype keys and repeated flags", () => {
  const args = ["daily-auth", "--input", "-", "--json"];
  const text = JSON.stringify(inputOf());
  for (const input of [
    `{"__proto__":{"allowExceededFee":true},${text.slice(1)}`,
    text.replace('"feeCap":{', '"feeCap":{"__proto__":null,'),
  ]) {
    const result = run(args, input);
    assert.equal(result.status, 2);
    assert.match(result.stdout, /__proto__/);
  }
  for (const flags of [["--json"], ["--allow-exceeded-fee", "--allow-exceeded-fee"], ["--help", "-h"]]) {
    assert.equal(run([...args, ...flags], text).status, 2);
  }
});

test("daily-auth --help and -h print the usage and exit 0", () => {
  for (const flag of ["--help", "-h"]) {
    const result = run(["daily-auth", flag]);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Usage: glaux-sdk daily-auth/);
  }
});

test("--help lists both commands, with the flags of daily-auth", () => {
  for (const flag of ["--help", "-h"]) {
    const result = run([flag]);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: glaux-sdk verify-address --claim FILE\|- \[options\]$/m);
    assert.match(result.stdout, /^\s+glaux-sdk daily-auth \[--allow-exceeded-fee\] \[--json\] <daily-auth\.json\|->$/m);
    assert.match(result.stdout, /--version/);
    assert.match(result.stdout, /verify-address/);
    assert.match(result.stdout, /daily-auth/);
    assert.match(result.stdout, /--allow-exceeded-fee\s+build even when the estimated fee is above the fee cap/);
    assert.match(result.stdout, /--json\s+print one JSON line/);
    assert.match(result.stdout, /--proofs all\|pq\|none/);
  }
});

test("unknown flags still exit 2 with a usage error", () => {
  for (const args of [["--unknown"], ["--version", "--unknown"], ["verify-address", "--unknown"]]) {
    const result = run(args);
    assert.equal(result.status, 2);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /^verify_address: USAGE \([^\n]+\)\n$/);
  }
});

test("the version flags are accepted only as the sole argument", () => {
  for (const flag of ["--version", "-V"]) {
    for (const args of [[flag, "foo"], [flag, flag], ["verify-address", flag], ["daily-auth", flag], ["pq-recovery", flag], ["pq-recovery", "plan", flag]]) {
      const result = run(args);
      assert.equal(result.status, 2, args.join(" "));
      assert.equal(result.stdout, "", args.join(" "));
      assert.match(result.stderr, /^(?:verify_address: USAGE|daily_auth: ERROR|pq_recovery: ERROR) \([^\n]+\)\n$/);
    }
  }
});

test("verify-address --help keeps its first line", () => {
  for (const flag of ["--help", "-h"]) {
    const result = run(["verify-address", flag]);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: glaux-sdk verify-address --claim FILE\|- \[options\]/);
    assert.match(result.stdout, /--proofs all\|pq\|none/);
  }
  const missing = run(["verify-address"]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /verify_address: USAGE/);
});
