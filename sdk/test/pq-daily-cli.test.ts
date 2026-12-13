// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildDailyAuthorization, type BuildDailyAuthorizationParams } from "../src/index.js";

const sdk = fileURLToPath(new URL("../", import.meta.url));

const SIGNER_A = "0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816";
const SIGNER_B = "0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59";

/** A valid input as JSON text: unsigned integers are strings, as a wallet would write them. */
function inputOf(patch: Record<string, unknown> = {}, feeCap: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    account: `0x${"ab".repeat(20)}`,
    chainId: "8453",
    policyHash: `0x${"11".repeat(32)}`,
    moduleEpoch: "3",
    schemeId: 1,
    signerKeyIds: [SIGNER_A, SIGNER_B],
    nonce: "7",
    validUntil: "1800000000",
    calls: [{ target: `0x${"aa".repeat(20)}`, value: "0", data: "0xa9059cbb" }],
    assetLimits: [
      { token: `0x${"00".repeat(20)}`, action: "0xa9059cbb", counterparty: `0x${"02".repeat(20)}`, maxAmount: "0xde0b6b3a7640000" },
    ],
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
    schemeId: 1,
    signerKeyIds: [SIGNER_A, SIGNER_B],
    nonce: 7n,
    validUntil: 1_800_000_000n,
    calls: [{ target: `0x${"aa".repeat(20)}`, value: 0n, data: "0xa9059cbb" }],
    assetLimits: [
      { token: `0x${"00".repeat(20)}`, action: "0xa9059cbb", counterparty: `0x${"02".repeat(20)}`, maxAmount: 10n ** 18n },
    ],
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
  assert.match(result.stdout, new RegExp(`assetLimitsHash ${expected.assetLimitsHash}`));
  assert.match(result.stdout, /daily_auth: ALLOWED/);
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

test("verify-address --help is unchanged", () => {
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
