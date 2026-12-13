// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  CodecError,
  DAILY_AUTHORIZATION_DOMAIN_SEPARATOR,
  DAILY_AUTHORIZATION_TYPE,
  DAILY_AUTHORIZATION_TYPEHASH,
  DEFAULT_MAX_FEE_USD,
  GlauxError,
  bytesToHex,
  encodeDailyAuthorization,
  evaluateFeeCap,
  hashDailyAuthorization,
  hexToBytes,
  utf8ToBytes,
  type DailyAuthorizationParams,
  type FeeCapParams,
} from "../src/index.js";

const CHECKSUMMED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

const base: DailyAuthorizationParams = {
  account: CHECKSUMMED.toLowerCase(),
  chainId: 8453n,
  policyHash: `0x${"11".repeat(32)}`,
  moduleEpoch: 3,
  schemeId: 1,
  signerSetRoot: `0x${"22".repeat(32)}`,
  nonce: 7n,
  validUntil: 1_800_000_000,
  callsHash: `0x${"33".repeat(32)}`,
  assetLimitsHash: `0x${"44".repeat(32)}`,
  maxFeeWei: 1_500_000_000_000_000n,
};

/** `base` with one field replaced by any value, typed or not. */
function withField(field: string, value: unknown): DailyAuthorizationParams {
  return { ...base, [field]: value } as unknown as DailyAuthorizationParams;
}

/** `at` with one field replaced by any value, typed or not. */
function feeWith(field: string, value: unknown): FeeCapParams {
  return { ethUsd: 2000, executionGas: 100_000, gasPriceGwei: 15, l1DataFeeWei: 0, [field]: value } as unknown as FeeCapParams;
}

function hashOfWords(words: readonly Uint8Array[]): string {
  const total = new Uint8Array(words.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of words) {
    total.set(part, offset);
    offset += part.length;
  }
  return bytesToHex(keccak_256(total));
}

// ---------------------------------------------------------------------------------------------------------------
// The daily authorization.
// ---------------------------------------------------------------------------------------------------------------

test("the encoding is twelve words that start with the type hash and follow the declared order", () => {
  assert.equal(
    DAILY_AUTHORIZATION_TYPEHASH,
    bytesToHex(keccak_256(utf8ToBytes(DAILY_AUTHORIZATION_TYPE))),
  );
  const encoded = hexToBytes(encodeDailyAuthorization(base));
  assert.equal(encoded.length, 12 * 32);
  const words = Array.from({ length: 12 }, (_, i) => bytesToHex(encoded.subarray(32 * i, 32 * i + 32)));
  assert.deepEqual(words, [
    DAILY_AUTHORIZATION_TYPEHASH,
    `0x${"00".repeat(12)}${CHECKSUMMED.slice(2).toLowerCase()}`,
    `0x${(8453).toString(16).padStart(64, "0")}`,
    base.policyHash,
    `0x${"00".repeat(31)}03`,
    `0x${"00".repeat(31)}01`,
    base.signerSetRoot,
    `0x${"00".repeat(31)}07`,
    `0x${(1_800_000_000).toString(16).padStart(64, "0")}`,
    base.callsHash,
    base.assetLimitsHash,
    `0x${(1_500_000_000_000_000).toString(16).padStart(64, "0")}`,
  ]);
});

test("the hash is the domain separated digest of the struct hash and is stable", () => {
  const structHash = keccak_256(hexToBytes(encodeDailyAuthorization(base)));
  const expected = hashOfWords([
    new Uint8Array([0x19, 0x01]),
    hexToBytes(DAILY_AUTHORIZATION_DOMAIN_SEPARATOR),
    structHash,
  ]);
  assert.equal(hashDailyAuthorization(base), expected);
  assert.equal(hashDailyAuthorization({ ...base }), hashDailyAuthorization(base));
  assert.match(hashDailyAuthorization(base), /^0x[0-9a-f]{64}$/);
});

test("number, bigint and byte-string spellings of one authorization give one commitment", () => {
  const spelled: DailyAuthorizationParams = {
    ...base,
    account: CHECKSUMMED,
    chainId: 8453,
    moduleEpoch: 3n,
    schemeId: 1n,
    nonce: 7,
    validUntil: 1_800_000_000n,
    policyHash: hexToBytes(base.policyHash as string),
    maxFeeWei: 1_500_000_000_000_000,
  };
  assert.equal(encodeDailyAuthorization(spelled), encodeDailyAuthorization(base));
  assert.equal(hashDailyAuthorization(spelled), hashDailyAuthorization(base));
  const upper = `0x${CHECKSUMMED.slice(2).toUpperCase()}`;
  assert.equal(hashDailyAuthorization({ ...base, account: upper }), hashDailyAuthorization(base));
});

test("mutating any single field gives a distinct hash and a distinct encoding", () => {
  const mutations: Record<keyof DailyAuthorizationParams, unknown> = {
    account: `0x${"ab".repeat(20)}`,
    chainId: 1n,
    policyHash: `0x${"12".repeat(32)}`,
    moduleEpoch: 4,
    schemeId: 2,
    signerSetRoot: `0x${"23".repeat(32)}`,
    nonce: 8n,
    validUntil: 1_800_000_001,
    callsHash: `0x${"34".repeat(32)}`,
    assetLimitsHash: `0x${"45".repeat(32)}`,
    maxFeeWei: 1_500_000_000_000_001n,
  };
  assert.deepEqual(Object.keys(mutations).sort(), Object.keys(base).sort());
  const hashes = new Set<string>([hashDailyAuthorization(base)]);
  const encodings = new Set<string>([encodeDailyAuthorization(base)]);
  for (const [field, value] of Object.entries(mutations)) {
    const changed = withField(field, value);
    hashes.add(hashDailyAuthorization(changed));
    encodings.add(encodeDailyAuthorization(changed));
  }
  assert.equal(hashes.size, 1 + Object.keys(mutations).length);
  assert.equal(encodings.size, 1 + Object.keys(mutations).length);
});

test("the commitment is separated from the bare struct hash and from the Glaux domain", () => {
  const structHash = bytesToHex(keccak_256(hexToBytes(encodeDailyAuthorization(base))));
  assert.notEqual(hashDailyAuthorization(base), structHash);
  const otherDomain = hashOfWords([
    new Uint8Array([0x19, 0x01]),
    keccak_256(utf8ToBytes("another domain")),
    hexToBytes(structHash),
  ]);
  assert.notEqual(hashDailyAuthorization(base), otherDomain);
});

test("an address that is not 20 bytes of hex, or whose checksum is wrong, is refused", () => {
  const flipped = `${CHECKSUMMED.slice(0, 3)}${CHECKSUMMED[3] === "A" ? "a" : "A"}${CHECKSUMMED.slice(4)}`;
  const badAccounts: unknown[] = [
    "0x1234",
    `0x${"11".repeat(21)}`,
    `0x${"zz".repeat(20)}`,
    "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
    flipped,
    // One letter of a valid checksum in the wrong case.
    CHECKSUMMED.replace("f", "F"),
    `0X${CHECKSUMMED.slice(2)}`,
    null,
    undefined,
    0,
    hexToBytes(`0x${"11".repeat(20)}`),
  ];
  for (const account of badAccounts) {
    assert.throws(() => encodeDailyAuthorization(withField("account", account)), CodecError, String(account));
    assert.throws(() => hashDailyAuthorization(withField("account", account)), CodecError, String(account));
  }
  // Control: the unmodified checksum is accepted.
  assert.doesNotThrow(() => encodeDailyAuthorization({ ...base, account: CHECKSUMMED }));
});

test("integers out of range for their width are refused", () => {
  const bad: Array<[string, unknown]> = [
    ["chainId", 0],
    ["chainId", 0n],
    ["chainId", -1],
    ["chainId", 2n ** 256n],
    ["moduleEpoch", 2n ** 32n],
    ["moduleEpoch", -1],
    ["moduleEpoch", 1.5],
    ["schemeId", 2n ** 32n],
    ["schemeId", -1n],
    ["nonce", 2n ** 64n],
    ["nonce", -1],
    ["nonce", Number.MAX_SAFE_INTEGER + 1],
    ["validUntil", 2n ** 40n],
    ["validUntil", 1_099_511_627_776],
    ["validUntil", -1],
    ["maxFeeWei", -1],
    ["maxFeeWei", -1n],
    ["maxFeeWei", 2n ** 256n],
    ["maxFeeWei", 0.5],
    ["maxFeeWei", Number.NaN],
    ["maxFeeWei", "1"],
    ["nonce", "7"],
    ["nonce", true],
  ];
  for (const [field, value] of bad) {
    const params = withField(field, value);
    assert.throws(() => encodeDailyAuthorization(params), GlauxError, `${field}=${String(value)}`);
    assert.throws(() => hashDailyAuthorization(params), GlauxError, `${field}=${String(value)}`);
  }
  // The largest value of each width is accepted.
  assert.doesNotThrow(() =>
    hashDailyAuthorization({
      ...base,
      chainId: 2n ** 256n - 1n,
      moduleEpoch: 2n ** 32n - 1n,
      schemeId: 2n ** 32n - 1n,
      nonce: 2n ** 64n - 1n,
      validUntil: 2n ** 40n - 1n,
      maxFeeWei: 2n ** 256n - 1n,
    }),
  );
  assert.doesNotThrow(() => hashDailyAuthorization({ ...base, maxFeeWei: 0 }));
  assert.doesNotThrow(() => hashDailyAuthorization({ ...base, nonce: 0, moduleEpoch: 0, schemeId: 0 }));
});

test("an authorization with no expiry is refused", () => {
  assert.throws(() => hashDailyAuthorization({ ...base, validUntil: 0 }), GlauxError);
});

test("a 32-byte field of any other length, case or type is refused", () => {
  const fields = ["policyHash", "signerSetRoot", "callsHash", "assetLimitsHash"] as const;
  const badValues: unknown[] = [
    "0x",
    `0x${"11".repeat(31)}`,
    `0x${"11".repeat(33)}`,
    `0x${"AA".repeat(32)}`,
    `0x${"1".repeat(63)}`,
    "11".repeat(32),
    new Uint8Array(31),
    new Uint8Array(33),
    undefined,
    null,
    1n,
  ];
  for (const field of fields) {
    for (const value of badValues) {
      const params = withField(field, value);
      assert.throws(() => encodeDailyAuthorization(params), CodecError, `${field}=${String(value)}`);
      assert.throws(() => hashDailyAuthorization(params), CodecError, `${field}=${String(value)}`);
    }
  }
});

test("a missing field, an unknown field and a non-object are refused", () => {
  for (const field of Object.keys(base)) {
    const { [field]: _omitted, ...rest } = base as unknown as Record<string, unknown>;
    assert.throws(() => hashDailyAuthorization(rest as unknown as DailyAuthorizationParams), GlauxError, field);
  }
  assert.throws(() => hashDailyAuthorization({ ...base, extra: 1 } as unknown as DailyAuthorizationParams), CodecError);
  for (const value of [null, undefined, [], "x", 1, new Uint8Array(1)]) {
    assert.throws(() => hashDailyAuthorization(value as unknown as DailyAuthorizationParams), CodecError);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// The fee cap.
// ---------------------------------------------------------------------------------------------------------------

/** One ether costs 2000 dollars, so three dollars are exactly 0.0015 ether. */
const ETH_USD = 2000;
const CAP_WEI = 1_500_000_000_000_000n;
const at = (overrides: Partial<FeeCapParams>): FeeCapParams => ({
  ethUsd: ETH_USD,
  executionGas: 100_000,
  gasPriceGwei: 15,
  l1DataFeeWei: 0,
  ...overrides,
});

test("the default ceiling is three dollars", () => {
  assert.equal(DEFAULT_MAX_FEE_USD, 3);
  assert.equal(evaluateFeeCap(at({})).maxFeeWei, CAP_WEI);
  assert.equal(evaluateFeeCap(at({ maxFeeUsd: 3 })).maxFeeWei, CAP_WEI);
  assert.equal(evaluateFeeCap(at({ maxFeeUsd: 6 })).maxFeeWei, 2n * CAP_WEI);
});

test("a fee of exactly three dollars is allowed and one wei more is deferred", () => {
  const exact = evaluateFeeCap(at({}));
  assert.deepEqual(exact, {
    estimatedFeeWei: CAP_WEI,
    maxFeeWei: CAP_WEI,
    estimatedFeeUsd: 3,
    allowed: true,
  });
  assert.equal("reason" in exact, false);

  const over = evaluateFeeCap(at({ l1DataFeeWei: 1 }));
  assert.equal(over.estimatedFeeWei, CAP_WEI + 1n);
  assert.equal(over.allowed, false);
  assert.equal(over.reason, "FEE_CAP_EXCEEDED");

  const under = evaluateFeeCap(at({ l1DataFeeWei: 0, gasPriceGwei: 14.99 }));
  assert.equal(under.allowed, true);
  assert.ok(under.estimatedFeeWei < CAP_WEI);
});

test("a fee one cent above three dollars is deferred and one cent below is allowed", () => {
  const above = evaluateFeeCap(at({ gasPriceGwei: 15.05 }));
  assert.equal(above.estimatedFeeWei, 1_505_000_000_000_000n);
  assert.equal(above.estimatedFeeUsd, 3.01);
  assert.equal(above.allowed, false);
  assert.equal(above.reason, "FEE_CAP_EXCEEDED");

  const below = evaluateFeeCap(at({ gasPriceGwei: 14.95 }));
  assert.equal(below.estimatedFeeWei, 1_495_000_000_000_000n);
  assert.equal(below.estimatedFeeUsd, 2.99);
  assert.equal(below.allowed, true);
  assert.equal("reason" in below, false);
});

test("a configurable ceiling replaces the default", () => {
  const cheap = at({ maxFeeUsd: 0.5 });
  const result = evaluateFeeCap(cheap);
  assert.equal(result.maxFeeWei, 250_000_000_000_000n);
  assert.equal(result.allowed, false);
  assert.equal(result.reason, "FEE_CAP_EXCEEDED");
  assert.equal(evaluateFeeCap(at({ maxFeeUsd: 3.01, gasPriceGwei: 15.05 })).allowed, true);
  assert.equal(evaluateFeeCap(at({ maxFeeUsd: 10n })).allowed, true);
});

test("the ceiling in wei is rounded down and the estimate up, so rounding never allows a fee", () => {
  // 3 / 3000 ether is one thousandth of an ether; 3 / 7 ether is not a whole number of wei.
  assert.equal(evaluateFeeCap(at({ ethUsd: 3000 })).maxFeeWei, 1_000_000_000_000_000n);
  assert.equal(evaluateFeeCap(at({ ethUsd: 7 })).maxFeeWei, 428_571_428_571_428_571n);
  // Half a wei of execution fee is paid as a whole wei.
  const half = evaluateFeeCap(at({ executionGas: 1, gasPriceGwei: 0.0000000005, l1DataFeeWei: 0 }));
  assert.equal(half.estimatedFeeWei, 1n);
  assert.equal(evaluateFeeCap(at({ executionGas: 0, gasPriceGwei: 1, l1DataFeeWei: 0 })).estimatedFeeWei, 0n);
  // A binary float such as 0.1 + 0.2 is read as the text it prints as, never as its binary expansion.
  assert.equal(evaluateFeeCap(at({ executionGas: 1_000_000, gasPriceGwei: 0.1 })).estimatedFeeWei, 100_000_000_000_000n);
  // Exponent notation is read exactly: 1e21 dollars per ether leaves no whole wei under three dollars.
  assert.equal(evaluateFeeCap(at({ ethUsd: 1e21 })).maxFeeWei, 0n);
  assert.equal(evaluateFeeCap(at({ gasPriceGwei: 1e-7, executionGas: 10_000_000 })).estimatedFeeWei, 1_000_000_000n);
});

test("L2 normal, L2 stress and congested L1 examples", () => {
  // Rollup, quiet: 200k gas at 0.01 gwei plus a 0.000003 ether data fee, one ether at 3000 dollars.
  const normal = evaluateFeeCap({
    ethUsd: 3000,
    executionGas: 200_000,
    gasPriceGwei: 0.01,
    l1DataFeeWei: 3_000_000_000_000n,
  });
  assert.equal(normal.estimatedFeeWei, 2_000_000_000_000n + 3_000_000_000_000n);
  assert.equal(normal.estimatedFeeUsd, 0.015);
  assert.equal(normal.allowed, true);
  assert.equal("reason" in normal, false);

  // Rollup, stressed: the gas price is 100 times higher and the data fee over 100 times higher; still under the ceiling.
  const stress = evaluateFeeCap({
    ethUsd: 3000,
    executionGas: 300_000,
    gasPriceGwei: 1,
    l1DataFeeWei: 400_000_000_000_000n,
  });
  assert.equal(stress.estimatedFeeWei, 700_000_000_000_000n);
  assert.equal(stress.estimatedFeeUsd, 2.1);
  assert.equal(stress.allowed, true);

  // Rollup, data fee spike: the same execution with a 0.0008 ether data fee crosses the ceiling.
  const spike = evaluateFeeCap({
    ethUsd: 3000,
    executionGas: 300_000,
    gasPriceGwei: 1,
    l1DataFeeWei: 800_000_000_000_000n,
  });
  assert.equal(spike.estimatedFeeUsd, 3.3);
  assert.equal(spike.allowed, false);
  assert.equal(spike.reason, "FEE_CAP_EXCEEDED");

  // Layer 1, congested: 150k gas at 40 gwei is 0.006 ether, 18 dollars.
  const congested = evaluateFeeCap({
    ethUsd: 3000,
    executionGas: 150_000,
    gasPriceGwei: 40,
    l1DataFeeWei: 0,
  });
  assert.equal(congested.estimatedFeeWei, 6_000_000_000_000_000n);
  assert.equal(congested.estimatedFeeUsd, 18);
  assert.equal(congested.maxFeeWei, 1_000_000_000_000_000n);
  assert.equal(congested.allowed, false);
  assert.equal(congested.reason, "FEE_CAP_EXCEEDED");
});

test("the evaluation is deterministic and its ceiling fits an authorization", () => {
  const params = at({ gasPriceGwei: 12.5, l1DataFeeWei: 123_456n });
  assert.deepEqual(evaluateFeeCap(params), evaluateFeeCap({ ...params }));
  const { maxFeeWei } = evaluateFeeCap(params);
  assert.doesNotThrow(() => hashDailyAuthorization({ ...base, maxFeeWei }));
});

test("bigint inputs are taken as they are", () => {
  const result = evaluateFeeCap({
    maxFeeUsd: 3n,
    ethUsd: 2000n,
    executionGas: 100_000n,
    gasPriceGwei: 15n,
    l1DataFeeWei: 0n,
  });
  assert.equal(result.estimatedFeeWei, CAP_WEI);
  assert.equal(result.allowed, true);
});

test("an invalid price of ether or ceiling is refused", () => {
  const bad: unknown[] = [0, -1, -0, 0n, -1n, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, "2000", "", true, false, null, {}, []];
  for (const value of bad) {
    assert.throws(() => evaluateFeeCap(at({ ethUsd: value as number })), GlauxError, `ethUsd=${String(value)}`);
    assert.throws(() => evaluateFeeCap(at({ maxFeeUsd: value as number })), GlauxError, `maxFeeUsd=${String(value)}`);
  }
  assert.throws(() => evaluateFeeCap({ executionGas: 1, gasPriceGwei: 1, l1DataFeeWei: 0 } as unknown as FeeCapParams), GlauxError);
});

test("a negative, fractional, non-finite or coerced gas, price or data fee is refused", () => {
  const notNumbers: unknown[] = [Number.NaN, Number.POSITIVE_INFINITY, "1", "0x1", true, false, null, undefined, {}, []];
  const negatives: unknown[] = [-1, -0.0000001, -1n, -0];
  for (const value of [...notNumbers, ...negatives]) {
    for (const field of ["executionGas", "gasPriceGwei", "l1DataFeeWei"] as const) {
      assert.throws(() => evaluateFeeCap(feeWith(field, value)), GlauxError, `${field}=${String(value)}`);
    }
  }
  for (const field of ["executionGas", "l1DataFeeWei"] as const) {
    for (const value of [0.5, 1.000001, Number.MAX_SAFE_INTEGER + 1]) {
      assert.throws(() => evaluateFeeCap(feeWith(field, value)), GlauxError, `${field}=${value}`);
    }
  }
  assert.throws(() => evaluateFeeCap({ ...at({}), unknown: 1 } as unknown as FeeCapParams), CodecError);
  for (const value of [null, undefined, [], "x", 1]) {
    assert.throws(() => evaluateFeeCap(value as unknown as FeeCapParams), GlauxError);
  }
});
