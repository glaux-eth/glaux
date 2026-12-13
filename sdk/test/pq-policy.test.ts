// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  CodecError,
  CommitmentError,
  GlauxError,
  PQ_LARGE_SPEND_TAG,
  PQ_POLICY_ACTION_APPROVE,
  PQ_POLICY_ACTION_NATIVE,
  PQ_POLICY_ACTION_TRANSFER,
  PQ_POLICY_MAX_ASSETS,
  PQ_POLICY_MAX_COUNTERPARTIES,
  PQ_POLICY_MAX_HISTORY,
  PQ_POLICY_NATIVE_TOKEN,
  PQ_POLICY_SCHEME_SLH_DSA_SHA2_128S,
  PQ_POLICY_SELECTORS,
  PQ_POLICY_SIGNATURES,
  PQ_POLICY_TAG,
  PQ_POLICY_VERSION,
  PQ_POLICY_WINDOW_SECONDS,
  buildPqPolicyConfig,
  bytesToHex,
  classifyPqPolicyCall,
  decodePqPolicyCalldata,
  encodePqCancelLargeSpendCalldata,
  encodePqDailySpendCalldata,
  encodePqEmergencyFreezeCalldata,
  encodePqExecuteLargeSpendCalldata,
  encodePqProposeLargeSpendCalldata,
  encodePqRevokeDailyAllowanceCalldata,
  evaluatePqPolicyFee,
  evaluatePqPolicySpend,
  evaluatePqPolicyUserOpFee,
  hashPqLargeSpendProposal,
  hashPqPolicyAssetCaps,
  hashPqPolicyConfig,
  hashPqPolicyCounterparties,
  hexToBytes,
  packAccountGasLimits,
  packGasFees,
  pqLargeSpendStatus,
  utf8ToBytes,
  validatePqPolicyConfig,
  type Address,
  type EvaluatePqPolicySpendParams,
  type Hex,
  type PackedUserOperation,
  type PqDailySpendParams,
  type PqPolicyConfigParams,
  type PqPolicyCounterpartyParams,
  type PqPolicyFeeParams,
  type PqPolicySpendParams,
  type PqPolicySpendRecordParams,
  type PqProposeLargeSpendParams,
} from "../src/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Fixtures and independent ABI helpers.
// ---------------------------------------------------------------------------------------------------------------

const W = (value: bigint | number): string => BigInt(value).toString(16).padStart(64, "0");
const A = (address: string): string => address.slice(2).toLowerCase().padStart(64, "0");
const R = (digits: string): string => digits.padEnd(Math.ceil(digits.length / 64) * 64, "0");
const D = (hex: string): string => hex.slice(2);
const keccakHex = (digits: string): Hex => bytesToHex(keccak_256(hexToBytes(`0x${digits}`)));
const keccakText = (text: string): Hex => bytesToHex(keccak_256(utf8ToBytes(text)));
const selector = (signature: string): Hex => bytesToHex(keccak_256(utf8ToBytes(signature)).subarray(0, 4));
const withByte = (hex: Hex, index: number, value: number): Hex => {
  const bytes = hexToBytes(hex);
  bytes[index] = value;
  return bytesToHex(bytes);
};
const withWord = (hex: Hex, offset: number, value: bigint): Hex => {
  const bytes = hexToBytes(hex);
  bytes.set(hexToBytes(`0x${W(value)}`), offset);
  return bytesToHex(bytes);
};

const UINT256_MAX = (1n << 256n) - 1n;
const UINT128_MAX = (1n << 128n) - 1n;
const ETH = 10n ** 18n;
const NOW = 1_800_000_000;
const DELAY = 172_800;

const ZERO_ADDR: Address = `0x${"00".repeat(20)}`;
const ENTRY = "0x0000000071727de22e5e9d8baf0edac6f37da032";
const AGG = "0x2000000000000000000000000000000000000002";
const CHECKSUMMED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const PAYEE = CHECKSUMMED.toLowerCase();
const SPENDER = `0x${"bb".repeat(20)}`;
const OTHER = `0x${"cc".repeat(20)}`;
const ERC20_A = `0x${"0a".repeat(20)}`;
const ERC20_B = `0x${"0b".repeat(20)}`;
const NATIVE: Hex = "0x00000000";
const TRANSFER: Hex = "0xa9059cbb";
const APPROVE: Hex = "0x095ea7b3";

const policy: PqPolicyConfigParams = {
  entryPoint: ENTRY,
  aggregator: AGG,
  schemeId: 1,
  signerCount: 2,
  maxFeeWei: 10n ** 16n,
  largeSpendDelay: DELAY,
  assetCaps: [
    { token: ZERO_ADDR, dailyCap: ETH },
    { token: ERC20_A, dailyCap: 1_000n },
  ],
  counterparties: [
    { token: ZERO_ADDR, action: NATIVE, counterparty: PAYEE, dailyCap: ETH / 2n },
    { token: ERC20_A, action: APPROVE, counterparty: SPENDER, dailyCap: 300n },
    { token: ERC20_A, action: TRANSFER, counterparty: PAYEE, dailyCap: 800n },
  ],
};

const withPolicy = (patch: Record<string, unknown>): PqPolicyConfigParams => ({ ...policy, ...patch }) as unknown as PqPolicyConfigParams;
const withCounterparties = (entries: readonly unknown[]): PqPolicyConfigParams => withPolicy({ counterparties: entries });

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------

test("the actions, tags and window are fixed", () => {
  assert.equal(PQ_POLICY_ACTION_NATIVE, NATIVE);
  assert.equal(PQ_POLICY_ACTION_TRANSFER, TRANSFER);
  assert.equal(PQ_POLICY_ACTION_APPROVE, APPROVE);
  assert.equal(PQ_POLICY_ACTION_TRANSFER, selector("transfer(address,uint256)"));
  assert.equal(PQ_POLICY_ACTION_APPROVE, selector("approve(address,uint256)"));
  assert.equal(PQ_POLICY_NATIVE_TOKEN, ZERO_ADDR);
  assert.equal(PQ_POLICY_WINDOW_SECONDS, 24 * 60 * 60);
  assert.equal(PQ_POLICY_VERSION, 1);
  assert.equal(PQ_POLICY_SCHEME_SLH_DSA_SHA2_128S, 1);
  assert.equal(PQ_POLICY_MAX_ASSETS, 32);
  assert.equal(PQ_POLICY_MAX_COUNTERPARTIES, 256);
  assert.equal(PQ_POLICY_MAX_HISTORY, 4_096);
  assert.equal(PQ_POLICY_TAG, keccakText("glaux.pq-policy.config.v1"));
  assert.equal(PQ_LARGE_SPEND_TAG, keccakText("glaux.pq-policy.large-spend.v1"));
});

test("the entry points have fixed signatures and selectors", () => {
  assert.deepEqual({ ...PQ_POLICY_SIGNATURES }, {
    dailySpend: "dailySpend(address,bytes4,address,uint256,uint64,uint40)",
    proposeLargeSpend: "proposeLargeSpend(address,bytes4,address,uint256,uint40,uint40,bytes32)",
    executeLargeSpend: "executeLargeSpend(bytes32)",
    cancelLargeSpend: "cancelLargeSpend(bytes32)",
    emergencyFreeze: "emergencyFreeze(uint40)",
    revokeDailyAllowance: "revokeDailyAllowance(address,address)",
  });
  for (const [method, signature] of Object.entries(PQ_POLICY_SIGNATURES)) {
    assert.equal(PQ_POLICY_SELECTORS[method as keyof typeof PQ_POLICY_SELECTORS], selector(signature), method);
  }
  assert.equal(new Set(Object.values(PQ_POLICY_SELECTORS)).size, 6);
  assert.ok(Object.isFrozen(PQ_POLICY_SELECTORS));
});

// ---------------------------------------------------------------------------------------------------------------
// The policy commitment.
// ---------------------------------------------------------------------------------------------------------------

const CAPS_HASH = keccakHex(W(0x20) + W(2) + A(ZERO_ADDR) + W(ETH) + A(ERC20_A) + W(1_000));
const COUNTERPARTIES_HASH = keccakHex(
  W(0x20) + W(3) +
  A(ZERO_ADDR) + R("00000000") + A(PAYEE) + W(ETH / 2n) +
  A(ERC20_A) + R("095ea7b3") + A(SPENDER) + W(300) +
  A(ERC20_A) + R("a9059cbb") + A(PAYEE) + W(800),
);
const POLICY_WORDS =
  D(keccakText("glaux.pq-policy.config.v1")) + W(1) + A(ENTRY) + A(AGG) + W(1) + W(2) + W(10n ** 16n) + W(DELAY) +
  W(86_400) + D(CAPS_HASH) + D(COUNTERPARTIES_HASH);

test("the policy commitment matches an independent ABI encoding", () => {
  const built = buildPqPolicyConfig(policy);
  assert.equal(built.assetCapsHash, CAPS_HASH);
  assert.equal(built.counterpartiesHash, COUNTERPARTIES_HASH);
  assert.equal(built.encoding, `0x${POLICY_WORDS}`);
  assert.equal(hexToBytes(built.encoding).length, 11 * 32);
  assert.equal(built.policyHash, keccakHex(POLICY_WORDS));
  assert.equal(hashPqPolicyConfig(policy), built.policyHash);
  assert.equal(hashPqPolicyAssetCaps(policy.assetCaps), CAPS_HASH);
  assert.equal(hashPqPolicyCounterparties(policy.counterparties, policy.assetCaps), COUNTERPARTIES_HASH);
  assert.equal(hashPqPolicyCounterparties([], policy.assetCaps), keccakHex(W(0x20) + W(0)));
  assert.deepEqual(built.config, {
    entryPoint: ENTRY,
    aggregator: AGG,
    schemeId: 1,
    signerCount: 2,
    maxFeeWei: 10n ** 16n,
    largeSpendDelay: BigInt(DELAY),
    assetCaps: [
      { token: ZERO_ADDR, dailyCap: ETH },
      { token: ERC20_A, dailyCap: 1_000n },
    ],
    counterparties: [
      { token: ZERO_ADDR, action: NATIVE, counterparty: PAYEE, dailyCap: ETH / 2n },
      { token: ERC20_A, action: APPROVE, counterparty: SPENDER, dailyCap: 300n },
      { token: ERC20_A, action: TRANSFER, counterparty: PAYEE, dailyCap: 800n },
    ],
  });
  assert.equal(hashPqPolicyConfig(built.config), built.policyHash, "the canonical form round-trips");
});

test("number, bigint, checksum and byte spellings of one policy give one commitment", () => {
  const spelled: PqPolicyConfigParams = {
    ...policy,
    entryPoint: "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
    schemeId: 1n,
    signerCount: 2n,
    largeSpendDelay: BigInt(DELAY),
    counterparties: [
      { token: ZERO_ADDR, action: new Uint8Array(4), counterparty: CHECKSUMMED, dailyCap: ETH / 2n },
      { token: ERC20_A, action: hexToBytes(APPROVE), counterparty: SPENDER.toUpperCase().replace("0X", "0x"), dailyCap: 300 },
      { token: ERC20_A, action: TRANSFER, counterparty: PAYEE, dailyCap: 800 },
    ],
  };
  assert.equal(hashPqPolicyConfig(spelled), hashPqPolicyConfig(policy));
});

test("changing any field of the policy changes its commitment", () => {
  const mutations: Record<keyof PqPolicyConfigParams, unknown> = {
    entryPoint: OTHER,
    aggregator: OTHER,
    schemeId: 1,
    signerCount: 1,
    maxFeeWei: 10n ** 16n + 1n,
    largeSpendDelay: DELAY + 1,
    assetCaps: [
      { token: ZERO_ADDR, dailyCap: ETH + 1n },
      { token: ERC20_A, dailyCap: 1_000n },
    ],
    counterparties: [
      { token: ZERO_ADDR, action: NATIVE, counterparty: PAYEE, dailyCap: ETH / 2n - 1n },
      { token: ERC20_A, action: APPROVE, counterparty: SPENDER, dailyCap: 300n },
      { token: ERC20_A, action: TRANSFER, counterparty: PAYEE, dailyCap: 800n },
    ],
  };
  const hashes = new Set([hashPqPolicyConfig(policy)]);
  for (const [field, value] of Object.entries(mutations)) {
    if (field === "schemeId") continue; // the only admitted scheme
    hashes.add(hashPqPolicyConfig(withPolicy({ [field]: value })));
  }
  assert.equal(hashes.size, 1 + Object.keys(mutations).length - 1);
});

test("a policy that breaks a rule is a CommitmentError", () => {
  const entries = policy.counterparties as readonly PqPolicyCounterpartyParams[];
  const [native, approve, transfer] = entries as [PqPolicyCounterpartyParams, PqPolicyCounterpartyParams, PqPolicyCounterpartyParams];
  const bad: Array<[string, PqPolicyConfigParams]> = [
    ["zero entryPoint", withPolicy({ entryPoint: ZERO_ADDR })],
    ["zero aggregator", withPolicy({ aggregator: ZERO_ADDR })],
    ["aggregator is the EntryPoint", withPolicy({ aggregator: ENTRY })],
    ["reserved scheme 2", withPolicy({ schemeId: 2 })],
    ["scheme 0", withPolicy({ schemeId: 0 })],
    ["no signers", withPolicy({ signerCount: 0 })],
    ["three signers", withPolicy({ signerCount: 3 })],
    ["zero fee ceiling", withPolicy({ maxFeeWei: 0 })],
    ["zero timelock", withPolicy({ largeSpendDelay: 0 })],
    ["no asset cap", withPolicy({ assetCaps: [] })],
    ["unsorted asset caps", withPolicy({ assetCaps: [{ token: ERC20_A, dailyCap: 1_000n }, { token: ZERO_ADDR, dailyCap: ETH }] })],
    ["duplicate asset caps", withPolicy({ assetCaps: [{ token: ZERO_ADDR, dailyCap: ETH }, { token: ZERO_ADDR, dailyCap: ETH }] })],
    ["zero asset cap", withPolicy({ assetCaps: [{ token: ZERO_ADDR, dailyCap: 0 }, { token: ERC20_A, dailyCap: 1_000n }] })],
    ["zero counterparty", withCounterparties([{ ...native, counterparty: ZERO_ADDR }, approve, transfer])],
    ["zero counterparty cap", withCounterparties([{ ...native, dailyCap: 0 }, approve, transfer])],
    ["counterparty cap above the asset cap", withCounterparties([{ ...native, dailyCap: ETH + 1n }, approve, transfer])],
    ["token without an asset cap", withCounterparties([native, approve, transfer, { token: ERC20_B, action: TRANSFER, counterparty: PAYEE, dailyCap: 1n }])],
    ["unsorted counterparties", withCounterparties([native, transfer, approve])],
    ["duplicate counterparties", withCounterparties([native, approve, approve, transfer])],
    ["native token with an ERC-20 action", withCounterparties([{ ...native, action: TRANSFER }, approve, transfer])],
    ["ERC-20 token with the native action", withCounterparties([native, { ...approve, action: NATIVE }, transfer])],
    ["transferFrom is not an action", withCounterparties([native, { ...approve, action: "0x23b872dd" }, transfer])],
  ];
  for (const [label, config] of bad) {
    assert.throws(() => validatePqPolicyConfig(config), CommitmentError, label);
    assert.throws(() => buildPqPolicyConfig(config), CommitmentError, label);
  }
});

test("an unlimited ERC-20 approval cap is refused, an unlimited transfer cap is not", () => {
  const unlimited = withPolicy({
    assetCaps: [{ token: ZERO_ADDR, dailyCap: ETH }, { token: ERC20_A, dailyCap: UINT256_MAX }],
    counterparties: [
      { token: ERC20_A, action: APPROVE, counterparty: SPENDER, dailyCap: UINT256_MAX },
    ],
  });
  assert.throws(() => validatePqPolicyConfig(unlimited), CommitmentError);
  const bounded = withPolicy({
    assetCaps: [{ token: ZERO_ADDR, dailyCap: ETH }, { token: ERC20_A, dailyCap: UINT256_MAX }],
    counterparties: [
      { token: ERC20_A, action: APPROVE, counterparty: SPENDER, dailyCap: UINT256_MAX - 1n },
      { token: ERC20_A, action: TRANSFER, counterparty: PAYEE, dailyCap: UINT256_MAX },
    ],
  });
  assert.doesNotThrow(() => validatePqPolicyConfig(bounded));
});

test("a policy field of the wrong width or shape is a CodecError", () => {
  const tooMany = Array.from({ length: 33 }, (_, i) => ({ token: `0x${W(i + 1).slice(24)}`, dailyCap: 1n }));
  const bad: Array<[string, PqPolicyConfigParams]> = [
    ["timelock above uint40", withPolicy({ largeSpendDelay: 2n ** 40n })],
    ["negative fee ceiling", withPolicy({ maxFeeWei: -1n })],
    ["fee ceiling as text", withPolicy({ maxFeeWei: "1" })],
    ["scheme above uint8", withPolicy({ schemeId: 256 })],
    ["three-byte action", withCounterparties([{ ...(policy.counterparties[0] as object), action: "0x000000" }])],
    ["short counterparty", withCounterparties([{ ...(policy.counterparties[0] as object), counterparty: "0x1234" }])],
    ["bad checksum", withCounterparties([{ ...(policy.counterparties[0] as object), counterparty: CHECKSUMMED.replace("aA", "Aa") }])],
    ["asset caps not an array", withPolicy({ assetCaps: { token: ZERO_ADDR, dailyCap: 1n } })],
    ["33 asset caps", withPolicy({ assetCaps: tooMany, counterparties: [] })],
    ["unknown field", withPolicy({ extra: 1 })],
    ["unknown counterparty field", withCounterparties([{ ...(policy.counterparties[0] as object), note: "x" }])],
  ];
  for (const [label, config] of bad) {
    assert.throws(() => buildPqPolicyConfig(config), CodecError, label);
  }
  // 32 asset caps are accepted.
  assert.doesNotThrow(() => buildPqPolicyConfig(withPolicy({ assetCaps: tooMany.slice(0, 32), counterparties: [] })));
});

test("policy input must be plain data: accessors, class instances, symbols and prototype pollution are refused", () => {
  let invoked = false;
  const withGetter = { ...policy };
  Object.defineProperty(withGetter, "maxFeeWei", {
    enumerable: true,
    get() {
      invoked = true;
      return 1n;
    },
  });
  assert.throws(() => buildPqPolicyConfig(withGetter), CodecError, "getter");

  class Cap {
    readonly token = ZERO_ADDR;
    readonly dailyCap = ETH;
  }
  assert.throws(() => buildPqPolicyConfig(withPolicy({ assetCaps: [new Cap(), policy.assetCaps[1]] })), CodecError, "class instance");
  const proto = JSON.parse(`{"__proto__": {"dailyCap": "1"}, "token": "${ZERO_ADDR}", "dailyCap": 1}`) as unknown;
  assert.throws(() => buildPqPolicyConfig(withPolicy({ assetCaps: [proto] })), CodecError, "own __proto__ key");
  assert.throws(() => buildPqPolicyConfig({ ...policy, [Symbol("x")]: 1 } as PqPolicyConfigParams), CodecError, "symbol");
  const extra = [...policy.counterparties];
  Object.defineProperty(extra, "note", { value: 1, enumerable: false });
  assert.throws(() => buildPqPolicyConfig(withCounterparties(extra)), CodecError, "array with an extra key");
  const accessorEntry = [...policy.counterparties];
  Object.defineProperty(accessorEntry, 0, {
    enumerable: true,
    get() {
      invoked = true;
      return policy.counterparties[0];
    },
  });
  assert.throws(() => buildPqPolicyConfig(withCounterparties(accessorEntry)), CodecError, "array accessor");

  const { largeSpendDelay: _omitted, ...partial } = policy;
  Object.defineProperty(Object.prototype, "largeSpendDelay", {
    configurable: true,
    get() {
      invoked = true;
      return DELAY;
    },
  });
  try {
    assert.throws(() => buildPqPolicyConfig(partial as PqPolicyConfigParams), CodecError, "polluted prototype");
  } finally {
    Reflect.deleteProperty(Object.prototype, "largeSpendDelay");
  }
  assert.equal(invoked, false, "no accessor is ever invoked");

  const bare = Object.assign(Object.create(null) as object, policy) as PqPolicyConfigParams;
  assert.equal(hashPqPolicyConfig(bare), hashPqPolicyConfig(policy));
});

// ---------------------------------------------------------------------------------------------------------------
// Rolling 24-hour caps.
// ---------------------------------------------------------------------------------------------------------------

const nativeSpend = (amount: bigint): PqPolicySpendParams => ({ token: ZERO_ADDR, action: NATIVE, counterparty: PAYEE, amount });
const erc20 = (action: Hex, counterparty: string, amount: bigint, token: string = ERC20_A): PqPolicySpendParams => ({
  token,
  action,
  counterparty,
  amount,
});
const at = (spend: PqPolicySpendParams, timestamp: number): PqPolicySpendRecordParams => ({ ...spend, timestamp });
const evaluate = (
  spend: PqPolicySpendParams,
  history: readonly PqPolicySpendRecordParams[] = [],
  extra: Partial<EvaluatePqPolicySpendParams> = {},
) => evaluatePqPolicySpend({ policy, spend, history, now: NOW, ...extra });

test("an allowed native spend reports its window and remaining caps", () => {
  assert.deepEqual(evaluate(nativeSpend((4n * ETH) / 10n)), {
    allowed: true,
    windowStart: BigInt(NOW - 86_399),
    assetSpent: 0n,
    assetCap: ETH,
    assetRemaining: ETH,
    counterpartySpent: 0n,
    counterpartyCap: ETH / 2n,
    counterpartyRemaining: ETH / 2n,
    requiresLargeSpend: false,
  });
  assert.equal(evaluatePqPolicySpend({ policy, spend: nativeSpend(1n), history: [], now: 10 }).windowStart, 0n);
});

test("a spend exactly at the counterparty cap is allowed and one wei more needs a large spend", () => {
  const history = [at(nativeSpend((3n * ETH) / 10n), NOW - 100)];
  const exact = evaluate(nativeSpend((2n * ETH) / 10n), history);
  assert.equal(exact.allowed, true);
  assert.equal(exact.counterpartySpent, (3n * ETH) / 10n);
  assert.equal(exact.counterpartyRemaining, (2n * ETH) / 10n);
  assert.equal("reason" in exact, false);
  const over = evaluate(nativeSpend((2n * ETH) / 10n + 1n), history);
  assert.equal(over.allowed, false);
  assert.equal(over.reason, "COUNTERPARTY_CAP_EXCEEDED");
  assert.equal(over.requiresLargeSpend, true);
});

test("the window is rolling: a spend counts for exactly 24 hours", () => {
  const half = nativeSpend(ETH / 2n);
  assert.equal(evaluate(nativeSpend(ETH / 2n), [at(half, NOW - 86_400)]).allowed, true, "24 hours ago no longer counts");
  const inside = evaluate(nativeSpend(1n), [at(half, NOW - 86_399)]);
  assert.equal(inside.allowed, false, "one second later still counts");
  assert.equal(inside.reason, "COUNTERPARTY_CAP_EXCEEDED");
  assert.equal(evaluate(nativeSpend(1n), [at(half, NOW)]).allowed, false, "the current second counts");
  assert.throws(() => evaluate(nativeSpend(1n), [at(half, NOW + 1)]), CommitmentError, "a record from the future");
  // Records of other assets and other counterparties do not count against this counterparty.
  const unrelated = evaluate(nativeSpend(ETH / 2n), [at(erc20(TRANSFER, PAYEE, 800n), NOW - 1)]);
  assert.equal(unrelated.allowed, true);
  assert.equal(unrelated.assetSpent, 0n);
});

test("the asset cap counts every action of the token, approvals included", () => {
  const history = [at(erc20(TRANSFER, PAYEE, 800n), NOW - 10), at(erc20(APPROVE, SPENDER, 200n), NOW - 5)];
  const capped = evaluate(erc20(APPROVE, SPENDER, 1n), history);
  assert.equal(capped.allowed, false);
  assert.equal(capped.reason, "ASSET_CAP_EXCEEDED");
  assert.equal(capped.assetSpent, 1_000n);
  assert.equal(capped.assetRemaining, 0n);
  assert.equal(capped.counterpartySpent, 200n);
  assert.equal(capped.requiresLargeSpend, true);

  const approved = [at(erc20(APPROVE, SPENDER, 300n), NOW - 1)];
  assert.equal(evaluate(erc20(TRANSFER, PAYEE, 700n), approved).allowed, true);
  const over = evaluate(erc20(TRANSFER, PAYEE, 701n), approved);
  assert.equal(over.reason, "ASSET_CAP_EXCEEDED");
});

test("ERC-20 approvals are capped per spender and unlisted spenders are refused", () => {
  assert.equal(evaluate(erc20(APPROVE, SPENDER, 300n)).allowed, true);
  const over = evaluate(erc20(APPROVE, SPENDER, 301n));
  assert.equal(over.reason, "COUNTERPARTY_CAP_EXCEEDED");
  assert.equal(over.requiresLargeSpend, true);
  const unlisted = evaluate(erc20(APPROVE, OTHER, 1n));
  assert.equal(unlisted.reason, "COUNTERPARTY_NOT_ALLOWED");
  assert.equal(unlisted.counterpartyCap, 0n);
  assert.equal(unlisted.requiresLargeSpend, false);
  // An approval is not a transfer: the transfer allowlist of the payee does not cover approving the payee.
  assert.equal(evaluate(erc20(APPROVE, PAYEE, 1n)).reason, "COUNTERPARTY_NOT_ALLOWED");
  const unknownAsset = evaluate(erc20(APPROVE, SPENDER, 1n, ERC20_B));
  assert.equal(unknownAsset.reason, "ASSET_NOT_ALLOWED");
  assert.equal(unknownAsset.assetCap, 0n);
  // A past revocation (an approval of zero) is a valid record that counts nothing.
  assert.equal(evaluate(erc20(APPROVE, SPENDER, 300n), [at(erc20(APPROVE, SPENDER, 0n), NOW - 1)]).allowed, true);
});

test("an emergency freeze blocks daily spends through its last second", () => {
  const frozen = evaluate(nativeSpend(1n), [], { frozenUntil: NOW });
  assert.equal(frozen.allowed, false);
  assert.equal(frozen.reason, "FROZEN");
  assert.equal(frozen.requiresLargeSpend, false);
  assert.equal(evaluate(nativeSpend(1n), [], { frozenUntil: NOW - 1 }).allowed, true);
});

test("the evaluator refuses malformed spends, history and time", () => {
  assert.throws(() => evaluate(nativeSpend(0n)), CommitmentError, "zero amount");
  assert.throws(() => evaluate(erc20(NATIVE, PAYEE, 1n)), CommitmentError, "native action on a token");
  assert.throws(() => evaluate({ ...nativeSpend(1n), counterparty: ZERO_ADDR }), CommitmentError, "zero counterparty");
  assert.throws(() => evaluate(nativeSpend(1n), [], { now: 2n ** 64n }), CodecError, "now above uint64");
  assert.throws(() => evaluate(nativeSpend(1n), [], { frozenUntil: 2n ** 40n }), CodecError, "freeze above uint40");
  assert.throws(() => evaluate({ ...nativeSpend(1n), extra: 1 } as PqPolicySpendParams), CodecError, "unknown spend field");
  assert.throws(() => evaluate(nativeSpend(1n), [{ ...nativeSpend(1n) } as PqPolicySpendRecordParams]), CodecError, "record without time");
  const huge = new Array<PqPolicySpendRecordParams>(PQ_POLICY_MAX_HISTORY + 1).fill(at(nativeSpend(1n), NOW - 1));
  assert.throws(() => evaluate(nativeSpend(1n), huge), CodecError, "history above the bound");
  assert.throws(() => evaluate(nativeSpend(1n), [], { policy: withPolicy({ schemeId: 2 }) }), CommitmentError, "invalid policy");
});

// ---------------------------------------------------------------------------------------------------------------
// The fee ceiling.
// ---------------------------------------------------------------------------------------------------------------

const GWEI = 10n ** 9n;
const fee: PqPolicyFeeParams = {
  verificationGasLimit: 1_000_000,
  callGasLimit: 1_000_000,
  preVerificationGas: 100_000,
  maxFeePerGas: GWEI,
  maxFeeWei: 2_100_000n * GWEI,
};

test("the fee ceiling bounds (verification + call + preVerification gas) * maxFeePerGas, inclusive", () => {
  assert.deepEqual(evaluatePqPolicyFee(fee), { requiredFeeWei: 2_100_000n * GWEI, maxFeeWei: 2_100_000n * GWEI, allowed: true });
  assert.deepEqual(evaluatePqPolicyFee({ ...fee, maxFeePerGas: GWEI + 1n }), {
    requiredFeeWei: 2_100_000n * (GWEI + 1n),
    maxFeeWei: 2_100_000n * GWEI,
    allowed: false,
    reason: "FEE_CAP_EXCEEDED",
  });
  assert.equal(evaluatePqPolicyFee({ ...fee, maxFeeWei: 2_100_000n * GWEI - 1n }).allowed, false);
  assert.equal(evaluatePqPolicyFee({ ...fee, maxFeePerGas: 0 }).requiredFeeWei, 0n);
});

test("the fee test never overflows: the largest limits are exact and refused", () => {
  const result = evaluatePqPolicyFee({
    verificationGasLimit: UINT128_MAX,
    callGasLimit: UINT128_MAX,
    preVerificationGas: UINT256_MAX,
    maxFeePerGas: UINT128_MAX,
    maxFeeWei: UINT256_MAX,
  });
  assert.equal(result.requiredFeeWei, (2n * UINT128_MAX + UINT256_MAX) * UINT128_MAX);
  assert.ok(result.requiredFeeWei > UINT256_MAX);
  assert.equal(result.allowed, false);
  assert.equal(result.reason, "FEE_CAP_EXCEEDED");
});

test("fee inputs out of width, of the wrong type or with a zero ceiling are refused", () => {
  const codec: Array<[string, unknown]> = [
    ["verificationGasLimit", 1n << 128n],
    ["callGasLimit", 1n << 128n],
    ["maxFeePerGas", 1n << 128n],
    ["preVerificationGas", 1n << 256n],
    ["maxFeeWei", 1n << 256n],
    ["callGasLimit", -1],
    ["maxFeePerGas", "1"],
    ["preVerificationGas", 1.5],
  ];
  for (const [field, value] of codec) {
    assert.throws(() => evaluatePqPolicyFee({ ...fee, [field]: value } as unknown as PqPolicyFeeParams), CodecError, `${field}=${String(value)}`);
  }
  assert.throws(() => evaluatePqPolicyFee({ ...fee, maxFeeWei: 0 }), CommitmentError);
  assert.throws(() => evaluatePqPolicyFee({ ...fee, extra: 1 } as unknown as PqPolicyFeeParams), CodecError);
});

test("the fee of a user operation is read from its packed limits and a paymaster is refused", () => {
  const userOp: PackedUserOperation = {
    sender: PAYEE as Address,
    nonce: 0n,
    initCode: "0x",
    callData: "0x",
    accountGasLimits: packAccountGasLimits(1_000_000, 1_000_000),
    preVerificationGas: 100_000n,
    gasFees: packGasFees(10n ** 12n, GWEI),
    paymasterAndData: "0x",
    signature: "0x",
  };
  assert.deepEqual(evaluatePqPolicyUserOpFee({ userOp, maxFeeWei: fee.maxFeeWei }), evaluatePqPolicyFee(fee));
  const over = evaluatePqPolicyUserOpFee({ userOp: { ...userOp, gasFees: packGasFees(0, GWEI + 1n) }, maxFeeWei: fee.maxFeeWei });
  assert.equal(over.reason, "FEE_CAP_EXCEEDED");
  assert.throws(
    () => evaluatePqPolicyUserOpFee({ userOp: { ...userOp, paymasterAndData: `0x${"11".repeat(52)}` }, maxFeeWei: fee.maxFeeWei }),
    CommitmentError,
  );
  assert.throws(() => evaluatePqPolicyUserOpFee({ userOp: { ...userOp, gasFees: "0x01" }, maxFeeWei: fee.maxFeeWei }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// Call classification.
// ---------------------------------------------------------------------------------------------------------------

test("classifyPqPolicyCall reads native payments, ERC-20 transfers and approvals", () => {
  assert.deepEqual(classifyPqPolicyCall({ target: CHECKSUMMED, value: 5n, data: "0x" }), {
    token: ZERO_ADDR,
    action: NATIVE,
    counterparty: PAYEE,
    amount: 5n,
  });
  assert.deepEqual(classifyPqPolicyCall({ target: ERC20_A, value: 0, data: `0xa9059cbb${A(PAYEE)}${W(7)}` }), {
    token: ERC20_A,
    action: TRANSFER,
    counterparty: PAYEE,
    amount: 7n,
  });
  assert.deepEqual(classifyPqPolicyCall({ target: ERC20_A, value: 0, data: `0x095ea7b3${A(SPENDER)}${W(UINT256_MAX)}` }), {
    token: ERC20_A,
    action: APPROVE,
    counterparty: SPENDER,
    amount: UINT256_MAX,
  });
});

test("classifyPqPolicyCall refuses every other call", () => {
  const transfer = `0xa9059cbb${A(PAYEE)}${W(7)}`;
  const refused: Array<[string, { target: string; value: bigint; data: string }]> = [
    ["no value and no data", { target: PAYEE, value: 0n, data: "0x" }],
    ["value with data", { target: ERC20_A, value: 1n, data: transfer }],
    ["67 bytes", { target: ERC20_A, value: 0n, data: transfer.slice(0, -2) }],
    ["69 bytes", { target: ERC20_A, value: 0n, data: `${transfer}00` }],
    ["transferFrom", { target: ERC20_A, value: 0n, data: `0x23b872dd${A(PAYEE)}${W(7)}` }],
    ["zero counterparty", { target: ERC20_A, value: 0n, data: `0xa9059cbb${A(ZERO_ADDR)}${W(7)}` }],
    ["zero target", { target: ZERO_ADDR, value: 1n, data: "0x" }],
  ];
  for (const [label, call] of refused) {
    assert.throws(() => classifyPqPolicyCall(call as never), CommitmentError, label);
  }
  const dirty = `0xa9059cbb01${A(PAYEE).slice(2)}${W(7)}`;
  assert.throws(() => classifyPqPolicyCall({ target: ERC20_A, value: 0, data: dirty as Hex }), CodecError, "dirty address word");
});

// ---------------------------------------------------------------------------------------------------------------
// Calldata.
// ---------------------------------------------------------------------------------------------------------------

const daily: PqDailySpendParams = { token: ERC20_A, action: TRANSFER, counterparty: PAYEE, amount: 7n, nonce: 3n, validUntil: NOW };

test("dailySpend calldata is six static words and round-trips", () => {
  const calldata = encodePqDailySpendCalldata(daily);
  assert.equal(
    calldata,
    `0x${D(selector(PQ_POLICY_SIGNATURES.dailySpend))}${A(ERC20_A)}${R("a9059cbb")}${A(PAYEE)}${W(7)}${W(3)}${W(NOW)}`,
  );
  assert.deepEqual(decodePqPolicyCalldata(calldata), {
    method: "dailySpend",
    args: { token: ERC20_A, action: TRANSFER, counterparty: PAYEE, amount: 7n, nonce: 3n, validUntil: BigInt(NOW) },
  });
  const native = encodePqDailySpendCalldata({ ...daily, token: ZERO_ADDR, action: NATIVE, amount: ETH });
  assert.equal(decodePqPolicyCalldata(native).method, "dailySpend");
  assert.equal(native.slice(2 + 8 + 64, 2 + 8 + 128), "0".repeat(64), "the native action is a zero word");
});

test("dailySpend refuses bad deadlines, nonces and amounts", () => {
  assert.throws(() => encodePqDailySpendCalldata({ ...daily, validUntil: 0 }), CommitmentError, "no expiry");
  assert.throws(() => encodePqDailySpendCalldata({ ...daily, validUntil: 2n ** 40n }), CodecError, "expiry above uint40");
  assert.throws(() => encodePqDailySpendCalldata({ ...daily, nonce: 2n ** 64n }), CodecError, "nonce above uint64");
  assert.throws(() => encodePqDailySpendCalldata({ ...daily, amount: 0 }), CommitmentError, "zero amount");
  assert.throws(() => encodePqDailySpendCalldata({ ...daily, action: NATIVE }), CommitmentError, "native action on a token");
  assert.throws(() => encodePqDailySpendCalldata({ ...daily, counterparty: ZERO_ADDR }), CommitmentError, "zero counterparty");
  // validUntil is inclusive: a spend at its last second is still valid.
  assert.doesNotThrow(() => encodePqDailySpendCalldata(daily, { now: NOW }));
  assert.throws(() => encodePqDailySpendCalldata(daily, { now: NOW + 1 }), CommitmentError, "expired");
  assert.throws(() => encodePqDailySpendCalldata(daily, { now: NOW, extra: 1 } as never), CodecError, "unknown option");
  assert.equal(2n ** 40n - 1n > BigInt(NOW), true);
  assert.doesNotThrow(() => encodePqDailySpendCalldata({ ...daily, validUntil: 2n ** 40n - 1n, nonce: 2n ** 64n - 1n }));
});

const proposal: PqProposeLargeSpendParams = {
  token: ZERO_ADDR,
  action: NATIVE,
  counterparty: PAYEE,
  amount: 5n * ETH,
  executeAfter: NOW + DELAY,
  expiresAt: NOW + DELAY + 86_400,
  salt: `0x${"5a".repeat(32)}`,
};

test("proposeLargeSpend calldata round-trips and enforces the timelock", () => {
  const calldata = encodePqProposeLargeSpendCalldata(proposal, { now: NOW, largeSpendDelay: DELAY });
  assert.equal(
    calldata,
    `0x${D(selector(PQ_POLICY_SIGNATURES.proposeLargeSpend))}${A(ZERO_ADDR)}${W(0)}${A(PAYEE)}${W(5n * ETH)}${W(NOW + DELAY)}${W(
      NOW + DELAY + 86_400,
    )}${"5a".repeat(32)}`,
  );
  assert.deepEqual(decodePqPolicyCalldata(calldata), {
    method: "proposeLargeSpend",
    args: {
      token: ZERO_ADDR,
      action: NATIVE,
      counterparty: PAYEE,
      amount: 5n * ETH,
      executeAfter: BigInt(NOW + DELAY),
      expiresAt: BigInt(NOW + DELAY + 86_400),
      salt: `0x${"5a".repeat(32)}`,
    },
  });
  assert.throws(
    () => encodePqProposeLargeSpendCalldata({ ...proposal, executeAfter: NOW + DELAY - 1 }, { now: NOW, largeSpendDelay: DELAY }),
    CommitmentError,
    "inside the timelock",
  );
  assert.throws(() => encodePqProposeLargeSpendCalldata({ ...proposal, executeAfter: NOW }, { now: NOW }), CommitmentError, "not in the future");
  assert.throws(() => encodePqProposeLargeSpendCalldata(proposal, { largeSpendDelay: DELAY }), CodecError, "delay without now");
  assert.throws(() => encodePqProposeLargeSpendCalldata({ ...proposal, expiresAt: NOW + DELAY }), CommitmentError, "empty window");
  assert.throws(() => encodePqProposeLargeSpendCalldata({ ...proposal, executeAfter: 0 }), CommitmentError, "zero start");
  assert.throws(() => encodePqProposeLargeSpendCalldata({ ...proposal, expiresAt: 2n ** 40n }), CodecError, "expiry above uint40");
  assert.throws(() => encodePqProposeLargeSpendCalldata({ ...proposal, salt: "0x5a" }), CodecError, "short salt");
  assert.doesNotThrow(() => encodePqProposeLargeSpendCalldata(proposal));
});

test("a large spend proposal id binds the account, the chain and every argument", () => {
  const account = `0x${"ac".repeat(20)}`;
  const id = hashPqLargeSpendProposal({ ...proposal, account, chainId: 8453 });
  const expected = keccakHex(
    D(keccakText("glaux.pq-policy.large-spend.v1")) + A(account) + W(8453) + A(ZERO_ADDR) + R("00000000") + A(PAYEE) +
    W(5n * ETH) + W(NOW + DELAY) + W(NOW + DELAY + 86_400) + "5a".repeat(32),
  );
  assert.equal(id, expected);
  assert.notEqual(hashPqLargeSpendProposal({ ...proposal, account: OTHER, chainId: 8453 }), id);
  assert.notEqual(hashPqLargeSpendProposal({ ...proposal, account, chainId: 1 }), id);
  assert.notEqual(hashPqLargeSpendProposal({ ...proposal, account, chainId: 8453, amount: 5n * ETH + 1n }), id);
  assert.notEqual(hashPqLargeSpendProposal({ ...proposal, account, chainId: 8453, salt: `0x${"5b".repeat(32)}` }), id);
  assert.throws(() => hashPqLargeSpendProposal({ ...proposal, account, chainId: 0 }), CommitmentError);
  assert.throws(() => hashPqLargeSpendProposal({ ...proposal, account: ZERO_ADDR, chainId: 1 }), CommitmentError);
});

test("a proposal is pending, then executable through expiresAt, then expired", () => {
  const window = { executeAfter: 100, expiresAt: 200 };
  assert.equal(pqLargeSpendStatus({ ...window, now: 99 }), "pending");
  assert.equal(pqLargeSpendStatus({ ...window, now: 100 }), "executable");
  assert.equal(pqLargeSpendStatus({ ...window, now: 200 }), "executable");
  assert.equal(pqLargeSpendStatus({ ...window, now: 201 }), "expired");
  assert.throws(() => pqLargeSpendStatus({ executeAfter: 200, expiresAt: 200, now: 1 }), CommitmentError);
  assert.throws(() => pqLargeSpendStatus({ executeAfter: 0, expiresAt: 200, now: 1 }), CommitmentError);
});

test("execute, cancel, freeze and revoke calldata round-trip", () => {
  const id: Hex = `0x${"77".repeat(32)}`;
  const execute = encodePqExecuteLargeSpendCalldata(id);
  assert.equal(execute, `0x${D(selector(PQ_POLICY_SIGNATURES.executeLargeSpend))}${D(id)}`);
  assert.deepEqual(decodePqPolicyCalldata(execute), { method: "executeLargeSpend", args: { proposalId: id } });
  const cancel = encodePqCancelLargeSpendCalldata(hexToBytes(id));
  assert.equal(cancel, `0x${D(selector(PQ_POLICY_SIGNATURES.cancelLargeSpend))}${D(id)}`);
  assert.deepEqual(decodePqPolicyCalldata(cancel), { method: "cancelLargeSpend", args: { proposalId: id } });

  const freeze = encodePqEmergencyFreezeCalldata(NOW + 3_600, { now: NOW });
  assert.equal(freeze, `0x${D(selector(PQ_POLICY_SIGNATURES.emergencyFreeze))}${W(NOW + 3_600)}`);
  assert.deepEqual(decodePqPolicyCalldata(freeze), { method: "emergencyFreeze", args: { frozenUntil: BigInt(NOW + 3_600) } });

  const revoke = encodePqRevokeDailyAllowanceCalldata({ token: ERC20_A, spender: SPENDER });
  assert.equal(revoke, `0x${D(selector(PQ_POLICY_SIGNATURES.revokeDailyAllowance))}${A(ERC20_A)}${A(SPENDER)}`);
  assert.deepEqual(decodePqPolicyCalldata(revoke), { method: "revokeDailyAllowance", args: { token: ERC20_A, spender: SPENDER } });
});

test("execute, cancel, freeze and revoke refuse zero and out-of-range arguments", () => {
  const zero: Hex = `0x${"00".repeat(32)}`;
  assert.throws(() => encodePqExecuteLargeSpendCalldata(zero), CommitmentError);
  assert.throws(() => encodePqCancelLargeSpendCalldata(zero), CommitmentError);
  assert.throws(() => encodePqExecuteLargeSpendCalldata("0x77"), CodecError);
  assert.throws(() => decodePqPolicyCalldata(`0x${D(selector(PQ_POLICY_SIGNATURES.executeLargeSpend))}${D(zero)}`), CommitmentError);
  assert.throws(() => encodePqEmergencyFreezeCalldata(0), CommitmentError);
  assert.throws(() => encodePqEmergencyFreezeCalldata(2n ** 40n), CodecError);
  assert.throws(() => encodePqEmergencyFreezeCalldata(NOW, { now: NOW }), CommitmentError, "a freeze must end in the future");
  assert.throws(() => encodePqRevokeDailyAllowanceCalldata({ token: ERC20_A, spender: ZERO_ADDR }), CommitmentError);
  assert.throws(() => encodePqRevokeDailyAllowanceCalldata({ token: ZERO_ADDR, spender: SPENDER }), CommitmentError);
  assert.throws(() => encodePqRevokeDailyAllowanceCalldata({ token: ERC20_A, spender: SPENDER, amount: 0 } as never), CodecError);
});

test("the decoder refuses unknown selectors, wrong lengths and non-canonical words", () => {
  const calldata = encodePqDailySpendCalldata(daily);
  const cases: Array<[string, Hex, typeof CodecError | typeof CommitmentError]> = [
    ["unknown selector", `0xdeadbeef${W(0)}`, CodecError],
    ["shorter than a selector", "0x0102", CodecError],
    ["trailing byte", `${calldata}00` as Hex, CodecError],
    ["truncated", calldata.slice(0, -2) as Hex, CodecError],
    ["dirty token word", withByte(calldata, 4, 1), CodecError],
    ["dirty action word", withByte(calldata, 4 + 32 + 4, 1), CodecError],
    ["dirty counterparty word", withByte(calldata, 4 + 64 + 11, 1), CodecError],
    ["dirty nonce word", withByte(calldata, 4 + 4 * 32 + 23, 1), CodecError],
    ["dirty validUntil word", withByte(calldata, 4 + 5 * 32 + 26, 1), CodecError],
    ["zero amount", withWord(calldata, 4 + 3 * 32, 0n), CommitmentError],
    ["zero validUntil", withWord(calldata, 4 + 5 * 32, 0n), CommitmentError],
    ["native token with transfer", withWord(calldata, 4, 0n), CommitmentError],
  ];
  for (const [label, data, error] of cases) {
    assert.throws(() => decodePqPolicyCalldata(data), error, label);
  }
  assert.throws(() => decodePqPolicyCalldata(42 as never), GlauxError);
});
