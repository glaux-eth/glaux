// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  ABI_VALIDATE_USER_OP,
  CodecError,
  CommitmentError,
  ERR_NO_MODULE,
  ERR_OVERFLOW,
  GlauxError,
  PQ_POLICY_ACTION_SELECTORS,
  PQ_POLICY_ACTION_SIGNATURES,
  PQ_POLICY_APPROVE_SELECTOR,
  PQ_POLICY_AUTHORITY_TAG,
  PQ_POLICY_DOMAIN_NAME,
  PQ_POLICY_DOMAIN_SEPARATOR,
  PQ_POLICY_DOMAIN_VERSION,
  PQ_POLICY_ERROR_SELECTORS,
  PQ_POLICY_ERROR_SIGNATURES,
  PQ_POLICY_EVENT_SIGNATURES,
  PQ_POLICY_EVENT_TOPICS,
  PQ_POLICY_FEE_RING_TAG,
  PQ_POLICY_FROZEN_TAG,
  PQ_POLICY_GENERATION_TAG,
  PQ_POLICY_MAX_CALLS,
  PQ_POLICY_MAX_CAP,
  PQ_POLICY_MAX_DELAY,
  PQ_POLICY_MAX_RULES,
  PQ_POLICY_MIN_DELAY,
  PQ_POLICY_NATIVE_ASSET,
  PQ_POLICY_OPERATION_TYPE,
  PQ_POLICY_OPERATION_TYPEHASH,
  PQ_POLICY_QUEUE_TAG,
  PQ_POLICY_RESERVED_TIMESTAMP,
  PQ_POLICY_RING,
  PQ_POLICY_SELECTORS,
  PQ_POLICY_SIGNATURES,
  PQ_POLICY_TICKET_TAG,
  PQ_POLICY_TRANSFER_SELECTOR,
  PQ_POLICY_VALID_UNTIL_LENGTH,
  PQ_POLICY_VERIFIER_SELECTOR,
  PQ_POLICY_WINDOW,
  PQ_POLICY_WINDOW_TAG,
  buildPqPolicyDeployment,
  buildPqPolicyOperation,
  bytesToHex,
  checkPqPolicyOperation,
  classifyPqPolicyCall,
  decodePqPolicyActionCalldata,
  decodePqPolicyLargeSpend,
  decodePqPolicyRevert,
  decodePqPolicyRules,
  decodePqPolicyRulesCode,
  decodePqPolicySignature,
  decodePqPolicyState,
  decodePqPolicyUserOpCallData,
  decodePqPolicyWindowEntry,
  encodePqPolicyCalls,
  encodePqPolicyCancelLargeSpendCalldata,
  encodePqPolicyEmergencyFreezeCalldata,
  encodePqPolicyExecuteLargeSpendCalldata,
  encodePqPolicyHashOperationCalldata,
  encodePqPolicyLargeSpendQueryCalldata,
  encodePqPolicyOperationDigestCalldata,
  encodePqPolicyProposeLargeSpendCalldata,
  encodePqPolicyRules,
  encodePqPolicySetAuthorityCalldata,
  encodePqPolicySignature,
  encodePqPolicySpendCalldata,
  encodePqPolicyUnfreezeCalldata,
  encodePqPolicyUserOpCallData,
  encodePqPolicyVerifierCalldata,
  evaluatePqPolicyFee,
  evaluatePqPolicyUserOpFee,
  hashPqPolicyCalls,
  hashPqPolicyGas,
  hashPqPolicyOperation,
  hashPqPolicyOperationStruct,
  hexToBytes,
  isPqPolicyVerifierAcceptance,
  packAccountGasLimits,
  packGasFees,
  packPqPolicyWindowEntry,
  pqLargeSpendStatus,
  pqPolicyAuthoritySlot,
  pqPolicyEmergencyFeeRingSlots,
  pqPolicyFeeRingSlots,
  pqPolicyFrozenSlot,
  pqPolicyGenerationSlot,
  pqPolicyHeadroom,
  pqPolicyLargeSpendEta,
  pqPolicyQueueSlots,
  pqPolicyTicketSlot,
  pqPolicyValidationData,
  pqPolicyWindowSlots,
  simulatePqPolicyCalls,
  simulatePqPolicyFeeDebit,
  utf8ToBytes,
  validatePqPolicyConfig,
  validatePqPolicyRules,
  type Address,
  type Hex,
  type PackedUserOperation,
  type PqPolicyCallParams,
  type PqPolicyConfigParams,
  type PqPolicyFeeEntryParams,
  type PqPolicyFeeParams,
  type PqPolicyRuleParams,
  type PqPolicySimulation,
  type PqPolicyStateParams,
  type SimulatePqPolicyCallsParams,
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
const bytesTailHex = (hex: string): string => W(D(hex).length / 2) + R(D(hex));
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
const refusal = (error: string) => (thrown: unknown): boolean =>
  thrown instanceof CommitmentError && thrown.message.includes(`(${error})`);

const UINT256_MAX = (1n << 256n) - 1n;
const UINT128_MAX = (1n << 128n) - 1n;
const UINT48_MAX = (1n << 48n) - 1n;
const ETH = 10n ** 18n;
const GWEI = 10n ** 9n;
const NOW = 1_800_000_000;
const DELAY = 172_800;
const EXPIRY = 86_400;
const WINDOW = 86_400;
const RESERVED = (1n << 64n) - 1n;

const USER_OP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";
const CALLS = "(address,uint256,bytes)[]";
const EXEC: Hex = selector(`executeUserOp(${USER_OP},bytes32)`);

const ZERO_ADDR: Address = `0x${"00".repeat(20)}`;
const ZERO32: Hex = `0x${"00".repeat(32)}`;
const ACCOUNT: Address = `0x${"ac".repeat(20)}`;
const VERIFIER = `0x${"7f".repeat(20)}`;
const TOKEN: Address = `0x${"0a".repeat(20)}`;
const OTHER_TOKEN: Address = `0x${"0b".repeat(20)}`;
const CHECKSUMMED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const PAYEE = CHECKSUMMED.toLowerCase() as Address;
const SPENDER: Address = `0x${"bb".repeat(20)}`;
const OTHER: Address = `0x${"cc".repeat(20)}`;
const AUTHORITY: Hex = `0x${"a7".repeat(32)}`;

const rules: readonly PqPolicyRuleParams[] = [
  { asset: ZERO_ADDR, counterparty: ZERO_ADDR, dailyCap: ETH },
  { asset: ZERO_ADDR, counterparty: PAYEE, dailyCap: ETH / 2n },
  { asset: TOKEN, counterparty: ZERO_ADDR, dailyCap: 1_000n },
  { asset: TOKEN, counterparty: PAYEE, dailyCap: 800n },
  { asset: TOKEN, counterparty: SPENDER, dailyCap: 300n },
];
const config: PqPolicyConfigParams = {
  verifier: VERIFIER,
  maxFeeWei: 10n ** 16n,
  maxPeriodFeeWei: 10n ** 17n,
  delay: DELAY,
  expiry: EXPIRY,
};

const nat = (amount: bigint, to: string = PAYEE): PqPolicyCallParams => ({ target: to, value: amount, data: "0x" });
const xfer = (amount: bigint, to: string = PAYEE, token: string = TOKEN): PqPolicyCallParams => ({
  target: token,
  value: 0n,
  data: `0xa9059cbb${A(to)}${W(amount)}`,
});
const appr = (amount: bigint, to: string = SPENDER): PqPolicyCallParams => ({
  target: TOKEN,
  value: 0n,
  data: `0x095ea7b3${A(to)}${W(amount)}`,
});

/** One `PolicyCall` tuple and an array of them, written by hand. */
const tupleHex = (call: PqPolicyCallParams): string => A(call.target) + W(call.value) + W(0x60) + bytesTailHex(call.data as string);
function arrayHex(calls: readonly PqPolicyCallParams[]): string {
  const tuples = calls.map(tupleHex);
  let offset = 32 * calls.length;
  const offsets = tuples.map((tuple) => {
    const at = offset;
    offset += tuple.length / 2;
    return W(at);
  });
  return W(calls.length) + offsets.join("") + tuples.join("");
}

// ---------------------------------------------------------------------------------------------------------------
// Constants, tags and selectors.
// ---------------------------------------------------------------------------------------------------------------

test("the constants and storage tags mirror GlauxPqPolicyModule", () => {
  assert.equal(PQ_POLICY_WINDOW, 86_400);
  assert.equal(PQ_POLICY_RESERVED_TIMESTAMP, RESERVED);
  assert.equal(PQ_POLICY_RING, 8);
  assert.equal(PQ_POLICY_MAX_RULES, 32);
  assert.equal(PQ_POLICY_MAX_CALLS, 8);
  assert.equal(PQ_POLICY_MIN_DELAY, 3600);
  assert.equal(PQ_POLICY_MAX_DELAY, 30 * 24 * 3600);
  assert.equal(PQ_POLICY_MAX_CAP, (1n << 192n) - 1n);
  assert.equal(PQ_POLICY_NATIVE_ASSET, ZERO_ADDR);
  assert.equal(PQ_POLICY_TRANSFER_SELECTOR, "0xa9059cbb");
  assert.equal(PQ_POLICY_APPROVE_SELECTOR, "0x095ea7b3");
  assert.equal(PQ_POLICY_VALID_UNTIL_LENGTH, 6);
  assert.equal(PQ_POLICY_AUTHORITY_TAG, keccakText("glaux.pqPolicy.authority"));
  assert.equal(PQ_POLICY_GENERATION_TAG, keccakText("glaux.pqPolicy.authorityGeneration"));
  assert.equal(PQ_POLICY_FROZEN_TAG, keccakText("glaux.pqPolicy.frozen"));
  assert.equal(PQ_POLICY_FEE_RING_TAG, keccakText("glaux.pqPolicy.feeRing"));
  assert.equal(PQ_POLICY_WINDOW_TAG, keccakText("glaux.pqPolicy.window"));
  assert.equal(PQ_POLICY_QUEUE_TAG, keccakText("glaux.pqPolicy.queue"));
  assert.equal(PQ_POLICY_TICKET_TAG, keccakText("glaux.pqPolicy.ticket"));
});

test("the EIP-712 type and domain match the constructor", () => {
  assert.equal(
    PQ_POLICY_OPERATION_TYPE,
    "PolicyOperation(address account,uint256 chainId,uint32 moduleEpoch,uint64 authorityGeneration," +
      "uint256 nonce,bytes32 callDataHash,bytes32 gasHash,bytes32 paymasterHash,uint48 validUntil)",
  );
  assert.equal(PQ_POLICY_OPERATION_TYPEHASH, keccakText(PQ_POLICY_OPERATION_TYPE));
  // `POLICY_OP_TYPEHASH` of the deployed module.
  assert.equal(PQ_POLICY_OPERATION_TYPEHASH, "0x633c00d8a49ae1eb15fb8fb49c7d8505e9cbca77282a39357af6372df8cf82c0");
  assert.equal(PQ_POLICY_DOMAIN_NAME, "GlauxPqPolicy");
  assert.equal(PQ_POLICY_DOMAIN_VERSION, "1");
  assert.equal(
    PQ_POLICY_DOMAIN_SEPARATOR,
    keccakHex(D(keccakText("EIP712Domain(string name,string version)")) + D(keccakText("GlauxPqPolicy")) + D(keccakText("1"))),
  );
});

test("the actions, entry points, views, verifier, errors and events have their canonical selectors", () => {
  assert.deepEqual({ ...PQ_POLICY_ACTION_SIGNATURES }, {
    spend: `spend(${CALLS})`,
    proposeLargeSpend: `proposeLargeSpend(${CALLS})`,
    executeLargeSpend: `executeLargeSpend(uint256,${CALLS})`,
    cancelLargeSpend: "cancelLargeSpend(uint256)",
    emergencyFreeze: "emergencyFreeze()",
  });
  for (const [name, signature] of Object.entries(PQ_POLICY_ACTION_SIGNATURES)) {
    assert.equal(PQ_POLICY_ACTION_SELECTORS[name as keyof typeof PQ_POLICY_ACTION_SELECTORS], selector(signature), name);
  }
  assert.deepEqual({ ...PQ_POLICY_SIGNATURES }, {
    validateUserOp: `validateUserOp(${USER_OP},bytes32,uint256)`,
    executeUserOp: `executeUserOp(${USER_OP},bytes32)`,
    setAuthority: "setAuthority(bytes32)",
    emergencyFreeze: "emergencyFreeze()",
    unfreeze: "unfreeze()",
    cancelLargeSpend: "cancelLargeSpend(uint256)",
    operationDigest: "operationDigest(uint256,bytes,bytes32,uint256,bytes32,bytes,uint48)",
    hashPolicyOperation: "hashPolicyOperation((address,uint256,uint32,uint64,uint256,bytes32,bytes32,bytes32,uint48))",
    policyState: "policyState()",
    largeSpend: "largeSpend(uint256)",
    installedRules: "installedRules()",
    WINDOW: "WINDOW()",
    RING: "RING()",
    MAX_RULES: "MAX_RULES()",
    MAX_CALLS: "MAX_CALLS()",
    MIN_DELAY: "MIN_DELAY()",
    MAX_DELAY: "MAX_DELAY()",
    POLICY_OP_TYPEHASH: "POLICY_OP_TYPEHASH()",
    POLICY_DOMAIN_SEPARATOR: "POLICY_DOMAIN_SEPARATOR()",
    VERIFIER: "VERIFIER()",
    MAX_FEE_WEI: "MAX_FEE_WEI()",
    MAX_PERIOD_FEE_WEI: "MAX_PERIOD_FEE_WEI()",
    DELAY: "DELAY()",
    EXPIRY: "EXPIRY()",
    RULES: "RULES()",
  });
  for (const [name, signature] of Object.entries(PQ_POLICY_SIGNATURES)) {
    assert.equal(PQ_POLICY_SELECTORS[name as keyof typeof PQ_POLICY_SELECTORS], selector(signature), name);
  }
  assert.equal(PQ_POLICY_SELECTORS.validateUserOp, ABI_VALIDATE_USER_OP);
  assert.equal(PQ_POLICY_SELECTORS.executeUserOp, EXEC);
  assert.equal(PQ_POLICY_SELECTORS.emergencyFreeze, PQ_POLICY_ACTION_SELECTORS.emergencyFreeze);
  assert.equal(PQ_POLICY_SELECTORS.cancelLargeSpend, PQ_POLICY_ACTION_SELECTORS.cancelLargeSpend);
  assert.equal(PQ_POLICY_VERIFIER_SELECTOR, selector("verifyPolicyOperation(bytes32,bytes32,bytes)"));
  assert.ok(Object.isFrozen(PQ_POLICY_SELECTORS) && Object.isFrozen(PQ_POLICY_ACTION_SELECTORS));

  assert.deepEqual(Object.keys(PQ_POLICY_ERROR_SIGNATURES), [
    "Unauthorized", "InvalidConfig", "InvalidOperation", "UnsupportedAction", "Frozen", "NotConfigured",
    "FeeCapExceeded", "InvalidTicket", "InvalidCalls", "UnsupportedCall", "NotAllowed", "ApprovalOutstanding",
    "WindowCapExceeded", "WindowFull", "UnknownSpend", "NotExecutable", "CallFailed", "InvalidAuthority",
    "Overflow", "NoModule",
  ]);
  assert.equal(PQ_POLICY_ERROR_SIGNATURES.CallFailed, "CallFailed(uint256)");
  for (const [name, signature] of Object.entries(PQ_POLICY_ERROR_SIGNATURES)) {
    assert.equal(PQ_POLICY_ERROR_SELECTORS[name as keyof typeof PQ_POLICY_ERROR_SELECTORS], selector(signature), name);
    if (name !== "CallFailed") assert.equal(signature, `${name}()`);
  }
  assert.deepEqual({ ...PQ_POLICY_EVENT_SIGNATURES }, {
    AuthoritySet: "AuthoritySet(uint32,uint256,bytes32)",
    FreezeSet: "FreezeSet(uint32,bool)",
    LargeSpendProposed: "LargeSpendProposed(uint32,uint256,bytes32,uint256)",
    LargeSpendExecuted: "LargeSpendExecuted(uint32,uint256)",
    LargeSpendCancelled: "LargeSpendCancelled(uint32,uint256)",
  });
  for (const [name, signature] of Object.entries(PQ_POLICY_EVENT_SIGNATURES)) {
    assert.equal(PQ_POLICY_EVENT_TOPICS[name as keyof typeof PQ_POLICY_EVENT_TOPICS], keccakText(signature), name);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// The rule table and the deployment.
// ---------------------------------------------------------------------------------------------------------------

const RULES_ARRAY =
  W(5) +
  A(ZERO_ADDR) + A(ZERO_ADDR) + W(ETH) +
  A(ZERO_ADDR) + A(PAYEE) + W(ETH / 2n) +
  A(TOKEN) + A(ZERO_ADDR) + W(1_000) +
  A(TOKEN) + A(PAYEE) + W(800) +
  A(TOKEN) + A(SPENDER) + W(300);

test("the constructor arguments, the rule table and its inert code match an independent ABI encoding", () => {
  const built = buildPqPolicyDeployment({ config, rules });
  // PolicyConfig is five static words, so the rule array starts after six: the config and its own offset.
  assert.equal(
    built.constructorArgs,
    `0x${A(VERIFIER)}${W(10n ** 16n)}${W(10n ** 17n)}${W(DELAY)}${W(EXPIRY)}${W(192)}${RULES_ARRAY}`,
  );
  assert.equal(built.rulesEncoding, `0x${W(0x20)}${RULES_ARRAY}`);
  assert.equal(built.rulesCode, `0x00${W(0x20)}${RULES_ARRAY}`);
  assert.equal(built.rulesCodeHash, keccakHex(`00${W(0x20)}${RULES_ARRAY}`));
  assert.equal(encodePqPolicyRules(rules), built.rulesEncoding);
  assert.deepEqual(built.config, {
    verifier: VERIFIER,
    maxFeeWei: 10n ** 16n,
    maxPeriodFeeWei: 10n ** 17n,
    delay: BigInt(DELAY),
    expiry: BigInt(EXPIRY),
  });
  assert.deepEqual(built.rules, [
    { asset: ZERO_ADDR, counterparty: ZERO_ADDR, dailyCap: ETH },
    { asset: ZERO_ADDR, counterparty: PAYEE, dailyCap: ETH / 2n },
    { asset: TOKEN, counterparty: ZERO_ADDR, dailyCap: 1_000n },
    { asset: TOKEN, counterparty: PAYEE, dailyCap: 800n },
    { asset: TOKEN, counterparty: SPENDER, dailyCap: 300n },
  ]);
  assert.deepEqual(decodePqPolicyRules(built.rulesEncoding), built.rules);
  assert.deepEqual(decodePqPolicyRulesCode(built.rulesCode), built.rules);
  assert.deepEqual(validatePqPolicyRules(rules), built.rules);
  // Checksum, number and bigint spellings give one table.
  const spelled = rules.map((rule) => (rule.counterparty === PAYEE ? { ...rule, counterparty: CHECKSUMMED } : rule));
  assert.equal(encodePqPolicyRules([...spelled.slice(0, 2), { ...spelled[2]!, dailyCap: 1_000 }, ...spelled.slice(3)]), built.rulesEncoding);
});

test("a rule table that the constructor refuses is a CommitmentError (InvalidConfig)", () => {
  const rows = (count: number): PqPolicyRuleParams[] =>
    Array.from({ length: count }, (_, i) => ({ asset: ZERO_ADDR, counterparty: `0x${i.toString(16).padStart(40, "0")}`, dailyCap: 1n }));
  const [nativeAll, nativePayee, tokenAll, tokenPayee, tokenSpender] = rules as [
    PqPolicyRuleParams, PqPolicyRuleParams, PqPolicyRuleParams, PqPolicyRuleParams, PqPolicyRuleParams,
  ];
  const bad: Array<[string, readonly PqPolicyRuleParams[]]> = [
    ["no rule", []],
    ["33 rules", rows(33)],
    ["zero cap", [{ ...nativeAll, dailyCap: 0n }]],
    ["cap of 2^192", [{ ...nativeAll, dailyCap: 1n << 192n }]],
    ["assets out of order", [tokenAll, nativeAll]],
    ["counterparties out of order", [tokenAll, tokenSpender, tokenPayee]],
    ["duplicate row", [nativeAll, nativePayee, nativePayee]],
  ];
  for (const [label, table] of bad) {
    assert.throws(() => validatePqPolicyRules(table), refusal("InvalidConfig"), label);
    assert.throws(() => buildPqPolicyDeployment({ config, rules: table }), refusal("InvalidConfig"), label);
  }
  assert.doesNotThrow(() => validatePqPolicyRules(rows(32)));
  assert.doesNotThrow(() => validatePqPolicyRules([{ ...nativeAll, dailyCap: (1n << 192n) - 1n }]));
});

test("deployment checks require aggregate rows after validating the constructor ordering", () => {
  const [nativeAll, , , tokenPayee] = rules as [PqPolicyRuleParams, PqPolicyRuleParams, PqPolicyRuleParams, PqPolicyRuleParams];
  assert.throws(() => validatePqPolicyRules([nativeAll, tokenPayee]), refusal("InvalidConfig"));
  assert.throws(() => buildPqPolicyDeployment({ config, rules: [tokenPayee] }), refusal("InvalidConfig"));
  assert.throws(() => validatePqPolicyRules([tokenPayee, nativeAll]), refusal("InvalidConfig"));
  assert.throws(() => validatePqPolicyRules([{ asset: ZERO_ADDR, counterparty: PAYEE, dailyCap: 1n }]), refusal("InvalidConfig"));
  // An aggregate row alone is accepted.
  assert.doesNotThrow(() => validatePqPolicyRules([nativeAll]));
});

test("a configuration that the constructor refuses is a CommitmentError (InvalidConfig)", () => {
  const bad: Array<[string, Record<string, unknown>]> = [
    ["zero verifier", { verifier: ZERO_ADDR }],
    ["zero fee cap", { maxFeeWei: 0 }],
    ["period below one operation", { maxPeriodFeeWei: 10n ** 16n - 1n }],
    ["zero delay", { delay: 0 }],
    ["delay below one hour", { delay: 3599 }],
    ["delay above 30 days", { delay: PQ_POLICY_MAX_DELAY + 1 }],
    ["zero expiry", { expiry: 0 }],
    ["expiry above 30 days", { expiry: PQ_POLICY_MAX_DELAY + 1 }],
  ];
  for (const [label, patch] of bad) {
    assert.throws(() => validatePqPolicyConfig({ ...config, ...patch } as PqPolicyConfigParams), refusal("InvalidConfig"), label);
  }
  assert.doesNotThrow(() => validatePqPolicyConfig({ ...config, delay: 3600, maxPeriodFeeWei: config.maxFeeWei }));
  assert.doesNotThrow(() => validatePqPolicyConfig({ ...config, delay: PQ_POLICY_MAX_DELAY, expiry: PQ_POLICY_MAX_DELAY }));
});

test("rules and configurations of the wrong shape or width are CodecError", () => {
  const codec: Array<[string, () => unknown]> = [
    ["cap above uint256", () => validatePqPolicyRules([{ ...rules[0]!, dailyCap: 1n << 256n }])],
    ["cap as text", () => validatePqPolicyRules([{ ...rules[0]!, dailyCap: "1" as never }])],
    ["short asset", () => validatePqPolicyRules([{ ...rules[0]!, asset: "0x1234" }])],
    ["bad checksum", () => validatePqPolicyRules([rules[0]!, { ...rules[1]!, counterparty: CHECKSUMMED.replace("aA", "Aa") }])],
    ["unknown rule field", () => validatePqPolicyRules([{ ...rules[0]!, note: 1 } as never])],
    ["rules not an array", () => validatePqPolicyRules(rules[0] as never)],
    ["257 rules", () => validatePqPolicyRules(new Array(257).fill(rules[0]))],
    ["unknown config field", () => validatePqPolicyConfig({ ...config, extra: 1 } as never)],
    ["fee cap above uint256", () => validatePqPolicyConfig({ ...config, maxFeeWei: 1n << 256n })],
    ["unknown deployment field", () => buildPqPolicyDeployment({ config, rules, extra: 1 } as never)],
    ["rules code without STOP", () => decodePqPolicyRulesCode(`0x01${W(0x20)}${RULES_ARRAY}`)],
    ["rules with a trailing byte", () => decodePqPolicyRules(`0x${W(0x20)}${RULES_ARRAY}00`)],
    ["rules with a bad offset", () => decodePqPolicyRules(`0x${W(0x40)}${RULES_ARRAY}`)],
    ["rules with a dirty address", () => decodePqPolicyRules(withByte(`0x${W(0x20)}${RULES_ARRAY}`, 64, 1))],
  ];
  for (const [label, run] of codec) {
    assert.throws(run, CodecError, label);
  }
  // A decoded table is held to the rules of the constructor.
  assert.throws(() => decodePqPolicyRules(`0x${W(0x20)}${W(0)}`), refusal("InvalidConfig"));
});

test("policy input must be plain data: accessors, class instances and prototype pollution are refused", () => {
  let invoked = false;
  const withGetter = { ...config };
  Object.defineProperty(withGetter, "maxFeeWei", {
    enumerable: true,
    get() {
      invoked = true;
      return 1n;
    },
  });
  assert.throws(() => validatePqPolicyConfig(withGetter), CodecError, "getter");
  class Rule {
    readonly asset = ZERO_ADDR;
    readonly counterparty = ZERO_ADDR;
    readonly dailyCap = ETH;
  }
  assert.throws(() => validatePqPolicyRules([new Rule()]), CodecError, "class instance");
  const { expiry: _omitted, ...partial } = config;
  Object.defineProperty(Object.prototype, "expiry", {
    configurable: true,
    get() {
      invoked = true;
      return EXPIRY;
    },
  });
  try {
    assert.throws(() => validatePqPolicyConfig(partial as PqPolicyConfigParams), CodecError, "polluted prototype");
  } finally {
    Reflect.deleteProperty(Object.prototype, "expiry");
  }
  assert.equal(invoked, false, "no accessor is ever invoked");
  const bare = Object.assign(Object.create(null) as object, config) as PqPolicyConfigParams;
  assert.deepEqual(validatePqPolicyConfig(bare), validatePqPolicyConfig(config));
});

// ---------------------------------------------------------------------------------------------------------------
// Call classification.
// ---------------------------------------------------------------------------------------------------------------

test("classifyPqPolicyCall reads native payments, transfers, approvals and revocations as _classify does", () => {
  assert.deepEqual(classifyPqPolicyCall({ target: CHECKSUMMED, value: 5n, data: "0x" }), {
    asset: ZERO_ADDR,
    counterparty: PAYEE,
    amount: 5n,
    approval: false,
  });
  assert.deepEqual(classifyPqPolicyCall(nat(0n)), { asset: ZERO_ADDR, counterparty: PAYEE, amount: 0n, approval: false });
  assert.deepEqual(classifyPqPolicyCall(xfer(7n)), { asset: TOKEN, counterparty: PAYEE, amount: 7n, approval: false });
  assert.deepEqual(classifyPqPolicyCall(appr(UINT256_MAX)), { asset: TOKEN, counterparty: SPENDER, amount: UINT256_MAX, approval: true });
  assert.deepEqual(classifyPqPolicyCall(appr(0n)), { asset: TOKEN, counterparty: SPENDER, amount: 0n, approval: true });
  // Without the account, a payment to it cannot be judged.
  assert.doesNotThrow(() => classifyPqPolicyCall(nat(1n, ACCOUNT)));
});

test("classifyPqPolicyCall refuses every other call (UnsupportedCall)", () => {
  const transfer = xfer(7n).data as string;
  const refused: Array<[string, PqPolicyCallParams]> = [
    ["value with data", { target: TOKEN, value: 1n, data: transfer as Hex }],
    ["67 bytes", { target: TOKEN, value: 0n, data: transfer.slice(0, -2) as Hex }],
    ["69 bytes", { target: TOKEN, value: 0n, data: `${transfer}00` as Hex }],
    ["transferFrom", { target: TOKEN, value: 0n, data: `0x23b872dd${A(PAYEE)}${W(7)}` }],
    ["dirty address word", { target: TOKEN, value: 0n, data: `0xa9059cbb01${A(PAYEE).slice(2)}${W(7)}` }],
    ["zero counterparty", xfer(7n, ZERO_ADDR)],
    ["zero target of a payment", nat(1n, ZERO_ADDR)],
    ["zero target of a token call", xfer(7n, PAYEE, ZERO_ADDR)],
    ["the account as payee", nat(1n, ACCOUNT)],
    ["the account as token", xfer(7n, PAYEE, ACCOUNT)],
  ];
  for (const [label, call] of refused) {
    assert.throws(() => classifyPqPolicyCall(call, { account: ACCOUNT }), refusal("UnsupportedCall"), label);
  }
  assert.throws(() => classifyPqPolicyCall({ ...nat(1n), target: "0x1234" }), CodecError, "short target");
  assert.throws(() => classifyPqPolicyCall({ ...nat(1n), extra: 1 } as never), CodecError, "unknown field");
  assert.throws(() => classifyPqPolicyCall(nat(1n), { acct: ACCOUNT } as never), CodecError, "unknown option");
});

// ---------------------------------------------------------------------------------------------------------------
// Calldata.
// ---------------------------------------------------------------------------------------------------------------

const pay = nat(ETH / 10n);
const transfer = xfer(7n);

test("the calls, spend and proposal calldata match an independent ABI encoding and round-trip", () => {
  const array = arrayHex([pay, transfer]);
  assert.equal(encodePqPolicyCalls([pay, transfer]), `0x${W(0x20)}${array}`);
  assert.equal(hashPqPolicyCalls([pay, transfer]), keccakHex(W(0x20) + array));
  const spend = encodePqPolicySpendCalldata([pay, transfer]);
  assert.equal(spend, `0x${D(selector(`spend(${CALLS})`))}${W(0x20)}${array}`);
  const propose = encodePqPolicyProposeLargeSpendCalldata([pay, transfer]);
  assert.equal(propose, `0x${D(selector(`proposeLargeSpend(${CALLS})`))}${W(0x20)}${array}`);
  const canonical = [
    { target: PAYEE, value: ETH / 10n, data: "0x" },
    { target: TOKEN, value: 0n, data: transfer.data },
  ];
  assert.deepEqual(decodePqPolicyActionCalldata(spend), { action: "spend", calls: canonical });
  assert.deepEqual(decodePqPolicyActionCalldata(propose), { action: "proposeLargeSpend", calls: canonical });
  // A checksummed target encodes as its lowercase form.
  assert.equal(encodePqPolicySpendCalldata([{ ...pay, target: CHECKSUMMED }, transfer]), spend);
});

test("execute, cancel, freeze and the reserve routes encode their exact arguments", () => {
  const array = arrayHex([pay]);
  const id = (5n << 64n) | 3n;
  const execute = encodePqPolicyExecuteLargeSpendCalldata(id, [pay]);
  assert.equal(execute, `0x${D(selector(`executeLargeSpend(uint256,${CALLS})`))}${W(id)}${W(0x40)}${array}`);
  assert.deepEqual(decodePqPolicyActionCalldata(execute), {
    action: "executeLargeSpend",
    id,
    calls: [{ target: PAYEE, value: ETH / 10n, data: "0x" }],
  });
  // The id is the nonce of the proposing operation: zero is a valid id.
  assert.equal(decodePqPolicyActionCalldata(encodePqPolicyExecuteLargeSpendCalldata(0, [pay])).action, "executeLargeSpend");
  const cancel = encodePqPolicyCancelLargeSpendCalldata(id);
  assert.equal(cancel, `0x${D(selector("cancelLargeSpend(uint256)"))}${W(id)}`);
  assert.deepEqual(decodePqPolicyActionCalldata(cancel), { action: "cancelLargeSpend", id });
  const freeze = encodePqPolicyEmergencyFreezeCalldata();
  assert.equal(freeze, selector("emergencyFreeze()"));
  assert.deepEqual(decodePqPolicyActionCalldata(freeze), { action: "emergencyFreeze" });
  assert.equal(encodePqPolicySetAuthorityCalldata(AUTHORITY), `0x${D(selector("setAuthority(bytes32)"))}${D(AUTHORITY)}`);
  assert.equal(encodePqPolicyUnfreezeCalldata(), selector("unfreeze()"));
  assert.throws(() => encodePqPolicySetAuthorityCalldata(ZERO32), refusal("InvalidAuthority"));
  assert.throws(() => encodePqPolicySetAuthorityCalldata("0x01"), CodecError);
  assert.throws(() => encodePqPolicyCancelLargeSpendCalldata(1n << 256n), CodecError);
  assert.throws(() => encodePqPolicyExecuteLargeSpendCalldata(-1, [pay]), CodecError);
});

test("the user operation call data is executeUserOp.selector || action", () => {
  const spend = encodePqPolicySpendCalldata([pay]);
  const callData = encodePqPolicyUserOpCallData(spend);
  assert.equal(callData, `${EXEC}${D(spend)}`);
  assert.deepEqual(decodePqPolicyUserOpCallData(callData), decodePqPolicyActionCalldata(spend));
  assert.equal(encodePqPolicyUserOpCallData(encodePqPolicyEmergencyFreezeCalldata()), `${EXEC}${D(selector("emergencyFreeze()"))}`);
  assert.throws(() => decodePqPolicyUserOpCallData(spend), CodecError, "no executeUserOp selector");
  assert.throws(() => encodePqPolicyUserOpCallData("0xdeadbeef"), refusal("UnsupportedAction"));
  const toAccount = encodePqPolicySpendCalldata([nat(1n, ACCOUNT)]);
  assert.doesNotThrow(() => encodePqPolicyUserOpCallData(toAccount), "the account is unknown");
  assert.throws(() => encodePqPolicyUserOpCallData(toAccount, { account: ACCOUNT }), refusal("UnsupportedCall"), "the account");
  assert.throws(() => decodePqPolicyUserOpCallData(`${EXEC}${D(toAccount)}`, { account: ACCOUNT }), refusal("UnsupportedCall"));
  assert.doesNotThrow(() => encodePqPolicyUserOpCallData(spend, { account: ACCOUNT }));
});

test("spends and proposals carry 1 to 8 supported calls", () => {
  const eight = Array.from({ length: 8 }, () => pay);
  assert.doesNotThrow(() => encodePqPolicySpendCalldata(eight));
  assert.throws(() => encodePqPolicySpendCalldata([]), refusal("InvalidCalls"));
  assert.throws(() => encodePqPolicySpendCalldata([...eight, pay]), refusal("InvalidCalls"));
  assert.throws(() => encodePqPolicyProposeLargeSpendCalldata([]), refusal("InvalidCalls"));
  assert.throws(() => encodePqPolicyExecuteLargeSpendCalldata(1, [...eight, pay]), refusal("InvalidCalls"));
  assert.throws(() => encodePqPolicySpendCalldata([xfer(1n, ZERO_ADDR)]), refusal("UnsupportedCall"));
  assert.throws(() => encodePqPolicyProposeLargeSpendCalldata([nat(1n, ACCOUNT)], { account: ACCOUNT }), refusal("UnsupportedCall"));
  assert.throws(() => hashPqPolicyCalls([]), refusal("InvalidCalls"));
  assert.throws(() => decodePqPolicyActionCalldata(`${selector(`spend(${CALLS})`)}${W(0x20)}${W(0)}` as Hex), refusal("InvalidCalls"));
});

test("the action decoder accepts only the canonical encoding", () => {
  const spend = encodePqPolicySpendCalldata([pay, transfer]);
  const bytes = hexToBytes(spend);
  const cases: Array<[string, Hex]> = [
    ["shorter than a selector", "0x0102"],
    ["trailing byte", `${spend}00` as Hex],
    ["truncated", spend.slice(0, -2) as Hex],
    ["array offset", withWord(spend, 4, 0x40n)],
    ["element offset", withWord(spend, 4 + 64, 0x41n)],
    ["count beyond the data", withWord(spend, 4 + 32, 1000n)],
    ["dirty target", withByte(spend, 4 + 32 + 32 + 64, 1)],
    ["data offset", withWord(spend, 4 + 32 + 32 + 64 + 64, 0x80n)],
    ["non-zero padding", withByte(spend, bytes.length - 1, 1)],
    ["freeze with arguments", `${selector("emergencyFreeze()")}00` as Hex],
    ["short cancel", `${selector("cancelLargeSpend(uint256)")}${W(1).slice(2)}` as Hex],
  ];
  for (const [label, data] of cases) {
    assert.throws(() => decodePqPolicyActionCalldata(data), CodecError, label);
  }
  assert.throws(() => decodePqPolicyActionCalldata(`0xdeadbeef${W(0)}`), refusal("UnsupportedAction"));
  assert.throws(() => decodePqPolicyActionCalldata(42 as never), GlauxError);
});

// ---------------------------------------------------------------------------------------------------------------
// The operation digest, the signature and the verifier.
// ---------------------------------------------------------------------------------------------------------------

const spendCallData = encodePqPolicyUserOpCallData(encodePqPolicySpendCalldata([pay]));
const gas = {
  accountGasLimits: packAccountGasLimits(1_000_000, 900_000),
  preVerificationGas: 100_000n,
  gasFees: packGasFees(1n, GWEI),
};
const gasWords = D(gas.accountGasLimits) + W(gas.preVerificationGas) + D(gas.gasFees);
const gasHash = keccakHex(gasWords);
const emptyPaymasterHash = keccakHex("");
const paymasterAndData: Hex = `0x${"11".repeat(20)}${"00".repeat(32)}ab`;
const operation = {
  account: ACCOUNT,
  chainId: 8453,
  moduleEpoch: 3,
  authorityGeneration: 2,
  nonce: 7n,
  callDataHash: keccakHex(D(spendCallData)),
  gasHash,
  paymasterHash: emptyPaymasterHash,
  validUntil: NOW,
};
const STRUCT_HASH = keccakHex(
  D(keccakText(PQ_POLICY_OPERATION_TYPE)) + A(ACCOUNT) + W(8453) + W(3) + W(2) + W(7) + D(keccakHex(D(spendCallData))) + D(gasHash) + D(emptyPaymasterHash) + W(NOW),
);
const DIGEST = keccakHex(`1901${D(PQ_POLICY_DOMAIN_SEPARATOR)}${D(STRUCT_HASH)}`);

test("the operation digest is the EIP-712 hash of PolicyOperation under the GlauxPqPolicy domain", () => {
  assert.equal(hashPqPolicyOperationStruct(operation), STRUCT_HASH);
  assert.equal(hashPqPolicyOperation(operation), DIGEST);
  assert.equal(hashPqPolicyGas(gas), gasHash);
  const { callDataHash: _hashed, gasHash: _gasHash, paymasterHash: _paymasterHash, ...fields } = operation;
  const params = { ...fields, ...gas, callData: spendCallData };
  const built = buildPqPolicyOperation(params);
  assert.equal(built.structHash, STRUCT_HASH);
  assert.equal(built.digest, DIGEST);
  assert.deepEqual(built.operation, {
    account: ACCOUNT,
    chainId: 8453n,
    moduleEpoch: 3,
    authorityGeneration: 2n,
    nonce: 7n,
    callDataHash: keccakHex(D(spendCallData)),
    gasHash,
    paymasterHash: emptyPaymasterHash,
    validUntil: BigInt(NOW),
  });
  assert.equal(built.action.action, "spend");
  const mutations: Record<string, unknown> = {
    account: OTHER,
    chainId: 1,
    moduleEpoch: 4,
    authorityGeneration: 3,
    nonce: 8n,
    callDataHash: ZERO32,
    gasHash: ZERO32,
    paymasterHash: ZERO32,
    validUntil: NOW + 1,
  };
  const digests = new Set([DIGEST]);
  for (const [field, value] of Object.entries(mutations)) {
    digests.add(hashPqPolicyOperation({ ...operation, [field]: value } as typeof operation));
  }
  assert.equal(digests.size, 1 + Object.keys(mutations).length);
  const sponsored = buildPqPolicyOperation({ ...params, paymasterAndData });
  assert.equal(sponsored.operation.paymasterHash, keccakHex(D(paymasterAndData)));
  assert.notEqual(sponsored.digest, DIGEST);
  assert.notEqual(sponsored.digest, buildPqPolicyOperation({ ...params, paymasterAndData: `${paymasterAndData}01` }).digest);
  // Like the view, the struct hash checks widths only.
  assert.doesNotThrow(() => hashPqPolicyOperation({ ...operation, validUntil: 0, authorityGeneration: 0 }));
  assert.throws(() => hashPqPolicyOperation({ ...operation, validUntil: 2n ** 48n }), CodecError);
  assert.throws(() => hashPqPolicyOperation({ ...operation, moduleEpoch: 2n ** 32n }), CodecError);
  assert.throws(() => hashPqPolicyOperation({ ...operation, authorityGeneration: 2n ** 64n }), CodecError);
});

test("buildPqPolicyOperation refuses what can never validate", () => {
  const base = { account: ACCOUNT, chainId: 8453, moduleEpoch: 3, authorityGeneration: 2, nonce: 7n, callData: spendCallData, ...gas, validUntil: NOW };
  assert.doesNotThrow(() => buildPqPolicyOperation(base));
  assert.throws(() => buildPqPolicyOperation({ ...base, chainId: 0 }), CommitmentError, "chain 0");
  assert.throws(() => buildPqPolicyOperation({ ...base, authorityGeneration: 0 }), refusal("NotConfigured"), "no key");
  assert.throws(() => buildPqPolicyOperation({ ...base, validUntil: 0 }), CommitmentError, "no expiry");
  assert.throws(() => buildPqPolicyOperation({ ...base, callData: encodePqPolicySpendCalldata([pay]) }), CodecError, "not wrapped");
  assert.throws(() => buildPqPolicyOperation({ ...base, extra: 1 } as never), CodecError, "unknown field");
  for (const action of [
    encodePqPolicySpendCalldata([nat(1n, ACCOUNT)]),
    encodePqPolicyProposeLargeSpendCalldata([xfer(1n, PAYEE, ACCOUNT)]),
    encodePqPolicyExecuteLargeSpendCalldata(0, [nat(0n, ACCOUNT)]),
  ]) {
    const callData = encodePqPolicyUserOpCallData(action);
    assert.throws(() => buildPqPolicyOperation({ ...base, callData }), refusal("UnsupportedCall"));
    assert.doesNotThrow(() => buildPqPolicyOperation({ ...base, account: OTHER, callData }));
  }
  const toAccount = encodePqPolicyUserOpCallData(encodePqPolicySpendCalldata([xfer(1n, ACCOUNT)]));
  assert.doesNotThrow(() => buildPqPolicyOperation({ ...base, callData: toAccount }));
});

test("the view calldata of operationDigest and hashPolicyOperation", () => {
  const params = { nonce: 7n, callData: spendCallData, ...gas, validUntil: NOW };
  const callTail = bytesTailHex(spendCallData);
  const prefix = `0x${D(selector("operationDigest(uint256,bytes,bytes32,uint256,bytes32,bytes,uint48)"))}${W(7)}${W(0xe0)}${gasWords}`;
  const encoded = prefix + W(0xe0 + callTail.length / 2) + W(NOW) + callTail;
  assert.equal(
    encodePqPolicyOperationDigestCalldata(params),
    encoded + W(0),
  );
  assert.equal(
    encodePqPolicyOperationDigestCalldata({ ...params, paymasterAndData }),
    encoded + bytesTailHex(paymasterAndData),
  );
  assert.equal(
    encodePqPolicyHashOperationCalldata(operation),
    `0x${D(PQ_POLICY_SELECTORS.hashPolicyOperation)}${A(ACCOUNT)}${W(8453)}${W(3)}${W(2)}${W(7)}${D(keccakHex(D(spendCallData)))}${D(gasHash)}${D(emptyPaymasterHash)}${W(NOW)}`,
  );
});

test("the signature is validUntil (6 bytes) || proof", () => {
  const signature = encodePqPolicySignature({ validUntil: NOW, proof: "0xc0ffee" });
  assert.equal(signature, `0x${NOW.toString(16).padStart(12, "0")}c0ffee`);
  assert.deepEqual(decodePqPolicySignature(signature), { validUntil: BigInt(NOW), proof: "0xc0ffee" });
  assert.equal(encodePqPolicySignature({ validUntil: UINT48_MAX, proof: "0x" }), "0xffffffffffff");
  assert.deepEqual(decodePqPolicySignature("0x000000000001"), { validUntil: 1n, proof: "0x" });
  assert.throws(() => encodePqPolicySignature({ validUntil: 0, proof: "0x" }), CommitmentError);
  assert.throws(() => encodePqPolicySignature({ validUntil: 2n ** 48n, proof: "0x" }), CodecError);
  assert.throws(() => decodePqPolicySignature("0x0102030405"), CodecError);
  assert.throws(() => decodePqPolicySignature("0x000000000000c0ffee"), CommitmentError);
});

test("the verifier call and the only answer that _verify accepts", () => {
  assert.equal(
    encodePqPolicyVerifierCalldata({ digest: DIGEST, authority: AUTHORITY, proof: "0x0102" }),
    `0x${D(selector("verifyPolicyOperation(bytes32,bytes32,bytes)"))}${D(DIGEST)}${D(AUTHORITY)}${W(0x60)}${W(2)}${R("0102")}`,
  );
  assert.throws(() => encodePqPolicyVerifierCalldata({ digest: DIGEST, authority: ZERO32, proof: "0x" }), refusal("NotConfigured"));
  const accept = `0x${D(PQ_POLICY_VERIFIER_SELECTOR)}${"00".repeat(28)}` as Hex;
  assert.equal(isPqPolicyVerifierAcceptance(accept), true);
  assert.equal(isPqPolicyVerifierAcceptance(`0x${"00".repeat(28)}${D(PQ_POLICY_VERIFIER_SELECTOR)}`), false, "right-aligned");
  assert.equal(isPqPolicyVerifierAcceptance(`${accept}00` as Hex), false, "33 bytes");
  assert.equal(isPqPolicyVerifierAcceptance(PQ_POLICY_VERIFIER_SELECTOR), false, "4 bytes");
  assert.equal(isPqPolicyVerifierAcceptance(`0x${W(1)}`), false, "true is not the selector");
});

// ---------------------------------------------------------------------------------------------------------------
// Validation: the fee cap, the operation check and the validation data.
// ---------------------------------------------------------------------------------------------------------------

const fee: PqPolicyFeeParams = {
  verificationGasLimit: 1_000_000,
  callGasLimit: 1_000_000,
  preVerificationGas: 100_000,
  maxFeePerGas: GWEI,
  maxFeeWei: 2_100_000n * GWEI,
};

test("the fee cap divides MAX_FEE_WEI by the price and bounds the gas by the rounded-down budget", () => {
  assert.deepEqual(evaluatePqPolicyFee(fee), {
    maxFeeWei: 2_100_000n * GWEI,
    maxFeePerGas: GWEI,
    gas: 2_100_000n,
    gasBudget: 2_100_000n,
    maxOperationFeeWei: 2_100_000n * GWEI,
    allowed: true,
  });
  assert.deepEqual(evaluatePqPolicyFee({ ...fee, preVerificationGas: 100_001 }), {
    maxFeeWei: 2_100_000n * GWEI,
    maxFeePerGas: GWEI,
    gas: 2_100_001n,
    gasBudget: 2_100_000n,
    maxOperationFeeWei: 2_100_001n * GWEI,
    allowed: false,
    reason: "FeeCapExceeded",
  });
  // The budget rounds down: one wei short of the next gas unit buys nothing.
  const almost = { ...fee, maxFeeWei: 2_100_001n * GWEI - 1n };
  assert.equal(evaluatePqPolicyFee(almost).gasBudget, 2_100_000n);
  assert.equal(evaluatePqPolicyFee({ ...almost, preVerificationGas: 100_001 }).allowed, false);
  // The account limits alone above the budget fail before preVerificationGas is read.
  assert.equal(evaluatePqPolicyFee({ ...fee, verificationGasLimit: 2_100_001, callGasLimit: 0, preVerificationGas: 0 }).allowed, false);
  // A zero price is never capped.
  assert.deepEqual(evaluatePqPolicyFee({ ...fee, maxFeePerGas: 0, preVerificationGas: UINT256_MAX }), {
    maxFeeWei: 2_100_000n * GWEI,
    maxFeePerGas: 0n,
    gas: 2_000_000n + UINT256_MAX,
    maxOperationFeeWei: 0n,
    allowed: true,
  });
  const huge = evaluatePqPolicyFee({
    verificationGasLimit: UINT128_MAX,
    callGasLimit: UINT128_MAX,
    preVerificationGas: UINT256_MAX,
    maxFeePerGas: 1,
    maxFeeWei: UINT256_MAX,
  });
  assert.equal(huge.allowed, false);
  assert.throws(() => evaluatePqPolicyFee({ ...fee, maxFeeWei: 0 }), refusal("InvalidConfig"));
  for (const [field, value] of [["verificationGasLimit", 1n << 128n], ["maxFeePerGas", 1n << 128n], ["preVerificationGas", -1], ["maxFeeWei", "1"]] as const) {
    assert.throws(() => evaluatePqPolicyFee({ ...fee, [field]: value } as never), CodecError, field);
  }
});

const userOp: PackedUserOperation = {
  sender: ACCOUNT,
  nonce: 7n,
  initCode: "0x",
  callData: spendCallData,
  accountGasLimits: packAccountGasLimits(1_000_000, 1_000_000),
  preVerificationGas: 100_000n,
  gasFees: packGasFees(10n ** 12n, GWEI),
  paymasterAndData: "0x",
  signature: "0x",
};

test("the fee of a user operation reads the low half of gasFees", () => {
  assert.deepEqual(evaluatePqPolicyUserOpFee({ userOp, maxFeeWei: fee.maxFeeWei }), evaluatePqPolicyFee(fee));
  assert.equal(evaluatePqPolicyUserOpFee({ userOp: { ...userOp, gasFees: packGasFees(0, GWEI + 1n) }, maxFeeWei: fee.maxFeeWei }).allowed, false);
  assert.throws(() => evaluatePqPolicyUserOpFee({ userOp: { ...userOp, gasFees: "0x01" }, maxFeeWei: fee.maxFeeWei }), CodecError);
});

test("checkPqPolicyOperation applies _checkOperation and _admit in order", () => {
  const check = (op: PackedUserOperation, frozen = false) =>
    checkPqPolicyOperation({ userOp: op, account: ACCOUNT, maxFeeWei: fee.maxFeeWei, frozen });
  const result = check(userOp);
  assert.equal(result.action, "spend");
  assert.equal(result.fee.allowed, true);
  const action = (data: Hex): Hex => `${EXEC}${D(data)}` as Hex;
  const invalid: Array<[string, PackedUserOperation]> = [
    ["another sender", { ...userOp, sender: OTHER }],
    ["initCode", { ...userOp, initCode: "0x00" }],
    ["short paymaster data", { ...userOp, paymasterAndData: "0x01" }],
    ["zero paymaster", { ...userOp, paymasterAndData: `0x${"00".repeat(52)}` }],
    ["no executeUserOp selector", { ...userOp, callData: encodePqPolicySpendCalldata([pay]) }],
    ["empty call data", { ...userOp, callData: "0x" }],
    ["first fails before the fee", { ...userOp, sender: OTHER, gasFees: packGasFees(0, GWEI * 2n) }],
  ];
  for (const [label, op] of invalid) {
    assert.throws(() => check(op), refusal("InvalidOperation"), label);
  }
  assert.throws(() => check({ ...userOp, callData: action("0xdeadbeef") }), refusal("UnsupportedAction"));
  assert.throws(() => check({ ...userOp, callData: EXEC }), refusal("UnsupportedAction"), "no action");
  // Validation reads only the action selector.
  assert.equal(check({ ...userOp, callData: action(`${selector(`spend(${CALLS})`)}`) }).action, "spend");
  for (const data of [
    encodePqPolicySpendCalldata([pay]),
    encodePqPolicyProposeLargeSpendCalldata([pay]),
    encodePqPolicyExecuteLargeSpendCalldata(1, [pay]),
  ]) {
    assert.throws(() => check({ ...userOp, callData: action(data) }, true), refusal("Frozen"));
  }
  const freeze = { ...userOp, callData: action(encodePqPolicyEmergencyFreezeCalldata()) };
  assert.equal(check(freeze).action, "emergencyFreeze");
  assert.throws(() => check(freeze, true), refusal("Frozen"));
  const cancel = { ...userOp, callData: action(encodePqPolicyCancelLargeSpendCalldata(1)) };
  const params = { userOp: cancel, account: ACCOUNT, maxFeeWei: fee.maxFeeWei, frozen: true };
  assert.throws(() => check(cancel), CodecError);
  assert.throws(() => checkPqPolicyOperation({ ...params, queued: false }), refusal("UnknownSpend"));
  assert.equal(checkPqPolicyOperation({ ...params, queued: true }).action, "cancelLargeSpend");
  assert.throws(() => check({ ...cancel, callData: `${cancel.callData}00` }), refusal("InvalidOperation"));
  const expensive = { ...userOp, gasFees: packGasFees(0, GWEI + 1n) };
  assert.throws(() => check(expensive), refusal("FeeCapExceeded"));
  assert.throws(() => check(expensive, true), refusal("Frozen"), "the freeze is checked before the fee");
});

test("rolling fees use the full amount, release WINDOW after validUntil and skip zero debits", () => {
  const maxPeriodFeeWei = 1n << 200n;
  const period = { maxPeriodFeeWei, validUntil: NOW };
  const debit = simulatePqPolicyFeeDebit({ ...period, fee: maxPeriodFeeWei - 1n });
  assert.ok(debit.ok);
  assert.equal(debit.slot, 7);
  assert.equal(debit.release, 0n);
  assert.equal(debit.remaining, 1n);
  const next = { ...period, ring: debit.ring };
  assert.equal(simulatePqPolicyFeeDebit({ ...next, fee: 1n }).ok, true);
  assert.deepEqual(simulatePqPolicyFeeDebit({ ...next, validUntil: NOW + WINDOW - 1, fee: 2n }),
    { ok: false, error: "FeeCapExceeded", used: maxPeriodFeeWei - 1n });
  const released = simulatePqPolicyFeeDebit({ ...next, validUntil: NOW + WINDOW, fee: maxPeriodFeeWei });
  assert.ok(released.ok);
  assert.equal(released.slot, 7);
  assert.equal(released.release, BigInt(NOW + WINDOW));
  assert.equal(released.remaining, 0n);
  assert.throws(() => simulatePqPolicyFeeDebit({ ...period, validUntil: 0, fee: 1n }), CommitmentError);
  const full: PqPolicyFeeEntryParams[] = Array.from({ length: 8 }, () => ({ amount: 1n, timestamp: BigInt(NOW) }));
  assert.deepEqual(simulatePqPolicyFeeDebit({ ...period, ring: full, fee: 1n }), { ok: false, error: "WindowFull", used: 8n });
  const free = simulatePqPolicyFeeDebit({ ...period, ring: full, fee: 0 });
  assert.ok(free.ok);
  assert.deepEqual(free.ring, full);
  assert.throws(() => simulatePqPolicyFeeDebit({ ...period, ring: full.slice(1), fee: 1n }), CodecError);
});

test("a full fee ring evicts only what it needs, earliest release first", () => {
  const ring = Array.from({ length: 8 }, (_, i) => ({ amount: 10n, timestamp: BigInt(NOW + 7 - i) }));
  const params = { maxPeriodFeeWei: 80n, ring };
  const one = simulatePqPolicyFeeDebit({ ...params, validUntil: NOW + WINDOW, fee: 10n });
  assert.ok(one.ok);
  assert.equal(one.slot, 7);
  assert.equal(one.used, 80n);
  assert.equal(one.release, BigInt(NOW + WINDOW));
  assert.equal(one.remaining, 0n);
  const two = simulatePqPolicyFeeDebit({ ...params, validUntil: NOW + WINDOW + 1, fee: 20n });
  assert.ok(two.ok);
  assert.equal(two.slot, 6);
  assert.equal(two.release, BigInt(NOW + WINDOW + 1));
  assert.equal(two.remaining, 0n);
  assert.deepEqual(two.ring[7], { amount: 0n, timestamp: BigInt(NOW) });
  assert.deepEqual(two.ring[6], { amount: 20n, timestamp: BigInt(NOW + WINDOW + 1) });
  assert.deepEqual(simulatePqPolicyFeeDebit({ ...params, validUntil: NOW + WINDOW, fee: 20n }),
    { ok: false, error: "FeeCapExceeded", used: 80n });
});

test("validation accumulates the operation fee across the epoch fee ring", () => {
  const params = { userOp, account: ACCOUNT, maxFeeWei: fee.maxFeeWei };
  const period = { validUntil: NOW, maxPeriodFeeWei: fee.maxFeeWei };
  const { feeRing } = checkPqPolicyOperation({ ...params, period });
  assert.ok(feeRing);
  assert.equal(feeRing[7]!.amount, fee.maxFeeWei);
  assert.throws(() => checkPqPolicyOperation({ ...params, period: { ...period, ring: feeRing } }), refusal("FeeCapExceeded"));
});

test("sponsorship and emergency actions bypass a full regular fee ring and keep the fee ceiling", () => {
  const ring = Array.from({ length: 8 }, () => ({ amount: 1n, timestamp: BigInt(NOW) }));
  const period = { ring, validUntil: NOW, maxPeriodFeeWei: BigInt(fee.maxFeeWei) + 8n };
  const params = { account: ACCOUNT, maxFeeWei: fee.maxFeeWei, period };
  assert.throws(() => checkPqPolicyOperation({ ...params, userOp }), refusal("WindowFull"));
  for (const op of [
    { ...userOp, paymasterAndData },
    { ...userOp, callData: encodePqPolicyUserOpCallData(encodePqPolicyEmergencyFreezeCalldata()) },
    { ...userOp, callData: encodePqPolicyUserOpCallData(encodePqPolicyCancelLargeSpendCalldata(1)) },
  ]) {
    assert.deepEqual(checkPqPolicyOperation({ ...params, userOp: op, queued: true }).feeRing, ring);
    const expensive = { ...op, preVerificationGas: BigInt(op.preVerificationGas) + 1n };
    assert.throws(() => checkPqPolicyOperation({ ...params, userOp: expensive, queued: true }), refusal("FeeCapExceeded"));
  }
});

test("only self-funded cancellations debit the emergency fee ring", () => {
  const full = Array.from({ length: 8 }, () => ({ amount: 1n, timestamp: BigInt(NOW) }));
  const fullPeriod = { ring: full, validUntil: NOW, maxPeriodFeeWei: BigInt(fee.maxFeeWei) + 8n };
  const emergencyPeriod = { validUntil: NOW, maxPeriodFeeWei: fee.maxFeeWei };
  const params = { account: ACCOUNT, maxFeeWei: fee.maxFeeWei, queued: true };
  for (const data of [encodePqPolicyEmergencyFreezeCalldata(), encodePqPolicyCancelLargeSpendCalldata(1)]) {
    const op = { ...userOp, callData: encodePqPolicyUserOpCallData(data) };
    const checked = checkPqPolicyOperation({ ...params, userOp: op, period: fullPeriod, emergencyPeriod });
    assert.deepEqual(checked.feeRing, full, "the regular ring is untouched");
    const { emergencyFeeRing } = checked;
    assert.ok(emergencyFeeRing);
    if (checked.action === "emergencyFreeze") {
      const frozen = checkPqPolicyOperation({ ...params, userOp: op, period: fullPeriod, emergencyPeriod: fullPeriod });
      assert.deepEqual(frozen.emergencyFeeRing, full);
      assert.deepEqual(frozen.feeRing, full);
      continue;
    }
    assert.deepEqual(emergencyFeeRing[7], { amount: BigInt(fee.maxFeeWei), timestamp: BigInt(NOW) });
    // A validated emergency operation is charged even when its execution fails, so a second one must fit too.
    const spent = { ...emergencyPeriod, ring: emergencyFeeRing };
    assert.throws(() => checkPqPolicyOperation({ ...params, userOp: op, emergencyPeriod: spent }), refusal("FeeCapExceeded"));
    assert.throws(() => checkPqPolicyOperation({ ...params, userOp: op, emergencyPeriod: fullPeriod }), refusal("WindowFull"));
    const later = checkPqPolicyOperation({ ...params, userOp: op, emergencyPeriod: { ...spent, validUntil: NOW + WINDOW } });
    assert.equal(later.action, checked.action);
    assert.equal(later.feeRelease, BigInt(NOW + WINDOW));
    // Sponsorship and a zero price cost the account nothing and debit neither ring.
    for (const free of [{ ...op, paymasterAndData }, { ...op, gasFees: packGasFees(10n ** 12n, 0) }]) {
      const result = checkPqPolicyOperation({ ...params, userOp: free, period: fullPeriod, emergencyPeriod: fullPeriod });
      assert.deepEqual(result.feeRing, full);
      assert.deepEqual(result.emergencyFeeRing, full);
    }
  }
  // A spend debits the regular ring only.
  const spend = checkPqPolicyOperation({ account: ACCOUNT, maxFeeWei: fee.maxFeeWei, userOp, period: emergencyPeriod, emergencyPeriod: fullPeriod });
  assert.deepEqual(spend.emergencyFeeRing, full);
  assert.equal(spend.feeRing?.[7]?.amount, fee.maxFeeWei);
  assert.equal(checkPqPolicyOperation({ account: ACCOUNT, maxFeeWei: fee.maxFeeWei, userOp }).emergencyFeeRing, undefined);
  assert.throws(() => checkPqPolicyOperation({ ...params, userOp, emergencyPeriod: { ...emergencyPeriod, ring: full.slice(1) } }), CodecError);
});

test("the validation data intersects the signed interval with the queue window of a large spend", () => {
  assert.deepEqual(pqPolicyValidationData({ action: "spend", validUntil: NOW }), {
    validAfter: 0n,
    validUntil: BigInt(NOW),
    validationData: BigInt(NOW) << 160n,
  });
  assert.equal(pqPolicyValidationData({ action: "emergencyFreeze", validUntil: 1 }).validationData, 1n << 160n);
  const eta = NOW;
  assert.deepEqual(pqPolicyValidationData({ action: "executeLargeSpend", validUntil: NOW + 2 * EXPIRY, eta, expiry: EXPIRY }), {
    validAfter: BigInt(eta),
    validUntil: BigInt(eta + EXPIRY),
    validationData: (BigInt(eta) << 208n) | (BigInt(eta + EXPIRY) << 160n),
  });
  assert.equal(pqPolicyValidationData({ action: "executeLargeSpend", validUntil: eta + 10, eta, expiry: EXPIRY }).validUntil, BigInt(eta + 10));
  assert.equal(pqPolicyValidationData({ action: "executeLargeSpend", validUntil: eta + EXPIRY, eta, expiry: EXPIRY }).validUntil, BigInt(eta + EXPIRY));
  assert.throws(() => pqPolicyValidationData({ action: "executeLargeSpend", validUntil: NOW, eta: 0, expiry: EXPIRY }), refusal("UnknownSpend"));
  assert.throws(() => pqPolicyValidationData({ action: "executeLargeSpend", validUntil: NOW }), CodecError);
  assert.throws(() => pqPolicyValidationData({ action: "spend", validUntil: NOW, eta }), CodecError);
  assert.throws(() => pqPolicyValidationData({ action: "unfreeze" as never, validUntil: NOW }), CodecError);
  assert.throws(() => pqPolicyValidationData({ action: "spend", validUntil: 0 }), CommitmentError);
  assert.throws(() => pqPolicyValidationData({ action: "executeLargeSpend", validUntil: eta - 1, eta, expiry: EXPIRY }), refusal("NotExecutable"));
});

test("a fee release raises validAfter and never passes validUntil", () => {
  assert.deepEqual(pqPolicyValidationData({ action: "spend", validUntil: NOW + 10, feeRelease: NOW }), {
    validAfter: BigInt(NOW),
    validUntil: BigInt(NOW + 10),
    validationData: (BigInt(NOW) << 208n) | (BigInt(NOW + 10) << 160n),
  });
  const queued = { action: "executeLargeSpend", validUntil: NOW + 20, eta: NOW, expiry: EXPIRY } as const;
  assert.equal(pqPolicyValidationData({ ...queued, feeRelease: NOW + 5 }).validAfter, BigInt(NOW + 5));
  assert.equal(pqPolicyValidationData({ ...queued, feeRelease: NOW - 5 }).validAfter, BigInt(NOW));
  assert.equal(pqPolicyValidationData({ action: "emergencyFreeze", validUntil: NOW, feeRelease: 0n }).validAfter, 0n);
  assert.throws(() => pqPolicyValidationData({ action: "spend", validUntil: NOW, feeRelease: NOW + 1 }), CommitmentError);
  assert.throws(() => pqPolicyValidationData({ action: "emergencyFreeze", validUntil: NOW, feeRelease: 1 }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// The delay queue, the views and the revert data.
// ---------------------------------------------------------------------------------------------------------------

test("the entire queue interval fits uint48, and a signature ending before eta is not executable", () => {
  const eta = UINT48_MAX - 1n;
  const params = { action: "executeLargeSpend", validUntil: UINT48_MAX, eta, expiry: 1 } as const;
  assert.equal(pqPolicyValidationData(params).validationData, (eta << 208n) | (UINT48_MAX << 160n));
  assert.throws(() => pqPolicyValidationData({ ...params, validUntil: 1 }), refusal("NotExecutable"));
  assert.throws(() => pqPolicyValidationData({ ...params, eta: 1n << 48n }), CodecError);
  assert.throws(() => pqPolicyValidationData({ ...params, expiry: 2 }), refusal("Overflow"));
  assert.throws(() => pqLargeSpendStatus({ eta, expiry: 2, now: 1 }), refusal("Overflow"));
  assert.equal(pqLargeSpendStatus({ eta, expiry: 1, now: UINT48_MAX }), "executable");
});

test("a proposal is executable from eta = now + DELAY through eta + EXPIRY, inclusive", () => {
  assert.equal(pqPolicyLargeSpendEta({ now: NOW, delay: DELAY, expiry: EXPIRY }), BigInt(NOW + DELAY));
  const latest = UINT48_MAX - BigInt(DELAY) - BigInt(EXPIRY);
  assert.equal(pqPolicyLargeSpendEta({ now: latest, delay: DELAY, expiry: EXPIRY }), latest + BigInt(DELAY));
  assert.throws(() => pqPolicyLargeSpendEta({ now: latest + 1n, delay: DELAY, expiry: EXPIRY }), CommitmentError);
  const status = (now: number, eta: number = NOW) => pqLargeSpendStatus({ eta, expiry: EXPIRY, now });
  assert.equal(status(NOW, 0), "none");
  assert.equal(status(NOW - 1), "pending");
  assert.equal(status(NOW), "executable");
  assert.equal(status(NOW + EXPIRY), "executable");
  assert.equal(status(NOW + EXPIRY + 1), "expired");
});

test("policyState, largeSpend and the revert data decode canonically", () => {
  assert.deepEqual(decodePqPolicyState(`0x${W(3)}${W(2)}${D(AUTHORITY)}${W(1)}`), {
    moduleEpoch: 3,
    authorityGeneration: 2n,
    authority: AUTHORITY,
    frozen: true,
  });
  assert.equal(decodePqPolicyState(`0x${W(0)}${W(0)}${D(ZERO32)}${W(0)}`).frozen, false);
  assert.throws(() => decodePqPolicyState(`0x${W(3)}${W(2)}${D(AUTHORITY)}${W(2)}`), CodecError, "bool");
  assert.throws(() => decodePqPolicyState(`0x${W(1n << 32n)}${W(2)}${D(AUTHORITY)}${W(1)}`), CodecError, "epoch");
  assert.throws(() => decodePqPolicyState(`0x${W(3)}${W(1n << 64n)}${D(AUTHORITY)}${W(1)}`), CodecError, "generation");
  assert.throws(() => decodePqPolicyState(`0x${W(3)}${W(2)}${D(AUTHORITY)}`), CodecError, "length");
  const callsHash = hashPqPolicyCalls([pay]);
  assert.deepEqual(decodePqPolicyLargeSpend(`0x${D(callsHash)}${W(NOW)}`), { callsHash, eta: BigInt(NOW) });
  assert.equal(encodePqPolicyLargeSpendQueryCalldata(7), `0x${D(selector("largeSpend(uint256)"))}${W(7)}`);

  assert.deepEqual(decodePqPolicyRevert(PQ_POLICY_ERROR_SELECTORS.Frozen), { error: "Frozen" });
  assert.deepEqual(decodePqPolicyRevert(ERR_OVERFLOW), { error: "Overflow" });
  assert.deepEqual(decodePqPolicyRevert(ERR_NO_MODULE), { error: "NoModule" });
  assert.deepEqual(decodePqPolicyRevert(`0x${D(selector("CallFailed(uint256)"))}${W(2)}`), { error: "CallFailed", index: 2n });
  assert.equal(decodePqPolicyRevert(selector("CallFailed(uint256)")), undefined);
  assert.equal(decodePqPolicyRevert(`${PQ_POLICY_ERROR_SELECTORS.Frozen}00` as Hex), undefined);
  assert.equal(decodePqPolicyRevert("0xdeadbeef"), undefined);
  assert.equal(decodePqPolicyRevert("0x"), undefined);
});

// ---------------------------------------------------------------------------------------------------------------
// Storage.
// ---------------------------------------------------------------------------------------------------------------

const plus = (slot: Hex, offset: number): Hex => `0x${W(BigInt(slot) + BigInt(offset))}`;

test("every persistent word lives under a glaux.pqPolicy namespace keyed by the module epoch", () => {
  assert.equal(pqPolicyAuthoritySlot(3), keccakHex(D(keccakText("glaux.pqPolicy.authority")) + W(3)));
  assert.equal(pqPolicyGenerationSlot(3), keccakHex(D(keccakText("glaux.pqPolicy.authorityGeneration")) + W(3)));
  assert.equal(pqPolicyFrozenSlot(3), keccakHex(D(keccakText("glaux.pqPolicy.frozen")) + W(3)));
  const id = (2n << 64n) | 9n;
  const base = keccakHex(D(PQ_POLICY_FEE_RING_TAG) + W(3));
  assert.deepEqual(pqPolicyFeeRingSlots(3), {
    amounts: Array.from({ length: 8 }, (_, i) => plus(base, i)),
    timestamps: Array.from({ length: 8 }, (_, i) => plus(base, i + 8)),
  });
  assert.deepEqual(pqPolicyEmergencyFeeRingSlots(3), {
    amounts: Array.from({ length: 8 }, (_, i) => plus(base, i + 16)),
    timestamps: Array.from({ length: 8 }, (_, i) => plus(base, i + 24)),
  });
  const queue = keccakHex(D(keccakText("glaux.pqPolicy.queue")) + W(3) + W(2) + W(id));
  assert.deepEqual(pqPolicyQueueSlots({ moduleEpoch: 3, authorityGeneration: 2, id }), { callsHash: queue, eta: plus(queue, 1) });
  const window = keccakHex(D(keccakText("glaux.pqPolicy.window")) + W(3) + A(TOKEN) + A(SPENDER));
  const slots = pqPolicyWindowSlots({ moduleEpoch: 3, asset: TOKEN, counterparty: SPENDER });
  assert.deepEqual(slots.ring, Array.from({ length: 8 }, (_, i) => plus(window, i)));
  assert.equal(slots.reservation, plus(window, 8));
  assert.equal(
    pqPolicyTicketSlot({ account: ACCOUNT, moduleEpoch: 3, authorityGeneration: 2, nonce: 7n, callDataHash: operation.callDataHash }),
    keccakHex(D(keccakText("glaux.pqPolicy.ticket")) + A(ACCOUNT) + W(3) + W(2) + W(7) + D(operation.callDataHash)),
  );
  assert.throws(() => pqPolicyAuthoritySlot(2n ** 32n), CodecError);
  assert.throws(() => pqPolicyQueueSlots({ moduleEpoch: 3, authorityGeneration: 2n ** 64n, id: 1 }), CodecError);
});

test("a ring entry holds a timestamp or the reservation in its high 64 bits and the amount in its low 192", () => {
  const word = packPqPolicyWindowEntry({ timestamp: NOW, amount: 5 });
  assert.equal(word, (BigInt(NOW) << 192n) | 5n);
  assert.deepEqual(decodePqPolicyWindowEntry(word), { timestamp: BigInt(NOW), amount: 5n, reserved: false });
  assert.deepEqual(decodePqPolicyWindowEntry(`0x${W((RESERVED << 192n) | 300n)}`), { timestamp: RESERVED, amount: 300n, reserved: true });
  assert.throws(() => packPqPolicyWindowEntry({ timestamp: NOW, amount: 1n << 192n }), CodecError);
  assert.throws(() => packPqPolicyWindowEntry({ timestamp: 1n << 64n, amount: 1 }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// The rolling windows.
// ---------------------------------------------------------------------------------------------------------------

const stamp = (timestamp: number | bigint, amount: bigint): bigint => (BigInt(timestamp) << 192n) | amount;
const reserved = (amount: bigint): bigint => (RESERVED << 192n) | amount;
const ring = (entries: Record<number, bigint>): bigint[] => Array.from({ length: 8 }, (_, i) => entries[i] ?? 0n);
const sim = (
  calls: readonly PqPolicyCallParams[],
  state: PqPolicyStateParams = { now: NOW },
  extra: Partial<SimulatePqPolicyCallsParams> = {},
): PqPolicySimulation => simulatePqPolicyCalls({ rules, action: "spend", calls, state, account: ACCOUNT, ...extra });

function okOf(result: PqPolicySimulation): Extract<PqPolicySimulation, { ok: true }> {
  if (result.ok) return result;
  return assert.fail(`expected success, got ${result.error} at ${String(result.index)}`);
}

function windowOf(result: PqPolicySimulation, asset: Address, counterparty: Address) {
  return okOf(result).windows.find((window) => window.asset === asset && window.counterparty === counterparty);
}

test("proposals, executions and revocations require an allowlisted pair", () => {
  for (const call of [nat(1n, OTHER), xfer(1n, OTHER), xfer(1n, PAYEE, OTHER_TOKEN)]) {
    const calls = [pay, call];
    const queue = { callsHash: hashPqPolicyCalls(calls), eta: NOW, expiry: EXPIRY };
    const denied = { ok: false, error: "NotAllowed", index: 1 };
    assert.deepEqual(sim(calls, { now: NOW }, { action: "proposeLargeSpend" }), denied);
    assert.deepEqual(sim(calls, { now: NOW }, { action: "executeLargeSpend", queue }), denied);
  }
  assert.deepEqual(sim([appr(0n, OTHER)]), { ok: false, error: "NotAllowed", index: 0 });
});

test("the queue refuses approvals including revocations before signing and during replay", () => {
  for (const amount of [0n, 1n]) {
    const calls = [pay, appr(amount)];
    const queue = { callsHash: hashPqPolicyCalls(calls), eta: NOW, expiry: EXPIRY };
    const denied = { ok: false, error: "UnsupportedCall", index: 1 };
    assert.deepEqual(sim(calls, { now: NOW }, { action: "proposeLargeSpend" }), denied);
    assert.deepEqual(sim(calls, { now: NOW }, { action: "executeLargeSpend", queue }), denied);
    assert.throws(() => encodePqPolicyProposeLargeSpendCalldata(calls), refusal("UnsupportedCall"));
    assert.throws(() => encodePqPolicyExecuteLargeSpendCalldata(1, calls), refusal("UnsupportedCall"));
    const proposal = `${PQ_POLICY_ACTION_SELECTORS.proposeLargeSpend}${W(32)}${arrayHex(calls)}` as Hex;
    const execute = `${PQ_POLICY_ACTION_SELECTORS.executeLargeSpend}${W(1)}${W(64)}${arrayHex(calls)}` as Hex;
    for (const data of [proposal, execute]) {
      assert.throws(() => decodePqPolicyActionCalldata(data), refusal("UnsupportedCall"));
      assert.throws(() => encodePqPolicyUserOpCallData(data), refusal("UnsupportedCall"));
    }
  }
});

test("a capped spend debits the aggregate row, then the counterparty row, in the highest free slot", () => {
  const one = sim([pay]);
  assert.deepEqual(okOf(one), {
    ok: true,
    legs: [{ asset: ZERO_ADDR, counterparty: PAYEE, amount: ETH / 10n, approval: false }],
    windows: [
      { asset: ZERO_ADDR, counterparty: ZERO_ADDR, ring: ring({ 7: stamp(NOW, ETH / 10n) }), reservation: 0n },
      { asset: ZERO_ADDR, counterparty: PAYEE, ring: ring({ 7: stamp(NOW, ETH / 10n) }), reservation: 0n },
    ],
    allowances: [],
  });
  const two = sim([nat(1n), nat(2n)]);
  assert.deepEqual(windowOf(two, ZERO_ADDR, PAYEE)?.ring, ring({ 7: stamp(NOW, 1n), 6: stamp(NOW, 2n) }));
});

test("the caps are inclusive and a batch accumulates against both rows", () => {
  assert.equal(sim([nat(ETH / 2n)]).ok, true);
  assert.deepEqual(sim([nat(ETH / 2n + 1n)]), { ok: false, error: "WindowCapExceeded", index: 0 });
  assert.deepEqual(sim([nat(ETH / 4n), nat(ETH / 4n), nat(1n)]), { ok: false, error: "WindowCapExceeded", index: 2 });
  // Counterparty rows cover transfers and approvals alike; the aggregate row covers every counterparty.
  assert.equal(sim([xfer(700n), xfer(300n, SPENDER)]).ok, true);
  assert.deepEqual(sim([xfer(701n), xfer(300n, SPENDER)]), { ok: false, error: "WindowCapExceeded", index: 1 });
  assert.deepEqual(sim([xfer(1n, OTHER)]), { ok: false, error: "NotAllowed", index: 0 });
  assert.deepEqual(sim([xfer(1n, PAYEE, OTHER_TOKEN)]), { ok: false, error: "NotAllowed", index: 0 });
  assert.deepEqual(sim([pay, nat(1n, ACCOUNT)]), { ok: false, error: "UnsupportedCall", index: 1 });
});

test("a timestamped entry counts while timestamp + WINDOW > now", () => {
  const windowsAt = (timestamp: number) => [
    { asset: ZERO_ADDR, counterparty: ZERO_ADDR, ring: ring({ 0: stamp(timestamp, ETH / 2n) }) },
    { asset: ZERO_ADDR, counterparty: PAYEE, ring: ring({ 0: stamp(timestamp, ETH / 2n) }) },
  ];
  const expired = sim([nat(ETH / 2n)], { now: NOW, windows: windowsAt(NOW - WINDOW) });
  assert.deepEqual(windowOf(expired, ZERO_ADDR, PAYEE)?.ring, ring({ 0: stamp(NOW - WINDOW, ETH / 2n), 7: stamp(NOW, ETH / 2n) }));
  assert.deepEqual(sim([nat(1n)], { now: NOW, windows: windowsAt(NOW - WINDOW + 1) }), { ok: false, error: "WindowCapExceeded", index: 0 });
});

test("a full ring refuses a new entry (WindowFull), the aggregate ring first", () => {
  const full = ring(Object.fromEntries(Array.from({ length: 8 }, (_, i) => [i, stamp(NOW - 10, 1n)])));
  assert.deepEqual(
    sim([nat(1n)], { now: NOW, windows: [{ asset: ZERO_ADDR, counterparty: PAYEE, ring: full }] }),
    { ok: false, error: "WindowFull", index: 0 },
  );
  assert.deepEqual(
    sim([xfer(1n, OTHER)], { now: NOW, windows: [{ asset: TOKEN, counterparty: ZERO_ADDR, ring: full }] }),
    { ok: false, error: "WindowFull", index: 0 },
    "the aggregate debit runs before the counterparty row is looked up",
  );
});

test("a capped approval is reserved in both rings until revoked and blocks a second approval", () => {
  const approved = okOf(sim([appr(300n)]));
  assert.deepEqual(windowOf(approved, TOKEN, ZERO_ADDR), { asset: TOKEN, counterparty: ZERO_ADDR, ring: ring({ 7: reserved(300n) }), reservation: 0n });
  assert.deepEqual(windowOf(approved, TOKEN, SPENDER), {
    asset: TOKEN,
    counterparty: SPENDER,
    ring: ring({ 7: reserved(300n) }),
    reservation: 1n + 7n * 8n + 7n,
  });
  assert.deepEqual(approved.allowances, [{ asset: TOKEN, spender: SPENDER, amount: 300n }]);
  assert.deepEqual(sim([appr(100n), appr(100n)]), { ok: false, error: "ApprovalOutstanding", index: 1 });
  assert.deepEqual(
    sim([appr(1n)], { now: NOW, allowances: [{ asset: TOKEN, spender: SPENDER, amount: 5n }] }),
    { ok: false, error: "ApprovalOutstanding", index: 0 },
    "a live allowance blocks without any reservation",
  );
  assert.deepEqual(
    sim([appr(1n)], { now: NOW + 100 * WINDOW, windows: approved.windows }),
    { ok: false, error: "ApprovalOutstanding", index: 0 },
    "a reservation blocks even after its allowance is spent",
  );
  // A reservation never expires: it still counts against the aggregate cap 100 windows later.
  const later = { now: NOW + 100 * WINDOW, windows: approved.windows };
  assert.equal(sim([xfer(700n)], later).ok, true);
  assert.deepEqual(sim([xfer(701n)], later), { ok: false, error: "WindowCapExceeded", index: 0 });
});

test("a revocation converts the reservation in place and charges it for a full window from the revocation", () => {
  const approved = okOf(sim([appr(300n)]));
  const T = NOW + 5 * WINDOW;
  const revoked = okOf(sim([appr(0n)], { now: T, windows: approved.windows, allowances: approved.allowances }));
  assert.deepEqual(revoked.legs, [{ asset: TOKEN, counterparty: SPENDER, amount: 0n, approval: true }]);
  assert.deepEqual(windowOf(revoked, TOKEN, SPENDER), { asset: TOKEN, counterparty: SPENDER, ring: ring({ 7: stamp(T, 300n) }), reservation: 0n });
  assert.deepEqual(windowOf(revoked, TOKEN, ZERO_ADDR)?.ring, ring({ 7: stamp(T, 300n) }));
  assert.deepEqual(revoked.allowances, [{ asset: TOKEN, spender: SPENDER, amount: 0n }]);
  const at = (now: number) => ({ now, windows: revoked.windows, allowances: revoked.allowances });
  assert.deepEqual(sim([appr(1n)], at(T + WINDOW - 1)), { ok: false, error: "WindowCapExceeded", index: 0 });
  assert.equal(sim([appr(300n)], at(T + WINDOW)).ok, true);
  // Revoking and approving again in one batch charges the new approval on top of the converted entry.
  assert.deepEqual(
    sim([appr(0n), appr(1n)], { now: T, windows: approved.windows, allowances: approved.allowances }),
    { ok: false, error: "WindowCapExceeded", index: 1 },
  );
  assert.deepEqual(okOf(sim([appr(0n)])).windows, []);
});

test("revocation uses the two distinct reservation indices even in full rings", () => {
  const first = okOf(sim([xfer(1n), appr(5n)]));
  const location = 1n + 6n * 8n + 7n;
  assert.equal(windowOf(first, TOKEN, SPENDER)?.reservation, location);
  const now = NOW + WINDOW;
  const payments = Array.from({ length: 7 }, () => xfer(1n, SPENDER));
  const full = okOf(sim(payments, { now, windows: first.windows, allowances: first.allowances }));
  const state = { now: now + 1, windows: full.windows, allowances: full.allowances };
  assert.deepEqual(sim([xfer(1n, SPENDER)], state), { ok: false, error: "WindowFull", index: 0 });
  const result = okOf(sim([appr(0n)], state));
  const expected = (index: number) => Array.from({ length: 8 }, (_, i) => i === index ? stamp(now + 1, 5n) : stamp(now, 1n));
  assert.deepEqual(windowOf(result, TOKEN, ZERO_ADDR)?.ring, expected(6));
  assert.deepEqual(windowOf(result, TOKEN, SPENDER)?.ring, expected(7));
  assert.equal(windowOf(result, TOKEN, SPENDER)?.reservation, 0n);
});

test("a queued large spend runs uncapped within [eta, eta + EXPIRY] and only with its exact calls", () => {
  const big = [nat(5n * ETH), xfer(5_000n)];
  assert.equal(sim(big, { now: NOW }, { action: "proposeLargeSpend" }).ok, true);
  const queue = { callsHash: hashPqPolicyCalls(big), eta: NOW, expiry: EXPIRY };
  const execute = (now: number, calls: readonly PqPolicyCallParams[] = big, frozen = false) =>
    simulatePqPolicyCalls({ rules, action: "executeLargeSpend", calls, state: { now, frozen }, queue });
  const done = okOf(execute(NOW));
  const atEta = (eta: bigint) => sim(big, { now: 1 }, { action: "executeLargeSpend", queue: { ...queue, eta } });
  assert.deepEqual(atEta(0n), { ok: false, error: "UnknownSpend" });
  assert.throws(() => atEta(UINT48_MAX), refusal("Overflow"));
  assert.throws(() => atEta(UINT48_MAX + 1n), CodecError);
  assert.deepEqual(done.windows, [], "an uncapped run writes no window and no reservation");
  assert.deepEqual(done.allowances, []);
  assert.equal(execute(NOW + EXPIRY).ok, true);
  assert.deepEqual(execute(NOW - 1), { ok: false, error: "NotExecutable" });
  assert.deepEqual(execute(NOW + EXPIRY + 1), { ok: false, error: "NotExecutable" });
  assert.deepEqual(execute(NOW, [nat(5n * ETH)]), { ok: false, error: "UnknownSpend" });
  assert.deepEqual(execute(NOW - 1, [nat(5n * ETH)], true), { ok: false, error: "Frozen" });
  assert.throws(() => simulatePqPolicyCalls({ rules, action: "executeLargeSpend", calls: big, state: { now: NOW } }), CodecError);
  assert.throws(() => sim([pay], { now: NOW }, { queue }), CodecError);
});

test("a run is blocked while frozen and a spend carries 1 to 8 calls", () => {
  assert.deepEqual(sim([pay], { now: NOW, frozen: true }), { ok: false, error: "Frozen" });
  assert.deepEqual(sim([]), { ok: false, error: "InvalidCalls" });
  assert.deepEqual(sim(Array.from({ length: 9 }, () => nat(1n))), { ok: false, error: "InvalidCalls" });
  assert.equal(sim(Array.from({ length: 8 }, () => nat(1n))).ok, true);
});

test("the replayed state must be well formed", () => {
  const bad: Array<[string, PqPolicyStateParams]> = [
    ["short ring", { now: NOW, windows: [{ asset: TOKEN, counterparty: ZERO_ADDR, ring: ring({}).slice(0, 7) }] }],
    ["reservation the module never writes", { now: NOW, windows: [{ asset: TOKEN, counterparty: SPENDER, ring: ring({}), reservation: 65 }] }],
    [
      "duplicate window",
      { now: NOW, windows: [{ asset: TOKEN, counterparty: SPENDER, ring: ring({}) }, { asset: TOKEN, counterparty: SPENDER, ring: ring({}) }] },
    ],
    ["duplicate allowance", { now: NOW, allowances: [{ asset: TOKEN, spender: SPENDER, amount: 1 }, { asset: TOKEN, spender: SPENDER, amount: 2 }] }],
    ["now above uint64", { now: 1n << 64n }],
    ["frozen as a number", { now: NOW, frozen: 1 as never }],
  ];
  for (const [label, state] of bad) {
    assert.throws(() => sim([pay], state), CodecError, label);
  }
  assert.throws(() => sim([pay], { now: NOW }, { action: "unknown" as never }), CodecError);
  assert.throws(() => simulatePqPolicyCalls({ rules: [], action: "spend", calls: [pay], state: { now: NOW } }), refusal("InvalidConfig"));
  // Storage words may be given as 32-byte hex.
  const windows = [{ asset: ZERO_ADDR, counterparty: PAYEE, ring: ring({ 0: stamp(NOW, ETH / 2n) }).map((word) => `0x${W(word)}` as Hex) }];
  assert.deepEqual(sim([nat(1n)], { now: NOW, windows }), { ok: false, error: "WindowCapExceeded", index: 0 });
});

test("the headroom of a counterparty is the smaller remainder of both rows, zero when a ring is full", () => {
  const approved = okOf(sim([appr(300n)]));
  const state = { now: NOW, windows: approved.windows };
  assert.deepEqual(pqPolicyHeadroom({ rules, state, asset: TOKEN, counterparty: PAYEE }), {
    aggregateCap: 1_000n,
    aggregateUsed: 300n,
    aggregateFreeSlots: 7,
    counterpartyCap: 800n,
    counterpartyUsed: 0n,
    counterpartyFreeSlots: 8,
    reservation: 0n,
    maxAmount: 700n,
  });
  const spender = pqPolicyHeadroom({ rules, state, asset: TOKEN, counterparty: SPENDER });
  assert.equal(spender.counterpartyUsed, 300n);
  assert.equal(spender.reservation, 64n);
  assert.equal(spender.maxAmount, 0n);
  const full = ring(Object.fromEntries(Array.from({ length: 8 }, (_, i) => [i, stamp(NOW, 0n)])));
  const crowded = { now: NOW, windows: [{ asset: ZERO_ADDR, counterparty: PAYEE, ring: full }] };
  assert.equal(pqPolicyHeadroom({ rules, state: crowded, asset: ZERO_ADDR, counterparty: PAYEE }).maxAmount, 0n);
  assert.throws(() => pqPolicyHeadroom({ rules, state, asset: TOKEN, counterparty: OTHER }), refusal("NotAllowed"));
  assert.throws(() => pqPolicyHeadroom({ rules, state, asset: TOKEN, counterparty: ZERO_ADDR }), refusal("UnsupportedCall"));
});

test("every refusal is a GlauxError", () => {
  for (const run of [
    () => validatePqPolicyRules(null as never),
    () => encodePqPolicySpendCalldata([]),
    () => decodePqPolicyActionCalldata("0x"),
    () => simulatePqPolicyCalls({} as never),
  ]) {
    assert.throws(run, GlauxError);
  }
});
