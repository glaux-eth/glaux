// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  ABI_VALIDATE_USER_OP,
  CodecError,
  CommitmentError,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
  type Address,
  type Hex,
  type PackedUserOperation,
} from "../src/index.js";
import { p256PublicKeyFromPrivate, signP256Raw } from "../src/signers/p256Raw.js";
import { secp256k1AddressFromPrivate, signSecp256k1Raw } from "../src/signers/secp256k1Raw.js";
import {
  CLASSICAL_POLICY_ACTION_KINDS,
  CLASSICAL_POLICY_ACTION_SELECTORS,
  CLASSICAL_POLICY_ACTION_SIGNATURES,
  CLASSICAL_POLICY_AD_LEN_MAX,
  CLASSICAL_POLICY_AD_LEN_MIN,
  CLASSICAL_POLICY_APPROVE_SELECTOR,
  CLASSICAL_POLICY_CALL_ABI,
  CLASSICAL_POLICY_CF_LEN_MAX,
  CLASSICAL_POLICY_CONFIG_ABI,
  CLASSICAL_POLICY_DOMAIN_NAME,
  CLASSICAL_POLICY_DOMAIN_SEPARATOR,
  CLASSICAL_POLICY_DOMAIN_TYPE,
  CLASSICAL_POLICY_DOMAIN_VERSION,
  CLASSICAL_POLICY_ENTRYPOINT,
  CLASSICAL_POLICY_ERC1271_REJECTION,
  CLASSICAL_POLICY_ERROR_SELECTORS,
  CLASSICAL_POLICY_ERROR_SIGNATURES,
  CLASSICAL_POLICY_EVENT_SIGNATURES,
  CLASSICAL_POLICY_EVENT_TOPICS,
  CLASSICAL_POLICY_KEY_ABI,
  CLASSICAL_POLICY_KEY_KINDS,
  CLASSICAL_POLICY_MAX_CALLS,
  CLASSICAL_POLICY_MAX_CAP,
  CLASSICAL_POLICY_MAX_DELAY,
  CLASSICAL_POLICY_MIN_DELAY,
  CLASSICAL_POLICY_NO_KEY,
  CLASSICAL_POLICY_OPERATION_ABI,
  CLASSICAL_POLICY_OPERATION_MEMBERS,
  CLASSICAL_POLICY_OPERATION_TYPE,
  CLASSICAL_POLICY_OPERATION_TYPEHASH,
  CLASSICAL_POLICY_P256_ORDER,
  CLASSICAL_POLICY_P256_SOFT_HASH,
  CLASSICAL_POLICY_PAYMASTER_OFFSET,
  CLASSICAL_POLICY_RESERVED_TIMESTAMP,
  CLASSICAL_POLICY_RING,
  CLASSICAL_POLICY_ROLE_GUARDIAN,
  CLASSICAL_POLICY_ROLE_OPERATING,
  CLASSICAL_POLICY_SECP256K1_ORDER,
  CLASSICAL_POLICY_SELECTORS,
  CLASSICAL_POLICY_SIGNATURES,
  CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH,
  CLASSICAL_POLICY_TAGS,
  CLASSICAL_POLICY_TAG_PREIMAGES,
  CLASSICAL_POLICY_TRANSFER_SELECTOR,
  CLASSICAL_POLICY_WINDOW,
  buildClassicalPolicyOperation,
  checkClassicalPolicyOperation,
  classicalLargeSpendStatus,
  classicalPolicyCallSucceeded,
  classicalPolicyDigest,
  classicalPolicyEmergencyFeeRingSlots,
  classicalPolicyFeeRingSlots,
  classicalPolicyFrozenSlot,
  classicalPolicyGenerationSlot,
  classicalPolicyHeadroom,
  classicalPolicyKeySlots,
  classicalPolicyLargeSpendEta,
  classicalPolicyP256Key,
  classicalPolicyQueueSlots,
  classicalPolicyRecordSlot,
  classicalPolicyRuleSlot,
  classicalPolicySecp256k1Key,
  classicalPolicySlot,
  classicalPolicyTicketSlot,
  classicalPolicyTypedData,
  classicalPolicyValidationData,
  classicalPolicyWebAuthnKey,
  classicalPolicyWebAuthnMessage,
  classicalPolicyWindowSlots,
  classicalPolicyWord,
  classifyClassicalPolicyCall,
  decodeClassicalPolicyActionCalldata,
  decodeClassicalPolicyDailyCap,
  decodeClassicalPolicyDigest,
  decodeClassicalPolicyKey,
  decodeClassicalPolicyLargeSpend,
  decodeClassicalPolicyLog,
  decodeClassicalPolicyManagementCalldata,
  decodeClassicalPolicyProof,
  decodeClassicalPolicyRevert,
  decodeClassicalPolicySignature,
  decodeClassicalPolicyState,
  decodeClassicalPolicyUserOpCallData,
  decodeClassicalPolicyWindowEntry,
  encodeClassicalPolicyCalls,
  encodeClassicalPolicyCancelLargeSpendCalldata,
  encodeClassicalPolicyConfig,
  encodeClassicalPolicyDailyCapQueryCalldata,
  encodeClassicalPolicyEmergencyFreezeCalldata,
  encodeClassicalPolicyExecuteLargeSpendCalldata,
  encodeClassicalPolicyExecuteUserOpCalldata,
  encodeClassicalPolicyHashOperationCalldata,
  encodeClassicalPolicyKeyQueryCalldata,
  encodeClassicalPolicyLargeSpendQueryCalldata,
  encodeClassicalPolicyOperationDigestCalldata,
  encodeClassicalPolicyProposeLargeSpendCalldata,
  encodeClassicalPolicySetAssetRuleCalldata,
  encodeClassicalPolicySetPolicyKeysCalldata,
  encodeClassicalPolicySetRecipientAllowlistCalldata,
  encodeClassicalPolicySignature,
  encodeClassicalPolicySpendCalldata,
  encodeClassicalPolicyUnfreezeCalldata,
  encodeClassicalPolicyUserOpCallData,
  encodeClassicalPolicyValidateUserOpCalldata,
  evaluateClassicalPolicyFee,
  hashClassicalPolicyCalls,
  hashClassicalPolicyGas,
  hashClassicalPolicyOperation,
  hashClassicalPolicyOperationStruct,
  hashClassicalPolicyPaymaster,
  isClassicalPolicyFeeExempt,
  packClassicalPolicyP256Signature,
  packClassicalPolicySecp256k1Signature,
  packClassicalPolicyWebAuthnSignature,
  packClassicalPolicyWindowEntry,
  simulateClassicalPolicyExecution,
  simulateClassicalPolicyFeeDebit,
  validateClassicalPolicyConfig,
  validateClassicalPolicyKeys,
  verifyClassicalPolicyProof,
  type CheckClassicalPolicyOperationParams,
  type ClassicalPolicyCallParams,
  type ClassicalPolicyConfigParams,
  type ClassicalPolicyMethod,
  type ClassicalPolicyOperationParams,
  type ClassicalPolicySignatureParams,
  type ClassicalPolicySimulation,
  type ClassicalPolicyStateParams,
  type ClassicalPolicyValidation,
  type ClassicalPolicyWindow,
} from "../src/classicalPolicy.js";

// ---------------------------------------------------------------------------------------------------------------
// Sources.
// ---------------------------------------------------------------------------------------------------------------

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const SDK_ROOT = path.resolve(HERE, "..");
const REPO_ROOT = path.resolve(HERE, "..", "..");
const readText = (...parts: string[]): string => readFileSync(path.join(...parts), "utf8");
const MODULE_SOURCE = readText(REPO_ROOT, "src", "modules", "GlauxClassicalPolicyModule.sol");
const CONSTANTS_SOURCE = readText(REPO_ROOT, "src", "lib", "GlauxConstants.sol");
const USER_OP_SOURCE = readText(REPO_ROOT, "src", "interfaces", "PackedUserOperation.sol");
const SDK_SOURCE = readText(SDK_ROOT, "src", "classicalPolicy.ts");
const CONTRACT = MODULE_SOURCE.slice(MODULE_SOURCE.indexOf("contract GlauxClassicalPolicyModule"));
const ACTIONS_INTERFACE = MODULE_SOURCE.slice(
  MODULE_SOURCE.indexOf("interface IGlauxClassicalPolicyActions"),
  MODULE_SOURCE.indexOf("interface IClassicalPolicyToken"),
);

/** The members of a Solidity struct as `type name`, in their declared order. */
function structMembers(source: string, name: string): string[] {
  const match = new RegExp(`struct ${name} \\{([^}]*)\\}`).exec(source);
  assert.ok(match, `struct ${name} is declared`);
  return (match[1] as string)
    .split(";")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => line.split(/\s+/).slice(0, 2).join(" "));
}

const tupleOf = (members: readonly string[]): string => `(${members.map((member) => member.split(" ")[0] as string).join(",")})`;

const STRUCT_TUPLES: Readonly<Record<string, string>> = {
  ClassicalCall: tupleOf(structMembers(MODULE_SOURCE, "ClassicalCall")),
  ClassicalKey: tupleOf(structMembers(MODULE_SOURCE, "ClassicalKey")),
  ClassicalPolicyConfig: tupleOf(structMembers(MODULE_SOURCE, "ClassicalPolicyConfig")),
  ClassicalPolicyOperation: tupleOf(structMembers(MODULE_SOURCE, "ClassicalPolicyOperation")),
  PackedUserOperation: tupleOf(structMembers(USER_OP_SOURCE, "PackedUserOperation")),
};

function abiType(type: string): string {
  const isArray = type.endsWith("[]");
  const base = isArray ? type.slice(0, -2) : type;
  const mapped = STRUCT_TUPLES[base] ?? (base === "uint" ? "uint256" : base);
  return isArray ? `${mapped}[]` : mapped;
}

function paramTypes(params: string): string[] {
  return params
    .split(",")
    .map((param) => param.trim())
    .filter((param) => param.length > 0)
    .map((param) => abiType(param.split(/\s+/)[0] as string));
}

/** `name(types)` of every external or public function declared in `block`. */
function externalSignatures(block: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const match of block.matchAll(/function\s+(\w+)\s*\(([^)]*)\)([^{;]*)[{;]/g)) {
    const name = match[1] as string;
    if (!/\b(?:external|public)\b/.test(match[3] as string)) continue;
    assert.ok(!out.has(name), `${name} is not overloaded`);
    out.set(name, `${name}(${paramTypes(match[2] as string).join(",")})`);
  }
  return out;
}

function declarations(block: string, keyword: "error" | "event"): Map<string, string> {
  const out = new Map<string, string>();
  for (const match of block.matchAll(new RegExp(`^\\s*${keyword}\\s+(\\w+)\\(([^)]*)\\);`, "gm"))) {
    const name = match[1] as string;
    out.set(name, `${name}(${paramTypes(match[2] as string).join(",")})`);
  }
  return out;
}

function solidityValue(expression: string): bigint {
  const text = expression.trim().replace(/_/g, "");
  const unit = /^(\d+)\s+(hours|days)$/.exec(text);
  if (unit) return BigInt(unit[1] as string) * (unit[2] === "hours" ? 3_600n : 86_400n);
  const typeMax = /^type\(uint(\d+)\)\.max$/.exec(text);
  if (typeMax) return (1n << BigInt(typeMax[1] as string)) - 1n;
  return BigInt(text);
}

function constantOf(source: string, pattern: RegExp): string {
  const match = pattern.exec(source);
  assert.ok(match, `${String(pattern)} is declared`);
  return match[1] as string;
}

// ---------------------------------------------------------------------------------------------------------------
// Independent ABI helpers and fixtures.
// ---------------------------------------------------------------------------------------------------------------

const W = (value: bigint | number): string => BigInt(value).toString(16).padStart(64, "0");
const A = (address: string): string => address.slice(2).toLowerCase().padStart(64, "0");
const R = (digits: string): string => digits.padEnd(Math.ceil(digits.length / 64) * 64, "0");
const D = (hex: string): string => hex.slice(2);
const H6 = (value: bigint | number): string => BigInt(value).toString(16).padStart(12, "0");
const word = (value: bigint): Hex => `0x${W(value)}`;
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
const refusal =
  (error: string) =>
  (thrown: unknown): boolean =>
    thrown instanceof CommitmentError && thrown.message.includes(`(${error})`);

function assertDeepFrozen(value: unknown, where = "value"): void {
  if (typeof value !== "object" || value === null) return;
  assert.ok(Object.isFrozen(value), `${where} is frozen`);
  for (const key of Reflect.ownKeys(value)) {
    assertDeepFrozen((value as Record<string | symbol, unknown>)[key], `${where}.${String(key)}`);
  }
}

const USER_OP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";
const CALL = "(address,uint256,bytes)";
const KEY = "(uint8,bytes32,bytes32)";
const OPERATION = "(address,uint256,address,uint32,uint256,uint256,bytes32,bytes32,uint48,uint48,bytes32)";
const EXEC: Hex = selector(`executeUserOp(${USER_OP},bytes32)`);

const UINT48_MAX = (1n << 48n) - 1n;
const ETH = 10n ** 18n;
const NOW = 1_800_000_000;
const DELAY = 7_200;
const EXPIRY = 3_600;
const WINDOW = 86_400;
const RESERVED = (1n << 64n) - 1n;
const CHAIN_ID = 11_155_111n;
const EPOCH = 3;
const GENERATION = 2n;
const NONCE = 7n;
const MAX_FEE = 10n ** 16n;
const MAX_PERIOD = 5n * 10n ** 16n;
const GAS_VALIDATE = 200_000n;
const GAS_EXECUTE = 300_000n;
const GAS_PRE = 50_000n;
const PRICE = 10_000_000_000n;
const LIMITS = word((GAS_VALIDATE << 128n) | GAS_EXECUTE);
const FEES = word((PRICE << 128n) | PRICE);
const MAX_OP_FEE = (GAS_VALIDATE + GAS_EXECUTE + GAS_PRE) * PRICE;

const ZERO_ADDR: Address = `0x${"00".repeat(20)}`;
const ZERO32: Hex = `0x${"00".repeat(32)}`;
const ACCOUNT: Address = `0x${"ac".repeat(20)}`;
const MODULE: Address = `0x${"3c".repeat(20)}`;
const VERIFIER: Address = `0x${"7f".repeat(20)}`;
const TOKEN: Address = `0x${"0a".repeat(20)}`;
const OTHER_TOKEN: Address = `0x${"0b".repeat(20)}`;
const PAYEE: Address = `0x${"aa".repeat(20)}`;
const SPENDER: Address = `0x${"bb".repeat(20)}`;
const OTHER: Address = `0x${"cc".repeat(20)}`;
const PAYMASTER: Address = `0x${"9a".repeat(20)}`;
const CHECKSUMMED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

const OPERATING_SECRET: Hex = `0x${"11".repeat(32)}`;
const GUARDIAN_SECRET: Hex = `0x${"12".repeat(32)}`;
const P256_SECRET: Hex = `0x${"21".repeat(32)}`;
const OPERATING_ADDRESS = secp256k1AddressFromPrivate(OPERATING_SECRET);
const GUARDIAN_ADDRESS = secp256k1AddressFromPrivate(GUARDIAN_SECRET);
const P256_POINT = p256PublicKeyFromPrivate(P256_SECRET);
const KEYS = {
  operating: classicalPolicySecp256k1Key(OPERATING_ADDRESS),
  guardian: classicalPolicySecp256k1Key(GUARDIAN_ADDRESS),
};
const CONTEXT = { chainId: CHAIN_ID, module: MODULE, moduleEpoch: EPOCH, authorityGeneration: GENERATION };

const AUTH_DATA: Hex = `0x${"49".repeat(32)}05${"00000001"}`;
const FIELDS_TEXT = '"origin":"https://wallet.example","crossOrigin":false';
const FIELDS: Hex = bytesToHex(utf8ToBytes(FIELDS_TEXT));

const nat = (amount: bigint, to: string = PAYEE): ClassicalPolicyCallParams => ({ target: to, value: amount, data: "0x" });
const xfer = (amount: bigint, to: string = PAYEE, token: string = TOKEN): ClassicalPolicyCallParams => ({
  target: token,
  value: 0n,
  data: `0xa9059cbb${A(to)}${W(amount)}`,
});
const appr = (amount: bigint, to: string = SPENDER, token: string = TOKEN): ClassicalPolicyCallParams => ({
  target: token,
  value: 0n,
  data: `0x095ea7b3${A(to)}${W(amount)}`,
});

const tupleHex = (call: ClassicalPolicyCallParams): string => A(call.target) + W(call.value) + W(0x60) + bytesTailHex(call.data as string);

function arrayHex(calls: readonly ClassicalPolicyCallParams[]): string {
  const tuples = calls.map(tupleHex);
  let offset = 32 * calls.length;
  const offsets = tuples.map((tuple) => {
    const at = offset;
    offset += tuple.length / 2;
    return W(at);
  });
  return W(calls.length) + offsets.join("") + tuples.join("");
}

function userOpTupleHex(op: PackedUserOperation): string {
  const tails = [op.initCode, op.callData, op.paymasterAndData, op.signature].map((field) => bytesTailHex(field));
  const offsets: string[] = [];
  let offset = 9 * 32;
  for (const tail of tails) {
    offsets.push(W(offset));
    offset += tail.length / 2;
  }
  const [o0, o1, o2, o3] = offsets as [string, string, string, string];
  return A(op.sender) + W(op.nonce) + o0 + o1 + D(op.accountGasLimits) + W(op.preVerificationGas) + D(op.gasFees) + o2 + o3 + tails.join("");
}

function userOp(callData: Hex, overrides: Partial<PackedUserOperation> = {}): PackedUserOperation {
  return {
    sender: ACCOUNT,
    nonce: NONCE,
    initCode: "0x",
    callData,
    accountGasLimits: LIMITS,
    preVerificationGas: GAS_PRE,
    gasFees: FEES,
    paymasterAndData: "0x",
    signature: "0x",
    ...overrides,
  };
}

const actionOp = (action: Hex, overrides: Partial<PackedUserOperation> = {}): PackedUserOperation =>
  userOp(encodeClassicalPolicyUserOpCallData(action), overrides);

function signedOp(op: PackedUserOperation, role: number, secret: Hex, validAfter: number, validUntil: number): PackedUserOperation {
  const digest = classicalPolicyDigest({ userOp: op, ...CONTEXT, validAfter, validUntil });
  const signed = signSecp256k1Raw(digest, secret);
  return { ...op, signature: packClassicalPolicySecp256k1Signature({ role, validAfter, validUntil, r: signed.r, vs: signed.s }) };
}

const rawSignature = (role: number, validAfter: number, validUntil: number, proof = "11".repeat(64)): Hex =>
  `0x${role.toString(16).padStart(2, "0")}${H6(validAfter)}${H6(validUntil)}${proof}`;

const checkBase = (op: PackedUserOperation): CheckClassicalPolicyOperationParams => ({
  userOp: op,
  account: ACCOUNT,
  maxFeeWei: MAX_FEE,
  keys: KEYS,
});

type CheckOk = Extract<ClassicalPolicyValidation, { ok: true }>;
function okCheck(result: ClassicalPolicyValidation): CheckOk {
  if (!result.ok) throw new Error(`validation failed: ${result.reason}`);
  return result;
}

type RunOk = Extract<ClassicalPolicySimulation, { ok: true }>;
function okRun(result: ClassicalPolicySimulation): RunOk {
  if (!result.ok) throw new Error(`run failed: ${result.error}`);
  return result;
}

function windowOf(windows: readonly ClassicalPolicyWindow[], asset: string, counterparty: string): ClassicalPolicyWindow {
  const found = windows.find((window) => window.asset === asset && window.counterparty === counterparty);
  assert.ok(found, `the window (${asset}, ${counterparty}) exists`);
  return found;
}

const entry = (stamp: bigint | number, amount: bigint): bigint => (BigInt(stamp) << 192n) | amount;
const ringOf = (...entries: bigint[]): bigint[] => Array.from({ length: 16 }, (_, index) => entries[index] ?? 0n);
const fullRing = (stamp: number, amount = 1n): bigint[] => Array.from({ length: 16 }, () => entry(stamp, amount));

const RULES = [
  { asset: ZERO_ADDR, counterparty: ZERO_ADDR, dailyCap: ETH },
  { asset: ZERO_ADDR, counterparty: PAYEE, dailyCap: ETH / 2n },
  { asset: TOKEN, counterparty: ZERO_ADDR, dailyCap: 1_000n },
  { asset: TOKEN, counterparty: PAYEE, dailyCap: 800n },
  { asset: TOKEN, counterparty: SPENDER, dailyCap: 300n },
];
const state = (now: number, extra: Omit<ClassicalPolicyStateParams, "now" | "rules"> = {}): ClassicalPolicyStateParams => ({
  now,
  rules: RULES,
  ...extra,
});

const CONFIG: ClassicalPolicyConfigParams = {
  p256Verifier: VERIFIER,
  maxFeeWei: MAX_FEE,
  maxPeriodFeeWei: MAX_PERIOD,
  delay: DELAY,
  expiry: EXPIRY,
};

// ---------------------------------------------------------------------------------------------------------------
// Parity with the Solidity source.
// ---------------------------------------------------------------------------------------------------------------

test("every external function, public constant and immutable has its exact signature and selector", () => {
  const expected = externalSignatures(CONTRACT);
  for (const match of CONTRACT.matchAll(/\b(?:uint256|bytes32|address)\s+public\s+(?:constant|immutable)\s+(\w+)/g)) {
    const name = match[1] as string;
    expected.set(name, `${name}()`);
  }
  assert.equal(expected.size, 29);
  assert.deepEqual(Object.keys(CLASSICAL_POLICY_SIGNATURES).sort(), [...expected.keys()].sort());
  for (const [name, signature] of expected) {
    assert.equal(CLASSICAL_POLICY_SIGNATURES[name as ClassicalPolicyMethod], signature, name);
    assert.equal(CLASSICAL_POLICY_SELECTORS[name as ClassicalPolicyMethod], selector(signature), name);
  }
  assert.equal(CLASSICAL_POLICY_SELECTORS.validateUserOp, ABI_VALIDATE_USER_OP);
  assert.equal(CLASSICAL_POLICY_SELECTORS.executeUserOp, EXEC);
  assert.match(CONTRACT, /bytes4 entry = GlauxClassicalPolicyModule\.executeUserOp\.selector;/);
});

test("the actions of IGlauxClassicalPolicyActions have their exact signatures and selectors", () => {
  const expected = externalSignatures(ACTIONS_INTERFACE);
  assert.deepEqual(Object.keys(CLASSICAL_POLICY_ACTION_SIGNATURES).sort(), [...expected.keys()].sort());
  for (const [name, signature] of expected) {
    const action = name as keyof typeof CLASSICAL_POLICY_ACTION_SIGNATURES;
    assert.equal(CLASSICAL_POLICY_ACTION_SIGNATURES[action], signature);
    assert.equal(CLASSICAL_POLICY_ACTION_SELECTORS[action], selector(signature));
  }
  // The core routes share the selectors of the two guardian actions.
  assert.equal(CLASSICAL_POLICY_ACTION_SELECTORS.emergencyFreeze, CLASSICAL_POLICY_SELECTORS.emergencyFreeze);
  assert.equal(CLASSICAL_POLICY_ACTION_SELECTORS.cancelLargeSpend, CLASSICAL_POLICY_SELECTORS.cancelLargeSpend);
});

test("custom errors and events match the module, with selectors and topics", () => {
  const errors = declarations(CONTRACT, "error");
  assert.match(CONTRACT, /revert G\.Overflow\(\)/);
  assert.match(CONTRACT, /revert G\.NoModule\(\)/);
  assert.match(CONSTANTS_SOURCE, /^error Overflow\(\);/m);
  assert.match(CONSTANTS_SOURCE, /^error NoModule\(\);/m);
  errors.set("Overflow", "Overflow()");
  errors.set("NoModule", "NoModule()");
  assert.deepEqual(Object.keys(CLASSICAL_POLICY_ERROR_SIGNATURES).sort(), [...errors.keys()].sort());
  for (const [name, signature] of errors) {
    const error = name as keyof typeof CLASSICAL_POLICY_ERROR_SIGNATURES;
    assert.equal(CLASSICAL_POLICY_ERROR_SIGNATURES[error], signature);
    assert.equal(CLASSICAL_POLICY_ERROR_SELECTORS[error], selector(signature));
  }
  assert.equal(CLASSICAL_POLICY_ERROR_SIGNATURES.CallFailed, "CallFailed(uint256)");

  const events = declarations(CONTRACT, "event");
  assert.deepEqual(Object.keys(CLASSICAL_POLICY_EVENT_SIGNATURES).sort(), [...events.keys()].sort());
  for (const [name, signature] of events) {
    const event = name as keyof typeof CLASSICAL_POLICY_EVENT_SIGNATURES;
    assert.equal(CLASSICAL_POLICY_EVENT_SIGNATURES[event], signature);
    assert.equal(CLASSICAL_POLICY_EVENT_TOPICS[event], keccakText(signature));
  }
  assert.equal(CLASSICAL_POLICY_EVENT_SIGNATURES.PolicyKeySet, `PolicyKeySet(uint32,uint256,uint256,${KEY})`);
});

test("numeric constants, call selectors and action kinds match the module", () => {
  const constants = new Map<string, bigint>();
  for (const match of CONTRACT.matchAll(/uint256 (?:public|private) constant (\w+) = ([^;]+);/g)) {
    constants.set(match[1] as string, solidityValue(match[2] as string));
  }
  const expected: readonly (readonly [string, bigint])[] = [
    ["WINDOW", BigInt(CLASSICAL_POLICY_WINDOW)],
    ["RING", BigInt(CLASSICAL_POLICY_RING)],
    ["MAX_CALLS", BigInt(CLASSICAL_POLICY_MAX_CALLS)],
    ["MIN_DELAY", BigInt(CLASSICAL_POLICY_MIN_DELAY)],
    ["MAX_DELAY", BigInt(CLASSICAL_POLICY_MAX_DELAY)],
    ["ROLE_OPERATING", BigInt(CLASSICAL_POLICY_ROLE_OPERATING)],
    ["ROLE_GUARDIAN", BigInt(CLASSICAL_POLICY_ROLE_GUARDIAN)],
    ["RESERVED_TIMESTAMP", CLASSICAL_POLICY_RESERVED_TIMESTAMP],
    ["PAYMASTER_OFFSET", BigInt(CLASSICAL_POLICY_PAYMASTER_OFFSET)],
    ["FREEZE", BigInt(CLASSICAL_POLICY_ACTION_KINDS.emergencyFreeze)],
    ["CANCEL", BigInt(CLASSICAL_POLICY_ACTION_KINDS.cancelLargeSpend)],
    ["SPEND", BigInt(CLASSICAL_POLICY_ACTION_KINDS.spend)],
    ["PROPOSE", BigInt(CLASSICAL_POLICY_ACTION_KINDS.proposeLargeSpend)],
    ["EXECUTE", BigInt(CLASSICAL_POLICY_ACTION_KINDS.executeLargeSpend)],
  ];
  for (const [name, value] of expected) {
    assert.equal(constants.get(name), value, name);
  }
  const internal = ["CAPPED", "REVOKE_ONLY", "UNCAPPED"];
  for (const name of constants.keys()) {
    assert.ok(expected.some(([known]) => known === name) || internal.includes(name), `${name} is covered`);
  }
  assert.equal(constants.get("CAPPED"), 0n);
  assert.equal(constants.get("REVOKE_ONLY"), 1n);
  assert.equal(constants.get("UNCAPPED"), 2n);
  assert.equal(CLASSICAL_POLICY_MAX_DELAY, 30 * 86_400);
  assert.equal(CLASSICAL_POLICY_MIN_DELAY, 3_600);

  const bytes4 = new Map<string, string>();
  for (const match of CONTRACT.matchAll(/bytes4 private constant (\w+) = (0x[0-9a-fA-F]{8});/g)) {
    bytes4.set(match[1] as string, (match[2] as string).toLowerCase());
  }
  assert.equal(bytes4.get("TRANSFER"), CLASSICAL_POLICY_TRANSFER_SELECTOR);
  assert.equal(bytes4.get("APPROVE"), CLASSICAL_POLICY_APPROVE_SELECTOR);
  assert.equal(CLASSICAL_POLICY_TRANSFER_SELECTOR, selector("transfer(address,uint256)"));
  assert.equal(CLASSICAL_POLICY_APPROVE_SELECTOR, selector("approve(address,uint256)"));

  // Caps, the signature prefix, the proof length and the WebAuthn flags.
  assert.match(CONTRACT, /if \(cap > type\(uint192\)\.max\) revert InvalidConfig\(\);/);
  assert.match(CONTRACT, /if \(config\.maxPeriodFeeWei > type\(uint192\)\.max\) revert InvalidConfig\(\);/);
  assert.equal(CLASSICAL_POLICY_MAX_CAP, (1n << 192n) - 1n);
  assert.match(CONTRACT, /signature\.length < 13/);
  assert.match(CONTRACT, /uint48\(bytes6\(signature\[1:7\]\)\)/);
  assert.match(CONTRACT, /uint48\(bytes6\(signature\[7:13\]\)\)/);
  assert.match(CONTRACT, /_verify\(keySlot, digest, signature\[13:\]\)/);
  assert.equal(CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH, 13);
  assert.match(CONTRACT, /proof\.length < 64/);
  assert.equal(CLASSICAL_POLICY_AD_LEN_MAX, 255);
  assert.match(CONTRACT, /GlauxVerify\.p256\(digest, r, s, x, y, P256_VERIFIER\)/);
  assert.match(CONTRACT, /GlauxVerify\.webauthn\(digest, tail\[1:split\], tail\[split:\], r, s, x, y, P256_VERIFIER\)/);
  assert.match(CONTRACT, /return 0xffffffff;/);
  assert.equal(CLASSICAL_POLICY_ERC1271_REJECTION, "0xffffffff");
});

test("core constants of the key kinds, WebAuthn bounds, EntryPoint and verifier hash match GlauxConstants", () => {
  assert.equal(Number(constantOf(CONSTANTS_SOURCE, /uint8 constant KIND_P256_RAW = (\d+);/)), CLASSICAL_POLICY_KEY_KINDS.p256Raw);
  assert.equal(Number(constantOf(CONSTANTS_SOURCE, /uint8 constant KIND_P256_WEBAUTHN = (\d+);/)), CLASSICAL_POLICY_KEY_KINDS.p256WebAuthn);
  assert.equal(Number(constantOf(CONSTANTS_SOURCE, /uint8 constant KIND_SECP256K1_RAW = (\d+);/)), CLASSICAL_POLICY_KEY_KINDS.secp256k1);
  assert.equal(Number(constantOf(CONSTANTS_SOURCE, /uint256 constant AD_LEN_MIN = (\d+);/)), CLASSICAL_POLICY_AD_LEN_MIN);
  assert.equal(Number(constantOf(CONSTANTS_SOURCE, /uint256 constant CF_LEN_MAX = (\d+);/)), CLASSICAL_POLICY_CF_LEN_MAX);
  assert.equal(constantOf(CONSTANTS_SOURCE, /address constant ENTRYPOINT = (0x[0-9a-fA-F]{40});/).toLowerCase(), CLASSICAL_POLICY_ENTRYPOINT);
  assert.equal(constantOf(CONSTANTS_SOURCE, /bytes32 constant P256_SOFT_HASH = (0x[0-9a-fA-F]{64});/).toLowerCase(), CLASSICAL_POLICY_P256_SOFT_HASH);
  assert.match(CONTRACT, /config\.p256Verifier\.codehash != G\.P256_SOFT_HASH/);
  assert.match(CONTRACT, /msg\.sender != G\.ENTRYPOINT/);
  assert.equal(CLASSICAL_POLICY_KEY_KINDS.none, 0);
});

test("the EIP-712 type, typehash, domain and struct tuples match the module", () => {
  const typehash = /CLASSICAL_POLICY_OP_TYPEHASH = keccak256\(\s*((?:"[^"]*"\s*)+)\)/.exec(CONTRACT);
  assert.ok(typehash);
  const typeText = [...(typehash[1] as string).matchAll(/"([^"]*)"/g)].map((match) => match[1] as string).join("");
  assert.equal(typeText, CLASSICAL_POLICY_OPERATION_TYPE);
  assert.equal(CLASSICAL_POLICY_OPERATION_TYPEHASH, keccakText(typeText));

  const members = structMembers(MODULE_SOURCE, "ClassicalPolicyOperation");
  assert.equal(`ClassicalPolicyOperation(${members.join(",")})`, CLASSICAL_POLICY_OPERATION_TYPE);
  assert.deepEqual(
    CLASSICAL_POLICY_OPERATION_MEMBERS.map(([name, type]) => `${type} ${name}`),
    members,
  );

  assert.ok(CONTRACT.includes(`keccak256("${CLASSICAL_POLICY_DOMAIN_TYPE}")`));
  assert.ok(
    CONTRACT.includes(
      `keccak256(abi.encode(domainType, keccak256("${CLASSICAL_POLICY_DOMAIN_NAME}"), keccak256("${CLASSICAL_POLICY_DOMAIN_VERSION}")))`,
    ),
  );
  assert.equal(
    CLASSICAL_POLICY_DOMAIN_SEPARATOR,
    keccakHex(D(keccakText("EIP712Domain(string name,string version)")) + D(keccakText("GlauxClassicalPolicy")) + D(keccakText("1"))),
  );
  assert.match(CONTRACT, /keccak256\(abi\.encodePacked\("\\x19\\x01", POLICY_DOMAIN_SEPARATOR, structHash\)\)/);
  assert.match(CONTRACT, /keccak256\(abi\.encode\(CLASSICAL_POLICY_OP_TYPEHASH, o\)\)/);
  assert.match(CONTRACT, /o\.gasHash = keccak256\(abi\.encode\(op\.accountGasLimits, op\.preVerificationGas, op\.gasFees\)\);/);
  assert.match(CONTRACT, /o\.paymasterHash = keccak256\(op\.paymasterAndData\);/);

  assert.equal(STRUCT_TUPLES["ClassicalCall"], CLASSICAL_POLICY_CALL_ABI);
  assert.equal(STRUCT_TUPLES["ClassicalKey"], CLASSICAL_POLICY_KEY_ABI);
  assert.equal(STRUCT_TUPLES["ClassicalPolicyConfig"], CLASSICAL_POLICY_CONFIG_ABI);
  assert.equal(STRUCT_TUPLES["ClassicalPolicyOperation"], CLASSICAL_POLICY_OPERATION_ABI);
  assert.equal(STRUCT_TUPLES["PackedUserOperation"], USER_OP);
  assert.equal(CLASSICAL_POLICY_OPERATION_ABI, OPERATION);
  assert.equal(CLASSICAL_POLICY_CALL_ABI, CALL);
});

test("storage tags and the slot derivation match the module", () => {
  const tags: Record<string, string> = {};
  for (const match of CONTRACT.matchAll(/bytes32 private constant (\w+_TAG) = keccak256\("([^"]+)"\);/g)) {
    tags[match[1] as string] = match[2] as string;
  }
  assert.deepEqual(tags, { ...CLASSICAL_POLICY_TAG_PREIMAGES });
  for (const [name, preimage] of Object.entries(tags)) {
    assert.equal(CLASSICAL_POLICY_TAGS[name as keyof typeof CLASSICAL_POLICY_TAGS], keccakText(preimage), name);
  }
  assert.match(CONTRACT, /return keccak256\(abi\.encode\(tag, address\(this\), epoch, a, b\)\);/);
  assert.match(CONTRACT, /mstore\(0, base\)\s+mstore\(32, index\)\s+slot := keccak256\(0, 64\)/);
  assert.match(CONTRACT, /_slot\(TICKET_TAG, epoch, _generation\(epoch\), uint256\(keccak256\(abi\.encode\(nonce, callDataHash\)\)\)\)/);
  assert.match(CONTRACT, /_slot\(QUEUE_TAG, epoch, _generation\(epoch\), id\)/);
  assert.match(CONTRACT, /_slot\(WINDOW_TAG, epoch, uint160\(asset\), uint160\(counterparty\)\)/);
  assert.match(CONTRACT, /_slot\(RULE_TAG, epoch, uint160\(asset\), uint160\(counterparty\)\)/);
});

// ---------------------------------------------------------------------------------------------------------------
// Frozen tables, deep freeze and hygiene.
// ---------------------------------------------------------------------------------------------------------------

test("every table is frozen with own data properties", () => {
  const tables: readonly object[] = [
    CLASSICAL_POLICY_ACTION_SIGNATURES,
    CLASSICAL_POLICY_ACTION_SELECTORS,
    CLASSICAL_POLICY_SIGNATURES,
    CLASSICAL_POLICY_SELECTORS,
    CLASSICAL_POLICY_ERROR_SIGNATURES,
    CLASSICAL_POLICY_ERROR_SELECTORS,
    CLASSICAL_POLICY_EVENT_SIGNATURES,
    CLASSICAL_POLICY_EVENT_TOPICS,
    CLASSICAL_POLICY_TAG_PREIMAGES,
    CLASSICAL_POLICY_TAGS,
    CLASSICAL_POLICY_KEY_KINDS,
    CLASSICAL_POLICY_ACTION_KINDS,
    CLASSICAL_POLICY_OPERATION_MEMBERS,
    CLASSICAL_POLICY_NO_KEY,
  ];
  for (const table of tables) {
    assertDeepFrozen(table);
    assert.equal(Object.getPrototypeOf(table) === Object.prototype || Array.isArray(table), true);
    for (const key of Reflect.ownKeys(table)) {
      const descriptor = Object.getOwnPropertyDescriptor(table, key);
      assert.ok(descriptor !== undefined && Object.hasOwn(descriptor, "value") && descriptor.writable === false);
    }
  }
  assert.throws(() => {
    (CLASSICAL_POLICY_SELECTORS as Record<string, string>)["spend"] = "0x00000000";
  }, TypeError);
  assert.throws(() => {
    (CLASSICAL_POLICY_ACTION_SELECTORS as Record<string, string>)["spend"] = "0x00000000";
  }, TypeError);
  assert.equal(Object.hasOwn(CLASSICAL_POLICY_ACTION_SELECTORS, "toString"), false);
});

test("the module source is SPDX MIT, imports nothing new and carries no local path", () => {
  assert.ok(SDK_SOURCE.startsWith("// SPDX-License-Identifier: MIT\n"));
  assert.ok(readText(SDK_ROOT, "test", "classical-policy.test.ts").startsWith("// SPDX-License-Identifier: MIT\n"));
  const specifiers = [...SDK_SOURCE.matchAll(/from "([^"]+)"/g)].map((match) => match[1] as string);
  assert.ok(specifiers.length > 0);
  for (const specifier of specifiers) {
    assert.ok(specifier.startsWith("./") || specifier === "@noble/hashes/sha2" || specifier === "@noble/hashes/sha3", specifier);
  }
  assert.doesNotMatch(SDK_SOURCE, /node:/);
  assert.doesNotMatch(SDK_SOURCE, /\/Users\/|[A-Z]:\\\\|worktree/);
  const manifest = JSON.parse(readText(SDK_ROOT, "package.json")) as { readonly dependencies: Record<string, string> };
  assert.deepEqual(Object.keys(manifest.dependencies).sort(), ["@noble/curves", "@noble/hashes"]);
});

// ---------------------------------------------------------------------------------------------------------------
// The deployment and the keys.
// ---------------------------------------------------------------------------------------------------------------

test("config validation mirrors the constructor and encodes the struct", () => {
  assert.deepEqual(validateClassicalPolicyConfig(CONFIG), {
    p256Verifier: VERIFIER,
    maxFeeWei: MAX_FEE,
    maxPeriodFeeWei: MAX_PERIOD,
    delay: BigInt(DELAY),
    expiry: BigInt(EXPIRY),
  });
  assertDeepFrozen(validateClassicalPolicyConfig(CONFIG));
  assert.equal(encodeClassicalPolicyConfig(CONFIG), `0x${A(VERIFIER)}${W(MAX_FEE)}${W(MAX_PERIOD)}${W(DELAY)}${W(EXPIRY)}`);
  const ok = (patch: Partial<ClassicalPolicyConfigParams>): void => {
    validateClassicalPolicyConfig({ ...CONFIG, ...patch });
  };
  const bad = (patch: Partial<ClassicalPolicyConfigParams>): void => {
    assert.throws(() => validateClassicalPolicyConfig({ ...CONFIG, ...patch }), refusal("InvalidConfig"), JSON.stringify(Object.keys(patch)));
  };
  bad({ p256Verifier: ZERO_ADDR });
  bad({ maxFeeWei: 0n });
  bad({ maxPeriodFeeWei: MAX_FEE - 1n });
  bad({ maxPeriodFeeWei: 1n << 192n });
  bad({ delay: CLASSICAL_POLICY_MIN_DELAY - 1 });
  bad({ delay: CLASSICAL_POLICY_MAX_DELAY + 1 });
  bad({ expiry: 0 });
  bad({ expiry: CLASSICAL_POLICY_MAX_DELAY + 1 });
  ok({ maxPeriodFeeWei: CLASSICAL_POLICY_MAX_CAP });
  ok({ maxPeriodFeeWei: MAX_FEE });
  ok({ delay: CLASSICAL_POLICY_MIN_DELAY, expiry: 1 });
  ok({ delay: CLASSICAL_POLICY_MAX_DELAY, expiry: CLASSICAL_POLICY_MAX_DELAY });
  assert.throws(() => validateClassicalPolicyConfig({ ...CONFIG, maxFeeWei: -1n }), CodecError);
  assert.throws(() => validateClassicalPolicyConfig({ ...CONFIG, p256Verifier: "0x1234" }), CodecError);
});

test("keys follow _keyOk and setPolicyKeys encodes and decodes canonically", () => {
  const operating = KEYS.operating;
  assert.deepEqual(operating, { kind: 3, x: `0x${A(OPERATING_ADDRESS)}`, y: ZERO32 });
  const p256 = classicalPolicyP256Key(P256_POINT);
  assert.deepEqual(p256, { kind: 1, x: `0x${D(P256_POINT).slice(0, 64)}`, y: `0x${D(P256_POINT).slice(64)}` });
  assert.equal(classicalPolicyWebAuthnKey(P256_POINT).kind, 2);
  assert.throws(() => classicalPolicySecp256k1Key(ZERO_ADDR), refusal("InvalidKey"));
  assert.throws(() => classicalPolicyP256Key(`0x${"00".repeat(32)}${"01".repeat(32)}`), refusal("InvalidKey"));

  const setKeys = selector(`setPolicyKeys(${KEY},${KEY})`);
  const both = encodeClassicalPolicySetPolicyKeysCalldata({ operating, guardian: p256 });
  assert.equal(both, `${setKeys}${W(3)}${A(OPERATING_ADDRESS)}${W(0)}${W(1)}${D(P256_POINT)}`);
  const alone = encodeClassicalPolicySetPolicyKeysCalldata({ operating });
  assert.equal(alone, `${setKeys}${W(3)}${A(OPERATING_ADDRESS)}${W(0)}${W(0)}${W(0)}${W(0)}`);
  assert.equal(encodeClassicalPolicySetPolicyKeysCalldata({ operating, guardian: CLASSICAL_POLICY_NO_KEY }), alone);
  const decoded = decodeClassicalPolicyManagementCalldata(both);
  assert.deepEqual(decoded, { method: "setPolicyKeys", operating, guardian: p256 });
  assertDeepFrozen(decoded);
  assert.deepEqual(validateClassicalPolicyKeys({ operating }), { operating, guardian: CLASSICAL_POLICY_NO_KEY });

  const invalid = [
    { kind: 3, x: operating.x, y: word(1n) },
    { kind: 3, x: word(1n << 160n), y: ZERO32 },
    { kind: 3, x: ZERO32, y: ZERO32 },
    { kind: 1, x: ZERO32, y: word(5n) },
    { kind: 2, x: ZERO32, y: ZERO32 },
    { kind: 4, x: word(1n), y: ZERO32 },
    { kind: 0, x: word(1n), y: ZERO32 },
  ];
  for (const key of invalid) {
    assert.throws(() => validateClassicalPolicyKeys({ operating: key }), refusal("InvalidKey"), JSON.stringify(key));
    assert.throws(() => validateClassicalPolicyKeys({ operating, guardian: key }), refusal("InvalidKey"), JSON.stringify(key));
  }
  // The all-zero key is a guardian only, and a P-256 key with a zero y passes _keyOk.
  assert.throws(() => validateClassicalPolicyKeys({ operating: CLASSICAL_POLICY_NO_KEY }), refusal("InvalidKey"));
  validateClassicalPolicyKeys({ operating: { kind: 1, x: word(1n), y: ZERO32 } });
  assert.throws(() => validateClassicalPolicyKeys({ operating: { kind: 256, x: word(1n), y: ZERO32 } }), CodecError);

  // Canonical ABI: a dirty uint8 word, short or long data, and a key that _keyOk refuses.
  assert.throws(() => decodeClassicalPolicyManagementCalldata(withWord(both, 4, 0x103n)), CodecError);
  assert.throws(() => decodeClassicalPolicyManagementCalldata(`${both}00`), CodecError);
  assert.throws(() => decodeClassicalPolicyManagementCalldata(both.slice(0, -64) as Hex), CodecError);
  assert.throws(() => decodeClassicalPolicyManagementCalldata(withWord(both, 4 + 64, 1n)), refusal("InvalidKey"));
});

test("setAssetRule can clear a token that lost its code", () => {
  const cleared = encodeClassicalPolicySetAssetRuleCalldata({ asset: TOKEN, cap: 0n, assetHasCode: false });
  assert.equal(cleared, `${selector("setAssetRule(address,uint256)")}${A(TOKEN)}${W(0)}`);
  assert.deepEqual(decodeClassicalPolicyManagementCalldata(cleared), { method: "setAssetRule", asset: TOKEN, cap: 0n });
  assert.throws(() => encodeClassicalPolicySetAssetRuleCalldata({ asset: TOKEN, cap: 1n, assetHasCode: false }), refusal("InvalidConfig"));
  for (const asset of [ZERO_ADDR, TOKEN]) {
    assert.equal(
      encodeClassicalPolicySetAssetRuleCalldata({ asset, cap: 1n, assetHasCode: asset !== ZERO_ADDR }),
      encodeClassicalPolicySetAssetRuleCalldata({ asset, cap: 1n }),
    );
  }
});

test("rule and freeze management calldata of the core", () => {
  const asset = encodeClassicalPolicySetAssetRuleCalldata({ asset: TOKEN, cap: 1_000n });
  assert.equal(asset, `${selector("setAssetRule(address,uint256)")}${A(TOKEN)}${W(1_000)}`);
  assert.deepEqual(decodeClassicalPolicyManagementCalldata(asset), { method: "setAssetRule", asset: TOKEN, cap: 1_000n });
  const recipient = encodeClassicalPolicySetRecipientAllowlistCalldata({ asset: ZERO_ADDR, recipient: CHECKSUMMED, cap: 0n });
  assert.equal(recipient, `${selector("setRecipientAllowlist(address,address,uint256)")}${A(ZERO_ADDR)}${A(CHECKSUMMED)}${W(0)}`);
  assert.deepEqual(decodeClassicalPolicyManagementCalldata(recipient), {
    method: "setRecipientAllowlist",
    asset: ZERO_ADDR,
    recipient: CHECKSUMMED.toLowerCase(),
    cap: 0n,
  });
  encodeClassicalPolicySetAssetRuleCalldata({ asset: TOKEN, cap: CLASSICAL_POLICY_MAX_CAP });
  assert.throws(() => encodeClassicalPolicySetAssetRuleCalldata({ asset: TOKEN, cap: 1n << 192n }), refusal("InvalidConfig"));
  assert.throws(
    () => encodeClassicalPolicySetRecipientAllowlistCalldata({ asset: TOKEN, recipient: ZERO_ADDR, cap: 1n }),
    refusal("InvalidConfig"),
  );
  assert.throws(() => decodeClassicalPolicyManagementCalldata(withWord(asset, 36, 1n << 192n)), refusal("InvalidConfig"));
  assert.throws(() => decodeClassicalPolicyManagementCalldata(withByte(asset, 4, 1)), CodecError);
  assert.throws(
    () => decodeClassicalPolicyManagementCalldata(`${selector("setRecipientAllowlist(address,address,uint256)")}${A(TOKEN)}${W(0)}${W(1)}`),
    refusal("InvalidConfig"),
  );
  assert.throws(() => encodeClassicalPolicySetAssetRuleCalldata({ asset: "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed", cap: 1n }), CodecError);

  assert.equal(encodeClassicalPolicyUnfreezeCalldata(), selector("unfreeze()"));
  assert.equal(encodeClassicalPolicyEmergencyFreezeCalldata(), selector("emergencyFreeze()"));
  assert.equal(encodeClassicalPolicyCancelLargeSpendCalldata(9), `${selector("cancelLargeSpend(uint256)")}${W(9)}`);
  assert.deepEqual(decodeClassicalPolicyManagementCalldata(selector("unfreeze()")), { method: "unfreeze" });
  assert.deepEqual(decodeClassicalPolicyManagementCalldata(selector("emergencyFreeze()")), { method: "emergencyFreeze" });
  assert.deepEqual(decodeClassicalPolicyManagementCalldata(encodeClassicalPolicyCancelLargeSpendCalldata(9)), {
    method: "cancelLargeSpend",
    id: 9n,
  });
  assert.throws(() => decodeClassicalPolicyManagementCalldata(`${selector("unfreeze()")}00`), CodecError);
  assert.throws(() => decodeClassicalPolicyManagementCalldata(CLASSICAL_POLICY_ACTION_SELECTORS.spend), CodecError);
  assert.throws(() => decodeClassicalPolicyManagementCalldata("0x01"), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// Calls and actions.
// ---------------------------------------------------------------------------------------------------------------

test("calls are classified exactly as _classify does", () => {
  assert.deepEqual(classifyClassicalPolicyCall(nat(0n)), { asset: ZERO_ADDR, counterparty: PAYEE, amount: 0n, approval: false });
  assert.deepEqual(classifyClassicalPolicyCall(xfer(5n)), { asset: TOKEN, counterparty: PAYEE, amount: 5n, approval: false });
  assert.deepEqual(classifyClassicalPolicyCall(appr(0n)), { asset: TOKEN, counterparty: SPENDER, amount: 0n, approval: true });
  assert.deepEqual(classifyClassicalPolicyCall(nat(1n, CHECKSUMMED)).counterparty, CHECKSUMMED.toLowerCase());
  const unsupported: readonly ClassicalPolicyCallParams[] = [
    { ...xfer(1n), value: 1n },
    { target: TOKEN, value: 0n, data: `0xa9059cbb${A(PAYEE)}${W(1).slice(0, 62)}` },
    { target: TOKEN, value: 0n, data: `0xdeadbeef${A(PAYEE)}${W(1)}` },
    { target: TOKEN, value: 0n, data: `0xa9059cbb01${A(PAYEE).slice(2)}${W(1)}` },
    { target: ZERO_ADDR, value: 0n, data: xfer(1n).data },
    xfer(1n, ZERO_ADDR),
    nat(1n, ZERO_ADDR),
  ];
  for (const call of unsupported) {
    assert.throws(() => classifyClassicalPolicyCall(call), refusal("UnsupportedCall"), JSON.stringify(call, (_, v: unknown) => (typeof v === "bigint" ? v.toString() : v)));
  }
  assert.throws(() => classifyClassicalPolicyCall(nat(1n, ACCOUNT), { account: ACCOUNT }), refusal("UnsupportedCall"));
  assert.throws(() => classifyClassicalPolicyCall(xfer(1n, PAYEE, ACCOUNT), { account: ACCOUNT }), refusal("UnsupportedCall"));
  classifyClassicalPolicyCall(nat(1n, ACCOUNT));
  assert.throws(() => classifyClassicalPolicyCall({ target: PAYEE, value: 0n, data: "0xABCD" as Hex }), CodecError);
});

test("action calldata matches a hand-built ABI encoding and decodes back", () => {
  const calls = [nat(ETH / 10n), xfer(5n), appr(7n)];
  const spend = encodeClassicalPolicySpendCalldata(calls);
  assert.equal(spend, `${selector(`spend(${CALL}[])`)}${W(32)}${arrayHex(calls)}`);
  assert.equal(encodeClassicalPolicyCalls(calls), `0x${W(32)}${arrayHex(calls)}`);
  assert.equal(hashClassicalPolicyCalls(calls), keccakHex(W(32) + arrayHex(calls)));
  const decoded = decodeClassicalPolicyActionCalldata(spend);
  assert.deepEqual(decoded, {
    action: "spend",
    calls: calls.map((call) => ({ target: call.target, value: BigInt(call.value), data: call.data })),
  });
  assertDeepFrozen(decoded);

  const transfers = [nat(2n * ETH, OTHER), xfer(5_000n, OTHER)];
  const propose = encodeClassicalPolicyProposeLargeSpendCalldata(transfers);
  assert.equal(propose, `${selector(`proposeLargeSpend(${CALL}[])`)}${W(32)}${arrayHex(transfers)}`);
  assert.equal(decodeClassicalPolicyActionCalldata(propose).action, "proposeLargeSpend");
  const execute = encodeClassicalPolicyExecuteLargeSpendCalldata(41, transfers);
  assert.equal(execute, `${selector(`executeLargeSpend(uint256,${CALL}[])`)}${W(41)}${W(64)}${arrayHex(transfers)}`);
  assert.deepEqual(decodeClassicalPolicyActionCalldata(execute), {
    action: "executeLargeSpend",
    id: 41n,
    calls: transfers.map((call) => ({ target: call.target, value: BigInt(call.value), data: call.data })),
  });
  const cancel = encodeClassicalPolicyCancelLargeSpendCalldata(41);
  assert.deepEqual(decodeClassicalPolicyActionCalldata(cancel), { action: "cancelLargeSpend", id: 41n });
  assert.deepEqual(decodeClassicalPolicyActionCalldata(encodeClassicalPolicyEmergencyFreezeCalldata()), { action: "emergencyFreeze" });

  const callData = encodeClassicalPolicyUserOpCallData(spend);
  assert.equal(callData, `${EXEC}${D(spend)}`);
  assert.deepEqual(decodeClassicalPolicyUserOpCallData(callData), decoded);
  assert.throws(() => decodeClassicalPolicyUserOpCallData(spend), CodecError);

  // The queue carries transfers only, and every action carries 1 to MAX_CALLS calls.
  assert.throws(() => encodeClassicalPolicyProposeLargeSpendCalldata([appr(1n)]), refusal("UnsupportedCall"));
  assert.throws(() => encodeClassicalPolicyExecuteLargeSpendCalldata(1, [appr(0n)]), refusal("UnsupportedCall"));
  assert.throws(() => encodeClassicalPolicySpendCalldata([]), refusal("InvalidCalls"));
  assert.throws(() => encodeClassicalPolicySpendCalldata(Array.from({ length: 9 }, () => nat(1n))), refusal("InvalidCalls"));
  encodeClassicalPolicySpendCalldata(Array.from({ length: CLASSICAL_POLICY_MAX_CALLS }, () => nat(1n)));
  assert.throws(() => encodeClassicalPolicySpendCalldata([nat(1n, ACCOUNT)], { account: ACCOUNT }), refusal("UnsupportedCall"));
  const proposeApproval = `${selector(`proposeLargeSpend(${CALL}[])`)}${W(32)}${arrayHex([appr(1n)])}` as Hex;
  assert.throws(() => decodeClassicalPolicyActionCalldata(proposeApproval), refusal("UnsupportedCall"));
  assert.throws(() => decodeClassicalPolicyActionCalldata(`${selector(`spend(${CALL}[])`)}${W(32)}${W(0)}`), refusal("InvalidCalls"));
});

test("non-canonical action calldata is refused", () => {
  const spend = encodeClassicalPolicySpendCalldata([xfer(5n)]);
  assert.equal(hexToBytes(spend).length, 324);
  decodeClassicalPolicyActionCalldata(spend);
  const codec: readonly Hex[] = [
    withWord(spend, 4, 0x40n), // array offset
    `${spend}00`, // trailing byte
    withWord(spend, 4 + 64, 0x40n), // element offset
    withByte(spend, 4 + 96, 1), // dirty target
    withWord(spend, 4 + 96 + 64, 0x80n), // data offset
    withByte(spend, 323, 1), // non-zero padding
    spend.slice(0, -64) as Hex, // truncated
    withWord(spend, 4 + 32, 1_000n), // count beyond the data
    "0x1234", // shorter than a selector
    `${encodeClassicalPolicyEmergencyFreezeCalldata()}${W(0)}`, // freeze with an argument
    CLASSICAL_POLICY_ACTION_SELECTORS.cancelLargeSpend, // cancel with no id
    `${encodeClassicalPolicyCancelLargeSpendCalldata(1)}00`, // cancel with a trailing byte
  ];
  for (const data of codec) {
    assert.throws(() => decodeClassicalPolicyActionCalldata(data), CodecError, data);
  }
  assert.throws(() => decodeClassicalPolicyActionCalldata("0xdeadbeef"), refusal("UnsupportedAction"));
  assert.throws(() => decodeClassicalPolicyActionCalldata(CLASSICAL_POLICY_SELECTORS.unfreeze), refusal("UnsupportedAction"));
  assert.throws(() => encodeClassicalPolicyUserOpCallData(withWord(spend, 4, 0x40n)), CodecError);
  assert.throws(() => decodeClassicalPolicyActionCalldata("0xABCD" as Hex), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// The operation digest.
// ---------------------------------------------------------------------------------------------------------------

const OPERATION_FIXTURE: ClassicalPolicyOperationParams = {
  account: ACCOUNT,
  chainId: CHAIN_ID,
  module: MODULE,
  moduleEpoch: EPOCH,
  authorityGeneration: GENERATION,
  nonce: NONCE,
  callDataHash: `0x${"c1".repeat(32)}`,
  gasHash: `0x${"9a".repeat(32)}`,
  validAfter: NOW,
  validUntil: NOW + 60,
  paymasterHash: `0x${"7e".repeat(32)}`,
};

function operationHex(o: ClassicalPolicyOperationParams): string {
  return (
    A(o.account) +
    W(o.chainId) +
    A(o.module) +
    W(o.moduleEpoch) +
    W(o.authorityGeneration) +
    W(o.nonce) +
    D(o.callDataHash as string) +
    D(o.gasHash as string) +
    W(o.validAfter) +
    W(o.validUntil) +
    D(o.paymasterHash as string)
  );
}

const manualDigest = (o: ClassicalPolicyOperationParams): Hex =>
  keccakHex(`1901${D(CLASSICAL_POLICY_DOMAIN_SEPARATOR)}${D(keccakHex(D(CLASSICAL_POLICY_OPERATION_TYPEHASH) + operationHex(o)))}`);

test("the EIP-712 digest binds every field in the declared order", () => {
  const structHash = keccakHex(D(keccakText(CLASSICAL_POLICY_OPERATION_TYPE)) + operationHex(OPERATION_FIXTURE));
  assert.equal(hashClassicalPolicyOperationStruct(OPERATION_FIXTURE), structHash);
  assert.equal(hashClassicalPolicyOperation(OPERATION_FIXTURE), manualDigest(OPERATION_FIXTURE));

  const mutations: readonly Partial<ClassicalPolicyOperationParams>[] = [
    { account: OTHER },
    { chainId: CHAIN_ID + 1n },
    { module: OTHER },
    { moduleEpoch: EPOCH + 1 },
    { authorityGeneration: GENERATION + 1n },
    { nonce: NONCE + 1n },
    { callDataHash: `0x${"c2".repeat(32)}` },
    { gasHash: `0x${"9b".repeat(32)}` },
    { validAfter: NOW + 1 },
    { validUntil: NOW + 61 },
    { paymasterHash: `0x${"7f".repeat(32)}` },
  ];
  const digests = new Set<string>([hashClassicalPolicyOperation(OPERATION_FIXTURE)]);
  for (const mutation of mutations) {
    const mutated = { ...OPERATION_FIXTURE, ...mutation };
    const digest = hashClassicalPolicyOperation(mutated);
    assert.equal(digest, manualDigest(mutated));
    digests.add(digest);
  }
  assert.equal(digests.size, 12);
  // Swapping validAfter and validUntil, or account and module, changes the digest: the order is bound.
  assert.notEqual(
    hashClassicalPolicyOperation({ ...OPERATION_FIXTURE, validAfter: NOW + 60, validUntil: NOW }),
    hashClassicalPolicyOperation(OPERATION_FIXTURE),
  );
  assert.notEqual(
    hashClassicalPolicyOperation({ ...OPERATION_FIXTURE, account: MODULE, module: ACCOUNT }),
    hashClassicalPolicyOperation(OPERATION_FIXTURE),
  );

  // Widths: uint32 epoch, uint48 times.
  assert.throws(() => hashClassicalPolicyOperation({ ...OPERATION_FIXTURE, moduleEpoch: 2 ** 32 }), CodecError);
  assert.throws(() => hashClassicalPolicyOperation({ ...OPERATION_FIXTURE, validUntil: 1n << 48n }), CodecError);
  assert.throws(() => hashClassicalPolicyOperation({ ...OPERATION_FIXTURE, callDataHash: "0x12" }), CodecError);
  hashClassicalPolicyOperation({ ...OPERATION_FIXTURE, validUntil: UINT48_MAX, authorityGeneration: (1n << 256n) - 1n });

  assert.equal(
    encodeClassicalPolicyHashOperationCalldata(OPERATION_FIXTURE),
    `${selector(`hashPolicyOperation(${OPERATION})`)}${operationHex(OPERATION_FIXTURE)}`,
  );
});

test("typed data hashes to the operation digest", () => {
  const typed = classicalPolicyTypedData(OPERATION_FIXTURE);
  assertDeepFrozen(typed);
  assert.equal(typed.primaryType, "ClassicalPolicyOperation");
  assert.deepEqual(typed.domain, { name: CLASSICAL_POLICY_DOMAIN_NAME, version: CLASSICAL_POLICY_DOMAIN_VERSION });
  const typeText = `ClassicalPolicyOperation(${typed.types.ClassicalPolicyOperation.map(({ name, type }) => `${type} ${name}`).join(",")})`;
  assert.equal(typeText, CLASSICAL_POLICY_OPERATION_TYPE);
  const encoded = typed.types.ClassicalPolicyOperation.map(({ name, type }) => {
    const value = typed.message[name] as string;
    if (type === "address") return A(value);
    if (type === "bytes32") return D(value);
    return W(BigInt(value));
  }).join("");
  const domain = keccakHex(
    D(keccakText(`EIP712Domain(${typed.types.EIP712Domain.map(({ name, type }) => `${type} ${name}`).join(",")})`)) +
      D(keccakText(typed.domain.name)) +
      D(keccakText(typed.domain.version)),
  );
  assert.equal(domain, CLASSICAL_POLICY_DOMAIN_SEPARATOR);
  assert.equal(keccakHex(`1901${D(domain)}${D(keccakHex(D(keccakText(typeText)) + encoded))}`), hashClassicalPolicyOperation(OPERATION_FIXTURE));
});

test("the user operation digest matches _digest for self-funded and sponsored operations", () => {
  const action = encodeClassicalPolicySpendCalldata([nat(1n)]);
  const op = actionOp(action);
  const gasHash = keccakHex(D(LIMITS) + W(GAS_PRE) + D(FEES));
  assert.equal(hashClassicalPolicyGas({ accountGasLimits: LIMITS, preVerificationGas: GAS_PRE, gasFees: FEES }), gasHash);
  assert.equal(hashClassicalPolicyPaymaster("0x"), keccakHex(""));
  const fields: ClassicalPolicyOperationParams = {
    account: ACCOUNT,
    chainId: CHAIN_ID,
    module: MODULE,
    moduleEpoch: EPOCH,
    authorityGeneration: GENERATION,
    nonce: NONCE,
    callDataHash: keccakHex(D(op.callData)),
    gasHash,
    validAfter: NOW,
    validUntil: NOW + 60,
    paymasterHash: keccakHex(""),
  };
  const digest = classicalPolicyDigest({ userOp: op, ...CONTEXT, validAfter: NOW, validUntil: NOW + 60 });
  assert.equal(digest, hashClassicalPolicyOperation(fields));
  // The signature is not read.
  assert.equal(classicalPolicyDigest({ userOp: { ...op, signature: "0x1234" }, ...CONTEXT, validAfter: NOW, validUntil: NOW + 60 }), digest);

  const built = buildClassicalPolicyOperation({
    account: ACCOUNT,
    ...CONTEXT,
    nonce: NONCE,
    callData: op.callData,
    accountGasLimits: LIMITS,
    preVerificationGas: GAS_PRE,
    gasFees: FEES,
    validAfter: NOW,
    validUntil: NOW + 60,
  });
  assertDeepFrozen(built);
  assert.equal(built.digest, digest);
  assert.equal(built.sponsored, false);
  assert.equal(built.structHash, hashClassicalPolicyOperationStruct(fields));
  assert.equal(built.action.action, "spend");

  const sponsorData: Hex = `0x${D(PAYMASTER)}${"00".repeat(32)}`;
  const sponsored = { ...op, paymasterAndData: sponsorData };
  const sponsoredDigest = classicalPolicyDigest({ userOp: sponsored, ...CONTEXT, validAfter: NOW, validUntil: NOW + 60 });
  assert.equal(sponsoredDigest, hashClassicalPolicyOperation({ ...fields, paymasterHash: keccakHex(D(sponsorData)) }));
  assert.notEqual(sponsoredDigest, digest);
  const builtSponsored = buildClassicalPolicyOperation({
    account: ACCOUNT,
    ...CONTEXT,
    nonce: NONCE,
    callData: op.callData,
    accountGasLimits: LIMITS,
    preVerificationGas: GAS_PRE,
    gasFees: FEES,
    paymasterAndData: sponsorData,
    validAfter: NOW,
    validUntil: NOW + 60,
  });
  assert.equal(builtSponsored.digest, sponsoredDigest);
  assert.equal(builtSponsored.sponsored, true);

  const buildWith = (patch: Record<string, unknown>): unknown =>
    buildClassicalPolicyOperation({
      account: ACCOUNT,
      ...CONTEXT,
      nonce: NONCE,
      callData: op.callData,
      accountGasLimits: LIMITS,
      preVerificationGas: GAS_PRE,
      gasFees: FEES,
      validAfter: NOW,
      validUntil: NOW + 60,
      ...patch,
    } as Parameters<typeof buildClassicalPolicyOperation>[0]);
  assert.throws(() => buildWith({ paymasterAndData: `0x${D(PAYMASTER)}${"00".repeat(31)}` }), refusal("InvalidOperation"));
  assert.throws(() => buildWith({ paymasterAndData: `0x${"00".repeat(52)}` }), refusal("InvalidOperation"));
  assert.throws(() => buildWith({ authorityGeneration: 0 }), refusal("NotConfigured"));
  assert.throws(() => buildWith({ chainId: 0 }), CommitmentError);
  assert.throws(() => buildWith({ validUntil: 0, validAfter: 0 }), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => buildWith({ validUntil: NOW - 1 }), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => buildWith({ validUntil: NOW + WINDOW + 1 }), refusal("SIG_VALIDATION_FAILED"));
  buildWith({ validUntil: NOW + WINDOW });
  assert.throws(() => buildWith({ callData: action }), refusal("InvalidOperation"));
  assert.throws(() => buildWith({ callData: encodeClassicalPolicyUserOpCallData(encodeClassicalPolicySpendCalldata([nat(1n, ACCOUNT)])) }), refusal("UnsupportedCall"));

  assert.equal(
    encodeClassicalPolicyOperationDigestCalldata({ userOp: op, validAfter: NOW, validUntil: NOW + 60 }),
    `${selector(`operationDigest(${USER_OP},uint48,uint48)`)}${W(0x60)}${W(NOW)}${W(NOW + 60)}${userOpTupleHex(op)}`,
  );
});

// ---------------------------------------------------------------------------------------------------------------
// Signatures and proofs.
// ---------------------------------------------------------------------------------------------------------------

test("the signature envelope is role || validAfter || validUntil || proof", () => {
  const digest = hashClassicalPolicyOperation(OPERATION_FIXTURE);
  const signed = signSecp256k1Raw(digest, OPERATING_SECRET);
  const packed = packClassicalPolicySecp256k1Signature({ role: 0, validAfter: NOW, validUntil: NOW + 60, r: signed.r, vs: signed.s });
  assert.equal(packed, `0x00${H6(NOW)}${H6(NOW + 60)}${D(signed.r)}${D(signed.s)}`);
  assert.equal(hexToBytes(packed).length, CLASSICAL_POLICY_SIGNATURE_PREFIX_LENGTH + 64);
  const vs = BigInt(signed.s);
  const yParity = Number(vs >> 255n);
  const s = word(vs & ((1n << 255n) - 1n));
  assert.equal(packClassicalPolicySecp256k1Signature({ role: 0, validAfter: NOW, validUntil: NOW + 60, r: signed.r, s, yParity }), packed);
  const decoded = decodeClassicalPolicySignature(packed);
  assert.deepEqual(decoded, { role: 0, validAfter: BigInt(NOW), validUntil: BigInt(NOW + 60), proof: `0x${D(signed.r)}${D(signed.s)}` });
  assertDeepFrozen(decoded);
  assert.equal(verifyClassicalPolicyProof({ key: KEYS.operating, digest, proof: decoded.proof }), true);
  assert.equal(verifyClassicalPolicyProof({ key: KEYS.guardian, digest, proof: decoded.proof }), false);
  assert.equal(verifyClassicalPolicyProof({ key: KEYS.operating, digest: withByte(digest, 0, 0), proof: decoded.proof }), false);
  assert.equal(verifyClassicalPolicyProof({ key: KEYS.operating, digest, proof: `${decoded.proof}00` }), false);
  assert.throws(() => verifyClassicalPolicyProof({ key: CLASSICAL_POLICY_NO_KEY, digest, proof: decoded.proof }), refusal("NotConfigured"));
  assert.throws(() => verifyClassicalPolicyProof({ key: { kind: 3, x: word(1n << 160n), y: ZERO32 }, digest, proof: decoded.proof }), refusal("InvalidKey"));
  assert.deepEqual(decodeClassicalPolicyProof({ keyKind: 3, proof: decoded.proof }), { kind: 3, r: signed.r, vs: signed.s });

  // A high s, r outside the group, or a bad parity never verifies.
  const highS = word(CLASSICAL_POLICY_SECP256K1_ORDER - 1n);
  assert.throws(
    () => packClassicalPolicySecp256k1Signature({ role: 0, validAfter: NOW, validUntil: NOW, r: signed.r, s: highS, yParity: 0 }),
    refusal("SIG_VALIDATION_FAILED"),
  );
  assert.throws(
    () => packClassicalPolicySecp256k1Signature({ role: 0, validAfter: NOW, validUntil: NOW, r: ZERO32, vs: signed.s }),
    refusal("SIG_VALIDATION_FAILED"),
  );
  assert.throws(
    () => packClassicalPolicySecp256k1Signature({ role: 0, validAfter: NOW, validUntil: NOW, r: signed.r, s, yParity: 2 }),
    CodecError,
  );
  assert.throws(
    () => packClassicalPolicySecp256k1Signature({ role: 0, validAfter: NOW, validUntil: NOW, r: signed.r, vs: signed.s, s, yParity }),
    CodecError,
  );

  // The prefix rules of _authenticate.
  const envelope = (patch: Partial<ClassicalPolicySignatureParams>): Hex =>
    encodeClassicalPolicySignature({ role: 1, validAfter: NOW, validUntil: NOW + WINDOW, proof: `0x${"11".repeat(64)}`, ...patch });
  assert.equal(envelope({}), `0x01${H6(NOW)}${H6(NOW + WINDOW)}${"11".repeat(64)}`);
  assert.throws(() => envelope({ role: 2 }), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => envelope({ validUntil: 0, validAfter: 0 }), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => envelope({ validUntil: NOW - 1 }), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => envelope({ validUntil: NOW + WINDOW + 1 }), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => envelope({ proof: `0x${"11".repeat(63)}` }), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => envelope({ validAfter: 1n << 48n }), CodecError);
  assert.throws(() => decodeClassicalPolicySignature(`0x00${H6(NOW)}${"00".repeat(5)}`), CodecError);
  assert.throws(() => decodeClassicalPolicySignature(rawSignature(2, NOW, NOW)), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => decodeClassicalPolicySignature(rawSignature(0, NOW, 0)), refusal("SIG_VALIDATION_FAILED"));
});

test("raw P-256 and WebAuthn proofs verify as _verify and _webauthn do", () => {
  const digest = hashClassicalPolicyOperation(OPERATION_FIXTURE);
  const rawKey = classicalPolicyP256Key(P256_POINT);
  const webKey = classicalPolicyWebAuthnKey(P256_POINT);

  const raw = signP256Raw(digest, P256_SECRET);
  assert.ok(BigInt(raw.s) <= CLASSICAL_POLICY_P256_ORDER / 2n);
  const rawPacked = packClassicalPolicyP256Signature({ role: 0, validAfter: NOW, validUntil: NOW, r: raw.r, s: raw.s });
  assert.equal(rawPacked, `0x00${H6(NOW)}${H6(NOW)}${D(raw.r)}${D(raw.s)}`);
  const rawProof = decodeClassicalPolicySignature(rawPacked).proof;
  assert.equal(verifyClassicalPolicyProof({ key: rawKey, digest, proof: rawProof }), true);
  assert.equal(verifyClassicalPolicyProof({ key: rawKey, digest, proof: `${rawProof}01` }), false);
  assert.equal(verifyClassicalPolicyProof({ key: webKey, digest, proof: rawProof }), false);
  assert.throws(
    () => packClassicalPolicyP256Signature({ role: 0, validAfter: NOW, validUntil: NOW, r: raw.r, s: word(CLASSICAL_POLICY_P256_ORDER) }),
    refusal("SIG_VALIDATION_FAILED"),
  );

  const message = classicalPolicyWebAuthnMessage({ digest, authenticatorData: AUTH_DATA, clientDataFields: FIELDS });
  const challenge = Buffer.from(hexToBytes(digest)).toString("base64url");
  const json = `{"type":"webauthn.get","challenge":"${challenge}",${FIELDS_TEXT}}`;
  const expected = createHash("sha256")
    .update(Buffer.concat([Buffer.from(hexToBytes(AUTH_DATA)), createHash("sha256").update(json, "utf8").digest()]))
    .digest("hex");
  assert.equal(message, `0x${expected}`);

  const web = signP256Raw(message, P256_SECRET);
  const webPacked = packClassicalPolicyWebAuthnSignature({
    role: 1,
    validAfter: NOW,
    validUntil: NOW + 1,
    r: web.r,
    s: web.s,
    authenticatorData: AUTH_DATA,
    clientDataFields: FIELDS,
  });
  assert.equal(webPacked, `0x01${H6(NOW)}${H6(NOW + 1)}${D(web.r)}${D(web.s)}25${D(AUTH_DATA)}${D(FIELDS)}`);
  const webProof = decodeClassicalPolicySignature(webPacked).proof;
  assert.equal(verifyClassicalPolicyProof({ key: webKey, digest, proof: webProof }), true);
  assert.equal(verifyClassicalPolicyProof({ key: rawKey, digest, proof: webProof }), false);
  assert.equal(verifyClassicalPolicyProof({ key: webKey, digest: withByte(digest, 31, 0), proof: webProof }), false);
  // r || s alone, a length byte past the end, and a missing UV flag all fail.
  assert.equal(verifyClassicalPolicyProof({ key: webKey, digest, proof: `0x${D(web.r)}${D(web.s)}` }), false);
  assert.equal(verifyClassicalPolicyProof({ key: webKey, digest, proof: `0x${D(web.r)}${D(web.s)}01` }), false);
  assert.equal(verifyClassicalPolicyProof({ key: webKey, digest, proof: `0x${D(web.r)}${D(web.s)}00` }), false);
  const noUv = withByte(AUTH_DATA, 32, 0x01);
  assert.equal(
    verifyClassicalPolicyProof({ key: webKey, digest, proof: `0x${D(web.r)}${D(web.s)}25${D(noUv)}${D(FIELDS)}` }),
    false,
  );
  assert.throws(
    () =>
      packClassicalPolicyWebAuthnSignature({
        role: 0,
        validAfter: NOW,
        validUntil: NOW,
        r: web.r,
        s: web.s,
        authenticatorData: noUv,
        clientDataFields: FIELDS,
      }),
    refusal("SIG_VALIDATION_FAILED"),
  );
  assert.throws(
    () =>
      packClassicalPolicyWebAuthnSignature({
        role: 0,
        validAfter: NOW,
        validUntil: NOW,
        r: web.r,
        s: web.s,
        authenticatorData: `0x${"05".repeat(256)}`,
        clientDataFields: FIELDS,
      }),
    CodecError,
  );
  assert.deepEqual(decodeClassicalPolicyProof({ keyKind: 2, proof: webProof }), {
    kind: 2,
    r: web.r,
    s: web.s,
    authenticatorData: AUTH_DATA,
    clientDataFields: FIELDS,
  });
  assert.throws(() => decodeClassicalPolicyProof({ keyKind: 1, proof: webProof }), refusal("SIG_VALIDATION_FAILED"));
});

test("WebAuthn enforces both flags and the authenticator and client data bounds", () => {
  const pack = (authenticatorData: Hex, clientDataFields: Hex) => packClassicalPolicyWebAuthnSignature({
    role: 0, validAfter: NOW, validUntil: NOW, r: word(1n), s: word(1n), authenticatorData, clientDataFields,
  });
  const auth: Hex = `${AUTH_DATA}${"00".repeat(CLASSICAL_POLICY_AD_LEN_MAX - CLASSICAL_POLICY_AD_LEN_MIN)}`;
  const fields: Hex = `0x${"61".repeat(CLASSICAL_POLICY_CF_LEN_MAX)}`;
  const { proof } = decodeClassicalPolicySignature(pack(auth, fields));
  assert.deepEqual(decodeClassicalPolicyProof({ keyKind: 2, proof }), {
    kind: 2, r: word(1n), s: word(1n), authenticatorData: auth, clientDataFields: fields,
  });
  assert.throws(() => pack(AUTH_DATA.slice(0, -2) as Hex, fields), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => pack(withByte(AUTH_DATA, 32, 0x04), fields), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => pack(auth, `${fields}00`), refusal("SIG_VALIDATION_FAILED"));
  assert.throws(() => decodeClassicalPolicyProof({ keyKind: 2, proof: `${proof}00` }), refusal("SIG_VALIDATION_FAILED"));
});

// ---------------------------------------------------------------------------------------------------------------
// Fees and validation.
// ---------------------------------------------------------------------------------------------------------------

test("self-funded and sponsored fees follow _maxOpFee", () => {
  const op = actionOp(encodeClassicalPolicySpendCalldata([nat(1n)]));
  const selfFunded = evaluateClassicalPolicyFee({ userOp: op, maxFeeWei: MAX_FEE });
  assert.deepEqual(selfFunded, {
    sponsored: false,
    maxFeeWei: MAX_FEE,
    maxFeePerGas: PRICE,
    gas: GAS_VALIDATE + GAS_EXECUTE + GAS_PRE,
    gasBudget: MAX_FEE / PRICE,
    maxOperationFeeWei: MAX_OP_FEE,
    allowed: true,
  });
  assertDeepFrozen(selfFunded);
  assert.equal(evaluateClassicalPolicyFee({ userOp: op, maxFeeWei: MAX_OP_FEE }).allowed, true);
  const tight = evaluateClassicalPolicyFee({ userOp: op, maxFeeWei: MAX_OP_FEE - 1n });
  assert.equal(tight.allowed, false);
  assert.equal(tight.reason, "FeeCapExceeded");
  const free = evaluateClassicalPolicyFee({ userOp: { ...op, gasFees: word(PRICE << 128n) }, maxFeeWei: 1n });
  assert.equal(free.allowed, true);
  assert.equal(free.maxOperationFeeWei, 0n);

  const sponsorData: Hex = `0x${D(PAYMASTER)}${"00".repeat(32)}`;
  const sponsored = evaluateClassicalPolicyFee({ userOp: { ...op, paymasterAndData: sponsorData }, maxFeeWei: 1n });
  assert.equal(sponsored.sponsored, true);
  assert.equal(sponsored.paymaster, PAYMASTER);
  assert.equal(sponsored.maxOperationFeeWei, 0n);
  assert.equal(sponsored.allowed, true);
  const short = evaluateClassicalPolicyFee({ userOp: { ...op, paymasterAndData: `0x${D(PAYMASTER)}${"00".repeat(31)}` }, maxFeeWei: MAX_FEE });
  assert.equal(short.reason, "InvalidOperation");
  const zero = evaluateClassicalPolicyFee({ userOp: { ...op, paymasterAndData: `0x${"00".repeat(60)}` }, maxFeeWei: MAX_FEE });
  assert.equal(zero.reason, "InvalidOperation");

  assert.equal(isClassicalPolicyFeeExempt("emergencyFreeze"), true);
  assert.equal(isClassicalPolicyFeeExempt("cancelLargeSpend"), false);
  assert.equal(isClassicalPolicyFeeExempt("spend"), false);
  assert.equal(isClassicalPolicyFeeExempt("proposeLargeSpend"), false);
  assert.equal(isClassicalPolicyFeeExempt("executeLargeSpend"), false);
  assert.throws(() => isClassicalPolicyFeeExempt("toString" as "spend"), CodecError);
});

test("the gas budget bounds both packed limits and preVerificationGas before multiplication", () => {
  const max = (1n << 256n) - 1n;
  const op = actionOp(encodeClassicalPolicyEmergencyFreezeCalldata(), { accountGasLimits: word(max), preVerificationGas: max });
  const evaluate = (gasFees: Hex, preVerificationGas = max) =>
    evaluateClassicalPolicyFee({ userOp: { ...op, gasFees, preVerificationGas }, maxFeeWei: CLASSICAL_POLICY_MAX_CAP });
  assert.equal(evaluate(word(max), 0n).reason, "FeeCapExceeded");
  assert.equal(evaluate(word(1n)).reason, "FeeCapExceeded");
  const remainder = CLASSICAL_POLICY_MAX_CAP - 2n * ((1n << 128n) - 1n);
  assert.equal(evaluate(word(1n), remainder).allowed, true);
  assert.equal(evaluate(word(1n), remainder + 1n).reason, "FeeCapExceeded");
  assert.equal(evaluate(ZERO32).maxOperationFeeWei, 0n);
});

test("the fee ring is stamped validUntil and judged at validAfter", () => {
  const first = simulateClassicalPolicyFeeDebit({ maxPeriodFeeWei: 1_000n, fee: 100n, validAfter: NOW, validUntil: NOW + 60 });
  assert.ok(first.ok);
  assertDeepFrozen(first);
  assert.deepEqual(first, { ok: true, slot: 15, used: 0n, remaining: 900n, ring: ringOf(...Array.from({ length: 15 }, () => 0n), entry(NOW + 60, 100n)) });
  // An entry stamped validAfter - WINDOW has expired; one second later it is live.
  const expired = simulateClassicalPolicyFeeDebit({
    maxPeriodFeeWei: 1_000n,
    fee: 1_000n,
    validAfter: NOW,
    validUntil: NOW,
    ring: ringOf(entry(NOW - WINDOW, 999n)),
  });
  assert.equal(expired.ok, true);
  const live = simulateClassicalPolicyFeeDebit({
    maxPeriodFeeWei: 1_000n,
    fee: 2n,
    validAfter: NOW,
    validUntil: NOW,
    ring: ringOf(entry(NOW - WINDOW + 1, 999n)),
  });
  assert.deepEqual(live, { ok: false, error: "FeeCapExceeded", used: 999n });
  const full = simulateClassicalPolicyFeeDebit({ maxPeriodFeeWei: 1_000n, fee: 1n, validAfter: NOW, validUntil: NOW, ring: fullRing(NOW) });
  assert.deepEqual(full, { ok: false, error: "WindowFull", used: 16n });
  const zero = simulateClassicalPolicyFeeDebit({ maxPeriodFeeWei: 1_000n, fee: 0n, validAfter: NOW, validUntil: NOW, ring: fullRing(NOW) });
  assert.deepEqual(zero, { ok: true, used: 16n, remaining: 984n, ring: fullRing(NOW) });
  // Ring words may be given as 32-byte words.
  const asWords = simulateClassicalPolicyFeeDebit({
    maxPeriodFeeWei: 1_000n,
    fee: 1n,
    validAfter: NOW,
    validUntil: NOW,
    ring: fullRing(NOW).map((value) => word(value)),
  });
  assert.equal(asWords.ok, false);
  assert.throws(() => simulateClassicalPolicyFeeDebit({ maxPeriodFeeWei: 1_000n, fee: 1n, validAfter: NOW, validUntil: NOW, ring: [0n] }), CodecError);
  assert.throws(() => simulateClassicalPolicyFeeDebit({ maxPeriodFeeWei: 1n << 192n, fee: 1n, validAfter: NOW, validUntil: NOW }), refusal("InvalidConfig"));
});

test("validation of a self-funded spend: fee cap, rolling budget, prefund and ticket", () => {
  const op = signedOp(actionOp(encodeClassicalPolicySpendCalldata([nat(1n)])), 0, OPERATING_SECRET, NOW, NOW + 60);
  const result = okCheck(
    checkClassicalPolicyOperation({
      ...checkBase(op),
      feeRing: { maxPeriodFeeWei: MAX_PERIOD },
      context: CONTEXT,
      missingAccountFunds: MAX_OP_FEE,
    }),
  );
  assertDeepFrozen(result);
  assert.equal(result.action, "spend");
  assert.equal(result.role, 0);
  assert.equal(result.signature, "verified");
  assert.equal(result.feeExempt, false);
  assert.equal(result.fee.maxOperationFeeWei, MAX_OP_FEE);
  assert.equal(result.validAfter, BigInt(NOW));
  assert.equal(result.validUntil, BigInt(NOW + 60));
  assert.equal(result.validationData, (BigInt(NOW) << 208n) | (BigInt(NOW + 60) << 160n));
  assert.equal(result.feeSlot, 15);
  assert.equal(result.feeRing?.[15], entry(NOW + 60, MAX_OP_FEE));
  assert.equal(result.digest, classicalPolicyDigest({ userOp: op, ...CONTEXT, validAfter: NOW, validUntil: NOW + 60 }));
  assert.equal(
    result.ticketSlot,
    classicalPolicyTicketSlot({
      account: ACCOUNT,
      moduleEpoch: EPOCH,
      authorityGeneration: GENERATION,
      nonce: NONCE,
      callDataHash: keccakHex(D(op.callData)),
    }),
  );

  // Without the frame the proof is not checked.
  const unchecked = okCheck(checkClassicalPolicyOperation(checkBase(op)));
  assert.equal(unchecked.signature, "unchecked");
  assert.equal(unchecked.digest, undefined);
  assert.equal(unchecked.feeRing, undefined);

  // A prefund above the worst-case fee, the fee cap and the rolling budget.
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(op), missingAccountFunds: MAX_OP_FEE + 1n }), refusal("FeeCapExceeded"));
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(op), maxFeeWei: MAX_OP_FEE - 1n }), refusal("FeeCapExceeded"));
  assert.throws(
    () => checkClassicalPolicyOperation({ ...checkBase(op), feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring: ringOf(entry(NOW, MAX_PERIOD - MAX_OP_FEE + 1n)) } }),
    refusal("FeeCapExceeded"),
  );
  okCheck(checkClassicalPolicyOperation({ ...checkBase(op), feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring: ringOf(entry(NOW, MAX_PERIOD - MAX_OP_FEE)) } }));
  assert.throws(
    () => checkClassicalPolicyOperation({ ...checkBase(op), feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring: fullRing(NOW) } }),
    refusal("WindowFull"),
  );

  // A wrong key fails the signature: validation data 1, no effect.
  const forged = signedOp(op, 0, GUARDIAN_SECRET, NOW, NOW + 60);
  const failed = checkClassicalPolicyOperation({ ...checkBase(forged), context: CONTEXT, feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring: fullRing(NOW) } });
  assert.equal(failed.ok, false);
  assert.equal(failed.validationData, 1n);
  // A signature for another frame fails too.
  assert.equal(checkClassicalPolicyOperation({ ...checkBase(op), context: { ...CONTEXT, authorityGeneration: GENERATION + 1n } }).ok, false);
  assert.equal(checkClassicalPolicyOperation({ ...checkBase(op), context: { ...CONTEXT, moduleEpoch: EPOCH + 1 } }).ok, false);
});

test("a sponsored operation pays no prefund and is never debited", () => {
  const sponsorData: Hex = `0x${D(PAYMASTER)}${"ee".repeat(40)}`;
  const op = signedOp(
    actionOp(encodeClassicalPolicySpendCalldata([nat(1n)]), { paymasterAndData: sponsorData, gasFees: word((10n ** 15n << 128n) | 10n ** 15n) }),
    0,
    OPERATING_SECRET,
    NOW,
    NOW + 60,
  );
  const result = okCheck(
    checkClassicalPolicyOperation({ ...checkBase(op), feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring: fullRing(NOW, MAX_PERIOD / 16n) }, context: CONTEXT }),
  );
  assert.equal(result.fee.sponsored, true);
  assert.equal(result.fee.maxOperationFeeWei, 0n);
  assert.equal(result.feeExempt, true);
  assert.equal(result.feeRing, undefined);
  assert.equal(result.emergencyFeeRing, undefined);
  assert.equal(result.signature, "verified");
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(op), missingAccountFunds: 1n }), refusal("FeeCapExceeded"));
  for (const paymasterAndData of [`0x${D(PAYMASTER)}${"00".repeat(31)}`, `0x${"00".repeat(52)}`] as const) {
    assert.throws(() => checkClassicalPolicyOperation(checkBase({ ...op, paymasterAndData })), refusal("InvalidOperation"));
  }
  // A zero price is self-funded but costs nothing: no debit, even on a full ring.
  const free = signedOp(actionOp(encodeClassicalPolicySpendCalldata([nat(1n)]), { gasFees: ZERO32 }), 0, OPERATING_SECRET, NOW, NOW);
  const freeResult = okCheck(checkClassicalPolicyOperation({ ...checkBase(free), feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring: fullRing(NOW) } }));
  assert.equal(freeResult.fee.sponsored, false);
  assert.equal(freeResult.feeExempt, true);
  assert.equal(freeResult.feeRing, undefined);
  assert.equal(freeResult.emergencyFeeRing, undefined);
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(free), missingAccountFunds: 1n }), refusal("FeeCapExceeded"));
});

test("freeze bypasses both full rings and cancellation uses its own budget", () => {
  const full = { maxPeriodFeeWei: MAX_PERIOD, ring: fullRing(NOW, MAX_PERIOD / 16n) };
  const freeze = signedOp(actionOp(encodeClassicalPolicyEmergencyFreezeCalldata()), 1, GUARDIAN_SECRET, NOW, NOW + 10);
  const frozen = okCheck(checkClassicalPolicyOperation({ ...checkBase(freeze), feeRing: { ...full, emergencyRing: full.ring }, context: CONTEXT, missingAccountFunds: MAX_OP_FEE }));
  assert.equal(frozen.frozen, true);
  assert.equal(frozen.feeExempt, true);
  assert.equal(frozen.feeRing, undefined);
  assert.equal(frozen.feeSlot, undefined);
  assert.equal(frozen.emergencyFeeRing, undefined);
  assertDeepFrozen(frozen);
  assert.equal(frozen.role, CLASSICAL_POLICY_ROLE_GUARDIAN);
  // A repeated freeze fails validation; the per-operation cap still applies.
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(freeze), frozen: true }), refusal("Frozen"));
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(freeze), maxFeeWei: 1n }), refusal("FeeCapExceeded"));

  const cancel = signedOp(actionOp(encodeClassicalPolicyCancelLargeSpendCalldata(5), { nonce: NONCE + 1n }), 1, GUARDIAN_SECRET, NOW, NOW + 20);
  const queued = { callsHash: `0x${"ab".repeat(32)}` as Hex, eta: NOW + DELAY };
  const cancelled = okCheck(
    checkClassicalPolicyOperation({
      ...checkBase(cancel),
      frozen: true,
      largeSpend: queued,
      feeRing: full,
      context: CONTEXT,
    }),
  );
  assert.equal(cancelled.cancelled, 5n);
  assert.equal(cancelled.feeExempt, false);
  assert.equal(cancelled.feeRing, undefined);
  assert.equal(cancelled.feeSlot, 15);
  assert.equal(cancelled.emergencyFeeRing?.[15], entry(NOW + 20, MAX_OP_FEE));
  assert.equal(cancelled.frozen, true);
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(cancel), largeSpend: { callsHash: ZERO32, eta: 0 } }), refusal("UnknownSpend"));
  assert.throws(() => checkClassicalPolicyOperation(checkBase(cancel)), CodecError);

  // The guardian signs nothing else, and needs a key of its own.
  const guardianSpend = signedOp(actionOp(encodeClassicalPolicySpendCalldata([nat(1n)])), 1, GUARDIAN_SECRET, NOW, NOW);
  assert.throws(() => checkClassicalPolicyOperation(checkBase(guardianSpend)), refusal("Unauthorized"));
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(freeze), keys: { operating: KEYS.operating } }), refusal("NotConfigured"));
  assert.throws(
    () => checkClassicalPolicyOperation({ ...checkBase(freeze), keys: { operating: KEYS.operating, guardian: CLASSICAL_POLICY_NO_KEY } }),
    refusal("NotConfigured"),
  );
  // The operating key may freeze too.
  const operatingFreeze = signedOp(actionOp(encodeClassicalPolicyEmergencyFreezeCalldata()), 0, OPERATING_SECRET, NOW, NOW);
  assert.equal(okCheck(checkClassicalPolicyOperation({ ...checkBase(operatingFreeze), context: CONTEXT })).frozen, true);
});

test("the emergency cap admits an exact fit and rejects one wei more for cancellation", () => {
  const largeSpend = { callsHash: word(1n), eta: NOW + DELAY };
  for (const [role, signer] of [[0, OPERATING_SECRET], [1, GUARDIAN_SECRET]] as const) {
    const op = signedOp(actionOp(encodeClassicalPolicyCancelLargeSpendCalldata(5)), role, signer, NOW, NOW + 30);
    const replay = (used: bigint) => checkClassicalPolicyOperation({
      ...checkBase(op),
      context: CONTEXT,
      largeSpend,
      feeRing: { maxPeriodFeeWei: MAX_PERIOD, emergencyRing: ringOf(entry(NOW, used)) },
    });
    const result = okCheck(replay(MAX_PERIOD - MAX_OP_FEE));
    assert.equal(result.emergencyFeeRing?.[15], entry(NOW + 30, MAX_OP_FEE));
    assert.throws(() => replay(MAX_PERIOD - MAX_OP_FEE + 1n), refusal("FeeCapExceeded"));
  }
});

test("16 cancellations fill the emergency ring until exactly 24 hours after validUntil", () => {
  const price = PRICE / 2n;
  const stamp = NOW + 60;
  let emergencyRing: readonly bigint[] = ringOf();
  const cancel = (id: number, after: number, until: number) => {
    const op = actionOp(encodeClassicalPolicyCancelLargeSpendCalldata(id), { nonce: BigInt(100 + id), gasFees: word((price << 128n) | price) });
    return okCheck(checkClassicalPolicyOperation({
      ...checkBase(signedOp(op, 1, GUARDIAN_SECRET, after, until)),
      context: CONTEXT,
      largeSpend: { callsHash: word(BigInt(id)), eta: NOW + DELAY },
      feeRing: { maxPeriodFeeWei: MAX_PERIOD, emergencyRing },
    }));
  };
  for (let id = 1; id <= 16; id++) {
    const result = cancel(id, NOW, stamp);
    assert.equal(result.feeSlot, 16 - id);
    assert.ok(result.emergencyFeeRing);
    emergencyRing = result.emergencyFeeRing;
  }
  assert.deepEqual(emergencyRing, fullRing(stamp, MAX_OP_FEE / 2n));
  const expiry = stamp + WINDOW;
  assert.throws(() => cancel(17, expiry - 1, expiry + 1), refusal("WindowFull"));
  const renewed = cancel(17, expiry, expiry + 1);
  assert.equal(renewed.feeSlot, 15);
  assert.equal(renewed.emergencyFeeRing?.[15], entry(expiry + 1, MAX_OP_FEE / 2n));
});

test("emergency fee replay copies its input and returns only a completed debit", () => {
  const op = signedOp(actionOp(encodeClassicalPolicyCancelLargeSpendCalldata(5)), 1, GUARDIAN_SECRET, NOW, NOW + 60);
  const emergencyRing = ringOf(entry(NOW, 1n));
  const params = { ...checkBase(op), context: CONTEXT, largeSpend: { callsHash: word(1n), eta: NOW + DELAY }, feeRing: { maxPeriodFeeWei: MAX_PERIOD, emergencyRing } };
  assert.throws(() => checkClassicalPolicyOperation({ ...params, missingAccountFunds: MAX_OP_FEE + 1n }), refusal("FeeCapExceeded"));
  const result = okCheck(checkClassicalPolicyOperation(params));
  assert.deepEqual(emergencyRing, ringOf(entry(NOW, 1n)));
  emergencyRing[0] = 0n;
  assert.equal(result.emergencyFeeRing?.[0], entry(NOW, 1n));
  assert.equal(result.emergencyFeeRing?.[15], entry(NOW + 60, MAX_OP_FEE));
  assertDeepFrozen(result);
  assert.throws(() => checkClassicalPolicyOperation({ ...params, feeRing: { ...params.feeRing, emergencyRing: [] } }), CodecError);
});

test("a full emergency ring leaves the regular budget available for spends and proposals", () => {
  const emergencyRing = fullRing(NOW, MAX_PERIOD / 16n);
  const ring = ringOf();
  for (const action of [encodeClassicalPolicySpendCalldata([nat(1n)]), encodeClassicalPolicyProposeLargeSpendCalldata([nat(ETH)])]) {
    const op = signedOp(actionOp(action), 0, OPERATING_SECRET, NOW, NOW + 60);
    const result = okCheck(checkClassicalPolicyOperation({
      ...checkBase(op), context: CONTEXT, feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring, emergencyRing },
    }));
    assert.equal(result.feeRing?.[15], entry(NOW + 60, MAX_OP_FEE));
    assert.equal(result.emergencyFeeRing, undefined);
  }
  assert.deepEqual(ring, ringOf());
  assert.deepEqual(emergencyRing, fullRing(NOW, MAX_PERIOD / 16n));
});

test("sponsored and zero-price defenses take effect with both fee rings full", () => {
  const full = fullRing(NOW, MAX_PERIOD / 16n);
  const feeRing = { maxPeriodFeeWei: MAX_PERIOD, ring: full, emergencyRing: full };
  const largeSpend = { callsHash: word(1n), eta: NOW + DELAY };
  for (const overrides of [{ paymasterAndData: `0x${D(PAYMASTER)}${W(0)}` }, { gasFees: ZERO32 }] as const) {
    for (const action of [encodeClassicalPolicyEmergencyFreezeCalldata(), encodeClassicalPolicyCancelLargeSpendCalldata(5)]) {
      const op = signedOp(actionOp(action, overrides), 1, GUARDIAN_SECRET, NOW, NOW + 10);
      const params = { ...checkBase(op), context: CONTEXT, largeSpend, feeRing };
      const result = okCheck(checkClassicalPolicyOperation(params));
      assert.equal(result.feeExempt, true);
      assert.equal(result.feeSlot, undefined);
      assert.equal(result.feeRing, undefined);
      assert.equal(result.emergencyFeeRing, undefined);
      if (action === encodeClassicalPolicyEmergencyFreezeCalldata()) assert.equal(result.frozen, true);
      else assert.equal(result.cancelled, 5n);
      assert.throws(() => checkClassicalPolicyOperation({ ...params, missingAccountFunds: 1n }), refusal("FeeCapExceeded"));
    }
  }
});

test("while frozen only spends and cancellations validate", () => {
  const spend = signedOp(actionOp(encodeClassicalPolicySpendCalldata([appr(0n)])), 0, OPERATING_SECRET, NOW, NOW);
  assert.equal(okCheck(checkClassicalPolicyOperation({ ...checkBase(spend), frozen: true })).frozen, true);
  const propose = signedOp(actionOp(encodeClassicalPolicyProposeLargeSpendCalldata([nat(ETH, OTHER)])), 0, OPERATING_SECRET, NOW, NOW);
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(propose), frozen: true }), refusal("Frozen"));
  okCheck(checkClassicalPolicyOperation(checkBase(propose)));
  const execute = signedOp(actionOp(encodeClassicalPolicyExecuteLargeSpendCalldata(5, [nat(ETH, OTHER)])), 0, OPERATING_SECRET, NOW, NOW);
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(execute), frozen: true }), refusal("Frozen"));
});

test("a queued execution validates only inside the intersection of the signed and queue windows", () => {
  const calls = [nat(2n * ETH, OTHER)];
  const eta = NOW + DELAY;
  const queued = { callsHash: hashClassicalPolicyCalls(calls), eta };
  const action = encodeClassicalPolicyExecuteLargeSpendCalldata(5, calls);
  const wide = signedOp(actionOp(action), 0, OPERATING_SECRET, NOW, NOW + WINDOW);
  const result = okCheck(
    checkClassicalPolicyOperation({
      ...checkBase(wide),
      largeSpend: queued,
      expiry: EXPIRY,
      feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring: fullRing(eta - WINDOW), emergencyRing: fullRing(NOW) },
      context: CONTEXT,
    }),
  );
  assert.equal(result.validAfter, BigInt(eta));
  assert.equal(result.validUntil, BigInt(eta + EXPIRY));
  assert.equal(result.validationData, (BigInt(eta) << 208n) | (BigInt(eta + EXPIRY) << 160n));
  assert.equal(result.feeRing?.[15], entry(eta + EXPIRY, MAX_OP_FEE));
  assert.equal(result.emergencyFeeRing, undefined);
  assert.deepEqual(
    classicalPolicyValidationData({ action: "executeLargeSpend", validAfter: NOW, validUntil: NOW + WINDOW, eta, expiry: EXPIRY }),
    { validAfter: BigInt(eta), validUntil: BigInt(eta + EXPIRY), validationData: result.validationData },
  );

  const early = signedOp(actionOp(action), 0, OPERATING_SECRET, NOW, eta - 1);
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(early), largeSpend: queued, expiry: EXPIRY }), refusal("NotExecutable"));
  const inside = okCheck(checkClassicalPolicyOperation({ ...checkBase(signedOp(actionOp(action), 0, OPERATING_SECRET, eta + 10, eta + 20)), largeSpend: queued, expiry: EXPIRY }));
  assert.equal(inside.validAfter, BigInt(eta + 10));
  assert.equal(inside.validUntil, BigInt(eta + 20));
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(wide), largeSpend: { callsHash: ZERO32, eta: 0 }, expiry: EXPIRY }), refusal("UnknownSpend"));
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(wide), largeSpend: queued }), CodecError);
  assert.throws(
    () => classicalPolicyValidationData({ action: "executeLargeSpend", validAfter: NOW, validUntil: eta - 1, eta, expiry: EXPIRY }),
    refusal("NotExecutable"),
  );
  assert.throws(() => classicalPolicyValidationData({ action: "executeLargeSpend", validAfter: NOW, validUntil: NOW, eta: 0, expiry: EXPIRY }), refusal("UnknownSpend"));
  assert.deepEqual(classicalPolicyValidationData({ action: "spend", validAfter: NOW, validUntil: NOW + 1 }), {
    validAfter: BigInt(NOW),
    validUntil: BigInt(NOW + 1),
    validationData: (BigInt(NOW) << 208n) | (BigInt(NOW + 1) << 160n),
  });
  assert.throws(() => classicalPolicyValidationData({ action: "spend", validAfter: NOW, validUntil: NOW, eta, expiry: EXPIRY }), CodecError);
});

test("operation shape, signature prefix and interval checks of validation", () => {
  const callData = encodeClassicalPolicyUserOpCallData(encodeClassicalPolicySpendCalldata([nat(1n)]));
  const op = userOp(callData, { signature: rawSignature(0, NOW, NOW) });
  okCheck(checkClassicalPolicyOperation(checkBase(op)));
  const invalidOperation: readonly PackedUserOperation[] = [
    { ...op, sender: OTHER },
    { ...op, initCode: `0x${D(OTHER)}` },
    { ...op, callData: `0x${D(callData).slice(8)}` },
    { ...op, callData: "0x" },
    { ...op, callData: `${EXEC}${D(encodeClassicalPolicyEmergencyFreezeCalldata())}00` },
    { ...op, callData: `${EXEC}${D(encodeClassicalPolicyCancelLargeSpendCalldata(1)).slice(0, -2)}` },
  ];
  for (const bad of invalidOperation) {
    assert.throws(() => checkClassicalPolicyOperation(checkBase(bad)), refusal("InvalidOperation"), bad.callData);
  }
  assert.throws(() => checkClassicalPolicyOperation(checkBase({ ...op, callData: `${EXEC}deadbeef` })), refusal("UnsupportedAction"));
  assert.throws(() => checkClassicalPolicyOperation(checkBase({ ...op, callData: `${EXEC}12` })), refusal("UnsupportedAction"));
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(op), keys: {} }), refusal("NotConfigured"));
  assert.throws(() => checkClassicalPolicyOperation({ ...checkBase(op), keys: { operating: { kind: 3, x: word(1n << 160n), y: ZERO32 } } }), refusal("InvalidKey"));

  const failures: readonly Hex[] = [
    `0x00${H6(NOW)}${"00".repeat(5)}`, // shorter than the prefix
    rawSignature(2, NOW, NOW), // unknown role
    rawSignature(0, NOW, 0), // no expiry
    rawSignature(0, NOW, NOW - 1), // empty interval
    rawSignature(0, NOW, NOW + WINDOW + 1), // longer than WINDOW
  ];
  for (const signature of failures) {
    const result = checkClassicalPolicyOperation({ ...checkBase({ ...op, signature }), feeRing: { maxPeriodFeeWei: MAX_PERIOD, ring: fullRing(NOW) } });
    assert.equal(result.ok, false, signature);
    assert.equal(result.validationData, 1n);
  }
  // A proof of the wrong shape fails only when the frame is given.
  okCheck(checkClassicalPolicyOperation(checkBase({ ...op, signature: rawSignature(0, NOW, NOW + WINDOW, "11".repeat(10)) })));
  assert.equal(
    checkClassicalPolicyOperation({ ...checkBase({ ...op, signature: rawSignature(0, NOW, NOW, "11".repeat(10)) }), context: CONTEXT }).ok,
    false,
  );
});

// ---------------------------------------------------------------------------------------------------------------
// Execution: rolling caps, approvals, freeze and the delay queue.
// ---------------------------------------------------------------------------------------------------------------

test("rolling caps debit the asset and the counterparty rows with an exact window boundary", () => {
  const first = okRun(simulateClassicalPolicyExecution({ action: "spend", calls: [nat((ETH * 4n) / 10n)], state: state(NOW) }));
  assertDeepFrozen(first);
  assert.deepEqual(first.legs, [{ asset: ZERO_ADDR, counterparty: PAYEE, amount: (ETH * 4n) / 10n, approval: false }]);
  const stamped = entry(NOW, (ETH * 4n) / 10n);
  assert.deepEqual(windowOf(first.windows, ZERO_ADDR, ZERO_ADDR).ring, ringOf(...Array.from({ length: 15 }, () => 0n), stamped));
  assert.deepEqual(windowOf(first.windows, ZERO_ADDR, PAYEE).ring, ringOf(...Array.from({ length: 15 }, () => 0n), stamped));

  const after = (now: number, amount: bigint): ClassicalPolicySimulation =>
    simulateClassicalPolicyExecution({ action: "spend", calls: [nat(amount)], state: state(now, { windows: first.windows }) });
  assert.deepEqual(after(NOW + 100, (ETH * 2n) / 10n), { ok: false, error: "WindowCapExceeded", index: 0 });
  const edge = okRun(after(NOW + WINDOW - 1, ETH / 10n));
  assert.equal(windowOf(edge.windows, ZERO_ADDR, PAYEE).ring[14], entry(NOW + WINDOW - 1, ETH / 10n));
  const expired = okRun(after(NOW + WINDOW, ETH / 2n));
  assert.equal(windowOf(expired.windows, ZERO_ADDR, PAYEE).ring[15], entry(NOW + WINDOW, ETH / 2n));

  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: [nat(1n, OTHER)], state: state(NOW) }),
    { ok: false, error: "NotAllowed", index: 0 },
  );
  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: [nat(1n), xfer(1n, PAYEE, OTHER_TOKEN)], state: state(NOW) }),
    { ok: false, error: "NotAllowed", index: 1 },
  );
  assert.deepEqual(simulateClassicalPolicyExecution({ action: "spend", calls: [], state: state(NOW) }), { ok: false, error: "InvalidCalls" });
  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: Array.from({ length: 9 }, () => nat(1n)), state: state(NOW) }),
    { ok: false, error: "InvalidCalls" },
  );
  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: [xfer(1n)], state: state(NOW, { codeless: [TOKEN] }) }),
    { ok: false, error: "UnsupportedCall", index: 0 },
  );
  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: [nat(1n, ACCOUNT)], account: ACCOUNT, state: { now: NOW, rules: [...RULES, { asset: ZERO_ADDR, counterparty: ACCOUNT, dailyCap: 1n }] } }),
    { ok: false, error: "UnsupportedCall", index: 0 },
  );
  // A ring with no free entry refuses even a debit within the cap.
  assert.deepEqual(
    simulateClassicalPolicyExecution({
      action: "spend",
      calls: [xfer(1n)],
      state: state(NOW, { windows: [{ asset: TOKEN, counterparty: ZERO_ADDR, ring: fullRing(NOW) }] }),
    }),
    { ok: false, error: "WindowFull", index: 0 },
  );
  // A row with a zero cap is no row.
  assert.deepEqual(
    simulateClassicalPolicyExecution({
      action: "spend",
      calls: [xfer(1n)],
      state: { now: NOW, rules: [{ asset: TOKEN, counterparty: ZERO_ADDR, dailyCap: 0n }, { asset: TOKEN, counterparty: PAYEE, dailyCap: 5n }] },
    }),
    { ok: false, error: "NotAllowed", index: 0 },
  );
});

test("an approval stays reserved until revoked, then counts for a full window", () => {
  const reserved = okRun(simulateClassicalPolicyExecution({ action: "spend", calls: [appr(200n)], state: state(NOW) }));
  const pair = windowOf(reserved.windows, TOKEN, SPENDER);
  assert.equal(pair.ring[15], entry(RESERVED, 200n));
  assert.equal(pair.reservation, 1n + 15n * 16n + 15n);
  assert.equal(windowOf(reserved.windows, TOKEN, ZERO_ADDR).ring[15], entry(RESERVED, 200n));
  assert.deepEqual(reserved.allowances, [{ asset: TOKEN, spender: SPENDER, amount: 200n }]);
  assert.equal(decodeClassicalPolicyWindowEntry(pair.ring[15] as bigint).reserved, true);

  // Even after the spender drew the allowance, the reservation blocks a new approval.
  const drawn = [{ asset: TOKEN, spender: SPENDER, amount: 0n }];
  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: [appr(50n)], state: state(NOW + WINDOW * 3, { windows: reserved.windows, allowances: drawn }) }),
    { ok: false, error: "ApprovalOutstanding", index: 0 },
  );
  // A live allowance with no reservation blocks it too.
  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: [appr(50n)], state: state(NOW, { allowances: [{ asset: TOKEN, spender: SPENDER, amount: 1n }] }) }),
    { ok: false, error: "ApprovalOutstanding", index: 0 },
  );

  const revoked = okRun(
    simulateClassicalPolicyExecution({ action: "spend", calls: [appr(0n)], state: state(NOW + 10, { windows: reserved.windows, allowances: reserved.allowances }) }),
  );
  const converted = entry(NOW + 10, 200n);
  assert.equal(windowOf(revoked.windows, TOKEN, SPENDER).ring[15], converted);
  assert.equal(windowOf(revoked.windows, TOKEN, SPENDER).reservation, 0n);
  assert.equal(windowOf(revoked.windows, TOKEN, ZERO_ADDR).ring[15], converted);
  assert.deepEqual(revoked.allowances, [{ asset: TOKEN, spender: SPENDER, amount: 0n }]);

  const headroom = classicalPolicyHeadroom({ state: state(NOW + 10, { windows: revoked.windows }), asset: TOKEN, counterparty: SPENDER });
  assert.deepEqual(headroom, {
    aggregateCap: 1_000n,
    aggregateUsed: 200n,
    aggregateFreeSlots: 15,
    counterpartyCap: 300n,
    counterpartyUsed: 200n,
    counterpartyFreeSlots: 15,
    reservation: 0n,
    maxAmount: 100n,
  });
  assertDeepFrozen(headroom);
  assert.throws(() => classicalPolicyHeadroom({ state: state(NOW), asset: TOKEN, counterparty: OTHER }), refusal("NotAllowed"));
  assert.throws(() => classicalPolicyHeadroom({ state: state(NOW), asset: TOKEN, counterparty: ZERO_ADDR }), refusal("UnsupportedCall"));

  const again = okRun(
    simulateClassicalPolicyExecution({ action: "spend", calls: [appr(100n)], state: state(NOW + 10, { windows: revoked.windows, allowances: revoked.allowances }) }),
  );
  assert.equal(windowOf(again.windows, TOKEN, SPENDER).reservation, 1n + 14n * 16n + 14n);
  assert.equal(windowOf(again.windows, TOKEN, SPENDER).ring[14], entry(RESERVED, 100n));
  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: [appr(101n)], state: state(NOW + 10, { windows: revoked.windows }) }),
    { ok: false, error: "WindowCapExceeded", index: 0 },
  );
  // A revocation of a spender with no row of its own needs only the asset row.
  okRun(simulateClassicalPolicyExecution({ action: "spend", calls: [appr(0n, OTHER)], state: state(NOW) }));
  assert.deepEqual(
    simulateClassicalPolicyExecution({ action: "spend", calls: [appr(0n, OTHER, OTHER_TOKEN)], state: state(NOW) }),
    { ok: false, error: "NotAllowed", index: 0 },
  );
});

test("a frozen spend runs revocations only", () => {
  const frozen = state(NOW, { frozen: true });
  okRun(simulateClassicalPolicyExecution({ action: "spend", calls: [appr(0n)], state: frozen }));
  assert.deepEqual(simulateClassicalPolicyExecution({ action: "spend", calls: [xfer(1n)], state: frozen }), { ok: false, error: "Frozen", index: 0 });
  assert.deepEqual(simulateClassicalPolicyExecution({ action: "spend", calls: [appr(0n), nat(1n)], state: frozen }), {
    ok: false,
    error: "Frozen",
    index: 1,
  });
  assert.deepEqual(simulateClassicalPolicyExecution({ action: "spend", calls: [appr(1n)], state: frozen }), { ok: false, error: "Frozen", index: 0 });
  // The asset row is checked before the freeze.
  assert.deepEqual(simulateClassicalPolicyExecution({ action: "spend", calls: [xfer(1n, PAYEE, OTHER_TOKEN)], state: frozen }), {
    ok: false,
    error: "NotAllowed",
    index: 0,
  });
});

test("the delay queue: proposal, execution window, calls hash and overflow", () => {
  const calls = [xfer(5_000n, OTHER), nat(2n * ETH, OTHER)];
  const proposed = okRun(
    simulateClassicalPolicyExecution({ action: "proposeLargeSpend", calls, state: state(NOW), delay: DELAY, expiry: EXPIRY }),
  );
  assert.deepEqual(proposed.queued, { callsHash: hashClassicalPolicyCalls(calls), eta: BigInt(NOW + DELAY) });
  assert.deepEqual(proposed.windows, []);
  assert.equal(classicalPolicyLargeSpendEta({ now: NOW, delay: DELAY, expiry: EXPIRY }), BigInt(NOW + DELAY));

  const propose = (patch: Partial<Parameters<typeof simulateClassicalPolicyExecution>[0]>): ClassicalPolicySimulation =>
    simulateClassicalPolicyExecution({ action: "proposeLargeSpend", calls, state: state(NOW), delay: DELAY, expiry: EXPIRY, ...patch });
  assert.deepEqual(propose({ calls: [appr(1n)] }), { ok: false, error: "UnsupportedCall", index: 0 });
  assert.deepEqual(propose({ calls: [appr(0n)] }), { ok: false, error: "UnsupportedCall", index: 0 });
  assert.deepEqual(propose({ calls: [xfer(1n, OTHER, OTHER_TOKEN)] }), { ok: false, error: "NotAllowed", index: 0 });
  assert.deepEqual(propose({ calls: [] }), { ok: false, error: "InvalidCalls" });
  assert.deepEqual(propose({ state: state(NOW, { frozen: true }) }), { ok: false, error: "Frozen" });
  const limit = Number(UINT48_MAX) - DELAY - EXPIRY;
  assert.deepEqual(propose({ state: state(limit + 1) }), { ok: false, error: "Overflow" });
  assert.equal(okRun(propose({ state: state(limit) })).queued?.eta, BigInt(limit + DELAY));
  assert.throws(() => classicalPolicyLargeSpendEta({ now: limit + 1, delay: DELAY, expiry: EXPIRY }), refusal("Overflow"));
  assert.throws(() => propose({ delay: undefined } as unknown as Parameters<typeof simulateClassicalPolicyExecution>[0]), CodecError);

  const largeSpend = { callsHash: hashClassicalPolicyCalls(calls), eta: NOW + DELAY };
  const execute = (now: number, patch: Partial<Parameters<typeof simulateClassicalPolicyExecution>[0]> = {}): ClassicalPolicySimulation =>
    simulateClassicalPolicyExecution({ action: "executeLargeSpend", calls, state: state(now), largeSpend, expiry: EXPIRY, ...patch });
  assert.deepEqual(execute(NOW + DELAY - 1), { ok: false, error: "NotExecutable" });
  const ran = okRun(execute(NOW + DELAY));
  assert.equal(ran.legs.length, 2);
  assert.deepEqual(ran.windows, []);
  okRun(execute(NOW + DELAY + EXPIRY));
  assert.deepEqual(execute(NOW + DELAY + EXPIRY + 1), { ok: false, error: "NotExecutable" });
  assert.deepEqual(execute(NOW + DELAY, { calls: [xfer(5_001n, OTHER), nat(2n * ETH, OTHER)] }), { ok: false, error: "UnknownSpend" });
  assert.deepEqual(execute(NOW + DELAY, { largeSpend: { callsHash: ZERO32, eta: 0 } }), { ok: false, error: "UnknownSpend" });
  assert.deepEqual(execute(NOW + DELAY, { state: state(NOW + DELAY, { frozen: true }) }), { ok: false, error: "Frozen" });
  assert.throws(() => execute(NOW + DELAY, { delay: DELAY }), CodecError);
  assert.throws(() => simulateClassicalPolicyExecution({ action: "spend", calls, state: state(NOW), expiry: EXPIRY }), CodecError);

  assert.equal(classicalLargeSpendStatus({ eta: 0, expiry: EXPIRY, now: NOW }), "none");
  assert.equal(classicalLargeSpendStatus({ eta: NOW + DELAY, expiry: EXPIRY, now: NOW }), "pending");
  assert.equal(classicalLargeSpendStatus({ eta: NOW + DELAY, expiry: EXPIRY, now: NOW + DELAY }), "executable");
  assert.equal(classicalLargeSpendStatus({ eta: NOW + DELAY, expiry: EXPIRY, now: NOW + DELAY + EXPIRY }), "executable");
  assert.equal(classicalLargeSpendStatus({ eta: NOW + DELAY, expiry: EXPIRY, now: NOW + DELAY + EXPIRY + 1 }), "expired");
});

test("token calls accept an empty return or exactly one true word (SafeERC20, USDT)", () => {
  const token = xfer(1n).data;
  const call = (success: boolean, returnData: Hex, data: Hex = token as Hex): boolean => classicalPolicyCallSucceeded({ data, success, returnData });
  assert.equal(call(true, "0x"), true);
  assert.equal(call(true, word(1n)), true);
  assert.equal(call(true, word(0n)), false);
  assert.equal(call(true, word(2n)), false);
  assert.equal(call(true, `0x${W(1)}${W(1)}`), false);
  assert.equal(call(true, "0x01"), false);
  assert.equal(call(false, word(1n)), false);
  assert.equal(call(true, `0x${W(0)}${W(0)}`, "0x"), true);
  assert.equal(call(false, "0x", "0x"), false);
  assert.throws(() => classicalPolicyCallSucceeded({ data: "0x", success: 1 as unknown as boolean, returnData: "0x" }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// Storage slots.
// ---------------------------------------------------------------------------------------------------------------

test("slots follow _slot(tag, epoch, a, b) and _recordSlot(base, index)", () => {
  const slot = (tag: Hex, a: string, b: string): Hex => keccakHex(D(tag) + A(ACCOUNT) + W(EPOCH) + a + b);
  const record = (base: Hex, index: number): Hex => keccakHex(D(base) + W(index));
  const frame = { account: ACCOUNT, moduleEpoch: EPOCH };

  const keyBase = slot(CLASSICAL_POLICY_TAGS.KEY_TAG, W(1), W(0));
  assert.deepEqual(classicalPolicyKeySlots({ ...frame, role: 1 }), { kind: keyBase, x: record(keyBase, 1), y: record(keyBase, 2) });
  assert.equal(classicalPolicySlot({ ...frame, tag: CLASSICAL_POLICY_TAGS.KEY_TAG, a: 1, b: 0 }), keyBase);
  assert.equal(classicalPolicyRecordSlot(keyBase, 2), record(keyBase, 2));
  assert.equal(classicalPolicyGenerationSlot(frame), slot(CLASSICAL_POLICY_TAGS.GENERATION_TAG, W(0), W(0)));
  assert.equal(classicalPolicyFrozenSlot(frame), slot(CLASSICAL_POLICY_TAGS.FROZEN_TAG, W(0), W(0)));
  const feeBase = slot(CLASSICAL_POLICY_TAGS.FEE_RING_TAG, W(0), W(0));
  const fees = classicalPolicyFeeRingSlots(frame);
  assert.equal(fees.base, feeBase);
  assert.deepEqual(fees.entries, Array.from({ length: 16 }, (_, index) => record(feeBase, index)));
  assertDeepFrozen(fees);
  const emergencyBase = slot(keccakText("glaux.classicalPolicy.emergencyFeeRing"), W(0), W(0));
  const emergency = classicalPolicyEmergencyFeeRingSlots(frame);
  assert.notEqual(emergency.base, feeBase);
  assert.equal(emergency.base, emergencyBase);
  const guardian = classicalPolicyEmergencyFeeRingSlots({ ...frame, role: 1 });
  assert.equal(guardian.base, slot(CLASSICAL_POLICY_TAGS.EMERGENCY_FEE_RING_TAG, W(1), W(0)));
  assert.notEqual(guardian.base, emergency.base);
  assert.deepEqual(emergency.entries, Array.from({ length: 16 }, (_, index) => record(emergencyBase, index)));
  assertDeepFrozen(emergency);
  assert.equal(classicalPolicyRuleSlot({ ...frame, asset: TOKEN, counterparty: PAYEE }), slot(CLASSICAL_POLICY_TAGS.RULE_TAG, A(TOKEN), A(PAYEE)));
  const windowBase = slot(CLASSICAL_POLICY_TAGS.WINDOW_TAG, A(TOKEN), A(ZERO_ADDR));
  const windows = classicalPolicyWindowSlots({ ...frame, asset: TOKEN, counterparty: ZERO_ADDR });
  assert.equal(windows.base, windowBase);
  assert.equal(windows.ring[15], record(windowBase, 15));
  assert.equal(windows.reservation, record(windowBase, 16));
  const queueBase = slot(CLASSICAL_POLICY_TAGS.QUEUE_TAG, W(GENERATION), W(9));
  assert.deepEqual(classicalPolicyQueueSlots({ ...frame, authorityGeneration: GENERATION, id: 9 }), { callsHash: queueBase, eta: record(queueBase, 1) });
  const callDataHash: Hex = `0x${"5d".repeat(32)}`;
  assert.equal(
    classicalPolicyTicketSlot({ ...frame, authorityGeneration: GENERATION, nonce: NONCE, callDataHash }),
    slot(CLASSICAL_POLICY_TAGS.TICKET_TAG, W(GENERATION), D(keccakHex(W(NONCE) + D(callDataHash)))),
  );
  // Every slot commits to the account and the epoch.
  assert.notEqual(classicalPolicyFrozenSlot({ account: OTHER, moduleEpoch: EPOCH }), classicalPolicyFrozenSlot(frame));
  assert.notEqual(classicalPolicyFrozenSlot({ account: ACCOUNT, moduleEpoch: EPOCH + 1 }), classicalPolicyFrozenSlot(frame));
  assert.throws(() => classicalPolicyFrozenSlot({ account: ACCOUNT, moduleEpoch: 2 ** 32 }), CodecError);

  assert.equal(packClassicalPolicyWindowEntry({ timestamp: NOW, amount: 5n }), entry(NOW, 5n));
  assert.deepEqual(decodeClassicalPolicyWindowEntry(word(entry(NOW, 5n))), { timestamp: BigInt(NOW), amount: 5n, reserved: false });
  assert.equal(decodeClassicalPolicyWindowEntry(entry(RESERVED, 7n)).reserved, true);
  assert.throws(() => packClassicalPolicyWindowEntry({ timestamp: 1n << 64n, amount: 0n }), CodecError);
  assert.throws(() => packClassicalPolicyWindowEntry({ timestamp: 0n, amount: 1n << 192n }), CodecError);
  assert.equal(classicalPolicyWord(5), word(5n));
});

// ---------------------------------------------------------------------------------------------------------------
// Entry points, views, reverts and events.
// ---------------------------------------------------------------------------------------------------------------

test("entry point and view calldata, and canonical view answers", () => {
  const op = userOp(encodeClassicalPolicyUserOpCallData(encodeClassicalPolicySpendCalldata([nat(1n)])), {
    signature: rawSignature(0, NOW, NOW),
    paymasterAndData: `0x${D(PAYMASTER)}${"ee".repeat(33)}`,
  });
  const hash: Hex = `0x${"4e".repeat(32)}`;
  assert.equal(
    encodeClassicalPolicyValidateUserOpCalldata({ userOp: op, userOpHash: hash, missingAccountFunds: 77n }),
    `${ABI_VALIDATE_USER_OP}${W(0x60)}${D(hash)}${W(77)}${userOpTupleHex(op)}`,
  );
  assert.equal(encodeClassicalPolicyExecuteUserOpCalldata({ userOp: op, userOpHash: hash }), `${EXEC}${W(0x40)}${D(hash)}${userOpTupleHex(op)}`);
  assert.equal(encodeClassicalPolicyKeyQueryCalldata(1), `${selector("policyKey(uint256)")}${W(1)}`);
  assert.equal(
    encodeClassicalPolicyDailyCapQueryCalldata({ asset: TOKEN, counterparty: PAYEE }),
    `${selector("dailyCap(address,address)")}${A(TOKEN)}${A(PAYEE)}`,
  );
  assert.equal(encodeClassicalPolicyLargeSpendQueryCalldata(9), `${selector("largeSpend(uint256)")}${W(9)}`);

  const policyState = decodeClassicalPolicyState(`0x${W(EPOCH)}${W(GENERATION)}${W(1)}`);
  assert.deepEqual(policyState, { moduleEpoch: EPOCH, authorityGeneration: GENERATION, frozen: true });
  assertDeepFrozen(policyState);
  assert.throws(() => decodeClassicalPolicyState(`0x${W(EPOCH)}${W(GENERATION)}${W(2)}`), CodecError);
  assert.throws(() => decodeClassicalPolicyState(`0x${W(1n << 32n)}${W(GENERATION)}${W(0)}`), CodecError);
  assert.throws(() => decodeClassicalPolicyState(`0x${W(EPOCH)}${W(GENERATION)}`), CodecError);
  assert.deepEqual(decodeClassicalPolicyKey(`0x${W(3)}${A(OPERATING_ADDRESS)}${W(0)}`), KEYS.operating);
  assert.deepEqual(decodeClassicalPolicyKey(`0x${W(0)}${W(0)}${W(0)}`), CLASSICAL_POLICY_NO_KEY);
  assert.throws(() => decodeClassicalPolicyKey(`0x${W(256)}${W(0)}${W(0)}`), CodecError);
  assert.equal(decodeClassicalPolicyDailyCap(word(800n)), 800n);
  assert.throws(() => decodeClassicalPolicyDailyCap("0x01"), CodecError);
  assert.deepEqual(decodeClassicalPolicyLargeSpend(`0x${"ab".repeat(32)}${W(NOW)}`), { callsHash: `0x${"ab".repeat(32)}`, eta: BigInt(NOW) });
  assert.equal(decodeClassicalPolicyDigest(hash), hash);
  assert.throws(() => decodeClassicalPolicyDigest(`${hash}00`), CodecError);
});

test("custom errors decode exactly", () => {
  assert.deepEqual(decodeClassicalPolicyRevert(`${CLASSICAL_POLICY_ERROR_SELECTORS.CallFailed}${W(3)}`), { error: "CallFailed", index: 3n });
  assert.equal(decodeClassicalPolicyRevert(CLASSICAL_POLICY_ERROR_SELECTORS.CallFailed), undefined);
  assert.deepEqual(decodeClassicalPolicyRevert(CLASSICAL_POLICY_ERROR_SELECTORS.Frozen), { error: "Frozen" });
  assert.deepEqual(decodeClassicalPolicyRevert(selector("NoModule()")), { error: "NoModule" });
  assert.equal(decodeClassicalPolicyRevert(`${CLASSICAL_POLICY_ERROR_SELECTORS.Frozen}00`), undefined);
  assert.equal(decodeClassicalPolicyRevert("0xdeadbeef"), undefined);
  assert.equal(decodeClassicalPolicyRevert("0x12"), undefined);
  for (const name of Object.keys(CLASSICAL_POLICY_ERROR_SELECTORS) as (keyof typeof CLASSICAL_POLICY_ERROR_SELECTORS)[]) {
    if (name === "CallFailed") continue;
    assert.deepEqual(decodeClassicalPolicyRevert(CLASSICAL_POLICY_ERROR_SELECTORS[name]), { error: name });
  }
});

test("events decode with their indexed topics", () => {
  const T = CLASSICAL_POLICY_EVENT_TOPICS;
  const epochTopic = word(BigInt(EPOCH));
  const keySet = decodeClassicalPolicyLog({ topics: [T.PolicyKeySet, epochTopic], data: `0x${W(GENERATION)}${W(0)}${W(3)}${A(OPERATING_ADDRESS)}${W(0)}` });
  assert.deepEqual(keySet, { event: "PolicyKeySet", moduleEpoch: EPOCH, authorityGeneration: GENERATION, role: 0n, key: KEYS.operating });
  assertDeepFrozen(keySet);
  assert.deepEqual(
    decodeClassicalPolicyLog({ topics: [T.RuleSet, epochTopic, `0x${A(TOKEN)}`, `0x${A(PAYEE)}`], data: word(800n) }),
    { event: "RuleSet", moduleEpoch: EPOCH, asset: TOKEN, counterparty: PAYEE, dailyCap: 800n },
  );
  assert.deepEqual(decodeClassicalPolicyLog({ topics: [T.FreezeSet, epochTopic], data: word(1n) }), { event: "FreezeSet", moduleEpoch: EPOCH, frozen: true });
  assert.deepEqual(
    decodeClassicalPolicyLog({ topics: [T.LargeSpendProposed, epochTopic, word(7n)], data: `0x${"ab".repeat(32)}${W(NOW + DELAY)}` }),
    { event: "LargeSpendProposed", moduleEpoch: EPOCH, id: 7n, callsHash: `0x${"ab".repeat(32)}`, eta: BigInt(NOW + DELAY) },
  );
  assert.deepEqual(decodeClassicalPolicyLog({ topics: [T.LargeSpendExecuted, epochTopic, word(7n)], data: "0x" }), {
    event: "LargeSpendExecuted",
    moduleEpoch: EPOCH,
    id: 7n,
  });
  assert.deepEqual(decodeClassicalPolicyLog({ topics: [T.LargeSpendCancelled, epochTopic, word(7n)], data: "0x" }), {
    event: "LargeSpendCancelled",
    moduleEpoch: EPOCH,
    id: 7n,
  });
  assert.equal(decodeClassicalPolicyLog({ topics: [`0x${"00".repeat(32)}`], data: "0x" }), undefined);
  assert.equal(decodeClassicalPolicyLog({ topics: [], data: "0x" }), undefined);
  assert.throws(() => decodeClassicalPolicyLog({ topics: [T.FreezeSet], data: word(1n) }), CodecError);
  assert.throws(() => decodeClassicalPolicyLog({ topics: [T.FreezeSet, epochTopic], data: word(2n) }), CodecError);
  assert.throws(() => decodeClassicalPolicyLog({ topics: [T.FreezeSet, word(1n << 32n)], data: word(1n) }), CodecError);
  assert.throws(() => decodeClassicalPolicyLog({ topics: [T.RuleSet, epochTopic, word(1n << 160n), `0x${A(PAYEE)}`], data: word(1n) }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// Strict inputs, prototype pollution and frozen outputs.
// ---------------------------------------------------------------------------------------------------------------

test("a polluted Object.prototype never supplies a field", () => {
  const proto = Object.prototype as Record<string, unknown>;
  proto["guardian"] = { kind: 3, x: `0x${A(OTHER)}`, y: ZERO32 };
  proto["validAfter"] = 5;
  proto["account"] = ACCOUNT;
  proto["frozen"] = true;
  proto["codeless"] = [TOKEN];
  try {
    assert.equal(
      encodeClassicalPolicySetPolicyKeysCalldata({ operating: KEYS.operating }),
      encodeClassicalPolicySetPolicyKeysCalldata({ operating: KEYS.operating, guardian: CLASSICAL_POLICY_NO_KEY }),
    );
    assert.throws(
      () => encodeClassicalPolicySignature({ role: 0, validUntil: NOW, proof: `0x${"11".repeat(64)}` } as unknown as ClassicalPolicySignatureParams),
      CodecError,
    );
    encodeClassicalPolicySpendCalldata([nat(1n, ACCOUNT)], {});
    okRun(simulateClassicalPolicyExecution({ action: "spend", calls: [xfer(1n)], state: { now: NOW, rules: RULES } }));
  } finally {
    delete proto["guardian"];
    delete proto["validAfter"];
    delete proto["account"];
    delete proto["frozen"];
    delete proto["codeless"];
  }
});

test("accessors, foreign prototypes, unknown keys and sparse arrays are refused without being invoked", () => {
  let invoked = false;
  const getter = { target: PAYEE, value: 1n } as Record<string, unknown>;
  Object.defineProperty(getter, "data", {
    enumerable: true,
    get() {
      invoked = true;
      return "0x";
    },
  });
  assert.throws(() => encodeClassicalPolicySpendCalldata([getter as unknown as ClassicalPolicyCallParams]), CodecError);
  assert.equal(invoked, false);
  class Call {
    target = PAYEE;
    value = 1n;
    data = "0x";
  }
  assert.throws(() => encodeClassicalPolicySpendCalldata([new Call() as unknown as ClassicalPolicyCallParams]), CodecError);
  assert.throws(() => encodeClassicalPolicySpendCalldata([{ ...nat(1n), extra: 1 } as unknown as ClassicalPolicyCallParams]), CodecError);
  const withProto = JSON.parse(`{"__proto__":{"x":1},"target":"${PAYEE}","value":1,"data":"0x"}`) as ClassicalPolicyCallParams;
  assert.throws(() => encodeClassicalPolicySpendCalldata([withProto]), CodecError);
  const sparse: ClassicalPolicyCallParams[] = [nat(1n)];
  sparse[2] = nat(2n);
  assert.throws(() => encodeClassicalPolicySpendCalldata(sparse), CodecError);
  const tagged = [nat(1n)] as ClassicalPolicyCallParams[] & { extra?: number };
  tagged.extra = 1;
  assert.throws(() => encodeClassicalPolicySpendCalldata(tagged), CodecError);
  assert.throws(() => encodeClassicalPolicySpendCalldata([{ ...nat(1n), [Symbol("tag")]: 1 } as unknown as ClassicalPolicyCallParams]), CodecError);
  assert.throws(() => encodeClassicalPolicySpendCalldata([nat(1n)], { account: ACCOUNT, other: 1 } as unknown as { account: string }), CodecError);
  assert.throws(() => encodeClassicalPolicySpendCalldata([{ ...nat(1n), value: 1.5 }]), CodecError);
  assert.throws(() => encodeClassicalPolicySpendCalldata([{ ...nat(1n), value: -1n }]), CodecError);
  assert.throws(() => encodeClassicalPolicySpendCalldata([{ ...nat(1n), data: new Uint16Array(2) as unknown as Uint8Array }]), CodecError);
  assert.equal(
    encodeClassicalPolicySpendCalldata([{ ...nat(1n), data: new Uint8Array(0) }]),
    encodeClassicalPolicySpendCalldata([nat(1n)]),
  );
});

test("outputs are deeply frozen and never share state with inputs", () => {
  const ring = ringOf(entry(NOW, 5n));
  const windows = [{ asset: TOKEN, counterparty: ZERO_ADDR, ring }];
  const run = okRun(simulateClassicalPolicyExecution({ action: "spend", calls: [xfer(1n)], state: state(NOW, { windows }) }));
  assertDeepFrozen(run);
  ring[0] = 0n;
  assert.equal(windowOf(run.windows, TOKEN, ZERO_ADDR).ring[0], entry(NOW, 5n));
  assert.throws(() => {
    (windowOf(run.windows, TOKEN, ZERO_ADDR).ring as bigint[]).push(1n);
  }, TypeError);
  const failure = simulateClassicalPolicyExecution({ action: "spend", calls: [], state: state(NOW) });
  assertDeepFrozen(failure);

  const op = signedOp(actionOp(encodeClassicalPolicySpendCalldata([nat(1n)])), 0, OPERATING_SECRET, NOW, NOW);
  const validation = checkClassicalPolicyOperation({ ...checkBase(op), context: CONTEXT, feeRing: { maxPeriodFeeWei: MAX_PERIOD } });
  assertDeepFrozen(validation);
  const failed = checkClassicalPolicyOperation({ ...checkBase({ ...op, signature: "0x" }) });
  assertDeepFrozen(failed);
  assertDeepFrozen(classicalPolicyKeySlots({ account: ACCOUNT, moduleEpoch: EPOCH, role: 0 }));
  assertDeepFrozen(classicalPolicyWindowSlots({ account: ACCOUNT, moduleEpoch: EPOCH, asset: TOKEN, counterparty: PAYEE }));
  assertDeepFrozen(classicalPolicyQueueSlots({ account: ACCOUNT, moduleEpoch: EPOCH, authorityGeneration: 1, id: 1 }));
  assertDeepFrozen(classifyClassicalPolicyCall(xfer(1n)));
  assertDeepFrozen(decodeClassicalPolicyLargeSpend(`0x${W(0)}${W(0)}`));
  assertDeepFrozen(decodeClassicalPolicyKey(`0x${W(0)}${W(0)}${W(0)}`));
  assertDeepFrozen(decodeClassicalPolicyProof({ keyKind: 1, proof: `0x${"11".repeat(64)}` }));
  assertDeepFrozen(classicalPolicyValidationData({ action: "spend", validAfter: 0, validUntil: 1 }));
  assertDeepFrozen(evaluateClassicalPolicyFee({ userOp: op, maxFeeWei: MAX_FEE }));
  assertDeepFrozen(simulateClassicalPolicyFeeDebit({ maxPeriodFeeWei: 10n, fee: 1n, validAfter: 0, validUntil: 1 }));
  assertDeepFrozen(decodeClassicalPolicyUserOpCallData(op.callData));
  assertDeepFrozen(classicalPolicySecp256k1Key(OTHER));
  assertDeepFrozen(validateClassicalPolicyKeys({ operating: KEYS.operating }));
});
