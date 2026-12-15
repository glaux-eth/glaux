// SPDX-License-Identifier: MIT

/**
 * Parity of `starkDailyValidator` with `src/modules/GlauxStarkDailyValidator.sol`, `Glaux7579Adapter` 1.1.0 and
 * `StarkBatchAggregator`.
 *
 * Selectors, errors, events and constants are read from the Solidity sources. Every expected encoding is written
 * here word by word, and every hash is recomputed with Keccak-256 directly; nothing is compared with the function
 * under test alone. The rejection vectors mirror `test/modules/GlauxStarkDailyValidator.t.sol`.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";
import { AbiReader } from "../src/strict.js";

import {
  CodecError,
  CommitmentError,
  ENTRYPOINT,
  STARK_ERROR_SELECTORS,
  STARK_MAX_SIGNERS,
  STARK_MAX_TREE_DEPTH,
  STARK_SCHEME_SLH_DSA_SHA2_128S,
  STARK_SCHEME_P2SPX_C_GL8_128S,
  STARK_SIGNATURE_HEAD_LENGTH,
  STARK_SIG_PREFIX_LENGTH_7579,
  STARK_SIG_PREFIX_LENGTH_SELECTOR,
  buildStarkAggregatedSignature,
  buildStarkMerkleTree,
  buildStarkOpLeaf,
  checkStarkExecutionGroup,
  checksumAddress,
  compute7579BootstrapPolicyHash,
  compute7579Namespace,
  computeUserOpHash,
  decodeStarkPerOpSignature,
  encodeStarkPerOpSignature,
  encodeStarkValidateUserOpSignatureCalldata,
  hashStarkBatchHeader,
  hashStarkKeySet,
  packAccountGasLimits,
  packGasFees,
  verifyStarkPerOp,
  type Address,
  type Hex,
  type PackedUserOperation,
  type StarkBatchHeaderParams,
  type StarkPerOpSignatureParams,
} from "../src/index.js";
import {
  GLAUX_7579_ADAPTER_ACCOUNT_ID,
  GLAUX_7579_NAMESPACE_DOMAIN,
  STARK_DAILY_ACCOUNT_FUNCTION_SIGNATURES,
  STARK_DAILY_ACCOUNT_SELECTORS,
  STARK_DAILY_CORE_LOCK_BIT,
  STARK_DAILY_ENVELOPE_GENERATION_LENGTH,
  STARK_DAILY_ENVELOPE_LENGTH,
  STARK_DAILY_ENVELOPE_NAMESPACE_LENGTH,
  STARK_DAILY_ENVELOPE_VALIDATOR_LENGTH,
  STARK_DAILY_ERC1271_UNSUPPORTED,
  STARK_DAILY_ERROR_SELECTORS,
  STARK_DAILY_ERROR_SIGNATURES,
  STARK_DAILY_EVENT_SIGNATURES,
  STARK_DAILY_EVENT_TOPICS,
  STARK_DAILY_FUNCTION_SIGNATURES,
  STARK_DAILY_KEYS_AT,
  STARK_DAILY_MAX_DEPTH,
  STARK_DAILY_MAX_ENROLLED_KEYS,
  STARK_DAILY_MAX_SIGNERS,
  STARK_DAILY_MIN_SIGNATURE_LENGTH,
  STARK_DAILY_MODULE_TYPE,
  STARK_DAILY_SCHEME_ID,
  STARK_DAILY_SELECTORS,
  STARK_DAILY_SIGNATURE_HEAD,
  STARK_DAILY_SIG_VALIDATION_FAILED,
  buildStarkDailyModuleInit,
  buildStarkDailyNonce,
  buildStarkDailyUserOpSignature,
  decodeStarkDailyAddressReturn,
  decodeStarkDailyBoolReturn,
  decodeStarkDailyEnvelope,
  decodeStarkDailyEvent,
  decodeStarkDailyInstallData,
  decodeStarkDailyInstallModuleCalldata,
  decodeStarkDailyNonce,
  decodeStarkDailyOnInstallCalldata,
  decodeStarkDailyOnUninstallCalldata,
  decodeStarkDailyRevert,
  decodeStarkDailyRotationCalldata,
  decodeStarkDailySetAggregatorCalldata,
  decodeStarkDailySetSignerSetCalldata,
  decodeStarkDailySignerSetView,
  decodeStarkDailyUintReturn,
  decodeStarkDailyUninstallModuleCalldata,
  decodeStarkDailyValidationData,
  decodeStarkDailyWordReturn,
  encodeStarkDailyEnvelope,
  encodeStarkDailyInstallData,
  encodeStarkDailyInstallModuleCalldata,
  encodeStarkDailyInstalledNamespaceCalldata,
  encodeStarkDailyIsModuleTypeCalldata,
  encodeStarkDailyOnInstallCalldata,
  encodeStarkDailyOnUninstallCalldata,
  encodeStarkDailyRotationCalldata,
  encodeStarkDailySetAggregatorCalldata,
  encodeStarkDailySetSignerSetCalldata,
  encodeStarkDailySignerSetCalldata,
  encodeStarkDailyUninstallModuleCalldata,
  encodeStarkDailyValidateUserOpCalldata,
  encodeStarkDailyViewCalldata,
  hashStarkDailySignerSetRoot,
  isStarkDailyRotationAuthorized,
  starkDailyIsModuleType,
  starkDailyNonceKey,
  starkDailyValidationData,
  validateStarkDailySignerSet,
  type StarkDailyEnvelopeParams,
  type StarkDailyNoArgView,
  type StarkDailySignerSetParams,
} from "../src/starkDailyValidator.js";

// ---------------------------------------------------------------------------------------------------------------
// Files.
// ---------------------------------------------------------------------------------------------------------------

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const REPO_ROOT = path.resolve(HERE, "..", "..");
const readRepo = (relative: string): string => readFileSync(path.join(REPO_ROOT, relative), "utf8");
const stripComments = (source: string): string => source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");

const VALIDATOR_SOURCE = stripComments(readRepo("src/modules/GlauxStarkDailyValidator.sol"));
const ADAPTER_SOURCE = stripComments(readRepo("src/modules/Glaux7579Adapter.sol"));
const ACCOUNT_INTERFACE_SOURCE = stripComments(readRepo("src/interfaces/IERC7579Account.sol"));
const NAMESPACE_INTERFACE_SOURCE = stripComments(readRepo("src/interfaces/IGlauxNamespaceAware.sol"));
const USER_OP_SOURCE = stripComments(readRepo("src/interfaces/PackedUserOperation.sol"));
const CONSTANTS_SOURCE = stripComments(readRepo("src/lib/GlauxConstants.sol"));
const MODULE_SOURCE = readFileSync(path.join(HERE, "..", "src", "starkDailyValidator.ts"), "utf8");

const CONTRACT_MARKER = "contract GlauxStarkDailyValidator is";
const CONTRACT_BODY = VALIDATOR_SOURCE.slice(VALIDATOR_SOURCE.indexOf(CONTRACT_MARKER));

// ---------------------------------------------------------------------------------------------------------------
// A minimal Solidity reader.
// ---------------------------------------------------------------------------------------------------------------

/** The ABI tuple of `PackedUserOperation`, read from its struct declaration. */
const USER_OP_TUPLE = (() => {
  const match = /struct\s+PackedUserOperation\s*\{([^}]*)\}/.exec(USER_OP_SOURCE);
  if (match === null) throw new Error("PackedUserOperation struct not found");
  const fields = (match[1] ?? "")
    .split(";")
    .map((field) => field.trim())
    .filter((field) => field !== "")
    .map((field) => field.split(/\s+/)[0] ?? "");
  return `(${fields.join(",")})`;
})();

function paramTypes(params: string): string[] {
  const trimmed = params.trim();
  if (trimmed === "") return [];
  return trimmed.split(",").map((param) => {
    const type = param.trim().split(/\s+/)[0] ?? "";
    return type === "PackedUserOperation" ? USER_OP_TUPLE : type;
  });
}

/** Canonical signatures of the external and public functions declared in `source`. */
function externalFunctions(source: string): string[] {
  const out: string[] = [];
  for (const match of source.matchAll(/function\s+(\w+)\s*\(([^)]*)\)([^{;]*)/g)) {
    if (!/\b(external|public)\b/.test(match[3] ?? "")) continue;
    out.push(`${match[1] ?? ""}(${paramTypes(match[2] ?? "").join(",")})`);
  }
  return out;
}

/** Getters of public constants, immutables and mappings with a single key. */
function publicGetters(source: string): string[] {
  const out: string[] = [];
  for (const match of source.matchAll(/^\s*\w+\s+public\s+(?:constant|immutable)\s+(\w+)/gm)) {
    out.push(`${match[1] ?? ""}()`);
  }
  for (const match of source.matchAll(/mapping\((\w+)\s+\w+\s*=>[^;]*\)\s+public\s+(\w+)/g)) {
    out.push(`${match[2] ?? ""}(${match[1] ?? ""})`);
  }
  return out;
}

function declarations(source: string, keyword: "error" | "event"): string[] {
  const pattern = new RegExp(`\\b${keyword}\\s+(\\w+)\\(([^)]*)\\)\\s*;`, "g");
  return [...source.matchAll(pattern)].map((match) => `${match[1] ?? ""}(${paramTypes(match[2] ?? "").join(",")})`);
}

/** Integer constants of the form `N` or `NAME + N`. */
function integerConstants(source: string): Map<string, bigint> {
  const values = new Map<string, bigint>();
  for (const match of source.matchAll(/\bconstant\s+(\w+)\s*=\s*([^;]+);/g)) {
    const terms = (match[2] ?? "").split("+").map((term) => term.trim());
    if (!terms.every((term) => /^\d+$/.test(term) || values.has(term))) continue;
    values.set(match[1] ?? "", terms.reduce((sum, term) => sum + (/^\d+$/.test(term) ? BigInt(term) : (values.get(term) as bigint)), 0n));
  }
  return values;
}

const sorted = (items: Iterable<string>): string[] => [...items].sort();

// ---------------------------------------------------------------------------------------------------------------
// Independent ABI helpers.
// ---------------------------------------------------------------------------------------------------------------

const toHexDigits = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const fromHex = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex.replace(/^0x/, ""), "hex"));
const keccakHex = (data: Uint8Array): Hex => `0x${toHexDigits(keccak_256(data))}`;
const textKeccak = (text: string): Hex => keccakHex(new TextEncoder().encode(text));
const sel = (signature: string): Hex => textKeccak(signature).slice(0, 10) as Hex;
/** One ABI word as 64 hex digits. */
const W = (value: bigint | number): string => BigInt(value).toString(16).padStart(64, "0");
/** An address as one left-padded word. */
const A = (address: string): string => address.slice(2).toLowerCase().padStart(64, "0");
/** Hex digits without the prefix. */
const D = (hex: string): string => hex.slice(2);
/** Hex digits padded on the right to a whole number of words. */
const P = (digits: string): string => digits.padEnd(Math.ceil(digits.length / 64) * 64, "0");
const X = (digits: string): Hex => `0x${digits}`;
const withWord = (digits: string, offset: number, value: bigint | number): string =>
  digits.slice(0, 2 * offset) + W(value) + digits.slice(2 * offset + 64);

const isCodec = (pattern?: RegExp) => (error: unknown): boolean => {
  if (!(error instanceof CodecError)) assert.fail(`expected CodecError, got ${String(error)}`);
  if (pattern !== undefined) assert.match(error.message, pattern);
  return true;
};
const isCommitment = (pattern?: RegExp) => (error: unknown): boolean => {
  if (!(error instanceof CommitmentError)) assert.fail(`expected CommitmentError, got ${String(error)}`);
  if (pattern !== undefined) assert.match(error.message, pattern);
  return true;
};

// ---------------------------------------------------------------------------------------------------------------
// Fixtures, after the Foundry suite.
// ---------------------------------------------------------------------------------------------------------------

/** Distinct key ids in ascending order: the leading byte orders them. */
function keySet(label: string, lead: number, count: number): Hex[] {
  return Array.from({ length: count }, (_, index) => X(`${(lead + index).toString(16).padStart(2, "0")}${textKeccak(`${label}.${index}`).slice(4)}`));
}

const KEYS = keySet("glaux.test.daily.key", 1, 5);
const FOREIGN = keySet("glaux.test.foreign.key", 0x81, 2);
const k = (index: number): Hex => KEYS[index] as Hex;
const keys = (count: number): Hex[] => KEYS.slice(0, count);
const ZERO32: Hex = X(W(0));
const ONE32: Hex = X(W(1));

const VALIDATOR: Address = "0x5ad1a10000000000000000000000000000000d01";
const OTHER_VALIDATOR: Address = "0x5ad1a10000000000000000000000000000000d02";
const AGG: Address = "0x2000000000000000000000000000000000000002";
const ACCOUNT: Address = "0x1000000000000000000000000000000000000001";
const AGG_HASH: Hex = textKeccak("glaux.test.aggregator.code");
const POLICY: Hex = textKeccak("glaux.test.stark.daily.policy");
const PROGRAM_ID: Hex = textKeccak("glaux.test.stark.program");
const VALID_UNTIL = 1_800_000_000n;
const NS: Hex = compute7579Namespace(false, 2, POLICY);
const AGGREGATED = BigInt(AGG) | (VALID_UNTIL << 160n);

const bodyDigits = (keyIds: readonly string[], threshold: number | bigint): string =>
  W(64) + W(threshold) + W(keyIds.length) + keyIds.map(D).join("");
const rootOf = (keyIds: readonly string[]): Hex => keccakHex(fromHex(W(32) + W(keyIds.length) + keyIds.map(D).join("")));
const onInstallDigits = (body: string): string => D(sel("onInstall(bytes)")) + W(32) + W(body.length / 2) + P(body);
const setSignerSetDigits = (body: string): string => D(sel("setSignerSet(bytes32[],uint8)")) + body;
const moduleCallDigits = (signature: string, typeId: number, module: string, data: string): string =>
  D(sel(signature)) + W(typeId) + A(module) + W(96) + W(data.length / 2) + P(data);
const executionDigits = (target: string, value: bigint, inner: string, mode: string = W(0)): string => {
  const execution = D(target) + W(value) + inner;
  return D(sel("execute(bytes32,bytes)")) + mode + W(64) + W(execution.length / 2) + P(execution);
};

/** `abi.encode(bytes32(1), uint32(0), scheme, validUntil, signers, new bytes32[](depth))`, as `_encode` builds it. */
function perOpDigits(scheme: number, validUntil: bigint, signers: readonly string[], depth: number): string {
  const pathOffset = 224 + 32 * signers.length;
  return (
    W(1) + W(0) + W(scheme) + W(validUntil) + W(192) + W(pathOffset) + W(signers.length) + signers.map(D).join("") + W(depth) + "00".repeat(32 * depth)
  );
}
const canonical = (signers: readonly string[]): string => perOpDigits(1, VALID_UNTIL, signers, 0);

/** The 8 invalid sets of `test_invalidSignerSetsAreRejectedOnInstallAndOnRotation`. */
const INVALID_SETS: readonly (readonly [readonly Hex[], number, string])[] = [
  [keys(4), 0, "zero threshold"],
  [keys(4), 3, "threshold above MAX_SIGNERS"],
  [[k(0)], 2, "fewer keys than the threshold"],
  [[], 1, "no key"],
  [keys(5), 2, "five keys"],
  [[ZERO32, k(0)], 1, "a zero key"],
  [[k(1), k(0)], 1, "descending keys"],
  [[k(0), k(0)], 1, "a repeated key"],
];

function userOp(sequence: number, callData: Hex): PackedUserOperation {
  return {
    sender: ACCOUNT,
    nonce: buildStarkDailyNonce({ validator: VALIDATOR, sequence }),
    initCode: "0x",
    callData,
    accountGasLimits: packAccountGasLimits(1_000_000, 500_000),
    preVerificationGas: 50_000n,
    gasFees: packGasFees(1_000_000_000, 1_000_000_000),
    paymasterAndData: "0x",
    signature: "0x",
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Solidity parity.
// ---------------------------------------------------------------------------------------------------------------

describe("GlauxStarkDailyValidator: Solidity parity", () => {
  it("lists exactly the external surface of the contract, with its selectors", () => {
    const surface = [...externalFunctions(CONTRACT_BODY), ...publicGetters(CONTRACT_BODY)];
    assert.equal(new Set(surface).size, surface.length);
    assert.deepEqual(sorted(surface), sorted(Object.values(STARK_DAILY_FUNCTION_SIGNATURES) as string[]));
    for (const [name, signature] of Object.entries(STARK_DAILY_FUNCTION_SIGNATURES)) {
      assert.ok(signature.startsWith(`${name}(`), name);
      assert.equal(STARK_DAILY_SELECTORS[name as keyof typeof STARK_DAILY_SELECTORS], sel(signature), name);
    }
    assert.deepEqual(sorted(Object.keys(STARK_DAILY_SELECTORS)), sorted(Object.keys(STARK_DAILY_FUNCTION_SIGNATURES)));
  });

  it("matches the well-known ERC-7579 selectors", () => {
    assert.equal(STARK_DAILY_SELECTORS.onInstall, "0x6d61fe70");
    assert.equal(STARK_DAILY_SELECTORS.onUninstall, "0x8a91b0e3");
    assert.equal(STARK_DAILY_SELECTORS.isModuleType, "0xecd05961");
    assert.equal(STARK_DAILY_SELECTORS.isValidSignatureWithSender, "0xf551e2ee");
    assert.equal(STARK_DAILY_ACCOUNT_SELECTORS.execute, "0xe9ae5c53");
    assert.equal(STARK_DAILY_ACCOUNT_SELECTORS.installModule, "0x9517e29f");
    assert.equal(STARK_DAILY_ACCOUNT_SELECTORS.uninstallModule, "0xa71763a8");
    assert.equal(STARK_DAILY_FUNCTION_SIGNATURES.validateUserOp, `validateUserOp(${USER_OP_TUPLE},bytes32)`);
  });

  it("lists every custom error with its selector", () => {
    assert.deepEqual(sorted(declarations(CONTRACT_BODY, "error")), sorted(Object.values(STARK_DAILY_ERROR_SIGNATURES) as string[]));
    for (const [name, signature] of Object.entries(STARK_DAILY_ERROR_SIGNATURES)) {
      assert.equal(signature, `${name}()`);
      assert.equal(STARK_DAILY_ERROR_SELECTORS[name as keyof typeof STARK_DAILY_ERROR_SELECTORS], sel(signature));
    }
  });

  it("lists every event with its topic", () => {
    assert.deepEqual(sorted(declarations(CONTRACT_BODY, "event")), sorted(Object.values(STARK_DAILY_EVENT_SIGNATURES) as string[]));
    for (const [name, signature] of Object.entries(STARK_DAILY_EVENT_SIGNATURES)) {
      assert.ok(signature.startsWith(`${name}(`));
      assert.equal(STARK_DAILY_EVENT_TOPICS[name as keyof typeof STARK_DAILY_EVENT_TOPICS], textKeccak(signature));
    }
  });

  it("matches every integer constant of the contract", () => {
    const constants = integerConstants(CONTRACT_BODY);
    assert.equal(constants.get("SIG_VALIDATION_FAILED"), STARK_DAILY_SIG_VALIDATION_FAILED);
    assert.equal(constants.get("ENVELOPE_LENGTH"), BigInt(STARK_DAILY_ENVELOPE_LENGTH));
    assert.equal(constants.get("SCHEME_ID_SLH_DSA"), BigInt(STARK_DAILY_SCHEME_ID));
    assert.equal(constants.get("SCHEME_ID_P2SPX"), BigInt(STARK_SCHEME_P2SPX_C_GL8_128S));
    assert.equal(constants.get("MAX_ENROLLED_KEYS"), BigInt(STARK_DAILY_MAX_ENROLLED_KEYS));
    assert.equal(constants.get("MAX_SIGNERS"), BigInt(STARK_DAILY_MAX_SIGNERS));
    assert.equal(constants.get("HEAD"), BigInt(STARK_DAILY_SIGNATURE_HEAD));
    assert.equal(constants.get("KEYS_AT"), BigInt(STARK_DAILY_KEYS_AT));
    assert.equal(constants.get("MIN_LENGTH"), BigInt(STARK_DAILY_MIN_SIGNATURE_LENGTH));
    assert.equal(constants.get("MAX_DEPTH"), BigInt(STARK_DAILY_MAX_DEPTH));
    assert.equal(STARK_DAILY_KEYS_AT, 224);
    assert.equal(STARK_DAILY_MIN_SIGNATURE_LENGTH, 288);
    assert.equal(constants.size, 10);
  });

  it("matches the pure answers, the lock bit and the module type", () => {
    assert.match(CONTRACT_BODY, /function isModuleType\(uint256 typeId\) external pure returns \(bool\) \{\s*return typeId == 1;/);
    assert.match(CONTRACT_BODY, /function supportsGlauxNamespace\(\) external pure returns \(bool\) \{\s*return true;/);
    assert.match(CONTRACT_BODY, new RegExp(`returns \\(bytes4\\) \\{\\s*return ${STARK_DAILY_ERC1271_UNSUPPORTED};`));
    assert.match(CONTRACT_BODY, /GlauxConstants\.LOCK == 0\) revert Unauthorized\(\)/);
    const lock = /\bconstant\s+LOCK\s*=\s*1\s*<<\s*(\d+)\s*;/.exec(CONSTANTS_SOURCE);
    if (lock === null) assert.fail("LOCK not found in GlauxConstants.sol");
    assert.equal(STARK_DAILY_CORE_LOCK_BIT, 1n << BigInt(lock[1] ?? ""));
    assert.equal(STARK_DAILY_MODULE_TYPE, 1);
    for (let typeId = 0; typeId < 6; typeId++) {
      assert.equal(starkDailyIsModuleType(typeId), typeId === 1);
    }
    assert.equal(starkDailyIsModuleType((1n << 256n) - 1n), false);
    assert.throws(() => starkDailyIsModuleType(-1), isCodec());
  });

  it("matches the account functions on the install, rotation and validation paths", () => {
    const declared = new Set([
      ...externalFunctions(ACCOUNT_INTERFACE_SOURCE),
      ...externalFunctions(ADAPTER_SOURCE),
      ...externalFunctions(NAMESPACE_INTERFACE_SOURCE),
      ...externalFunctions(VALIDATOR_SOURCE.slice(0, VALIDATOR_SOURCE.indexOf(CONTRACT_MARKER))),
    ]);
    for (const [name, signature] of Object.entries(STARK_DAILY_ACCOUNT_FUNCTION_SIGNATURES)) {
      assert.ok(declared.has(signature), `${signature} is not declared`);
      assert.equal(STARK_DAILY_ACCOUNT_SELECTORS[name as keyof typeof STARK_DAILY_ACCOUNT_SELECTORS], sel(signature));
    }
    assert.ok(declared.has("SIG_PREFIX_LENGTH()"));
    assert.equal(STARK_SIG_PREFIX_LENGTH_SELECTOR, sel("SIG_PREFIX_LENGTH()"));
  });

  it("matches the adapter envelope, nonce routing, namespace and release", () => {
    assert.ok(ADAPTER_SOURCE.includes(`return "${GLAUX_7579_ADAPTER_ACCOUNT_ID}";`));
    assert.ok(ADAPTER_SOURCE.includes(`keccak256(abi.encode("${GLAUX_7579_NAMESPACE_DOMAIN}", c.state & G.MODE_PQ != 0, epoch, c.policy))`));
    assert.ok(ADAPTER_SOURCE.includes(`if (sig.length < ${STARK_DAILY_ENVELOPE_LENGTH}) return 1;`));
    assert.ok(ADAPTER_SOURCE.includes(`address(bytes20(sig[:${STARK_DAILY_ENVELOPE_VALIDATOR_LENGTH}]))`));
    const namespaceEnd = STARK_DAILY_ENVELOPE_VALIDATOR_LENGTH + STARK_DAILY_ENVELOPE_NAMESPACE_LENGTH;
    assert.ok(ADAPTER_SOURCE.includes(`bytes32(sig[${STARK_DAILY_ENVELOPE_VALIDATOR_LENGTH}:${namespaceEnd}])`));
    assert.ok(ADAPTER_SOURCE.includes(`uint64(bytes8(sig[${namespaceEnd}:${namespaceEnd + STARK_DAILY_ENVELOPE_GENERATION_LENGTH}]))`));
    assert.ok(ADAPTER_SOURCE.includes(`clean.signature = sig[${STARK_DAILY_ENVELOPE_LENGTH}:];`));
    assert.ok(ADAPTER_SOURCE.includes("address(uint160(op.nonce >> 96)) != t.validator"));
    assert.equal(namespaceEnd + STARK_DAILY_ENVELOPE_GENERATION_LENGTH, STARK_DAILY_ENVELOPE_LENGTH);

    // keccak256(abi.encode("erc7579.glaux.v1", false, uint32(2), policy)): the string tail follows four head words.
    const domain = toHexDigits(new TextEncoder().encode(GLAUX_7579_NAMESPACE_DOMAIN));
    assert.equal(NS, keccakHex(fromHex(W(128) + W(0) + W(2) + D(POLICY) + W(domain.length / 2) + P(domain))));
  });

  it("agrees with the StarkBatchAggregator constants it pins", () => {
    assert.equal(STARK_DAILY_ENVELOPE_LENGTH, STARK_SIG_PREFIX_LENGTH_7579);
    assert.equal(STARK_DAILY_SCHEME_ID, STARK_SCHEME_SLH_DSA_SHA2_128S);
    assert.equal(STARK_DAILY_MAX_SIGNERS, STARK_MAX_SIGNERS);
    assert.equal(STARK_DAILY_MAX_DEPTH, STARK_MAX_TREE_DEPTH);
    assert.equal(STARK_DAILY_SIGNATURE_HEAD, STARK_SIGNATURE_HEAD_LENGTH);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Signer sets and install data.
// ---------------------------------------------------------------------------------------------------------------

describe("GlauxStarkDailyValidator: signer sets and install data", () => {
  it("encodes abi.encode(bytes32[] keyIds, uint8 threshold) and round-trips it", () => {
    for (const [count, threshold] of [[1, 1], [2, 2], [3, 2], [4, 1], [4, 2]] as const) {
      const ids = keys(count);
      const expected = X(bodyDigits(ids, threshold));
      assert.equal(encodeStarkDailyInstallData({ keyIds: ids, threshold }), expected);
      assert.equal(encodeStarkDailyInstallData({ keyIds: ids.map(fromHex), threshold: BigInt(threshold) }), expected);
      const decoded = decodeStarkDailyInstallData(expected);
      assert.deepEqual(decoded, { keyIds: ids, threshold, signerSetRoot: rootOf(ids) });
      assert.deepEqual(decodeStarkDailyInstallData(fromHex(expected)), decoded);
      assert.deepEqual(validateStarkDailySignerSet({ keyIds: ids, threshold }), decoded);
      assert.equal(hashStarkDailySignerSetRoot(ids), rootOf(ids));
    }
    // The root uses the same encoding as the aggregator's key set hash.
    assert.equal(hashStarkDailySignerSetRoot(keys(2)), hashStarkKeySet(keys(2)));
  });

  it("rejects every invalid set of the Foundry suite, on install and on rotation", () => {
    for (const [ids, threshold, label] of INVALID_SETS) {
      const params = { keyIds: ids, threshold };
      const rejected = isCommitment(/InvalidSignerSet/);
      assert.throws(() => validateStarkDailySignerSet(params), rejected, label);
      assert.throws(() => encodeStarkDailyInstallData(params), rejected, label);
      assert.throws(() => encodeStarkDailyOnInstallCalldata(params), rejected, label);
      assert.throws(() => encodeStarkDailySetSignerSetCalldata(params), rejected, label);
      assert.throws(() => encodeStarkDailyInstallModuleCalldata({ validator: VALIDATOR, ...params }), rejected, label);
      assert.throws(() => encodeStarkDailyRotationCalldata({ validator: VALIDATOR, ...params }), rejected, label);
      assert.throws(() => buildStarkDailyModuleInit({ validator: VALIDATOR, codeHash: AGG_HASH, ...params }), rejected, label);

      // The same sets, framed canonically by hand, are refused by every decoder.
      const body = bodyDigits(ids, threshold);
      assert.throws(() => decodeStarkDailyInstallData(X(body)), rejected, label);
      assert.throws(() => decodeStarkDailyOnInstallCalldata(X(onInstallDigits(body))), rejected, label);
      assert.throws(() => decodeStarkDailySetSignerSetCalldata(X(setSignerSetDigits(body))), rejected, label);
      assert.throws(
        () => decodeStarkDailyInstallModuleCalldata(X(moduleCallDigits("installModule(uint256,address,bytes)", 1, VALIDATOR, body))),
        rejected,
        label,
      );
      assert.throws(() => decodeStarkDailyRotationCalldata(X(executionDigits(VALIDATOR, 0n, setSignerSetDigits(body)))), rejected, label);
    }
    assert.throws(() => hashStarkDailySignerSetRoot([]), isCommitment(/InvalidSignerSet/));
    assert.throws(() => hashStarkDailySignerSetRoot(keys(5)), isCommitment(/InvalidSignerSet/));
    assert.throws(() => hashStarkDailySignerSetRoot([k(1), k(0)]), isCommitment(/InvalidSignerSet/));
  });

  it("refuses every non-canonical framing with CodecError before any rule", () => {
    const good = bodyDigits(keys(2), 1);
    const vectors: readonly [string, string][] = [
      ["empty", ""],
      ["two words", good.slice(0, 128)],
      ["offset 0x20", withWord(good, 0, 32)],
      ["offset 0x60", withWord(good, 0, 96)],
      ["dirty uint8", withWord(good, 32, 0x101)],
      ["threshold 256", withWord(good, 32, 256)],
      ["count above the data", withWord(good, 64, 3)],
      ["count below the data", withWord(good, 64, 1)],
      ["count 2**255", withWord(good, 64, 1n << 255n)],
      ["truncated", good.slice(0, -2)],
      ["trailing word", good + W(0)],
      ["trailing byte", `${good}00`],
    ];
    for (const [label, digits] of vectors) {
      assert.throws(() => decodeStarkDailyInstallData(X(digits)), isCodec(), label);
      assert.throws(() => decodeStarkDailySetSignerSetCalldata(X(setSignerSetDigits(digits))), isCodec(), label);
    }
    // Canonical framing with an invalid threshold is a rule failure, not a codec failure.
    assert.throws(() => decodeStarkDailyInstallData(X(withWord(good, 32, 3))), isCommitment(/InvalidSignerSet/));
    // Bytes that are not canonical hex text or a Uint8Array.
    for (const bad of [`0x${good.toUpperCase()}`, `0x${good}0`, good, 42, null, undefined, new Uint16Array(4), [1, 2]]) {
      assert.throws(() => decodeStarkDailyInstallData(bad as unknown as Hex), isCodec());
    }
  });

  it("refuses malformed signer-set inputs with CodecError", () => {
    const vectors: readonly unknown[] = [
      undefined,
      null,
      [],
      { keyIds: keys(1) },
      { threshold: 1 },
      { keyIds: keys(1), threshold: 1, extra: 1 },
      { keyIds: keys(1), threshold: 256 },
      { keyIds: keys(1), threshold: -1 },
      { keyIds: keys(1), threshold: 1.5 },
      { keyIds: keys(1), threshold: "1" },
      { keyIds: [D(k(0))], threshold: 1 },
      { keyIds: [k(0).toUpperCase()], threshold: 1 },
      { keyIds: [k(0).slice(0, -2)], threshold: 1 },
      { keyIds: "0x", threshold: 1 },
    ];
    for (const value of vectors) {
      assert.throws(() => encodeStarkDailyInstallData(value as StarkDailySignerSetParams), isCodec(), String(JSON.stringify(value)));
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Validator and account calldata.
// ---------------------------------------------------------------------------------------------------------------

describe("GlauxStarkDailyValidator: calldata", () => {
  const ids = keys(3);
  const body = bodyDigits(ids, 2);
  const set = { keyIds: ids, threshold: 2 };
  const decodedSet = { keyIds: ids, threshold: 2, signerSetRoot: rootOf(ids) };

  it("encodes and decodes onInstall", () => {
    const expected = X(onInstallDigits(body));
    assert.equal(encodeStarkDailyOnInstallCalldata(set), expected);
    assert.deepEqual(decodeStarkDailyOnInstallCalldata(expected), decodedSet);

    const head = D(sel("onInstall(bytes)"));
    assert.throws(() => decodeStarkDailyOnInstallCalldata(X(D(sel("onInstall(bytes32)")) + onInstallDigits(body).slice(8))), isCodec(/selector/));
    assert.throws(() => decodeStarkDailyOnInstallCalldata(X(head + W(64) + W(body.length / 2) + body)), isCodec(/offset/));
    assert.throws(() => decodeStarkDailyOnInstallCalldata(X(`${onInstallDigits(body)}00`)), isCodec(/trailing/));
    assert.throws(() => decodeStarkDailyOnInstallCalldata(X(head + W(32) + W(body.length / 2 + 32) + body)), isCodec());
    // A length one byte short leaves a nonzero padding byte.
    const dirty = `${body.slice(0, -2)}ff`;
    assert.throws(() => decodeStarkDailyOnInstallCalldata(X(head + W(32) + W(body.length / 2 - 1) + dirty)), isCodec(/padding/));
    assert.throws(() => decodeStarkDailyOnInstallCalldata("0x6d61fe"), isCodec());
  });

  it("encodes and decodes onUninstall", () => {
    const head = D(sel("onUninstall(bytes)"));
    assert.equal(encodeStarkDailyOnUninstallCalldata(), X(head + W(32) + W(0)));
    assert.equal(encodeStarkDailyOnUninstallCalldata("0xdeadbeef"), X(head + W(32) + W(4) + P("deadbeef")));
    assert.equal(decodeStarkDailyOnUninstallCalldata(X(head + W(32) + W(0))), "0x");
    assert.equal(decodeStarkDailyOnUninstallCalldata(X(head + W(32) + W(4) + P("deadbeef"))), "0xdeadbeef");
    assert.throws(() => decodeStarkDailyOnUninstallCalldata(X(head + W(32) + W(0) + W(0))), isCodec(/trailing/));
    assert.throws(() => decodeStarkDailyOnUninstallCalldata(X(head + W(32) + W(4) + P("deadbeef").slice(0, -2) + "01")), isCodec(/padding/));
    assert.throws(() => encodeStarkDailyOnUninstallCalldata("0xABCD" as Hex), isCodec());
  });

  it("encodes and decodes setSignerSet", () => {
    const expected = X(setSignerSetDigits(body));
    assert.equal(encodeStarkDailySetSignerSetCalldata(set), expected);
    assert.deepEqual(decodeStarkDailySetSignerSetCalldata(expected), decodedSet);
    assert.throws(() => decodeStarkDailySetSignerSetCalldata(X(D(sel("setSignerSet(bytes32[],uint16)")) + body)), isCodec(/selector/));
  });

  it("encodes and decodes installModule and uninstallModule on the account", () => {
    const install = X(moduleCallDigits("installModule(uint256,address,bytes)", 1, VALIDATOR, body));
    assert.equal(encodeStarkDailyInstallModuleCalldata({ validator: VALIDATOR, ...set }), install);
    assert.deepEqual(decodeStarkDailyInstallModuleCalldata(install), { validator: VALIDATOR, signerSet: decodedSet });

    const checksummed = checksumAddress(VALIDATOR);
    assert.equal(encodeStarkDailyInstallModuleCalldata({ validator: checksummed, ...set }), install);
    // Flip the case of one letter: a mixed-case result no longer carries the EIP-55 checksum.
    const at = 2 + checksummed.slice(2).search(/[a-fA-F]/);
    const letter = checksummed.charAt(at);
    const swapped = letter === letter.toLowerCase() ? letter.toUpperCase() : letter.toLowerCase();
    const flipped = checksummed.slice(0, at) + swapped + checksummed.slice(at + 1);
    const digits = flipped.slice(2);
    if (digits !== digits.toLowerCase() && digits !== digits.toUpperCase()) {
      assert.throws(() => encodeStarkDailyInstallModuleCalldata({ validator: flipped, ...set }), isCodec(/checksum/));
    }
    assert.throws(() => encodeStarkDailyInstallModuleCalldata({ validator: X("00".repeat(20)), ...set }), isCommitment());
    assert.throws(
      () => decodeStarkDailyInstallModuleCalldata(X(moduleCallDigits("installModule(uint256,address,bytes)", 2, VALIDATOR, body))),
      isCommitment(/typeId/),
    );
    assert.throws(
      () => decodeStarkDailyInstallModuleCalldata(X(moduleCallDigits("installModule(uint256,address,bytes)", 1, X("00".repeat(20)), body))),
      isCommitment(/zero address/),
    );
    const dirtyAddress = withWord(D(install), 4 + 32, (1n << 200n) | BigInt(VALIDATOR));
    assert.throws(() => decodeStarkDailyInstallModuleCalldata(X(dirtyAddress)), isCodec(/address/));
    const badOffset = withWord(D(install), 4 + 64, 128);
    assert.throws(() => decodeStarkDailyInstallModuleCalldata(X(badOffset)), isCodec(/offset/));

    const uninstall = X(moduleCallDigits("uninstallModule(uint256,address,bytes)", 1, VALIDATOR, ""));
    assert.equal(encodeStarkDailyUninstallModuleCalldata({ validator: VALIDATOR }), uninstall);
    assert.deepEqual(decodeStarkDailyUninstallModuleCalldata(uninstall), { validator: VALIDATOR, data: "0x" });
    const withData = X(moduleCallDigits("uninstallModule(uint256,address,bytes)", 1, VALIDATOR, "c0ffee"));
    assert.equal(encodeStarkDailyUninstallModuleCalldata({ validator: VALIDATOR, data: "0xc0ffee" }), withData);
    assert.deepEqual(decodeStarkDailyUninstallModuleCalldata(withData), { validator: VALIDATOR, data: "0xc0ffee" });
    assert.throws(() => decodeStarkDailyUninstallModuleCalldata(install), isCodec(/selector/));
  });

  it("encodes and decodes the rotation call that a locked root spend carries", () => {
    const expected = X(executionDigits(VALIDATOR, 0n, setSignerSetDigits(body)));
    assert.equal(encodeStarkDailyRotationCalldata({ validator: VALIDATOR, ...set }), expected);
    assert.deepEqual(decodeStarkDailyRotationCalldata(expected), { validator: VALIDATOR, signerSet: decodedSet });

    assert.throws(() => decodeStarkDailyRotationCalldata(X(executionDigits(VALIDATOR, 1n, setSignerSetDigits(body)))), isCommitment(/value/));
    assert.throws(
      () => decodeStarkDailyRotationCalldata(X(executionDigits(VALIDATOR, 0n, setSignerSetDigits(body), `01${"00".repeat(31)}`))),
      isCommitment(/mode/),
    );
    assert.throws(() => decodeStarkDailyRotationCalldata(X(executionDigits(X("00".repeat(20)), 0n, setSignerSetDigits(body)))), isCommitment());
    assert.throws(() => decodeStarkDailyRotationCalldata(X(executionDigits(VALIDATOR, 0n, D(sel("onInstall(bytes)")) + body))), isCodec(/selector/));
    const short = D(VALIDATOR) + "00".repeat(31);
    assert.throws(
      () => decodeStarkDailyRotationCalldata(X(D(sel("execute(bytes32,bytes)")) + W(0) + W(64) + W(short.length / 2) + P(short))),
      isCodec(/BadExecution/),
    );
    assert.throws(() => decodeStarkDailyRotationCalldata(X(`${D(expected)}${W(0)}`)), isCodec(/trailing/));
  });

  it("encodes and decodes setAggregator and the bootstrap module init", () => {
    const expected = X(D(sel("setAggregator(address,bytes32)")) + A(AGG) + D(AGG_HASH));
    assert.equal(encodeStarkDailySetAggregatorCalldata({ aggregator: AGG, codeHash: AGG_HASH }), expected);
    assert.deepEqual(decodeStarkDailySetAggregatorCalldata(expected), { aggregator: AGG, codeHash: AGG_HASH });
    // A zero hash revokes the aggregator.
    assert.deepEqual(decodeStarkDailySetAggregatorCalldata(encodeStarkDailySetAggregatorCalldata({ aggregator: AGG, codeHash: ZERO32 })), {
      aggregator: AGG,
      codeHash: ZERO32,
    });
    assert.throws(() => encodeStarkDailySetAggregatorCalldata({ aggregator: X("00".repeat(20)), codeHash: AGG_HASH }), isCommitment());
    const revokeZero = { aggregator: X("00".repeat(20)), codeHash: ZERO32 };
    const revoke = X(D(sel("setAggregator(address,bytes32)")) + W(0) + W(0));
    assert.equal(encodeStarkDailySetAggregatorCalldata(revokeZero), revoke);
    assert.deepEqual(decodeStarkDailySetAggregatorCalldata(revoke), revokeZero);
    for (const address of [0, 1]) {
      const registration = X(D(sel("setAggregator(address,bytes32)")) + W(address) + D(AGG_HASH));
      assert.throws(() => decodeStarkDailySetAggregatorCalldata(registration), isCommitment());
      assert.throws(() => encodeStarkDailySetAggregatorCalldata({ aggregator: X(W(address).slice(24)), codeHash: AGG_HASH }), isCommitment());
    }
    assert.throws(() => decodeStarkDailySetAggregatorCalldata(X(`${D(expected)}00`)), isCodec());

    const init = buildStarkDailyModuleInit({ validator: VALIDATOR, codeHash: AGG_HASH, ...set });
    assert.deepEqual(init, { typeId: 1, module: VALIDATOR, codeHash: AGG_HASH, initData: X(body) });
    assert.match(compute7579BootstrapPolicyHash(ONE32, [init]), /^0x[0-9a-f]{64}$/);
    assert.throws(() => buildStarkDailyModuleInit({ validator: VALIDATOR, codeHash: ZERO32, ...set }), isCommitment());
  });

  it("decides rotation authority from the account state word like the validator", () => {
    assert.equal(isStarkDailyRotationAuthorized(X(W(STARK_DAILY_CORE_LOCK_BIT)), false), false);
    assert.throws(() => isStarkDailyRotationAuthorized(X(W(STARK_DAILY_CORE_LOCK_BIT)), 1 as never), isCodec());
    assert.equal(isStarkDailyRotationAuthorized(X(W(STARK_DAILY_CORE_LOCK_BIT))), true);
    assert.equal(isStarkDailyRotationAuthorized(X(W(STARK_DAILY_CORE_LOCK_BIT | 0xffn))), true);
    assert.equal(isStarkDailyRotationAuthorized(X(W(0))), false);
    assert.equal(isStarkDailyRotationAuthorized(X(W(((1n << 256n) - 1n) ^ STARK_DAILY_CORE_LOCK_BIT))), false);
    assert.equal(isStarkDailyRotationAuthorized(X(W(STARK_DAILY_CORE_LOCK_BIT).slice(2))), false);
    assert.equal(isStarkDailyRotationAuthorized(X(W(STARK_DAILY_CORE_LOCK_BIT) + W(0))), false);
    assert.equal(isStarkDailyRotationAuthorized("0x"), false);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Views.
// ---------------------------------------------------------------------------------------------------------------

describe("GlauxStarkDailyValidator: views", () => {
  const view = (root: string, threshold: number, generation: bigint, installed: bigint, ids: readonly string[]): Hex =>
    X(W(32) + W(160) + D(root) + W(threshold) + W(generation) + W(installed) + W(ids.length) + ids.map(D).join(""));

  it("encodes the view calls", () => {
    assert.equal(encodeStarkDailySignerSetCalldata(ACCOUNT, NS), X(D(sel("signerSet(address,bytes32)")) + A(ACCOUNT) + D(NS)));
    assert.equal(encodeStarkDailyInstalledNamespaceCalldata(ACCOUNT), X(D(sel("installedNamespace(address)")) + A(ACCOUNT)));
    assert.equal(encodeStarkDailyIsModuleTypeCalldata(1), X(D(sel("isModuleType(uint256)")) + W(1)));
    for (const name of ["supportsGlauxNamespace", "ENVELOPE_LENGTH", "SCHEME_ID", "SCHEME_ID_SLH_DSA", "SCHEME_ID_P2SPX", "MAX_ENROLLED_KEYS", "MAX_SIGNERS", "AGGREGATOR", "AGGREGATOR_HASH"] as const) {
      assert.equal(encodeStarkDailyViewCalldata(name), sel(`${name}()`));
    }
    for (const bad of ["onInstall", "signerSet", "__proto__", "constructor", "toString", 1]) {
      assert.throws(() => encodeStarkDailyViewCalldata(bad as StarkDailyNoArgView), isCodec());
    }
    assert.throws(() => encodeStarkDailySignerSetCalldata(ACCOUNT, ONE32.slice(0, -2) as Hex), isCodec());
  });

  it("decodes signerSet for installed, uninstalled and pristine records", () => {
    const ids = keys(3);
    assert.deepEqual(decodeStarkDailySignerSetView(view(rootOf(ids), 2, 1n, 1n, ids)), {
      keyIds: ids,
      signerSetRoot: rootOf(ids),
      threshold: 2,
      generation: 1n,
      installed: true,
    });
    // After an uninstall every word is zero again, except the generation.
    assert.deepEqual(decodeStarkDailySignerSetView(view(ZERO32, 0, 2n, 0n, [])), {
      keyIds: [],
      signerSetRoot: ZERO32,
      threshold: 0,
      generation: 2n,
      installed: false,
    });
    assert.equal(decodeStarkDailySignerSetView(view(ZERO32, 0, 0n, 0n, [])).installed, false);
  });

  it("refuses signerSet answers the validator cannot give", () => {
    const ids = keys(2);
    const good = D(view(rootOf(ids), 1, 1n, 1n, ids));
    const commitment: readonly [string, Hex][] = [
      ["root mismatch", view(rootOf(keys(1)), 1, 1n, 1n, ids)],
      ["generation zero", view(rootOf(ids), 1, 0n, 1n, ids)],
      ["invalid threshold", view(rootOf(ids), 3, 1n, 1n, ids)],
      ["unsorted keys", view(rootOf([k(1), k(0)]), 1, 1n, 1n, [k(1), k(0)])],
      ["keys while not installed", view(rootOf(ids), 1, 1n, 0n, ids)],
      ["threshold while not installed", view(ZERO32, 1, 1n, 0n, [])],
      ["root while not installed", view(ONE32, 0, 1n, 0n, [])],
    ];
    for (const [label, data] of commitment) {
      assert.throws(() => decodeStarkDailySignerSetView(data), isCommitment(), label);
    }
    const codec: readonly [string, string][] = [
      ["tuple offset", withWord(good, 0, 64)],
      ["keyIds offset", withWord(good, 32, 192)],
      ["dirty threshold", withWord(good, 96, 0x101)],
      ["dirty generation", withWord(good, 128, 1n << 64n)],
      ["dirty bool", withWord(good, 160, 2)],
      ["count mismatch", withWord(good, 192, 3)],
      ["count 2**255", withWord(good, 192, 1n << 255n)],
      ["trailing word", good + W(0)],
      ["too short", good.slice(0, 2 * 200)],
    ];
    for (const [label, digits] of codec) {
      assert.throws(() => decodeStarkDailySignerSetView(X(digits)), isCodec(), label);
    }
  });

  it("decodes single-word answers strictly", () => {
    assert.equal(decodeStarkDailyBoolReturn(X(W(1))), true);
    assert.equal(decodeStarkDailyBoolReturn(X(W(0))), false);
    assert.throws(() => decodeStarkDailyBoolReturn(X(W(2))), isCodec());
    assert.throws(() => decodeStarkDailyBoolReturn(X(W(1).slice(2))), isCodec());
    assert.equal(decodeStarkDailyUintReturn(X(W(60)), 256), 60n);
    assert.equal(decodeStarkDailyUintReturn(X(W(1)), 8), 1n);
    assert.throws(() => decodeStarkDailyUintReturn(X(W(256)), 8), isCodec());
    assert.throws(() => decodeStarkDailyUintReturn(X(W(1)), 7), isCodec());
    const invalidWidth = { toString: () => assert.fail("unexpected width coercion") };
    assert.throws(() => decodeStarkDailyUintReturn(ONE32, invalidWidth as never), isCodec());
    assert.equal(decodeStarkDailyAddressReturn(X(A(AGG))), AGG);
    assert.throws(() => decodeStarkDailyAddressReturn(X(W((1n << 160n) | BigInt(AGG)))), isCodec());
    assert.equal(decodeStarkDailyWordReturn(NS), NS);
    assert.throws(() => decodeStarkDailyWordReturn(X(`${D(NS)}00`)), isCodec());
  });
});

// ---------------------------------------------------------------------------------------------------------------
// validateUserOp: the off-chain replay against the Foundry vectors.
// ---------------------------------------------------------------------------------------------------------------

describe("GlauxStarkDailyValidator: validateUserOp replay", () => {
  // StarkDailyEncodingTest enrolls _keys(2) with a threshold of 1.
  const enrollment = { keyIds: keys(2), threshold: 1 };
  const replay = (digits: string, set: StarkDailySignerSetParams | null = enrollment): bigint =>
    starkDailyValidationData({ aggregator: AGG, enrollment: set, signature: X(digits) });
  const rejected = (digits: string, set: StarkDailySignerSetParams | null = enrollment): void =>
    assert.equal(replay(digits, set), STARK_DAILY_SIG_VALIDATION_FAILED, digits.slice(0, 16));

  it("names the aggregator with the signed expiry for one or two enrolled signers", () => {
    assert.equal(replay(canonical([k(0)])), AGGREGATED);
    assert.equal(replay(canonical([k(1)])), AGGREGATED);
    const word = replay(canonical(keys(2)));
    assert.equal(word & ((1n << 160n) - 1n), BigInt(AGG));
    assert.equal((word >> 160n) & ((1n << 48n) - 1n), VALID_UNTIL);
    assert.equal(word >> 208n, 0n);
    assert.deepEqual(decodeStarkDailyValidationData(word), { ok: true, validationData: word, aggregator: AGG, validUntil: VALID_UNTIL });
    assert.deepEqual(decodeStarkDailyValidationData(X(W(word))), decodeStarkDailyValidationData(word));
  });

  it("rejects zero, unsorted, duplicate and foreign keys", () => {
    rejected(canonical([ZERO32]));
    rejected(canonical([ZERO32, k(0)]));
    rejected(canonical([k(1), k(0)]));
    rejected(canonical([k(0), k(0)]));
    rejected(canonical([k(1), k(1)]));
    rejected(canonical([FOREIGN[0] as Hex]));
    rejected(canonical(FOREIGN));
    rejected(canonical([k(0), FOREIGN[0] as Hex]));
    rejected(canonical([k(1), FOREIGN[1] as Hex]));
    rejected(canonical([ONE32]));
    rejected(canonical([k(0), X(W(BigInt(k(0)) + 1n))]));
  });

  it("enforces the threshold, the installation and the enrolled set", () => {
    const wide = { keyIds: keys(3), threshold: 2 };
    rejected(canonical([k(0)]), wide);
    assert.equal(replay(canonical([k(0), k(2)]), wide), AGGREGATED);
    assert.equal(replay(canonical([k(1), k(2)]), wide), AGGREGATED);
    rejected(canonical([k(0), FOREIGN[0] as Hex]), wide);
    rejected(canonical([k(0)]), null);
    assert.throws(() => replay(canonical([k(0)]), { keyIds: keys(1), threshold: 2 }), isCommitment(/InvalidSignerSet/));
    assert.throws(() => starkDailyValidationData({ aggregator: X("00".repeat(20)), enrollment, signature: X(canonical([k(0)])) }), isCommitment());
    const sentinel = X("1".padStart(40, "0"));
    assert.throws(() => starkDailyValidationData({ aggregator: sentinel, enrollment, signature: X(canonical([k(0)])) }), isCommitment());
    assert.throws(
      () => starkDailyValidationData({ aggregator: AGG, signature: X(canonical([k(0)])) } as unknown as Parameters<typeof starkDailyValidationData>[0]),
      isCodec(),
    );
  });

  it("rejects a wrong scheme and a zero expiry, and returns any other expiry verbatim", () => {
    const pair = keys(2);
    rejected(perOpDigits(0, VALID_UNTIL, pair, 0));
    rejected(perOpDigits(2, VALID_UNTIL, pair, 0));
    rejected(perOpDigits(255, VALID_UNTIL, pair, 0));
    rejected(perOpDigits(1, 0n, pair, 0));
    const low = BigInt(AGG);
    assert.equal(replay(perOpDigits(1, 1n, pair, 0)), low | (1n << 160n));
    const max48 = (1n << 48n) - 1n;
    assert.equal(replay(perOpDigits(1, max48, pair, 16)), low | (max48 << 160n));
  });

  it("refuses every encoding the aggregator refuses, with the aggregator's own reason", () => {
    const good = canonical([k(0)]);
    assert.equal(good.length / 2, 288);
    const malformed: readonly [string, number][] = [
      ["", 1],
      [good.slice(0, 2 * 191), 1],
      [good.slice(0, 2 * 287), 5],
      [withWord(good, 128, 224), 2],
      [withWord(good, 128, 0), 2],
      [withWord(good, 192, (1n << 256n) - 1n), 3],
      [withWord(good, 192, 2), 4],
      [withWord(good, 160, 288), 4],
      [withWord(good, 256, 1), 5],
      [`${good}00`, 6],
      [good + W(0), 6],
      [withWord(good, 32, 1n << 32n), 7],
      [withWord(good, 64, 0x101), 7],
      [withWord(good, 96, (1n << 48n) | VALID_UNTIL), 7],
    ];
    for (const [digits, reason] of malformed) {
      rejected(digits);
      assert.throws(() => decodeStarkPerOpSignature(X(digits)), isCodec(new RegExp(`MalformedSignature\\(${reason}\\)`)));
      // Behind the adapter envelope the aggregator skips exactly ENVELOPE_LENGTH bytes.
      const envelope = encodeStarkDailyEnvelope({ validator: VALIDATOR, namespace: NS, generation: 1 });
      assert.throws(
        () => decodeStarkPerOpSignature(X(D(envelope) + digits), { sigPrefixLength: STARK_DAILY_ENVELOPE_LENGTH }),
        isCodec(new RegExp(`MalformedSignature\\(${reason}\\)`)),
      );
    }
    const bounds: readonly [string, RegExp][] = [
      [perOpDigits(1, VALID_UNTIL, [], 1), /InvalidKeySet/],
      [canonical(keys(3)), /InvalidKeySet/],
      [perOpDigits(1, VALID_UNTIL, keys(2), 17), /InvalidPathLength/],
    ];
    for (const [digits, error] of bounds) {
      rejected(digits);
      assert.throws(() => decodeStarkPerOpSignature(X(digits)), isCommitment(error));
    }
  });

  it("decodes validation data and refuses words the validator never returns", () => {
    assert.deepEqual(decodeStarkDailyValidationData(1n), { ok: false, validationData: 1n });
    assert.deepEqual(decodeStarkDailyValidationData(X(W(1))), { ok: false, validationData: 1n });
    for (const word of [0n, BigInt(AGG), 1n | (VALID_UNTIL << 160n), AGGREGATED | (1n << 208n)]) {
      assert.throws(() => decodeStarkDailyValidationData(word), isCommitment());
    }
    assert.throws(() => decodeStarkDailyValidationData(X(W(1).slice(2))), isCodec());
    assert.throws(() => decodeStarkDailyValidationData(-1n), isCodec());
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The ERC-7579 envelope with StarkBatchAggregator.
// ---------------------------------------------------------------------------------------------------------------

describe("GlauxStarkDailyValidator: Glaux7579Adapter envelope and StarkBatchAggregator wiring", () => {
  const envelope: StarkDailyEnvelopeParams = { validator: VALIDATOR, namespace: NS, generation: 1 };

  it("encodes validator[20] || namespace[32] || generation[8] and splits it back", () => {
    const expected = X(D(VALIDATOR) + D(NS) + "0000000000000001");
    assert.equal(encodeStarkDailyEnvelope(envelope), expected);
    assert.equal(fromHex(expected).length, STARK_DAILY_ENVELOPE_LENGTH);
    const generation = (1n << 64n) - 1n;
    assert.equal(encodeStarkDailyEnvelope({ ...envelope, generation }), X(D(VALIDATOR) + D(NS) + "ff".repeat(8)));
    assert.deepEqual(decodeStarkDailyEnvelope(X(`${D(expected)}abcd`)), {
      validator: VALIDATOR,
      namespace: NS,
      generation: 1n,
      innerSignature: "0xabcd",
    });
    assert.throws(() => decodeStarkDailyEnvelope(X(D(expected).slice(0, -2))), isCodec());
    assert.throws(() => encodeStarkDailyEnvelope({ ...envelope, generation: 0 }), isCommitment(/generation/));
    assert.throws(() => encodeStarkDailyEnvelope({ ...envelope, generation: 1n << 64n }), isCodec());
    assert.throws(() => encodeStarkDailyEnvelope({ ...envelope, namespace: ZERO32 }), isCommitment(/namespace/));
    assert.throws(() => encodeStarkDailyEnvelope({ ...envelope, validator: X("00".repeat(20)) }), isCommitment(/validator/));
    assert.throws(() => decodeStarkDailyEnvelope(X(D(VALIDATOR) + D(NS) + "00".repeat(8))), isCommitment(/generation/));
  });

  it("checks the validator scheme during envelope construction and replay", () => {
    const enrollment = { keyIds: keys(2), threshold: 1 };
    const signature = { headerHash: ONE32, leafIndex: 0, schemeId: 3, validUntil: VALID_UNTIL, keyIds: keys(2), path: [] };
    const wrapped = buildStarkDailyUserOpSignature({ ...envelope, signature, enrollment, expectedSchemeId: 3 });
    const params = { aggregator: AGG, enrollment, signature: decodeStarkDailyEnvelope(wrapped).innerSignature };
    assert.equal(starkDailyValidationData({ ...params, expectedSchemeId: 3 }), AGGREGATED);
    assert.equal(starkDailyValidationData(params), STARK_DAILY_SIG_VALIDATION_FAILED);
    assert.equal(starkDailyValidationData({ ...params, expectedSchemeId: 1 }), STARK_DAILY_SIG_VALIDATION_FAILED);
    assert.equal(starkDailyValidationData({ ...params, signature: X(canonical(keys(2))), expectedSchemeId: 3 }), STARK_DAILY_SIG_VALIDATION_FAILED);
    assert.throws(() => buildStarkDailyUserOpSignature({ ...envelope, signature, expectedSchemeId: 1 }), /UnsupportedScheme/);
    assert.throws(() => starkDailyValidationData({ ...params, expectedSchemeId: 2 }), /UnsupportedScheme/);
  });

  it("binds the ERC-4337 nonce key to the validator", () => {
    const nonce = buildStarkDailyNonce({ validator: VALIDATOR, sequence: 5 });
    assert.equal(nonce, (BigInt(VALIDATOR) << 96n) | 5n);
    // The Foundry suite reads the lane at uint192(uint160(daily)) << 32.
    assert.equal(starkDailyNonceKey(VALIDATOR), BigInt(VALIDATOR) << 32n);
    assert.equal(nonce >> 64n, starkDailyNonceKey(VALIDATOR));
    const keyed = buildStarkDailyNonce({ validator: VALIDATOR, subKey: 7, sequence: (1n << 64n) - 1n });
    assert.equal(keyed >> 64n, starkDailyNonceKey(VALIDATOR, 7));
    assert.deepEqual(decodeStarkDailyNonce(keyed), {
      validator: VALIDATOR,
      subKey: 7n,
      sequence: (1n << 64n) - 1n,
      nonceKey: starkDailyNonceKey(VALIDATOR, 7),
    });
    assert.throws(() => buildStarkDailyNonce({ validator: VALIDATOR, sequence: 1n << 64n }), isCodec());
    assert.throws(() => buildStarkDailyNonce({ validator: VALIDATOR, subKey: 1n << 32n, sequence: 0 }), isCodec());
    assert.throws(() => decodeStarkDailyNonce(5n), isCommitment());
  });

  it("builds signatures that the aggregator verifies and the validator accepts, end to end", () => {
    const enrolled = { keyIds: keys(3), threshold: 2 };
    const signers = [k(0), k(2)];
    const payload = executionDigits(OTHER_VALIDATOR, 0n, D(sel("ping()")));
    const wrapped = D(sel(`executeUserOp(${USER_OP_TUPLE},bytes32)`)) + payload;
    const ops = [userOp(0, X(payload)), userOp(1, X(wrapped))];
    const leaves = ops.map((op) => buildStarkOpLeaf({ userOp: op, chainId: 1, keyIds: signers }));
    const tree = buildStarkMerkleTree(leaves.map((leaf) => leaf.opLeaf));
    const header: StarkBatchHeaderParams = {
      version: 1,
      chainId: 1,
      entryPoint: ENTRYPOINT,
      aggregator: AGG,
      batchSeq: 1,
      prevHeaderHash: ZERO32,
      opCount: ops.length,
      merkleBatchRoot: tree.root,
      validUntil: VALID_UNTIL,
      programId: PROGRAM_ID,
      daCommitment: ZERO32,
    };
    const headerHash = hashStarkBatchHeader(header);

    const signed = ops.map((op, index) => {
      const perOp: StarkPerOpSignatureParams = {
        headerHash,
        leafIndex: index,
        schemeId: 1,
        validUntil: VALID_UNTIL,
        keyIds: signers,
        path: tree.paths[index] as readonly Hex[],
      };
      const signature = buildStarkDailyUserOpSignature({ ...envelope, nonce: op.nonce, enrollment: enrolled, signature: perOp });
      assert.equal(signature, X(D(encodeStarkDailyEnvelope(envelope)) + D(encodeStarkPerOpSignature(perOp))));
      return { ...op, signature };
    });

    for (const [index, op] of signed.entries()) {
      // StarkBatchAggregator: skips SIG_PREFIX_LENGTH = 60 bytes, then proves membership.
      const verified = verifyStarkPerOp({
        userOp: op,
        chainId: 1,
        record: { merkleBatchRoot: tree.root, opCount: ops.length, validUntil: VALID_UNTIL },
        expectedHeaderHash: headerHash,
        sigPrefixLength: STARK_SIG_PREFIX_LENGTH_7579,
      });
      assert.equal(verified.ok, true);
      assert.equal(verifyStarkPerOp({ userOp: op, chainId: 1, record: { merkleBatchRoot: tree.root, opCount: 2, validUntil: VALID_UNTIL } }).ok, false);
      const decoded = decodeStarkPerOpSignature(op.signature, { sigPrefixLength: STARK_DAILY_ENVELOPE_LENGTH });
      assert.deepEqual(decoded.keyIds, signers);
      assert.equal(decoded.leafIndex, index);

      // Glaux7579Adapter: checks and strips the envelope, then the validator binds the keys to the account.
      const split = decodeStarkDailyEnvelope(op.signature);
      assert.equal(split.validator, VALIDATOR);
      assert.equal(split.namespace, NS);
      assert.equal(split.generation, 1n);
      assert.equal(BigInt(split.validator), op.nonce >> 96n);
      const validationData = starkDailyValidationData({ aggregator: AGG, enrollment: enrolled, signature: split.innerSignature });
      assert.equal(validationData, AGGREGATED);

      // Only the aggregator receives the original signature. The adapter forwards the stripped tuple.
      const userOpHash = computeUserOpHash(op, 1, ENTRYPOINT);
      const clean = { ...op, signature: split.innerSignature };
      const ours = D(encodeStarkDailyValidateUserOpCalldata(clean, userOpHash));
      const theirs = D(encodeStarkValidateUserOpSignatureCalldata(clean));
      assert.equal(ours.slice(0, 8), D(STARK_DAILY_SELECTORS.validateUserOp));
      assert.equal(ours.slice(8, 8 + 128), W(64) + D(userOpHash));
      assert.equal(ours.slice(8 + 128), theirs.slice(8 + 64));
      assert.equal(starkDailyValidationData({ aggregator: AGG, enrollment: enrolled, signature: op.signature }), 1n);
    }
    assert.equal(checkStarkExecutionGroup(signed, { sigPrefixLength: STARK_SIG_PREFIX_LENGTH_7579 }), headerHash);
    assert.equal(buildStarkAggregatedSignature(signed, { sigPrefixLength: STARK_SIG_PREFIX_LENGTH_7579 }), headerHash);
  });

  it("refuses forged, misrouted and unenrolled signatures before they are sent", () => {
    const enrolled = { keyIds: keys(2), threshold: 2 };
    const perOp = (signers: readonly Hex[]): StarkPerOpSignatureParams => ({
      headerHash: ONE32,
      leafIndex: 0,
      schemeId: 1,
      validUntil: VALID_UNTIL,
      keyIds: signers,
      path: [],
    });
    const nonce = buildStarkDailyNonce({ validator: VALIDATOR, sequence: 0 });
    // A batch proven for foreign keys passes the aggregator but never the account.
    assert.throws(() => buildStarkDailyUserOpSignature({ ...envelope, enrollment: enrolled, signature: perOp(FOREIGN) }), isCommitment(/enrolled/));
    const forged = buildStarkDailyUserOpSignature({ ...envelope, signature: perOp(FOREIGN) });
    assert.equal(
      starkDailyValidationData({ aggregator: AGG, enrollment: enrolled, signature: decodeStarkDailyEnvelope(forged).innerSignature }),
      STARK_DAILY_SIG_VALIDATION_FAILED,
    );
    // Below the threshold.
    assert.throws(() => buildStarkDailyUserOpSignature({ ...envelope, enrollment: enrolled, signature: perOp([k(0)]) }), isCommitment());
    // The nonce of another validator.
    const misrouted = buildStarkDailyNonce({ validator: OTHER_VALIDATOR, sequence: 0 });
    assert.throws(() => buildStarkDailyUserOpSignature({ ...envelope, nonce: misrouted, signature: perOp(keys(2)) }), isCommitment(/high 160 bits/));
    assert.match(buildStarkDailyUserOpSignature({ ...envelope, nonce, signature: perOp(keys(2)) }), /^0x[0-9a-f]+$/);
    // The validator requires nonzero key IDs even when the enrollment was omitted.
    for (const signers of [[ZERO32], [ZERO32, k(0)]]) {
      assert.throws(() => buildStarkDailyUserOpSignature({ ...envelope, signature: perOp(signers) }), isCommitment(/zero/));
    }
    // Rules of the aggregator itself.
    assert.throws(() => buildStarkDailyUserOpSignature({ ...envelope, signature: { ...perOp(keys(2)), schemeId: 2 } }), isCommitment());
    assert.throws(() => buildStarkDailyUserOpSignature({ ...envelope, signature: perOp(keys(3)) }), isCommitment(/InvalidKeySet/));
    assert.throws(() => buildStarkDailyUserOpSignature({ ...envelope, signature: perOp(keys(2)), extra: 1 } as never), isCodec());
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Events and errors.
// ---------------------------------------------------------------------------------------------------------------

describe("GlauxStarkDailyValidator: events and errors", () => {
  const ids = keys(3);
  const topics = (name: keyof typeof STARK_DAILY_EVENT_TOPICS): Hex[] => [STARK_DAILY_EVENT_TOPICS[name], X(A(ACCOUNT)), NS];
  const setData = (generation: bigint, root: string, threshold: number, keyIds: readonly string[]): Hex =>
    X(W(generation) + D(root) + W(threshold) + W(128) + W(keyIds.length) + keyIds.map(D).join(""));

  it("decodes the three events", () => {
    for (const name of ["StarkSignerSetInstalled", "StarkSignerSetChanged"] as const) {
      assert.deepEqual(decodeStarkDailyEvent({ topics: topics(name), data: setData(2n, rootOf(ids), 2, ids) }), {
        event: name,
        account: ACCOUNT,
        namespace: NS,
        generation: 2n,
        signerSetRoot: rootOf(ids),
        threshold: 2,
        keyIds: ids,
      });
    }
    assert.deepEqual(decodeStarkDailyEvent({ topics: topics("StarkSignerSetUninstalled"), data: X(W(2)) }), {
      event: "StarkSignerSetUninstalled",
      account: ACCOUNT,
      namespace: NS,
      generation: 2n,
    });
  });

  it("requires a prior installation for changes and for uninstalls in a nonzero namespace", () => {
    const first = setData(1n, rootOf(ids), 2, ids);
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetChanged"), data: first }), isCommitment(/generation/));
    const uninstall = topics("StarkSignerSetUninstalled");
    assert.throws(() => decodeStarkDailyEvent({ topics: uninstall, data: ONE32 }), isCommitment(/generation/));
    // onUninstall without any previous installation advances generation in the zero namespace.
    uninstall[2] = ZERO32;
    assert.equal(decodeStarkDailyEvent({ topics: uninstall, data: ONE32 }).generation, 1n);
  });

  it("refuses logs the validator never emits", () => {
    const good = setData(1n, rootOf(ids), 2, ids);
    assert.throws(() => decodeStarkDailyEvent({ topics: [ONE32, X(A(ACCOUNT)), NS], data: good }), isCodec(/not an event/));
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetInstalled").slice(0, 2), data: good }), isCodec(/3 topics/));
    assert.throws(
      () => decodeStarkDailyEvent({ topics: [STARK_DAILY_EVENT_TOPICS.StarkSignerSetInstalled, X(W((1n << 200n) | BigInt(ACCOUNT))), NS], data: good }),
      isCodec(/address topic/),
    );
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetInstalled"), data: setData(1n, rootOf(keys(2)), 2, ids) }), isCommitment(/signerSetRoot/));
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetInstalled"), data: setData(0n, rootOf(ids), 2, ids) }), isCommitment(/generation/));
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetChanged"), data: setData(1n, rootOf(ids), 3, ids) }), isCommitment(/InvalidSignerSet/));
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetInstalled"), data: X(withWord(D(good), 96, 160)) }), isCodec(/offset/));
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetInstalled"), data: X(withWord(D(good), 0, 1n << 64n)) }), isCodec());
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetUninstalled"), data: X(W(2) + W(0)) }), isCodec());
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetUninstalled"), data: X(W(0)) }), isCommitment());
    assert.throws(() => decodeStarkDailyEvent({ topics: topics("StarkSignerSetUninstalled"), data: X(W(2)), address: AGG } as never), isCodec());
  });

  it("names the custom errors of the validator in revert data", () => {
    for (const [name, selector] of Object.entries(STARK_DAILY_ERROR_SELECTORS)) {
      assert.equal(decodeStarkDailyRevert(selector), name);
      assert.equal(decodeStarkDailyRevert(fromHex(selector)), name);
      assert.throws(() => decodeStarkDailyRevert(X(D(selector) + W(0))), isCodec(/trailing/));
      assert.throws(() => decodeStarkDailyRevert(fromHex(selector + "01")), isCodec(/trailing/));
    }
    assert.equal(decodeStarkDailyRevert(STARK_ERROR_SELECTORS.InvalidKeySet), undefined);
    assert.equal(decodeStarkDailyRevert(X(D(STARK_ERROR_SELECTORS.InvalidKeySet) + W(0))), undefined);
    assert.equal(decodeStarkDailyRevert("0x"), undefined);
    assert.throws(() => decodeStarkDailyRevert("0xABCDEF01" as Hex), isCodec());
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Prototype pollution, frozen outputs and hygiene.
// ---------------------------------------------------------------------------------------------------------------

describe("GlauxStarkDailyValidator: input isolation and frozen outputs", () => {
  it("never reads inherited fields and never runs inherited setters", () => {
    const fields = ["keyIds", "threshold", "signerSetRoot", "validator", "namespace", "generation", "subKey", "nonce", "enrollment"];
    const ranSetters: string[] = [];
    const saved = fields.map((field) => [field, Object.getOwnPropertyDescriptor(Object.prototype, field)] as const);
    try {
      for (const field of fields) {
        Object.defineProperty(Object.prototype, field, {
          configurable: true,
          get: () => (field === "threshold" || field === "generation" ? 1 : field === "keyIds" ? [k(0)] : VALIDATOR),
          set: () => {
            ranSetters.push(field);
          },
        });
      }
      assert.throws(() => encodeStarkDailyInstallData({ keyIds: [k(0)] } as unknown as StarkDailySignerSetParams), isCodec());
      assert.throws(() => encodeStarkDailyInstallData({ threshold: 1 } as unknown as StarkDailySignerSetParams), isCodec());
      assert.throws(() => encodeStarkDailyEnvelope({ validator: VALIDATOR, namespace: NS } as unknown as StarkDailyEnvelopeParams), isCodec());
      // Optional fields stay absent: neither subKey nor nonce nor enrollment is inherited.
      assert.equal(buildStarkDailyNonce({ validator: VALIDATOR, sequence: 1 }), (BigInt(VALIDATOR) << 96n) | 1n);
      assert.equal(encodeStarkDailyUninstallModuleCalldata({ validator: VALIDATOR }), X(moduleCallDigits("uninstallModule(uint256,address,bytes)", 1, VALIDATOR, "")));

      const decoded = decodeStarkDailyInstallData(X(bodyDigits(keys(2), 2)));
      assert.deepEqual(Object.keys(decoded), ["keyIds", "threshold", "signerSetRoot"]);
      assert.deepEqual(decoded.keyIds, keys(2));
      assert.equal(decoded.threshold, 2);
      const split = decodeStarkDailyEnvelope(X(D(VALIDATOR) + D(NS) + "0000000000000003"));
      assert.equal(split.generation, 3n);
      assert.equal(decodeStarkDailyNonce((BigInt(OTHER_VALIDATOR) << 96n) | 9n).validator, OTHER_VALIDATOR);
      assert.deepEqual(ranSetters, []);
    } finally {
      for (const [field, descriptor] of saved) {
        if (descriptor === undefined) {
          delete (Object.prototype as unknown as Record<string, unknown>)[field];
        } else {
          Object.defineProperty(Object.prototype, field, descriptor);
        }
      }
    }
    assert.equal(({} as Record<string, unknown>)["keyIds"], undefined);
  });

  it("refuses accessors, foreign prototypes, symbol keys, own __proto__ keys and sparse arrays", () => {
    let invoked = false;
    const accessor = Object.defineProperty({ keyIds: [k(0)] }, "threshold", {
      enumerable: true,
      get: () => {
        invoked = true;
        return 1;
      },
    });
    assert.throws(() => encodeStarkDailyInstallData(accessor as unknown as StarkDailySignerSetParams), isCodec(/data property/));
    assert.equal(invoked, false);

    class Params {
      readonly keyIds = [k(0)];
      readonly threshold = 1;
    }
    assert.throws(() => encodeStarkDailyInstallData(new Params()), isCodec(/plain object/));
    assert.throws(() => encodeStarkDailyInstallData({ keyIds: [k(0)], threshold: 1, [Symbol("x")]: 1 } as StarkDailySignerSetParams), isCodec(/symbol/));
    const own = JSON.parse(`{"keyIds":["${k(0)}"],"threshold":1,"__proto__":{"threshold":2}}`) as StarkDailySignerSetParams;
    assert.throws(() => encodeStarkDailyInstallData(own), isCodec(/__proto__/));

    // eslint-disable-next-line no-sparse-arrays
    const sparse = [k(0), , k(2)] as unknown as Hex[];
    assert.throws(() => encodeStarkDailyInstallData({ keyIds: sparse, threshold: 1 }), isCodec(/dense/));
    const extra = Object.assign([k(0)], { extra: 1 });
    assert.throws(() => encodeStarkDailyInstallData({ keyIds: extra, threshold: 1 }), isCodec(/dense/));

    const bare = Object.assign(Object.create(null) as Record<string, unknown>, { keyIds: [k(0)], threshold: 1 });
    assert.equal(encodeStarkDailyInstallData(bare as unknown as StarkDailySignerSetParams), X(bodyDigits([k(0)], 1)));

    // A Uint8Array is copied: changing it afterwards cannot change an output.
    const key = fromHex(k(0));
    const encoded = encodeStarkDailyInstallData({ keyIds: [key], threshold: 1 });
    key.fill(0);
    assert.equal(encoded, X(bodyDigits([k(0)], 1)));
    const spoofed = Object.defineProperty(new Uint16Array(16), Symbol.toStringTag, { value: "Uint8Array" });
    assert.throws(() => encodeStarkDailyInstallData({ keyIds: [spoofed as unknown as Uint8Array], threshold: 1 }), isCodec());
  });

  it("deeply freezes every structured output", () => {
    const outputs: unknown[] = [
      decodeStarkDailyInstallData(X(bodyDigits(keys(2), 2))),
      validateStarkDailySignerSet({ keyIds: keys(1), threshold: 1 }),
      decodeStarkDailyOnInstallCalldata(encodeStarkDailyOnInstallCalldata({ keyIds: keys(2), threshold: 1 })),
      decodeStarkDailyInstallModuleCalldata(encodeStarkDailyInstallModuleCalldata({ validator: VALIDATOR, keyIds: keys(2), threshold: 1 })),
      decodeStarkDailyRotationCalldata(encodeStarkDailyRotationCalldata({ validator: VALIDATOR, keyIds: keys(4), threshold: 2 })),
      decodeStarkDailyUninstallModuleCalldata(encodeStarkDailyUninstallModuleCalldata({ validator: VALIDATOR })),
      decodeStarkDailySetAggregatorCalldata(encodeStarkDailySetAggregatorCalldata({ aggregator: AGG, codeHash: AGG_HASH })),
      buildStarkDailyModuleInit({ validator: VALIDATOR, codeHash: AGG_HASH, keyIds: keys(1), threshold: 1 }),
      decodeStarkDailySignerSetView(X(W(32) + W(160) + D(rootOf(keys(1))) + W(1) + W(1) + W(1) + W(1) + D(k(0)))),
      decodeStarkDailyValidationData(AGGREGATED),
      decodeStarkDailyValidationData(1n),
      decodeStarkDailyEnvelope(encodeStarkDailyEnvelope({ validator: VALIDATOR, namespace: NS, generation: 1 })),
      decodeStarkDailyNonce(buildStarkDailyNonce({ validator: VALIDATOR, sequence: 1 })),
      decodeStarkDailyEvent({ topics: [STARK_DAILY_EVENT_TOPICS.StarkSignerSetChanged, X(A(ACCOUNT)), NS], data: X(W(2) + D(rootOf(keys(1))) + W(1) + W(128) + W(1) + D(k(0))) }),
      STARK_DAILY_FUNCTION_SIGNATURES,
      STARK_DAILY_SELECTORS,
      STARK_DAILY_ACCOUNT_FUNCTION_SIGNATURES,
      STARK_DAILY_ACCOUNT_SELECTORS,
      STARK_DAILY_ERROR_SIGNATURES,
      STARK_DAILY_ERROR_SELECTORS,
      STARK_DAILY_EVENT_SIGNATURES,
      STARK_DAILY_EVENT_TOPICS,
    ];
    const assertDeepFrozen = (value: unknown, where: string): void => {
      if (typeof value !== "object" || value === null) return;
      assert.ok(Object.isFrozen(value), `${where} is not frozen`);
      for (const key of Reflect.ownKeys(value)) {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        assert.ok(descriptor !== undefined && "value" in descriptor, `${where}.${String(key)} is not a data property`);
        assertDeepFrozen(descriptor.value, `${where}.${String(key)}`);
      }
    };
    outputs.forEach((output, index) => assertDeepFrozen(output, `outputs[${index}]`));

    const set = decodeStarkDailyInstallData(X(bodyDigits(keys(2), 2)));
    assert.throws(() => {
      (set as { threshold: number }).threshold = 1;
    }, TypeError);
    assert.throws(() => {
      (set.keyIds as Hex[]).push(k(3));
    }, TypeError);
    assert.throws(() => {
      (STARK_DAILY_SELECTORS as Record<string, string>)["onInstall"] = "0x00000000";
    }, TypeError);
    assert.equal(STARK_DAILY_SELECTORS.onInstall, sel("onInstall(bytes)"));
    for (const table of [STARK_DAILY_SELECTORS, STARK_DAILY_ERROR_SELECTORS, STARK_DAILY_EVENT_TOPICS]) {
      assert.equal(Object.getPrototypeOf(table), Object.prototype);
    }
  });

  it("checks the framed count before materializing any oversized key array", (context) => {
    const words = context.mock.method(AbiReader.prototype, "bytes32");
    const tail = W(65) + W(1).repeat(65);
    const install = W(64) + W(1) + tail;
    const topics = [STARK_DAILY_EVENT_TOPICS.StarkSignerSetInstalled, X(A(ACCOUNT)), NS];
    assert.throws(() => decodeStarkDailyInstallData(X(install)), isCommitment(/InvalidSignerSet/));
    assert.throws(() => decodeStarkDailyInstallData(X(install + "00")), isCodec());
    assert.throws(() => decodeStarkDailySignerSetView(X(W(32) + W(160) + W(0) + W(1) + W(1) + W(1) + tail)), isCommitment(/InvalidSignerSet/));
    assert.throws(() => decodeStarkDailyEvent({ topics, data: X(W(1) + W(0) + W(1) + W(128) + tail) }), isCommitment(/InvalidSignerSet/));
    // At most the two roots in the fixed heads.
    assert.ok(words.mock.callCount() <= 2);
  });

  it("bounds work on large inputs before reading them", () => {
    const oversized = keySet("oversized", 1, 65);
    assert.throws(() => validateStarkDailySignerSet({ keyIds: oversized, threshold: 1 }), isCommitment(/InvalidSignerSet/));
    assert.throws(() => hashStarkDailySignerSetRoot(oversized), isCommitment(/InvalidSignerSet/));
    const largeSet = new Array<Hex>(1_000_000).fill(k(0));
    assert.throws(() => encodeStarkDailyInstallData({ keyIds: largeSet, threshold: 1 }), isCommitment(/InvalidSignerSet/));
    assert.throws(() => encodeStarkDailyInstallData({ keyIds: keys(5), threshold: 1 }), isCommitment(/at most 4/));
    // A forged length is judged against the data before anything is allocated.
    assert.throws(() => decodeStarkDailyInstallData(X(W(64) + W(1) + W((1n << 256n) - 1n))), isCodec());
    assert.throws(() => decodeStarkDailySignerSetView(X(W(32) + W(160) + W(0) + W(0) + W(0) + W(0) + W((1n << 256n) - 1n))), isCodec());
    // A large opaque argument is encoded into one preallocated buffer.
    const large = new Uint8Array(1 << 20).fill(0xab);
    const encoded = encodeStarkDailyOnUninstallCalldata(large);
    assert.equal(encoded.length, 2 + 2 * (4 + 64 + large.length));
    assert.equal(decodeStarkDailyOnUninstallCalldata(encoded).length, 2 + 2 * large.length);
  });

  it("keeps the module self-contained", () => {
    assert.ok(MODULE_SOURCE.startsWith("// SPDX-License-Identifier: MIT\n"));
    const specifiers = [...MODULE_SOURCE.matchAll(/^import[^;]*?from\s+"([^"]+)";/gm)].map((match) => match[1] ?? "");
    assert.ok(specifiers.length > 0);
    for (const specifier of specifiers) {
      assert.ok(specifier.startsWith("./") || specifier === "@noble/hashes/sha3", specifier);
    }
    assert.ok(!specifiers.includes("./index.js"));
    assert.doesNotMatch(MODULE_SOURCE, /\/Users\/|\/home\/|[A-Z]:\\\\/);
  });
});
