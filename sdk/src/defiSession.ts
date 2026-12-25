// SPDX-License-Identifier: MIT

/**
 * Pure encoders, digests and preflight checks for the experimental, opt-in GlauxDefiSessionValidator.
 *
 * The validator is both an ERC-7579 validator (type 1) and a hook (type 4) of `Glaux7579Adapter`; a session works
 * only with both installed. `createSession`, `revokeSession` and `unfreeze` must be calls of the account under its
 * root lock. `emergencyFreeze` is a regular transaction from the guardian. The contract has no call that adds a
 * permission to an existing session: the `(target, selector)` allowlist is fixed by `createSession`.
 *
 * A permission authorizes every argument of its selector, recipients and amounts of tokens included. The wei caps
 * bound ETH value and self-funded fees only, never token amounts.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address, type BytesLike, type Hex, type Hex32, type UintLike,
  bytesToHex, bytesToUint, concatBytes, hexToBytes, toUint, uintToBytes,
} from "./bytes.js";
import { ENTRYPOINT, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { wrap } from "./digests.js";
import { CodecError } from "./errors.js";
import type { ModuleInit } from "./policy.js";
import { decodeCompactSecp256k1 } from "./signers/secp256k1Raw.js";
import {
  addressWord, bytes4Word, bytesTail, hashText, readPlainArray, readPlainObject, requireAddress,
  requireBytes, requireWord, selectorOf, uintWord,
} from "./strict.js";
import { requireChainId } from "./support.js";

export const DEFI_SESSION_VALIDATOR_TYPE = 1;
export const DEFI_SESSION_HOOK_TYPE = 4;
export const DEFI_SESSION_MAX_PERMISSIONS = 32;
/** `validator[20] || namespace[32] || generation[8] || sessionId[32] || r[32] || vs[32]`. */
export const DEFI_SESSION_SIGNATURE_LENGTH = 156;

export const DEFI_SESSION_OP_TYPE =
  "DefiSessionOp(address module,uint256 chainId,bytes32 sessionKey,bytes32 userOpHash)";
export const DEFI_SESSION_OP_TYPEHASH: Hex32 = hashText(DEFI_SESSION_OP_TYPE);

/** The functions of the validator that a client calls. */
export const DEFI_SESSION_SIGNATURES = Object.freeze({
  createSession: "createSession((bytes32,address,uint48,uint48,uint128,uint128,uint32,address,(address,bytes4)[]))",
  revokeSession: "revokeSession(bytes32)",
  emergencyFreeze: "emergencyFreeze(address)",
  unfreeze: "unfreeze()",
  userOpDigest: "userOpDigest(address,bytes32,bytes32)",
  installedValidatorNs: "installedValidatorNs(address)",
  installedHookNs: "installedHookNs(address)",
});

export const DEFI_SESSION_SELECTORS: Readonly<Record<keyof typeof DEFI_SESSION_SIGNATURES, Hex>> = Object.freeze({
  createSession: selectorOf(DEFI_SESSION_SIGNATURES.createSession),
  revokeSession: selectorOf(DEFI_SESSION_SIGNATURES.revokeSession),
  emergencyFreeze: selectorOf(DEFI_SESSION_SIGNATURES.emergencyFreeze),
  unfreeze: selectorOf(DEFI_SESSION_SIGNATURES.unfreeze),
  userOpDigest: selectorOf(DEFI_SESSION_SIGNATURES.userOpDigest),
  installedValidatorNs: selectorOf(DEFI_SESSION_SIGNATURES.installedValidatorNs),
  installedHookNs: selectorOf(DEFI_SESSION_SIGNATURES.installedHookNs),
});

const INSTALL_MODULE = selectorOf("installModule(uint256,address,bytes)");
const UNINSTALL_MODULE = selectorOf("uninstallModule(uint256,address,bytes)");

/** The adapter refuses every execution that carries one of these selectors. */
const ADAPTER_REFUSED_SELECTORS: readonly Hex[] = [
  selectorOf("onInstall(bytes)"),
  selectorOf("onUninstall(bytes)"),
  selectorOf("setInstallContext(address,bytes32,uint64)"),
];

export interface DefiSessionPermission {
  readonly target: Address;
  /** Four bytes. */
  readonly selector: BytesLike;
}

/** The `SessionConfig` of the contract. */
export interface DefiSessionConfig {
  /** Nonzero. Use a fresh ID for each session. */
  readonly id: BytesLike;
  readonly signer: Address;
  readonly validAfter: UintLike;
  /** Inclusive. */
  readonly validUntil: UintLike;
  /** Most ETH one call may send. */
  readonly maxCallValue: UintLike;
  /** Lifetime ETH sent plus maximum self-funded UserOperation fees. */
  readonly maxTotalWei: UintLike;
  /** Lifetime number of calls, zero-value calls included. */
  readonly maxCalls: UintLike;
  /** Optional pure sponsor that never bills the account. Omitted or zero permits only self-funded operations. */
  readonly sponsor?: Address;
  readonly permissions: readonly DefiSessionPermission[];
}

/** The addresses that a permission must not target. */
export interface DefiSessionTargets {
  readonly account: Address;
  readonly validator: Address;
  /** The adapter the account has pinned (`module()`). */
  readonly adapter: Address;
}

export interface DefiSessionContext extends DefiSessionTargets {
  /** The guardian set when the hook was installed. It cannot also be the session signer. */
  readonly guardian: Address;
  /** Current time in seconds. When given, a session that has already expired is refused. */
  readonly now?: UintLike;
}

export interface CheckedDefiSessionPermission {
  readonly target: Address;
  readonly selector: Hex;
}

/** A configuration that passed the preflight, in canonical form. */
export interface CheckedDefiSessionConfig {
  readonly id: Hex32;
  readonly signer: Address;
  readonly validAfter: bigint;
  readonly validUntil: bigint;
  readonly maxCallValue: bigint;
  readonly maxTotalWei: bigint;
  readonly maxCalls: bigint;
  readonly sponsor: Address;
  readonly permissions: readonly CheckedDefiSessionPermission[];
}

/** Everything that identifies one session of one installation. */
export interface DefiSessionState {
  /** `validatorContext(validator)` of the account. */
  readonly namespace: BytesLike;
  /** `validatorContext(validator)` of the account. */
  readonly validatorGeneration: UintLike;
  /** Read with `defiInstallationSlot` and `decodeDefiInstallationWord`. */
  readonly hookGeneration: UintLike;
  /** Read with `defiInstallationSlot` and `decodeDefiInstallationWord`. */
  readonly sessionRevision: UintLike;
  readonly sessionId: BytesLike;
}

export interface DefiSessionDigestParams {
  readonly chainId: UintLike;
  readonly account: Address;
  readonly validator: Address;
  readonly session: DefiSessionState;
  readonly userOpHash: BytesLike;
}

export interface DefiSessionSignatureParams {
  readonly validator: Address;
  readonly session: DefiSessionState;
  readonly r: BytesLike;
  /** ERC-2098: `yParity << 255 | s`, with low `s`. */
  readonly vs: BytesLike;
}

/** The first storage word of an installation record. */
export interface DefiInstallationWord {
  readonly validatorGeneration: bigint;
  readonly hookGeneration: bigint;
  readonly sessionRevision: bigint;
  readonly frozen: boolean;
}

function nonzeroAddress(value: unknown, name: string): Address {
  const address = requireAddress(value, name);
  if (address === ZERO_ADDRESS) throw new CodecError(`${name} must be nonzero`);
  return address;
}

function nonzeroWord(value: unknown, name: string): Hex32 {
  const word = requireWord(value, name);
  if (word === ZERO_WORD) throw new CodecError(`${name} must be nonzero`);
  return word;
}

function nonzeroUint(value: unknown, bits: number, name: string): bigint {
  const result = toUint(value, bits, name);
  if (result === 0n) throw new CodecError(`${name} must be nonzero`);
  return result;
}

function hashWords(...words: Uint8Array[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(...words)));
}

function call(selector: Hex, ...words: Uint8Array[]): Hex {
  return bytesToHex(concatBytes(hexToBytes(selector), ...words));
}

function readTargets(account: unknown, validator: unknown, adapter: unknown): DefiSessionTargets {
  const targets = {
    account: nonzeroAddress(account, "account"),
    validator: nonzeroAddress(validator, "validator"),
    adapter: nonzeroAddress(adapter, "adapter"),
  };
  if (targets.account === targets.validator || targets.account === targets.adapter) {
    throw new CodecError("account must differ from validator and adapter");
  }
  return targets;
}

function readPermission(value: unknown, targets: DefiSessionTargets, name: string): CheckedDefiSessionPermission {
  const p = readPlainObject(value, ["target", "selector"], name, "Permission");
  const target = nonzeroAddress(p.target, `${name}.target`);
  if (target === targets.account) throw new CodecError(`${name}.target must not be the account`);
  if (target === targets.validator) throw new CodecError(`${name}.target must not be the validator`);
  if (target === targets.adapter) throw new CodecError(`${name}.target must not be the adapter`);
  if (target === ENTRYPOINT) throw new CodecError(`${name}.target must not be the EntryPoint`);
  const selector = bytesToHex(requireBytes(p.selector, `${name}.selector`, 4));
  if (selector === "0x00000000") throw new CodecError(`${name}.selector must be nonzero`);
  if (ADAPTER_REFUSED_SELECTORS.includes(selector)) {
    throw new CodecError(`${name}.selector is a module lifecycle selector that the adapter never executes`);
  }
  return Object.freeze({ target, selector });
}

/**
 * Check one allowlist pair without a chain. A target must also have code that is not an EIP-7702 delegation, and
 * execution refuses a target that is an installed module of the account; neither can be checked here.
 */
export function validateDefiSessionPermission(
  permission: DefiSessionPermission, targets: DefiSessionTargets,
): CheckedDefiSessionPermission {
  const t = readPlainObject(targets, ["account", "validator", "adapter"], "targets", "DefiSessionTargets");
  return readPermission(permission, readTargets(t.account, t.validator, t.adapter), "permission");
}

/**
 * Offline preflight of `createSession`. The SDK requires `validUntil > validAfter` and a nonzero selector.
 * Supply `now` to check expiry. Checking ID reuse, installation status and target code requires chain state.
 */
export function validateDefiSessionConfig(
  config: DefiSessionConfig, context: DefiSessionContext,
): CheckedDefiSessionConfig {
  const x = readPlainObject(
    context, ["account", "validator", "adapter", "guardian", "now"], "context", "DefiSessionContext",
  );
  const targets = readTargets(x.account, x.validator, x.adapter);
  const guardian = nonzeroAddress(x.guardian, "guardian");
  if (guardian === targets.account) throw new CodecError("guardian must not be the account");

  const c = readPlainObject(
    config,
    ["id", "signer", "validAfter", "validUntil", "maxCallValue", "maxTotalWei", "maxCalls", "sponsor", "permissions"],
    "config", "SessionConfig",
  );
  const id = nonzeroWord(c.id, "id");
  const signer = nonzeroAddress(c.signer, "signer");
  if (signer === guardian) throw new CodecError("signer must not be the guardian");
  const validAfter = toUint(c.validAfter, 48, "validAfter");
  const validUntil = toUint(c.validUntil, 48, "validUntil");
  if (validUntil <= validAfter) throw new CodecError("validUntil must be later than validAfter");
  if (x.now !== undefined && validUntil <= toUint(x.now, 48, "now")) {
    throw new CodecError("validUntil has passed");
  }
  const maxCallValue = toUint(c.maxCallValue, 128, "maxCallValue");
  const maxTotalWei = toUint(c.maxTotalWei, 128, "maxTotalWei");
  if (maxCallValue > maxTotalWei) throw new CodecError("maxCallValue must not exceed maxTotalWei");
  const maxCalls = nonzeroUint(c.maxCalls, 32, "maxCalls");
  const sponsor = c.sponsor === undefined ? ZERO_ADDRESS : requireAddress(c.sponsor, "sponsor");

  const permissions = readPlainArray(c.permissions, "permissions", DEFI_SESSION_MAX_PERMISSIONS)
    .map((p, i) => readPermission(p, targets, `permissions[${i}]`));
  if (permissions.length === 0) throw new CodecError("permissions must not be empty");
  if (new Set(permissions.map((p) => p.target + p.selector)).size !== permissions.length) {
    throw new CodecError("duplicate permission");
  }
  return Object.freeze({
    id, signer, validAfter, validUntil, maxCallValue, maxTotalWei, maxCalls, sponsor,
    permissions: Object.freeze(permissions),
  });
}

/** `createSession(config)`, to be sent by the account to the validator. */
export function encodeDefiCreateSessionCalldata(config: DefiSessionConfig, context: DefiSessionContext): Hex {
  const c = validateDefiSessionConfig(config, context);
  return call(
    DEFI_SESSION_SELECTORS.createSession,
    uintWord(32), // offset of the dynamic tuple
    hexToBytes(c.id), addressWord(c.signer), uintWord(c.validAfter), uintWord(c.validUntil),
    uintWord(c.maxCallValue), uintWord(c.maxTotalWei), uintWord(c.maxCalls), addressWord(c.sponsor),
    uintWord(9 * 32), // offset of permissions within the tuple
    uintWord(c.permissions.length),
    ...c.permissions.flatMap((p) => [addressWord(p.target), bytes4Word(p.selector)]),
  );
}

/** `revokeSession(id)`, to be sent by the account to the validator. */
export function encodeDefiRevokeSessionCalldata(id: BytesLike): Hex {
  return call(DEFI_SESSION_SELECTORS.revokeSession, hexToBytes(nonzeroWord(id, "id")));
}

/** `emergencyFreeze(account)`, to be sent by the guardian. It freezes every session of the account. */
export function encodeDefiEmergencyFreezeCalldata(account: Address): Hex {
  return call(DEFI_SESSION_SELECTORS.emergencyFreeze, addressWord(nonzeroAddress(account, "account")));
}

/** `unfreeze()`, to be sent by the account. Sessions from before the freeze stay revoked. */
export function encodeDefiUnfreezeCalldata(): Hex {
  return DEFI_SESSION_SELECTORS.unfreeze;
}

/**
 * The `eth_call` data of `userOpDigest`. Use it to cross-check `defiSessionDigest`; do not sign what an RPC answers,
 * because it can answer the digest of another operation.
 */
export function encodeDefiUserOpDigestCalldata(account: Address, id: BytesLike, userOpHash: BytesLike): Hex {
  return call(
    DEFI_SESSION_SELECTORS.userOpDigest, addressWord(nonzeroAddress(account, "account")),
    hexToBytes(nonzeroWord(id, "id")), hexToBytes(requireWord(userOpHash, "userOpHash")),
  );
}

/** The `eth_call` data of `installedValidatorNs` (module type 1) or `installedHookNs` (module type 4). */
export function encodeDefiInstalledNamespaceCalldata(moduleType: 1 | 4, account: Address): Hex {
  const selector = requireModuleType(moduleType) === DEFI_SESSION_VALIDATOR_TYPE
    ? DEFI_SESSION_SELECTORS.installedValidatorNs : DEFI_SESSION_SELECTORS.installedHookNs;
  return call(selector, addressWord(nonzeroAddress(account, "account")));
}

function requireModuleType(value: unknown): 1 | 4 {
  if (value !== DEFI_SESSION_VALIDATOR_TYPE && value !== DEFI_SESSION_HOOK_TYPE) {
    throw new CodecError("moduleType must be 1 (validator) or 4 (hook)");
  }
  return value as 1 | 4;
}

function hookInstallData(guardian: unknown, account: unknown, validator: Address): Uint8Array {
  const a = nonzeroAddress(account, "account");
  const g = nonzeroAddress(guardian, "guardian");
  if (g === a) throw new CodecError("guardian must not be the account");
  if (validator === a) throw new CodecError("validator must not be the account");
  return concatBytes(Uint8Array.of(DEFI_SESSION_HOOK_TYPE), addressWord(g));
}

function moduleCall(selector: Hex, moduleType: 1 | 4, validator: Address, data: Uint8Array): Hex {
  return call(
    selector, uintWord(moduleType), addressWord(nonzeroAddress(validator, "validator")), uintWord(3 * 32),
    bytesTail(data),
  );
}

/** `installModule(1, validator, 0x01)`, a call of the account to itself. */
export function encodeDefiInstallValidatorCalldata(validator: Address): Hex {
  return moduleCall(INSTALL_MODULE, 1, validator, Uint8Array.of(DEFI_SESSION_VALIDATOR_TYPE));
}

/** `installModule(4, validator, 0x04 || abi.encode(guardian))`, a call of the account to itself. */
export function encodeDefiInstallHookCalldata(validator: Address, guardian: Address, account: Address): Hex {
  const module = nonzeroAddress(validator, "validator");
  return moduleCall(INSTALL_MODULE, 4, module, hookInstallData(guardian, account, module));
}

/** `uninstallModule(type, validator, type)`, a call of the account to itself. */
export function encodeDefiUninstallModuleCalldata(validator: Address, moduleType: 1 | 4): Hex {
  const type = requireModuleType(moduleType);
  return moduleCall(UNINSTALL_MODULE, type, validator, Uint8Array.of(type));
}

/** The two `ModuleInit` entries for `bootstrapModules` and `compute7579BootstrapPolicyHash`. */
export function buildDefiSessionModuleInits(params: {
  readonly account: Address;
  readonly validator: Address;
  readonly codeHash: BytesLike;
  readonly guardian: Address;
}): [ModuleInit, ModuleInit] {
  const p = readPlainObject(params, ["account", "validator", "codeHash", "guardian"], "params", "module inits");
  const module = nonzeroAddress(p.validator, "validator");
  const codeHash = nonzeroWord(p.codeHash, "codeHash");
  const hookData = bytesToHex(hookInstallData(p.guardian, p.account, module));
  return [
    { typeId: DEFI_SESSION_VALIDATOR_TYPE, module, codeHash, initData: "0x01" },
    { typeId: DEFI_SESSION_HOOK_TYPE, module, codeHash, initData: hookData },
  ];
}

function readState(session: unknown) {
  const s = readPlainObject(
    session, ["namespace", "validatorGeneration", "hookGeneration", "sessionRevision", "sessionId"],
    "session", "DefiSessionState",
  );
  return {
    namespace: nonzeroWord(s.namespace, "namespace"),
    validatorGeneration: nonzeroUint(s.validatorGeneration, 64, "validatorGeneration"),
    hookGeneration: nonzeroUint(s.hookGeneration, 64, "hookGeneration"),
    sessionRevision: nonzeroUint(s.sessionRevision, 64, "sessionRevision"),
    sessionId: nonzeroWord(s.sessionId, "sessionId"),
  };
}

/** `keccak256(abi.encode(ns, validatorGeneration, hookGeneration, sessionRevision, id))`. */
export function defiSessionKey(session: DefiSessionState): Hex32 {
  const s = readState(session);
  return hashWords(
    hexToBytes(s.namespace), uintWord(s.validatorGeneration), uintWord(s.hookGeneration),
    uintWord(s.sessionRevision), hexToBytes(s.sessionId),
  );
}

/** `keccak256(abi.encode(sessionKey, target, selector))`: the key of one allowlist entry in the validator. */
export function defiSessionPermissionKey(sessionKey: BytesLike, target: Address, selector: BytesLike): Hex32 {
  return hashWords(
    hexToBytes(nonzeroWord(sessionKey, "sessionKey")), addressWord(nonzeroAddress(target, "target")),
    bytes4Word(bytesToHex(requireBytes(selector, "selector", 4))),
  );
}

/**
 * The 32 bytes the session signer signs, computed as `userOpDigest` does:
 * `keccak256(0x1900 || account || keccak256(abi.encode(OP_TYPEHASH, validator, chainId, sessionKey, userOpHash)))`.
 *
 * This is not EIP-712 (`0x1901`) and not a personal message: sign the digest itself, with no prefix or further hash.
 * The operation must use nonce key 0, or the validator rejects it.
 */
export function defiSessionDigest(params: DefiSessionDigestParams): Hex32 {
  const p = readPlainObject(
    params, ["chainId", "account", "validator", "session", "userOpHash"], "params", "DefiSessionDigestParams",
  );
  const structHash = hashWords(
    hexToBytes(DEFI_SESSION_OP_TYPEHASH), addressWord(nonzeroAddress(p.validator, "validator")),
    uintWord(requireChainId(p.chainId, "chainId")),
    hexToBytes(defiSessionKey(p.session as DefiSessionState)),
    hexToBytes(requireWord(p.userOpHash, "userOpHash")),
  );
  return wrap(nonzeroAddress(p.account, "account"), structHash);
}

/**
 * `userOp.signature`: the adapter envelope, then `sessionId || r || vs`. Use `verifySecp256k1Raw` with
 * the configured signer and `defiSessionDigest` to verify signer recovery separately.
 */
export function encodeDefiSessionSignature(params: DefiSessionSignatureParams): Hex {
  const p = readPlainObject(params, ["validator", "session", "r", "vs"], "params", "DefiSessionSignatureParams");
  const validator = nonzeroAddress(p.validator, "validator");
  const s = readState(p.session);
  const r = requireBytes(p.r, "r", 32);
  const vs = requireBytes(p.vs, "vs", 32);
  decodeCompactSecp256k1(r, vs); // refuses zero or out-of-range r and s, and a high s
  return bytesToHex(concatBytes(
    hexToBytes(validator), hexToBytes(s.namespace), uintToBytes(s.validatorGeneration, 8),
    hexToBytes(s.sessionId), r, vs,
  ));
}

/**
 * The `eth_getStorageAt` slot, in the validator, of the first word of `installations[namespace][account]`.
 * Solc 0.8.28 places `installations` at slot 0. The guardian and route pins occupy subsequent words of the record.
 */
export function defiInstallationSlot(namespace: BytesLike, account: Address): Hex32 {
  const outer = hashWords(hexToBytes(nonzeroWord(namespace, "namespace")), uintWord(0));
  return hashWords(addressWord(nonzeroAddress(account, "account")), hexToBytes(outer));
}

/**
 * Unpack the word at `defiInstallationSlot`. A zero generation means that module type is not installed, and no
 * session is admitted while `frozen` is true.
 */
export function decodeDefiInstallationWord(word: BytesLike): DefiInstallationWord {
  const value = bytesToUint(requireBytes(word, "word", 32));
  const frozen = value >> 192n;
  if (frozen > 1n) throw new CodecError("word is not an installation record");
  const mask = (1n << 64n) - 1n;
  return Object.freeze({
    validatorGeneration: value & mask,
    hookGeneration: (value >> 64n) & mask,
    sessionRevision: (value >> 128n) & mask,
    frozen: frozen === 1n,
  });
}
