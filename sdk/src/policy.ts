// SPDX-License-Identifier: MIT

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address, type BytesLike, type Hex32, type UintLike,
  WORD_LENGTH, bytesToHex, concatBytes, toBytes, toHex, toUint, uintToBytes, utf8ToBytes,
} from "./bytes.js";
import { CodecError } from "./errors.js";
import { abiAddressWord, abiBytesTail, abiUintWord, requireRecord } from "./support.js";

/** A canonical 20-byte address in hex or byte array form. */
export type AddressLike = Address | Uint8Array;

/** One installation in the ordered bootstrap call to the ERC-7579 adapter. */
export interface ModuleInit {
  readonly typeId: UintLike;
  readonly module: BytesLike;
  readonly codeHash: BytesLike;
  readonly initData: BytesLike;
}

/** Fields committed by the compact singleton. keysHash is the hash of the complete keys blob. */
export interface CompactPolicy {
  readonly verifier: BytesLike;
  readonly verifierCodeHash: BytesLike;
  readonly suiteId: UintLike;
  readonly keysHash: BytesLike;
  readonly verifierGas: UintLike;
  readonly validAfter: UintLike;
  readonly validUntil: UintLike;
  readonly domainTag: BytesLike;
}

const COMPACT_POLICY_TYPEHASH = keccak_256(utf8ToBytes(
  "GlauxCompactPolicyV2(address verifier,bytes32 verifierCodeHash,uint8 suiteId,bytes32 keysHash,uint32 verifierGas,uint40 validAfter,uint40 validUntil,bytes32 domainTag)",
));
const MODULE_ACTIVATION_SPACE_TAG = keccak_256(utf8ToBytes("glaux.module.activation.space.v1"));

function selector(signature: string) {
  return bytesToHex(keccak_256(utf8ToBytes(signature)).subarray(0, 4));
}

export const COMPACT_V2_SELECTORS = Object.freeze({
  SEL_ENROLL_POLICY: selector("enrollPolicy((address,uint8,uint32,uint40,uint40,bytes32,bytes32,bytes32),bytes)"),
  SEL_ENROLL_AND_SPEND: selector("glaux.enrollAndSpend.v2"),
  SEL_COMPACT_SPEND: selector("glaux.compactSpend.v1"),
  SEL_COMPACT_EXEC4337: selector("glaux.compactExec4337.v1"),
});

function uintWord(value: UintLike, bits: number, name: string): Uint8Array {
  return uintToBytes(toUint(value, bits, name), WORD_LENGTH, name);
}

// abi.encode(string domain, ...staticWords) places the dynamic string after the full head.
function domainHash(domain: string, ...staticWords: Uint8Array[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(
    abiUintWord((1 + staticWords.length) * WORD_LENGTH, "domain offset"),
    ...staticWords,
    abiBytesTail(utf8ToBytes(domain), "domain"),
  )));
}

function hashModuleInits(inits: readonly ModuleInit[]): Uint8Array {
  if (!Array.isArray(inits)) throw new CodecError("inits must be an array");
  const inner = keccak_256.create();
  inner.update(abiUintWord(WORD_LENGTH, "array offset"));
  inner.update(abiUintWord(inits.length, "array length"));

  // Each element offset starts at the word immediately after the array length.
  let offset = inits.length * WORD_LENGTH;
  const tuples: Uint8Array[] = [];
  for (const init of inits) {
    requireRecord(init, "init");
    const tuple = concatBytes(
      abiUintWord(init.typeId, "typeId"),
      abiAddressWord(init.module, "module"),
      toBytes(init.codeHash, "codeHash", WORD_LENGTH),
      abiUintWord(4 * WORD_LENGTH, "initData offset"),
      abiBytesTail(toBytes(init.initData, "initData"), "initData"),
    );
    inner.update(abiUintWord(offset, "tuple offset"));
    tuples.push(tuple);
    offset += tuple.length;
  }
  for (const tuple of tuples) inner.update(tuple);
  return inner.digest();
}

/** Hash the Solidity ABI encoding of the bootstrap domain, salt and hash of abi.encode(inits). */
export function compute7579BootstrapPolicyHash(salt: BytesLike, inits: readonly ModuleInit[]): Hex32 {
  return domainHash("glaux.7579.bootstrap.v1", toBytes(salt, "salt", WORD_LENGTH), hashModuleInits(inits));
}

/** Derive the active adapter namespace from the account mode, module epoch, and initial policy slot. */
export function compute7579Namespace(isPq: boolean, epoch: UintLike, policyHash: BytesLike): Hex32 {
  if (typeof isPq !== "boolean") throw new CodecError("isPq must be a boolean");
  return domainHash("erc7579.glaux.v1",
    abiUintWord(isPq ? 1 : 0, "isPq"), uintWord(epoch, 32, "epoch"), toBytes(policyHash, "policyHash", WORD_LENGTH),
  );
}

/**
 * Compute the initial policy commitment for a migrated account.
 * The opening MUST derive from a fresh 256-bit random secret unique to the account and chain.
 * Keep the opening secret until migration is final on that chain.
 */
export function computeModuleActivationCommitment(chainId: UintLike, account: AddressLike, opening: BytesLike): Hex32 {
  return domainHash(
    "glaux.module.activation.v1",
    abiUintWord(chainId, "chainId"),
    abiAddressWord(account, "account"),
    toBytes(opening, "opening", WORD_LENGTH),
  );
}

/** Derive the storage key for a module epoch in the migrated branch of GlauxActivation.space. */
export function computeModuleActivationSpace(epoch: UintLike, opening: BytesLike): Hex32 {
  return bytesToHex(keccak_256(concatBytes(
    MODULE_ACTIVATION_SPACE_TAG,
    uintWord(epoch, 32, "epoch"),
    toBytes(opening, "opening", WORD_LENGTH),
  )));
}

/**
 * Derive the opening for the ordered bootstrap call on a migrated account.
 * The salt MUST be a fresh 256-bit random secret unique to the account and chain.
 * The salt and opening MUST NOT be published before migration is final on that chain.
 */
export function compute7579BootstrapOpeningV2(salt: BytesLike, inits: readonly ModuleInit[]): Hex32 {
  return domainHash("glaux.7579.bootstrap.v2", toBytes(salt, "salt", WORD_LENGTH), hashModuleInits(inits));
}

/**
 * Derive the bootstrap opening and the initial policy hash to sign for a migrated account.
 * The salt MUST be a fresh 256-bit random secret unique to the account and chain.
 * The salt and opening MUST NOT be published before migration is final on that chain.
 */
export function compute7579MigratedBootstrapPolicyHash(
  chainId: UintLike, account: AddressLike, salt: BytesLike, inits: readonly ModuleInit[],
): { opening: Hex32; policyHash: Hex32 } {
  const opening = compute7579BootstrapOpeningV2(salt, inits);
  return { opening, policyHash: computeModuleActivationCommitment(chainId, account, opening) };
}

/** Derive the migrated adapter namespace from the module epoch, initial policy slot, and opening. */
export function compute7579NamespaceV2(epoch: UintLike, policyHash: BytesLike, opening: BytesLike): Hex32 {
  return domainHash(
    "erc7579.glaux.v2",
    uintWord(epoch, 32, "epoch"),
    toBytes(policyHash, "policyHash", WORD_LENGTH),
    toBytes(opening, "opening", WORD_LENGTH),
  );
}

/** Compute the CompactModuleV2 policy commitment using the singleton's Solidity field order and widths. */
export function computeCompactPolicyHash(policy: CompactPolicy): Hex32 {
  requireRecord(policy, "policy");
  return bytesToHex(keccak_256(concatBytes(
    COMPACT_POLICY_TYPEHASH,
    abiAddressWord(policy.verifier, "verifier"),
    toBytes(policy.verifierCodeHash, "verifierCodeHash", WORD_LENGTH),
    uintWord(policy.suiteId, 8, "suiteId"),
    toBytes(policy.keysHash, "keysHash", WORD_LENGTH),
    uintWord(policy.verifierGas, 32, "verifierGas"),
    uintWord(policy.validAfter, 40, "validAfter"),
    uintWord(policy.validUntil, 40, "validUntil"),
    toBytes(policy.domainTag, "domainTag", WORD_LENGTH),
  )));
}

/** Encode abi.encode(Policy, bytes) in CompactModuleV2 struct order, without a selector. */
export function encodeCompactEnrollment(policy: CompactPolicy, blob: BytesLike): Uint8Array {
  requireRecord(policy, "policy");
  const keys = toBytes(blob, "blob");
  const keysHash = toHex(policy.keysHash, "keysHash", WORD_LENGTH);
  if (bytesToHex(keccak_256(keys)) !== keysHash) throw new CodecError("blob does not hash to keysHash");
  return concatBytes(
    abiAddressWord(policy.verifier, "verifier"),
    uintWord(policy.suiteId, 8, "suiteId"),
    uintWord(policy.verifierGas, 32, "verifierGas"),
    uintWord(policy.validAfter, 40, "validAfter"),
    uintWord(policy.validUntil, 40, "validUntil"),
    toBytes(policy.verifierCodeHash, "verifierCodeHash", WORD_LENGTH),
    toBytes(keysHash, "keysHash", WORD_LENGTH),
    toBytes(policy.domainTag, "domainTag", WORD_LENGTH),
    abiUintWord(9 * WORD_LENGTH, "blob offset"),
    abiBytesTail(keys, "blob"),
  );
}
