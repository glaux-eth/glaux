// SPDX-License-Identifier: MIT

/** Client-side calldata for stealth receive. The caller supplies public data and a pinned chain snapshot. */
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";

import { type Address, type BytesLike, type Hex, type Hex32, type UintLike, WORD_LENGTH,
  bytesToHex, concatBytes, toUint } from "./bytes.js";
import { decodeStateWord, hasDelegationPrefix } from "./commitment.js";
import { CodecError, CommitmentError } from "./errors.js";
import { type EoaSweepTransaction, erc20TransferData } from "./migration.js";
import { type SafeDestinationParams, assertNotPoisonedAddress, assertSafeDestination,
  parseDelegationDesignator } from "./preflightGuards.js";
import { glauxCloneRuntimeCode } from "./pqAccountFacts.js";
import { addressWord, bytesTail, readPlainArray, readPlainObject, requireAddress, requireBytes,
  requireWord, selectorOf, uintWord } from "./strict.js";

export const ERC6538_REGISTRY = "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538";
export const ERC5564_ANNOUNCER = "0x55649E01B5Df198D18D95b5cc5051630cfD45564";
export const ERC6538_REGISTER_KEYS_SELECTOR = selectorOf("registerKeys(uint256,bytes)");
export const ERC5564_ANNOUNCE_SELECTOR = selectorOf("announce(uint256,address,bytes,bytes)");

const META_ADDRESS_PREFIX = "st:eth:";
const SECP256K1_KEY_LENGTH = 33;
const ML_KEM_768_CIPHERTEXT_LENGTH = 1088;
const ML_KEM_768_COEFFICIENTS_LENGTH = 1152;
const ML_KEM_Q = 3329;
const ERC5564_META_ADDRESS_LENGTH = 2 * SECP256K1_KEY_LENGTH;
const ERC8441_META_ADDRESS_LENGTH = ERC5564_META_ADDRESS_LENGTH + ML_KEM_768_COEFFICIENTS_LENGTH + 32;

export interface StealthMetaAddress {
  readonly schemeId: bigint;
  readonly stealthMetaAddress: Hex;
}

export interface StealthCall {
  readonly target: Address;
  readonly value: 0n;
  readonly data: Hex;
}

function positiveUint(value: unknown, name: string): bigint {
  const parsed = toUint(value, 256, name);
  if (parsed === 0n) throw new CodecError(`${name} must be greater than zero`);
  return parsed;
}

function readMetaAddressBytes(uriOrBytes: unknown): Uint8Array {
  const payload = typeof uriOrBytes === "string" && uriOrBytes.startsWith(META_ADDRESS_PREFIX)
    ? uriOrBytes.slice(META_ADDRESS_PREFIX.length) : uriOrBytes;
  return requireBytes(payload, "stealthMetaAddress");
}

function validateMetaAddress(bytes: Uint8Array, schemeId: bigint): void {
  if (bytes.length === 0) throw new CodecError("stealthMetaAddress must not be empty");
  if (schemeId !== 1n && schemeId !== 3n) return;
  const expectedLength = schemeId === 1n ? ERC5564_META_ADDRESS_LENGTH : ERC8441_META_ADDRESS_LENGTH;
  if (bytes.length !== expectedLength) {
    throw new CodecError(`stealthMetaAddress for scheme ${schemeId} must be ${expectedLength} bytes`);
  }
  try {
    secp256k1.Point.fromBytes(bytes.subarray(0, SECP256K1_KEY_LENGTH));
    secp256k1.Point.fromBytes(bytes.subarray(SECP256K1_KEY_LENGTH, ERC5564_META_ADDRESS_LENGTH));
  } catch (cause) {
    throw new CodecError("stealthMetaAddress must contain two valid compressed secp256k1 public keys", { cause });
  }
  if (schemeId === 3n) {
    // FIPS 203 §7.2 checks the packed 12-bit coefficients. The trailing 32-byte rho seed is unrestricted.
    const key = bytes.subarray(ERC5564_META_ADDRESS_LENGTH);
    for (let i = 0; i < ML_KEM_768_COEFFICIENTS_LENGTH; i += 3) {
      const b1 = key[i + 1]!;
      const c0 = key[i]! | ((b1 & 0x0f) << 8);
      const c1 = (b1 >> 4) | (key[i + 2]! << 4);
      if (c0 >= ML_KEM_Q || c1 >= ML_KEM_Q) {
        throw new CodecError(`stealthMetaAddress ML-KEM-768 encapsulation key coefficients must be less than ${ML_KEM_Q}`);
      }
    }
  }
}

/** Parse a URI or raw bytes. Supply the registry's scheme ID for schemes whose layout is unknown to the SDK. */
export function parseStealthMetaAddress(uriOrBytes: string | Uint8Array, schemeId?: UintLike): StealthMetaAddress {
  const bytes = readMetaAddressBytes(uriOrBytes);
  const scheme = schemeId === undefined
    ? (bytes.length === ERC8441_META_ADDRESS_LENGTH ? 3n : 1n)
    : positiveUint(schemeId, "schemeId");
  validateMetaAddress(bytes, scheme);
  return Object.freeze({ schemeId: scheme, stealthMetaAddress: bytesToHex(bytes) });
}

function encodeRegisterKeysCalldata(scheme: bigint, bytes: Uint8Array): Hex {
  // The bytes tail follows the two static words of the argument head.
  const argumentsHex = bytesToHex(concatBytes(uintWord(scheme), uintWord(2 * WORD_LENGTH), bytesTail(bytes)));
  return `${ERC6538_REGISTER_KEYS_SELECTOR}${argumentsHex.slice(2)}`;
}

/** Publish a public meta-address with an ordinary zero-value account call. */
export function encodeErc6538RegisterKeysCall(
  schemeId: UintLike, stealthMetaAddress: string | Uint8Array, registry: Address = ERC6538_REGISTRY,
): StealthCall {
  const target = assertSafeDestination({ destination: registry });
  const scheme = positiveUint(schemeId, "schemeId");
  const bytes = readMetaAddressBytes(stealthMetaAddress);
  validateMetaAddress(bytes, scheme);
  return Object.freeze({ target, value: 0n, data: encodeRegisterKeysCalldata(scheme, bytes) });
}

/** Encode `registerKeys(schemeId, 0x)` to clear the caller's ERC-6538 entry for a scheme. */
export function encodeClearStealthMetaAddressCalldata(schemeId: UintLike): Hex {
  return encodeRegisterKeysCalldata(positiveUint(schemeId, "schemeId"), new Uint8Array(0));
}

/** Build a zero-value call to retire the caller's stealth meta-address for a scheme. */
export function buildClearStealthMetaAddressCall(
  schemeId: UintLike, registry: Address = ERC6538_REGISTRY,
): StealthCall {
  const target = assertSafeDestination({ destination: registry });
  if (target === "0xfffffffffffffffffffffffffffffffffffffffe") {
    throw new CommitmentError("registry must not be the EIP-7708 sentinel address");
  }
  return Object.freeze({ target, value: 0n, data: encodeClearStealthMetaAddressCalldata(schemeId) });
}

/** Encode an announcement with caller-supplied scheme data and a view tag in the first metadata byte. */
export function encodeErc5564AnnounceCall(
  schemeId: UintLike, stealthAddress: Address, ephemeralPubKey: BytesLike, metadata: BytesLike,
  announcer: Address = ERC5564_ANNOUNCER,
): StealthCall {
  const target = assertSafeDestination({ destination: announcer });
  const recipient = assertSafeDestination({ destination: stealthAddress });
  const scheme = positiveUint(schemeId, "schemeId");
  const key = requireBytes(ephemeralPubKey, "ephemeralPubKey");
  const meta = requireBytes(metadata, "metadata");
  if (key.length === 0) throw new CodecError("ephemeralPubKey must not be empty");
  if (scheme === 1n || scheme === 3n) {
    const expected = SECP256K1_KEY_LENGTH + (scheme === 3n ? ML_KEM_768_CIPHERTEXT_LENGTH : 0);
    if (key.length !== expected) {
      throw new CodecError(`ephemeralPubKey for scheme ${scheme} must be ${expected} bytes`);
    }
    try {
      secp256k1.Point.fromBytes(key.subarray(0, SECP256K1_KEY_LENGTH));
    } catch (cause) {
      throw new CodecError("ephemeralPubKey must start with a valid compressed secp256k1 public key", { cause });
    }
  }
  if (meta.length === 0) throw new CodecError("metadata must include a view tag");
  const keyTail = bytesTail(key);
  const offset = 4 * WORD_LENGTH;
  const argumentsHex = bytesToHex(concatBytes(
    uintWord(scheme), addressWord(recipient), uintWord(offset), uintWord(offset + keyTail.length), keyTail, bytesTail(meta),
  ));
  return Object.freeze({ target, value: 0n, data: `${ERC5564_ANNOUNCE_SELECTOR}${argumentsHex.slice(2)}` });
}

export interface PlanStealthReceiveSweepParams {
  readonly stealthAddress: Address;
  /** Raw code from the stealth address at the pinned block. Must be empty. */
  readonly stealthCode: BytesLike;
  readonly destination: Address;
  /** The user's independently verified vault address, from their saved vault or verified migration. */
  readonly expectedDestination: Address;
  readonly destinationCode: BytesLike;
  /** The return from `state()` at the destination. */
  readonly destinationState: BytesLike;
  /** Expected implementation address and runtime hash from the trusted deployment. */
  readonly implementation: Address;
  readonly expectedImplementationCodeHash: Hex32;
  readonly implementationCode: BytesLike;
  /** Raw code at the address named by an EIP-7851 designator. Required for that destination only. */
  readonly destinationDelegateCode?: BytesLike;
  /** Caller-confirmed network activation at the pinned block. Required for an EIP-7851 destination. */
  readonly eip7851Active?: boolean;
  readonly knownL1Contracts?: readonly Address[];
  readonly references?: readonly Address[];
  /** Positive ETH amount to send last. Leave enough in the source to pay for all transaction fees. */
  readonly nativeValueWei?: UintLike;
  readonly erc20Transfers?: readonly { readonly token: Address; readonly tokenCode: BytesLike; readonly amount: UintLike }[];
}

export interface StealthReceiveSweepPlan {
  readonly source: Address;
  readonly destination: Address;
  readonly transactions: readonly EoaSweepTransaction[];
}

const SWEEP_FIELDS = [
  "stealthAddress", "stealthCode", "destination", "expectedDestination", "destinationCode", "destinationState",
  "implementation", "expectedImplementationCodeHash", "implementationCode", "destinationDelegateCode", "eip7851Active",
  "knownL1Contracts", "references", "nativeValueWei", "erc20Transfers",
] satisfies readonly (keyof PlanStealthReceiveSweepParams)[];

/** Plan unsigned transactions from an undelegated stealth EOA. Read all code and state at one trusted block. */
export function planStealthReceiveSweep(params: PlanStealthReceiveSweepParams): StealthReceiveSweepPlan {
  const fields = readPlainObject(params, SWEEP_FIELDS, "params", "a stealth receive sweep");
  const knownL1Contracts = fields.knownL1Contracts as SafeDestinationParams["knownL1Contracts"];
  const aliases = knownL1Contracts === undefined ? {} : { knownL1Contracts };
  const source = assertSafeDestination({ destination: requireAddress(fields.stealthAddress, "stealthAddress"), ...aliases });
  const sourceCode = requireBytes(fields.stealthCode, "stealthCode");
  if (sourceCode.length !== 0) {
    const designator = parseDelegationDesignator(sourceCode);
    if (designator.kind === "eip7851") {
      throw new CommitmentError("Stealth source has retired ECDSA authority (0xef0101)");
    }
    throw new CommitmentError("Stealth source must have empty code to sign a legacy sweep");
  }
  const destination = assertNotPoisonedAddress({
    candidate: requireAddress(fields.destination, "destination"),
    expected: requireAddress(fields.expectedDestination, "expectedDestination"),
    ...(fields.references === undefined ? {} : { references: fields.references as readonly Address[] }),
  });
  assertSafeDestination({ destination, ...aliases });
  if (source === destination) throw new CommitmentError("Stealth source and vault must differ");

  const implementation = assertSafeDestination({ destination: requireAddress(fields.implementation, "implementation"), ...aliases });
  const implementationCode = requireBytes(fields.implementationCode, "implementationCode");
  const implementationPin = requireWord(fields.expectedImplementationCodeHash, "expectedImplementationCodeHash");
  if (implementationCode.length === 0 || hasDelegationPrefix(implementationCode) ||
      bytesToHex(keccak_256(implementationCode)) !== implementationPin) {
    throw new CommitmentError("Glaux implementation code does not match the runtime pin");
  }
  const cloneCode = glauxCloneRuntimeCode(implementation);
  const destinationCode = bytesToHex(requireBytes(fields.destinationCode, "destinationCode"));
  const designator = parseDelegationDesignator(destinationCode);
  const state = decodeStateWord(requireWord(fields.destinationState, "destinationState"));
  if (!state.anchored || state.lock || state.upgraded || state.reserved !== 0) {
    throw new CommitmentError("Vault state must be initialized, unlocked and on the pinned core");
  }
  if (designator.kind === "eip7851") {
    if (fields.eip7851Active !== true || !state.modePq) {
      throw new CommitmentError("A draft EIP-7851 vault requires network activation and initialized PQ mode");
    }
    const delegate = assertSafeDestination({ destination: designator.delegate, ...aliases });
    const delegateCode = bytesToHex(requireBytes(fields.destinationDelegateCode, "destinationDelegateCode"));
    if (delegate === destination || delegate === source || delegate === implementation || delegateCode !== cloneCode) {
      throw new CommitmentError("EIP-7851 vault must delegate to a Glaux anchor clone of the pinned implementation");
    }
  } else if (destinationCode !== cloneCode) {
    throw new CommitmentError("Vault code must match the Glaux clone runtime of the pinned implementation");
  }

  const items = fields.erc20Transfers === undefined ? [] : readPlainArray(fields.erc20Transfers, "erc20Transfers", 256);
  const seen = new Set<Address>();
  const transactions: EoaSweepTransaction[] = items.map((item, index) => {
    const name = `erc20Transfers[${index}]`;
    const entry = readPlainObject(item, ["token", "tokenCode", "amount"], name, "an ERC-20 transfer");
    const token = requireAddress(entry.token, `${name}.token`);
    const tokenCode = requireBytes(entry.tokenCode, `${name}.tokenCode`);
    assertSafeDestination({ destination: token, destinationCode: tokenCode, ...aliases });
    if (tokenCode.length === 0 || token === source || token === destination) {
      throw new CommitmentError(`${name}.token must identify a separate deployed token contract`);
    }
    if (seen.has(token)) throw new CodecError(`${name}.token is listed twice`);
    seen.add(token);
    const amount = positiveUint(entry.amount, `${name}.amount`);
    return Object.freeze({ from: source, to: token, value: 0n, data: erc20TransferData(destination, amount) });
  });
  if (fields.nativeValueWei !== undefined) {
    const value = positiveUint(fields.nativeValueWei, "nativeValueWei");
    transactions.push(Object.freeze({ from: source, to: destination, value, data: "0x" }));
  }
  if (transactions.length === 0) throw new CodecError("At least one transfer is required");
  return Object.freeze({ source, destination, transactions: Object.freeze(transactions) });
}
