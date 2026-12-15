// SPDX-License-Identifier: MIT

/**
 * Post-quantum account facts: the `IPostQuantumAccount` interface and the two read-only Glaux contracts that state it,
 * `GlauxPqAccountFactsLens` and `GlauxPqAccountFactsShim`.
 *
 * Credit. `IPostQuantumAccount`, its ERC-165 identifier `0xe8c2c2bc`, the six facts and the order of the labels follow
 * ERCs PR 2327 (Post-Quantum Account Facts).
 * The account-facts reader in stealth-receive is by Sirius (@siriusthemaster).
 *
 * Both contracts read a Glaux account through its two getters, `isPqMode()` and `pqRoot()`, and state:
 *
 *     | state                               | pqScheme          | pqKeyCommitment | classicalAuthorities | upgradeAuthorities |
 *     | ----------------------------------- | ----------------- | --------------- | -------------------- | ------------------ |
 *     | pqMode (PQ-only birth, or migrated) | SLH-DSA-SHA2-128s | root            | []                   | [account]          |
 *     | not pqMode, root != 0 (reserve)     | SLH-DSA-SHA2-128s | root            | [account]            | [account]          |
 *     | not pqMode, root == 0               | ""                | 0               | [account]            | []                 |
 *
 * `pqKeyIndex` is always zero and `classicalCosigners` always empty. A dormant reserve leaves the curve keys able to
 * spend, so its account is `classical` until MIGRA executes. A native PQ-only birth and a migrated account state the
 * same facts.
 *
 * Everything here is offline: calldata and return data of every view of the lens and of the shim, with canonical ABI
 * decoding only (exact lengths, zero padding, booleans and enums in range, canonical offsets, no trailing bytes), the
 * labelling rule, and a classification of facts and of account code. Malformed input is a `CodecError`. Inputs are
 * read as plain data only, and every structured output is deeply frozen. Nothing here signs, sends or reads the chain.
 */

import { type Address, type BytesLike, type Hex, type Hex32, type UintLike, WORD_LENGTH, bytesToHex, concatBytes, toUint, utf8ToBytes } from "./bytes.js";
import { cloneRuntime } from "./commitment.js";
import { CodecError } from "./errors.js";
import {
  type DelegationPrefix, DELEGATION_DESIGNATOR_LENGTH, EIP7702_DELEGATION_PREFIX, parseDelegationDesignator,
} from "./preflightGuards.js";
import {
  AbiReader,
  addressWord,
  bytes32Word,
  bytes4Word,
  bytesTail,
  hashText,
  paddedLength,
  readPlainArray,
  readPlainObject,
  requireAddress,
  requireBytes,
  requireWord,
  selectorOf,
  uintWord,
} from "./strict.js";

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------

/** `PQ_ACCOUNT_INTERFACE_ID`: the ERC-165 id of `IPostQuantumAccount`, the XOR of its six selectors. */
export const PQ_ACCOUNT_INTERFACE_ID: Hex = "0xe8c2c2bc";
/** The ERC-165 id of ERC-165 itself, `supportsInterface(bytes4)`. */
export const ERC165_INTERFACE_ID: Hex = "0x01ffc9a7";
/** `PQ_SCHEME`: the FIPS 205 parameter set behind every Glaux post-quantum root. */
export const PQ_ACCOUNT_SCHEME = "SLH-DSA-SHA2-128s";
/** `PROBE_GAS`: the gas given to each getter read of the account. */
export const PQ_ACCOUNT_PROBE_GAS = 100_000;
/** `PROBE_GAS_FLOOR`: below this gas left before a read, the lens and the shim revert with `ProbeGasTooLow()`. */
export const PQ_ACCOUNT_PROBE_GAS_FLOOR = 110_000;
/** `EIP7702_PREFIX`: the first three bytes of an EIP-7702 delegation designator. */
export const PQ_ACCOUNT_EIP7702_PREFIX: Hex = EIP7702_DELEGATION_PREFIX;
/** The length of an EIP-7702 delegation designator: the prefix and an address. */
export const PQ_ACCOUNT_EIP7702_CODE_LENGTH = DELEGATION_DESIGNATOR_LENGTH;

/** The ABI tuple of `GlauxPqAccountFactsLens.PqAccountFacts`. */
export const PQ_ACCOUNT_FACTS_TUPLE_ABI = "(string,bytes32,uint256,address[],address[],address[])";

function selectorsOf<K extends string>(signatures: Readonly<Record<K, string>>): Readonly<Record<K, Hex>> {
  const keys = Object.keys(signatures) as K[];
  const entries = keys.map((key) => [key, selectorOf(signatures[key])] as const);
  return Object.freeze(Object.fromEntries(entries) as Record<K, Hex>);
}

/** The six functions of `IPostQuantumAccount`. */
export const PQ_ACCOUNT_SIGNATURES = Object.freeze({
  pqScheme: "pqScheme()",
  pqKeyCommitment: "pqKeyCommitment()",
  pqKeyIndex: "pqKeyIndex()",
  classicalAuthorities: "classicalAuthorities()",
  classicalCosigners: "classicalCosigners()",
  upgradeAuthorities: "upgradeAuthorities()",
} as const);

/** The name of a function of `IPostQuantumAccount`. */
export type PqAccountFunction = keyof typeof PQ_ACCOUNT_SIGNATURES;

/** The selector of each function of `IPostQuantumAccount`. */
export const PQ_ACCOUNT_SELECTORS: Readonly<Record<PqAccountFunction, Hex>> = selectorsOf(PQ_ACCOUNT_SIGNATURES);

/** Every view of `GlauxPqAccountFactsLens` and of `GlauxPqAccountFactsShim`. */
export const PQ_ACCOUNT_FACTS_SIGNATURES = Object.freeze({
  ...PQ_ACCOUNT_SIGNATURES,
  supportsInterface: "supportsInterface(bytes4)",
  GLAUX_IMPLEMENTATION: "GLAUX_IMPLEMENTATION()",
  ACCOUNT: "ACCOUNT()",
  factsOf: "factsOf(address)",
  labelOf: "labelOf(address)",
  labelFacts: `labelFacts(address,${PQ_ACCOUNT_FACTS_TUPLE_ABI})`,
} as const);

/** The name of a view of the lens or of the shim. */
export type PqAccountFactsMethod = keyof typeof PQ_ACCOUNT_FACTS_SIGNATURES;

/** The selector of each view of the lens and of the shim. */
export const PQ_ACCOUNT_FACTS_SELECTORS: Readonly<Record<PqAccountFactsMethod, Hex>> = selectorsOf(PQ_ACCOUNT_FACTS_SIGNATURES);

/** The views of `GlauxPqAccountFactsLens`. */
export const PQ_ACCOUNT_FACTS_LENS_METHODS: readonly PqAccountFactsMethod[] = Object.freeze([
  "GLAUX_IMPLEMENTATION",
  "factsOf",
  "labelOf",
  "labelFacts",
] as const);

/** The views of `GlauxPqAccountFactsShim`. */
export const PQ_ACCOUNT_FACTS_SHIM_METHODS: readonly PqAccountFactsMethod[] = Object.freeze([
  "pqScheme",
  "pqKeyCommitment",
  "pqKeyIndex",
  "classicalAuthorities",
  "classicalCosigners",
  "upgradeAuthorities",
  "supportsInterface",
  "GLAUX_IMPLEMENTATION",
  "ACCOUNT",
] as const);

/** A view that takes no argument: its calldata is its selector alone. */
export type PqAccountFactsNoArgMethod = PqAccountFunction | "GLAUX_IMPLEMENTATION" | "ACCOUNT";

const NO_ARG_METHODS: readonly string[] = [...Object.keys(PQ_ACCOUNT_SIGNATURES), "GLAUX_IMPLEMENTATION", "ACCOUNT"];

/** The custom errors of the lens and of the shim. */
export const PQ_ACCOUNT_FACTS_ERROR_SIGNATURES = Object.freeze({
  UnsupportedAccount: "UnsupportedAccount()",
  ProbeGasTooLow: "ProbeGasTooLow()",
} as const);

/** The name of a custom error of the lens or of the shim. */
export type PqAccountFactsError = keyof typeof PQ_ACCOUNT_FACTS_ERROR_SIGNATURES;

/** The selector of each custom error. */
export const PQ_ACCOUNT_FACTS_ERROR_SELECTORS: Readonly<Record<PqAccountFactsError, Hex>> = selectorsOf(
  PQ_ACCOUNT_FACTS_ERROR_SIGNATURES,
);

/** The event of `IPostQuantumAccount`. Glaux never emits it: it emits its own configuration events. */
export const PQ_ACCOUNT_EVENT_SIGNATURES = Object.freeze({
  PQKeyRotated: "PQKeyRotated(uint256,bytes32)",
} as const);

/** The topic0 of each event of `IPostQuantumAccount`. */
export const PQ_ACCOUNT_EVENT_TOPICS: Readonly<Record<keyof typeof PQ_ACCOUNT_EVENT_SIGNATURES, Hex32>> = Object.freeze({
  PQKeyRotated: hashText(PQ_ACCOUNT_EVENT_SIGNATURES.PQKeyRotated),
});

/** The labels of `PqAccountLabel`, at the index of their enum value. */
export const PQ_ACCOUNT_LABELS = Object.freeze([
  "not-stated",
  "classical",
  "upgradeable-by-others",
  "hybrid",
  "post-quantum-only",
] as const);

/** A label of ERCs PR 2327. */
export type PqAccountLabel = (typeof PQ_ACCOUNT_LABELS)[number];

const ZERO_WORD_HEX: Hex32 = `0x${"00".repeat(WORD_LENGTH)}`;
const FACTS_HEAD_LENGTH = 6 * WORD_LENGTH;

// ---------------------------------------------------------------------------------------------------------------
// Types.
// ---------------------------------------------------------------------------------------------------------------

/** The six facts, in canonical form. */
export interface PqAccountFacts {
  readonly pqScheme: string;
  readonly pqKeyCommitment: Hex32;
  readonly pqKeyIndex: bigint;
  readonly classicalAuthorities: readonly Address[];
  readonly classicalCosigners: readonly Address[];
  readonly upgradeAuthorities: readonly Address[];
}

/** The six facts as input. Every field is required. */
export interface PqAccountFactsParams {
  readonly pqScheme: string;
  readonly pqKeyCommitment: BytesLike;
  readonly pqKeyIndex: UintLike;
  readonly classicalAuthorities: readonly string[];
  readonly classicalCosigners: readonly string[];
  readonly upgradeAuthorities: readonly string[];
}

/** The value each view returns, decoded. */
export interface PqAccountFactsReturnValues {
  readonly pqScheme: string;
  readonly pqKeyCommitment: Hex32;
  readonly pqKeyIndex: bigint;
  readonly classicalAuthorities: readonly Address[];
  readonly classicalCosigners: readonly Address[];
  readonly upgradeAuthorities: readonly Address[];
  readonly supportsInterface: boolean;
  readonly GLAUX_IMPLEMENTATION: Address;
  readonly ACCOUNT: Address;
  readonly factsOf: PqAccountFacts;
  readonly labelOf: PqAccountLabel;
  readonly labelFacts: PqAccountLabel;
}

/** The value each view returns, as input to its encoder. */
export interface PqAccountFactsReturnInputs {
  readonly pqScheme: string;
  readonly pqKeyCommitment: BytesLike;
  readonly pqKeyIndex: UintLike;
  readonly classicalAuthorities: readonly string[];
  readonly classicalCosigners: readonly string[];
  readonly upgradeAuthorities: readonly string[];
  readonly supportsInterface: boolean;
  readonly GLAUX_IMPLEMENTATION: string;
  readonly ACCOUNT: string;
  readonly factsOf: PqAccountFactsParams;
  readonly labelOf: PqAccountLabel | number;
  readonly labelFacts: PqAccountLabel | number;
}

/** A decoded call of a view of the lens or of the shim. */
export type PqAccountFactsCall =
  | { readonly method: PqAccountFactsNoArgMethod }
  | { readonly method: "supportsInterface"; readonly interfaceId: Hex }
  | { readonly method: "factsOf" | "labelOf"; readonly account: Address }
  | { readonly method: "labelFacts"; readonly account: Address; readonly facts: PqAccountFacts };

/**
 * The Glaux state that the facts state.
 *
 * - `post-quantum-only`: PQ mode over a root. A native PQ-only birth and an account after MIGRA state the same facts.
 * - `classical-with-reserve`: a dormant post-quantum reserve; the curve keys still spend.
 * - `classical-only`: no reserve, including a clone that was never initialized.
 * - `unrecognized`: facts that no Glaux account states, such as those of another `IPostQuantumAccount`.
 */
export type PqAccountMode = "post-quantum-only" | "classical-with-reserve" | "classical-only" | "unrecognized";

/** The kind of raw code at an address. EIP-7851 classification describes the draft format. */
export type PqAccountCodeKind =
  | "no-code" | "eip7702-delegation" | "eip7851-delegation" | "glaux-clone" | "foreign-glaux-clone" | "other";

/**
 * What the lens does with code of that kind: `classical` for a delegation designator, `not-stated` for anything that
 * is not a clone of the pinned implementation, and `reads-getters` for a clone of it.
 */
export type PqAccountLensOutcome = "classical" | "not-stated" | "reads-getters";

/** The classification of the code at an address against a pinned implementation. */
export interface PqAccountCodeSummary {
  readonly kind: PqAccountCodeKind;
  /** The pinned implementation. */
  readonly implementation: Address;
  /** The implementation a Glaux clone delegates to, or `null` for code that is not a Glaux clone. */
  readonly cloneImplementation: Address | null;
  /** The delegate of a valid EIP-7702 or EIP-7851 designator, or `null`. */
  readonly delegate: Address | null;
  readonly delegationPrefix: DelegationPrefix;
  /** The protocol-level ECDSA root described by a valid designator. `null` makes no claim for other code. */
  readonly hasActiveEcdsaRoot: boolean | null;
  /** The network must activate draft EIP-7851 for the designator to have effect. */
  readonly requiresEip7851Activation: boolean;
  /**
   * The code is exactly the clone runtime of the pinned implementation, so its code hash is the `CLONE_CODE_HASH` of
   * a lens or shim pinned to that implementation. The lens also requires that the implementation code be unchanged
   * since the lens was deployed, which only the chain can tell.
   */
  readonly matchesPinnedImplementation: boolean;
  readonly lensOutcome: PqAccountLensOutcome;
}

/** The parameters of `classifyPqAccountFacts`. `code` and `implementation` go together. */
export interface ClassifyPqAccountFactsParams {
  readonly account: string;
  readonly facts: PqAccountFactsParams;
  readonly code?: BytesLike;
  readonly implementation?: string;
}

/** A structured summary of the facts of one account. */
export interface PqAccountFactsSummary {
  readonly account: Address;
  /** The label of `labelFacts(account, facts)`. */
  readonly label: PqAccountLabel;
  /** The enum value of `label`. */
  readonly labelValue: number;
  readonly mode: PqAccountMode;
  /** A post-quantum root is committed: `pqKeyCommitment` is not zero. */
  readonly reserveEnrolled: boolean;
  /** `pqKeyCommitment`: the Glaux `pqRoot()`. Zero when there is none. */
  readonly pqRoot: Hex32;
  readonly pqScheme: string;
  readonly pqKeyIndex: bigint;
  readonly classicalAuthorityCount: number;
  readonly classicalCosignerCount: number;
  readonly upgradeAuthorityCount: number;
  /** Every upgrade authority is the account itself (true for an empty list). */
  readonly selfUpgradeOnly: boolean;
  readonly facts: PqAccountFacts;
  /** The classification of the account code, when `code` and `implementation` were given. */
  readonly code: PqAccountCodeSummary | null;
}

// ---------------------------------------------------------------------------------------------------------------
// Strict input.
// ---------------------------------------------------------------------------------------------------------------

const FACT_FIELDS: readonly string[] = [
  "pqScheme",
  "pqKeyCommitment",
  "pqKeyIndex",
  "classicalAuthorities",
  "classicalCosigners",
  "upgradeAuthorities",
];

const CLASSIFY_FIELDS: readonly string[] = ["account", "facts", "code", "implementation"];
const STATE_FIELDS: readonly string[] = ["account", "pqMode", "pqRoot"];

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Reflect.ownKeys(value)) {
      deepFreeze((value as Record<PropertyKey, unknown>)[key]);
    }
  }
  return value;
}

function field(record: Readonly<Record<string, unknown>>, key: string, name: string): unknown {
  if (!Object.hasOwn(record, key)) {
    throw new CodecError(`${name}.${key} is missing`);
  }
  return record[key];
}

function readText(value: unknown, name: string): string {
  if (typeof value !== "string") {
    throw new CodecError(`${name} must be a string`);
  }
  utf8ToBytes(value);
  return value;
}

function readAddressList(value: unknown, name: string): Address[] {
  return readPlainArray(value, name).map((item, index) => requireAddress(item, `${name}[${index}]`));
}

function readBool(value: unknown, name: string): boolean {
  if (typeof value !== "boolean") {
    throw new CodecError(`${name} must be a boolean`);
  }
  return value;
}

function readFacts(value: unknown, name: string): PqAccountFacts {
  const record = readPlainObject(value, FACT_FIELDS, name, "PqAccountFacts");
  return {
    pqScheme: readText(field(record, "pqScheme", name), `${name}.pqScheme`),
    pqKeyCommitment: requireWord(field(record, "pqKeyCommitment", name), `${name}.pqKeyCommitment`),
    pqKeyIndex: toUint(field(record, "pqKeyIndex", name), 256, `${name}.pqKeyIndex`),
    classicalAuthorities: readAddressList(field(record, "classicalAuthorities", name), `${name}.classicalAuthorities`),
    classicalCosigners: readAddressList(field(record, "classicalCosigners", name), `${name}.classicalCosigners`),
    upgradeAuthorities: readAddressList(field(record, "upgradeAuthorities", name), `${name}.upgradeAuthorities`),
  };
}

function readLabel(value: unknown, name: string): PqAccountLabel {
  if (typeof value === "number" && Number.isInteger(value) && value >= 0 && value < PQ_ACCOUNT_LABELS.length) {
    return PQ_ACCOUNT_LABELS[value] as PqAccountLabel;
  }
  if (typeof value === "string" && (PQ_ACCOUNT_LABELS as readonly string[]).includes(value)) {
    return value as PqAccountLabel;
  }
  throw new CodecError(`${name} must be a PqAccountLabel or its enum value 0 to ${PQ_ACCOUNT_LABELS.length - 1}`);
}

function readMethod(value: unknown): PqAccountFactsMethod {
  if (typeof value !== "string" || !Object.hasOwn(PQ_ACCOUNT_FACTS_SIGNATURES, value)) {
    throw new CodecError("method must be a view of GlauxPqAccountFactsLens or GlauxPqAccountFactsShim");
  }
  return value as PqAccountFactsMethod;
}

/** The enum value of a label. */
export function pqAccountLabelValue(label: PqAccountLabel): number {
  return PQ_ACCOUNT_LABELS.indexOf(readLabel(label, "label"));
}

// ---------------------------------------------------------------------------------------------------------------
// Canonical ABI.
// ---------------------------------------------------------------------------------------------------------------

/** Strict UTF-8: overlong forms, surrogates, code points above U+10FFFF and truncated sequences are refused. */
function decodeUtf8(bytes: Uint8Array, name: string): string {
  const invalid = (): CodecError => new CodecError(`${name} is not valid UTF-8`);
  const next = (at: number, low = 0x80, high = 0xbf): number => {
    const byte = bytes[at];
    if (byte === undefined || byte < low || byte > high) {
      throw invalid();
    }
    return byte & 0x3f;
  };
  let out = "";
  let index = 0;
  while (index < bytes.length) {
    const lead = bytes[index] as number;
    let code: number;
    if (lead < 0x80) {
      code = lead;
      index += 1;
    } else if (lead >= 0xc2 && lead <= 0xdf) {
      code = ((lead & 0x1f) << 6) | next(index + 1);
      index += 2;
    } else if (lead >= 0xe0 && lead <= 0xef) {
      const low = lead === 0xe0 ? 0xa0 : 0x80;
      const high = lead === 0xed ? 0x9f : 0xbf;
      code = ((lead & 0x0f) << 12) | (next(index + 1, low, high) << 6) | next(index + 2);
      index += 3;
    } else if (lead >= 0xf0 && lead <= 0xf4) {
      const low = lead === 0xf0 ? 0x90 : 0x80;
      const high = lead === 0xf4 ? 0x8f : 0xbf;
      code = ((lead & 0x07) << 18) | (next(index + 1, low, high) << 12) | (next(index + 2) << 6) | next(index + 3);
      index += 4;
    } else {
      throw invalid();
    }
    out += String.fromCodePoint(code);
  }
  return out;
}

function addressListTail(list: readonly Address[]): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH * (1 + list.length));
  out.set(uintWord(list.length));
  list.forEach((item, index) => out.set(addressWord(item), WORD_LENGTH * (1 + index)));
  return out;
}

function factsTuple(facts: PqAccountFacts): Uint8Array {
  const scheme = bytesTail(utf8ToBytes(facts.pqScheme));
  const classical = addressListTail(facts.classicalAuthorities);
  const cosigners = addressListTail(facts.classicalCosigners);
  const upgrade = addressListTail(facts.upgradeAuthorities);
  const schemeAt = FACTS_HEAD_LENGTH;
  const classicalAt = schemeAt + scheme.length;
  const cosignersAt = classicalAt + classical.length;
  const upgradeAt = cosignersAt + cosigners.length;
  return concatBytes(
    uintWord(schemeAt),
    bytes32Word(facts.pqKeyCommitment),
    uintWord(facts.pqKeyIndex),
    uintWord(classicalAt),
    uintWord(cosignersAt),
    uintWord(upgradeAt),
    scheme,
    classical,
    cosigners,
    upgrade,
  );
}

function requireOffset(reader: AbiReader, at: number, expected: number, name: string): void {
  if (reader.big(at) !== BigInt(expected)) {
    throw new CodecError(`${reader.name}: ${name} has a non-canonical offset`);
  }
}

function requireEnd(reader: AbiReader, end: number): void {
  if (end !== reader.length) {
    throw new CodecError(`${reader.name} has ${reader.length - end} trailing bytes`);
  }
}

function readStringAt(reader: AbiReader, at: number, name: string): { readonly value: string; readonly end: number } {
  const length = reader.big(at);
  const start = at + WORD_LENGTH;
  if (length > BigInt(reader.length - start)) {
    throw new CodecError(`${reader.name}: ${name} is longer than the data`);
  }
  const size = Number(length);
  const end = start + paddedLength(size);
  if (end > reader.length) {
    throw new CodecError(`${reader.name}: ${name} is missing its padding`);
  }
  for (let index = start + size; index < end; index++) {
    if (reader.data[index] !== 0) {
      throw new CodecError(`${reader.name}: ${name} has non-zero padding`);
    }
  }
  return { value: decodeUtf8(reader.data.subarray(start, start + size), `${reader.name}: ${name}`), end };
}

function readAddressListAt(reader: AbiReader, at: number, name: string): { readonly value: Address[]; readonly end: number } {
  const count = reader.big(at);
  const start = at + WORD_LENGTH;
  if (count > BigInt(Math.floor((reader.length - start) / WORD_LENGTH))) {
    throw new CodecError(`${reader.name}: ${name} is longer than the data`);
  }
  const value: Address[] = [];
  for (let index = 0; index < Number(count); index++) {
    value.push(reader.address(start + WORD_LENGTH * index, `${name}[${index}]`));
  }
  return { value, end: start + WORD_LENGTH * value.length };
}

function readFactsAt(reader: AbiReader, base: number, name: string): { readonly value: PqAccountFacts; readonly end: number } {
  requireOffset(reader, base, FACTS_HEAD_LENGTH, `${name}.pqScheme`);
  const pqKeyCommitment = reader.bytes32(base + WORD_LENGTH);
  const pqKeyIndex = reader.big(base + 2 * WORD_LENGTH);
  const scheme = readStringAt(reader, base + FACTS_HEAD_LENGTH, `${name}.pqScheme`);
  const lists: Address[][] = [];
  let cursor = scheme.end;
  const listNames = ["classicalAuthorities", "classicalCosigners", "upgradeAuthorities"];
  listNames.forEach((list, index) => {
    requireOffset(reader, base + (3 + index) * WORD_LENGTH, cursor - base, `${name}.${list}`);
    const decoded = readAddressListAt(reader, cursor, `${name}.${list}`);
    lists.push(decoded.value);
    cursor = decoded.end;
  });
  return {
    value: {
      pqScheme: scheme.value,
      pqKeyCommitment,
      pqKeyIndex,
      classicalAuthorities: lists[0] as Address[],
      classicalCosigners: lists[1] as Address[],
      upgradeAuthorities: lists[2] as Address[],
    },
    end: cursor,
  };
}

function returnReader(data: unknown): AbiReader {
  return new AbiReader(requireBytes(data, "returnData"), "returnData");
}

function wordReturn(data: unknown): AbiReader {
  return new AbiReader(requireBytes(data, "returnData", WORD_LENGTH), "returnData");
}

// ---------------------------------------------------------------------------------------------------------------
// Return data.
// ---------------------------------------------------------------------------------------------------------------

/** The return data of `pqScheme()`: an ABI `string`. */
export function encodePqAccountStringReturn(text: string): Hex {
  return bytesToHex(concatBytes(uintWord(WORD_LENGTH), bytesTail(utf8ToBytes(readText(text, "text")))));
}

/** Decode the return data of `pqScheme()`. The string must be valid UTF-8. */
export function decodePqAccountStringReturn(returnData: BytesLike): string {
  const reader = returnReader(returnData);
  requireOffset(reader, 0, WORD_LENGTH, "string");
  const decoded = readStringAt(reader, WORD_LENGTH, "string");
  requireEnd(reader, decoded.end);
  return decoded.value;
}

/** The return data of `pqKeyCommitment()`: one `bytes32` word. */
export function encodePqAccountWordReturn(word: BytesLike): Hex {
  return requireWord(word, "word");
}

/** Decode the return data of `pqKeyCommitment()`: exactly one word. */
export function decodePqAccountWordReturn(returnData: BytesLike): Hex32 {
  return wordReturn(returnData).bytes32(0);
}

/** The return data of `pqKeyIndex()`: one `uint256` word. */
export function encodePqAccountUintReturn(value: UintLike): Hex {
  return bytesToHex(uintWord(toUint(value, 256, "value")));
}

/** Decode the return data of `pqKeyIndex()`: exactly one word. */
export function decodePqAccountUintReturn(returnData: BytesLike): bigint {
  return wordReturn(returnData).big(0);
}

/** The return data of `classicalAuthorities()`, `classicalCosigners()` and `upgradeAuthorities()`. */
export function encodePqAccountAddressListReturn(list: readonly string[]): Hex {
  return bytesToHex(concatBytes(uintWord(WORD_LENGTH), addressListTail(readAddressList(list, "list"))));
}

/** Decode the return data of an `address[]` view. */
export function decodePqAccountAddressListReturn(returnData: BytesLike): readonly Address[] {
  const reader = returnReader(returnData);
  requireOffset(reader, 0, WORD_LENGTH, "address[]");
  const decoded = readAddressListAt(reader, WORD_LENGTH, "address[]");
  requireEnd(reader, decoded.end);
  return deepFreeze(decoded.value);
}

/** The return data of `supportsInterface(bytes4)`. */
export function encodePqAccountBoolReturn(value: boolean): Hex {
  return bytesToHex(uintWord(readBool(value, "value") ? 1 : 0));
}

/** Decode the return data of `supportsInterface(bytes4)`: exactly one word, 0 or 1. */
export function decodePqAccountBoolReturn(returnData: BytesLike): boolean {
  return wordReturn(returnData).uint(0, 1, "bool") === 1n;
}

/** The return data of `GLAUX_IMPLEMENTATION()` and `ACCOUNT()`. */
export function encodePqAccountAddressReturn(address: string): Hex {
  return bytesToHex(addressWord(requireAddress(address, "address")));
}

/** Decode the return data of `GLAUX_IMPLEMENTATION()` or `ACCOUNT()`: exactly one clean address word. */
export function decodePqAccountAddressReturn(returnData: BytesLike): Address {
  return wordReturn(returnData).address(0, "address");
}

/** The return data of `labelOf(address)` and `labelFacts(...)`: the enum value as one word. */
export function encodePqAccountLabelReturn(label: PqAccountLabel | number): Hex {
  return bytesToHex(uintWord(PQ_ACCOUNT_LABELS.indexOf(readLabel(label, "label"))));
}

/** Decode the return data of `labelOf(address)` or `labelFacts(...)`: one word holding 0 to 4. */
export function decodePqAccountLabelReturn(returnData: BytesLike): PqAccountLabel {
  const value = wordReturn(returnData).uint(0, 8, "PqAccountLabel");
  if (value >= BigInt(PQ_ACCOUNT_LABELS.length)) {
    throw new CodecError(`returnData: PqAccountLabel ${value} is out of range`);
  }
  return PQ_ACCOUNT_LABELS[Number(value)] as PqAccountLabel;
}

/** The return data of `factsOf(address)`: the `PqAccountFacts` tuple. */
export function encodePqAccountFacts(facts: PqAccountFactsParams): Hex {
  return bytesToHex(concatBytes(uintWord(WORD_LENGTH), factsTuple(readFacts(facts, "facts"))));
}

/** Decode the return data of `factsOf(address)` into deeply frozen facts. */
export function decodePqAccountFacts(returnData: BytesLike): PqAccountFacts {
  const reader = returnReader(returnData);
  requireOffset(reader, 0, WORD_LENGTH, "facts");
  const decoded = readFactsAt(reader, WORD_LENGTH, "facts");
  requireEnd(reader, decoded.end);
  return deepFreeze(decoded.value);
}

/** Encode the return data of any view of the lens or of the shim. */
export function encodePqAccountFactsViewReturn<M extends PqAccountFactsMethod>(
  method: M,
  value: PqAccountFactsReturnInputs[M],
): Hex {
  const input: unknown = value;
  switch (readMethod(method)) {
    case "pqScheme":
      return encodePqAccountStringReturn(input as string);
    case "pqKeyCommitment":
      return encodePqAccountWordReturn(input as BytesLike);
    case "pqKeyIndex":
      return encodePqAccountUintReturn(input as UintLike);
    case "classicalAuthorities":
    case "classicalCosigners":
    case "upgradeAuthorities":
      return encodePqAccountAddressListReturn(input as readonly string[]);
    case "supportsInterface":
      return encodePqAccountBoolReturn(input as boolean);
    case "GLAUX_IMPLEMENTATION":
    case "ACCOUNT":
      return encodePqAccountAddressReturn(input as string);
    case "factsOf":
      return encodePqAccountFacts(input as PqAccountFactsParams);
    case "labelOf":
    case "labelFacts":
      return encodePqAccountLabelReturn(input as PqAccountLabel | number);
  }
}

/** Decode the return data of any view of the lens or of the shim. */
export function decodePqAccountFactsViewReturn<M extends PqAccountFactsMethod>(
  method: M,
  returnData: BytesLike,
): PqAccountFactsReturnValues[M] {
  const out = (value: unknown): PqAccountFactsReturnValues[M] => value as PqAccountFactsReturnValues[M];
  switch (readMethod(method)) {
    case "pqScheme":
      return out(decodePqAccountStringReturn(returnData));
    case "pqKeyCommitment":
      return out(decodePqAccountWordReturn(returnData));
    case "pqKeyIndex":
      return out(decodePqAccountUintReturn(returnData));
    case "classicalAuthorities":
    case "classicalCosigners":
    case "upgradeAuthorities":
      return out(decodePqAccountAddressListReturn(returnData));
    case "supportsInterface":
      return out(decodePqAccountBoolReturn(returnData));
    case "GLAUX_IMPLEMENTATION":
    case "ACCOUNT":
      return out(decodePqAccountAddressReturn(returnData));
    case "factsOf":
      return out(decodePqAccountFacts(returnData));
    case "labelOf":
    case "labelFacts":
      return out(decodePqAccountLabelReturn(returnData));
  }
}

/** The custom error of revert data of the lens or the shim, or `undefined` when it is not exactly one of them. */
export function decodePqAccountFactsRevert(revertData: BytesLike): PqAccountFactsError | undefined {
  const bytes = requireBytes(revertData, "revertData");
  if (bytes.length !== 4) return undefined;
  const selector = bytesToHex(bytes);
  return (Object.keys(PQ_ACCOUNT_FACTS_ERROR_SELECTORS) as PqAccountFactsError[]).find(
    (name) => PQ_ACCOUNT_FACTS_ERROR_SELECTORS[name] === selector,
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Calldata.
// ---------------------------------------------------------------------------------------------------------------

/** The calldata of a view without arguments: its selector alone. */
export function encodePqAccountViewCalldata(method: PqAccountFactsNoArgMethod): Hex {
  const name = readMethod(method);
  if (!NO_ARG_METHODS.includes(name)) {
    throw new CodecError(`${name} takes arguments`);
  }
  return PQ_ACCOUNT_FACTS_SELECTORS[name];
}

/** `supportsInterface(bytes4 interfaceId)`. */
export function encodePqAccountSupportsInterfaceCalldata(interfaceId: BytesLike): Hex {
  const id = bytesToHex(requireBytes(interfaceId, "interfaceId", 4));
  return bytesToHex(concatBytes(requireBytes(PQ_ACCOUNT_FACTS_SELECTORS.supportsInterface, "selector"), bytes4Word(id)));
}

function accountCalldata(selector: Hex, account: unknown): Hex {
  return bytesToHex(concatBytes(requireBytes(selector, "selector"), addressWord(requireAddress(account, "account"))));
}

/** `factsOf(address account)`. */
export function encodePqAccountFactsOfCalldata(account: string): Hex {
  return accountCalldata(PQ_ACCOUNT_FACTS_SELECTORS.factsOf, account);
}

/** `labelOf(address account)`. */
export function encodePqAccountLabelOfCalldata(account: string): Hex {
  return accountCalldata(PQ_ACCOUNT_FACTS_SELECTORS.labelOf, account);
}

/** `labelFacts(address account, PqAccountFacts facts)`. */
export function encodePqAccountLabelFactsCalldata(account: string, facts: PqAccountFactsParams): Hex {
  const owner = requireAddress(account, "account");
  const tuple = factsTuple(readFacts(facts, "facts"));
  return bytesToHex(
    concatBytes(
      requireBytes(PQ_ACCOUNT_FACTS_SELECTORS.labelFacts, "selector"),
      addressWord(owner),
      uintWord(2 * WORD_LENGTH),
      tuple,
    ),
  );
}

/** Decode the calldata of any view of the lens or of the shim. Only the canonical encoding is accepted. */
export function decodePqAccountFactsCall(calldata: BytesLike): PqAccountFactsCall {
  const bytes = requireBytes(calldata, "calldata");
  if (bytes.length < 4) {
    throw new CodecError("calldata is shorter than a selector");
  }
  const selector = bytesToHex(bytes.subarray(0, 4));
  const method = (Object.keys(PQ_ACCOUNT_FACTS_SELECTORS) as PqAccountFactsMethod[]).find(
    (name) => PQ_ACCOUNT_FACTS_SELECTORS[name] === selector,
  );
  if (method === undefined) {
    throw new CodecError(`calldata: ${selector} is not a view of GlauxPqAccountFactsLens or GlauxPqAccountFactsShim`);
  }
  const reader = new AbiReader(bytes.slice(4), `calldata of ${method}`);
  switch (method) {
    case "supportsInterface": {
      const interfaceId = reader.bytes4(0, "interfaceId");
      requireEnd(reader, WORD_LENGTH);
      return deepFreeze({ method, interfaceId });
    }
    case "factsOf":
    case "labelOf": {
      const account = reader.address(0, "account");
      requireEnd(reader, WORD_LENGTH);
      return deepFreeze({ method, account });
    }
    case "labelFacts": {
      const account = reader.address(0, "account");
      requireOffset(reader, WORD_LENGTH, 2 * WORD_LENGTH, "facts");
      const decoded = readFactsAt(reader, 2 * WORD_LENGTH, "facts");
      requireEnd(reader, decoded.end);
      return deepFreeze({ method, account, facts: decoded.value });
    }
    default:
      requireEnd(reader, 0);
      return deepFreeze({ method });
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Facts, labels and classification.
// ---------------------------------------------------------------------------------------------------------------

function labelOfFacts(account: Address, facts: PqAccountFacts): PqAccountLabel {
  if (facts.classicalAuthorities.length > 0) return "classical";
  if (facts.upgradeAuthorities.some((authority) => authority !== account)) return "upgradeable-by-others";
  if (facts.classicalCosigners.length > 0) return "hybrid";
  return "post-quantum-only";
}

/**
 * `labelFacts(account, facts)`: steps 3 to 6 of the labelling rule. Any classical authority is `classical`; any
 * upgrade authority other than `account` is `upgradeable-by-others`; any classical cosigner is `hybrid`; otherwise
 * `post-quantum-only`.
 */
export function labelPqAccountFacts(account: string, facts: PqAccountFactsParams): PqAccountLabel {
  const owner = requireAddress(account, "account");
  return labelOfFacts(owner, readFacts(facts, "facts"));
}

/** Validate facts into their canonical, deeply frozen form. */
export function readPqAccountFacts(facts: PqAccountFactsParams): PqAccountFacts {
  return deepFreeze(readFacts(facts, "facts"));
}

/**
 * The facts that the lens and the shim state for a Glaux account in the given state (`_facts` of the lens). PQ mode
 * over the zero root is refused: no Glaux operation leaves it, and the lens reverts with `UnsupportedAccount()`.
 */
export function glauxPqAccountFacts(state: { readonly account: string; readonly pqMode: boolean; readonly pqRoot: BytesLike }): PqAccountFacts {
  const record = readPlainObject(state, STATE_FIELDS, "state", "a Glaux account state");
  const account = requireAddress(field(record, "account", "state"), "state.account");
  const pqMode = readBool(field(record, "pqMode", "state"), "state.pqMode");
  const root = requireWord(field(record, "pqRoot", "state"), "state.pqRoot");
  const reserve = root !== ZERO_WORD_HEX;
  if (pqMode && !reserve) {
    throw new CodecError("state: PQ mode over the zero root states no facts (UnsupportedAccount)");
  }
  return deepFreeze({
    pqScheme: reserve ? PQ_ACCOUNT_SCHEME : "",
    pqKeyCommitment: root,
    pqKeyIndex: 0n,
    classicalAuthorities: pqMode ? [] : [account],
    classicalCosigners: [],
    upgradeAuthorities: reserve ? [account] : [],
  });
}

function modeOf(account: Address, facts: PqAccountFacts): PqAccountMode {
  if (facts.pqKeyIndex !== 0n || facts.classicalCosigners.length !== 0) return "unrecognized";
  const onlySelf = (list: readonly Address[]): boolean => list.length === 1 && list[0] === account;
  if (facts.pqKeyCommitment === ZERO_WORD_HEX) {
    const row = facts.pqScheme === "" && onlySelf(facts.classicalAuthorities) && facts.upgradeAuthorities.length === 0;
    return row ? "classical-only" : "unrecognized";
  }
  if (facts.pqScheme !== PQ_ACCOUNT_SCHEME || !onlySelf(facts.upgradeAuthorities)) return "unrecognized";
  if (facts.classicalAuthorities.length === 0) return "post-quantum-only";
  if (onlySelf(facts.classicalAuthorities)) return "classical-with-reserve";
  return "unrecognized";
}

const CLONE_TEMPLATE = cloneRuntime(`0x${"00".repeat(20)}`);
const CLONE_HEAD = bytesToHex(CLONE_TEMPLATE.subarray(0, 15)).slice(2);
const CLONE_TAIL = bytesToHex(CLONE_TEMPLATE.subarray(35)).slice(2);

/** The runtime code of a Glaux clone of `implementation` (52 bytes), as `GlauxCommit.cloneInitCode` deploys it. */
export function glauxCloneRuntimeCode(implementation: string): Hex {
  return `0x${CLONE_HEAD}${requireAddress(implementation, "implementation").slice(2)}${CLONE_TAIL}`;
}

/**
 * Classify raw account code against the pinned `implementation`. `lensOutcome` describes the frozen base lens.
 */
export function classifyPqAccountCode(code: BytesLike, implementation: string): PqAccountCodeSummary {
  const hex = bytesToHex(requireBytes(code, "code"));
  const pinned = requireAddress(implementation, "implementation");
  const length = (hex.length - 2) / 2;
  const delegation = parseDelegationDesignator(hex);
  let kind: PqAccountCodeKind = "other";
  let cloneImplementation: Address | null = null;
  if (length === 0) {
    kind = "no-code";
  } else if (delegation.kind === "eip7702") {
    kind = "eip7702-delegation";
  } else if (delegation.kind === "eip7851") {
    kind = "eip7851-delegation";
  } else if (
    length === CLONE_TEMPLATE.length &&
    hex.slice(2, 2 + CLONE_HEAD.length) === CLONE_HEAD &&
    hex.endsWith(CLONE_TAIL)
  ) {
    cloneImplementation = `0x${hex.slice(2 + CLONE_HEAD.length, 2 + CLONE_HEAD.length + 40)}`;
    kind = cloneImplementation === pinned ? "glaux-clone" : "foreign-glaux-clone";
  }
  const lensOutcome: PqAccountLensOutcome =
    kind === "eip7702-delegation" ? "classical" : kind === "glaux-clone" ? "reads-getters" : "not-stated";
  return deepFreeze({
    kind,
    implementation: pinned,
    cloneImplementation,
    delegate: delegation.delegate,
    delegationPrefix: delegation.kind,
    hasActiveEcdsaRoot: delegation.delegate === null ? null : delegation.kind === "eip7702",
    requiresEip7851Activation: delegation.kind === "eip7851",
    matchesPinnedImplementation: kind === "glaux-clone",
    lensOutcome,
  });
}

/**
 * A deeply frozen summary of the facts of `account`: the label of `labelFacts`, the Glaux state the facts state, the
 * post-quantum root and scheme, and, when `code` and `implementation` are given, the classification of the code.
 *
 * The facts do not carry the reserve size, the PQ epoch or the installed module: those are committed in the root and
 * read from `state()` and `module()` of the account.
 */
export function classifyPqAccountFacts(params: ClassifyPqAccountFactsParams): PqAccountFactsSummary {
  const record = readPlainObject(params, CLASSIFY_FIELDS, "params", "ClassifyPqAccountFactsParams");
  const account = requireAddress(field(record, "account", "params"), "params.account");
  const facts = readFacts(field(record, "facts", "params"), "params.facts");
  const code = record["code"];
  const implementation = record["implementation"];
  if ((code === undefined) !== (implementation === undefined)) {
    throw new CodecError("params.code and params.implementation must be given together");
  }
  const label = labelOfFacts(account, facts);
  return deepFreeze({
    account,
    label,
    labelValue: PQ_ACCOUNT_LABELS.indexOf(label),
    mode: modeOf(account, facts),
    reserveEnrolled: facts.pqKeyCommitment !== ZERO_WORD_HEX,
    pqRoot: facts.pqKeyCommitment,
    pqScheme: facts.pqScheme,
    pqKeyIndex: facts.pqKeyIndex,
    classicalAuthorityCount: facts.classicalAuthorities.length,
    classicalCosignerCount: facts.classicalCosigners.length,
    upgradeAuthorityCount: facts.upgradeAuthorities.length,
    selfUpgradeOnly: facts.upgradeAuthorities.every((authority) => authority === account),
    facts,
    code: code === undefined ? null : classifyPqAccountCode(code as BytesLike, implementation as string),
  });
}
