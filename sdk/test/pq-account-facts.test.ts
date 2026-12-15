// SPDX-License-Identifier: MIT

// Parity of the post-quantum account facts module with GlauxPqAccountFactsLens and GlauxPqAccountFactsShim.
// IPostQuantumAccount and its ERC-165 id follow ERCs PR 2327; the account-facts reader in stealth-receive is by
// Sirius (@siriusthemaster).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import { type Address, type Hex, bytesToHex, hexToBytes, utf8ToBytes } from "../src/bytes.js";
import { ABI_IS_PQ_MODE, ABI_PQ_ROOT, ABI_SUPPORTS_INTERFACE } from "../src/constants.js";
import { CodecError, GlauxError } from "../src/errors.js";
import {
  ERC165_INTERFACE_ID,
  PQ_ACCOUNT_EIP7702_CODE_LENGTH,
  PQ_ACCOUNT_EIP7702_PREFIX,
  PQ_ACCOUNT_EVENT_SIGNATURES,
  PQ_ACCOUNT_EVENT_TOPICS,
  PQ_ACCOUNT_FACTS_ERROR_SELECTORS,
  PQ_ACCOUNT_FACTS_ERROR_SIGNATURES,
  PQ_ACCOUNT_FACTS_LENS_METHODS,
  PQ_ACCOUNT_FACTS_SELECTORS,
  PQ_ACCOUNT_FACTS_SHIM_METHODS,
  PQ_ACCOUNT_FACTS_SIGNATURES,
  PQ_ACCOUNT_FACTS_TUPLE_ABI,
  PQ_ACCOUNT_INTERFACE_ID,
  PQ_ACCOUNT_LABELS,
  PQ_ACCOUNT_PROBE_GAS,
  PQ_ACCOUNT_PROBE_GAS_FLOOR,
  PQ_ACCOUNT_SCHEME,
  PQ_ACCOUNT_SELECTORS,
  PQ_ACCOUNT_SIGNATURES,
  classifyPqAccountCode,
  classifyPqAccountFacts,
  decodePqAccountAddressListReturn,
  decodePqAccountAddressReturn,
  decodePqAccountBoolReturn,
  decodePqAccountFacts,
  decodePqAccountFactsCall,
  decodePqAccountFactsRevert,
  decodePqAccountFactsViewReturn,
  decodePqAccountLabelReturn,
  decodePqAccountStringReturn,
  decodePqAccountUintReturn,
  decodePqAccountWordReturn,
  encodePqAccountAddressListReturn,
  encodePqAccountBoolReturn,
  encodePqAccountFacts,
  encodePqAccountFactsOfCalldata,
  encodePqAccountFactsViewReturn,
  encodePqAccountLabelFactsCalldata,
  encodePqAccountLabelOfCalldata,
  encodePqAccountLabelReturn,
  encodePqAccountStringReturn,
  encodePqAccountSupportsInterfaceCalldata,
  encodePqAccountUintReturn,
  encodePqAccountViewCalldata,
  encodePqAccountWordReturn,
  glauxCloneRuntimeCode,
  glauxPqAccountFacts,
  labelPqAccountFacts,
  pqAccountLabelValue,
  readPqAccountFacts,
  type PqAccountFacts,
  type PqAccountFactsCall,
  type PqAccountFactsMethod,
  type PqAccountFactsNoArgMethod,
  type PqAccountFactsParams,
  type PqAccountLabel,
} from "../src/pqAccountFacts.js";

// ---------------------------------------------------------------------------------------------------------------
// Sources and independent helpers.
// ---------------------------------------------------------------------------------------------------------------

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const SDK_ROOT = path.resolve(HERE, "..");
const REPO_ROOT = path.resolve(SDK_ROOT, "..");
const LENS_SOURCE = readFileSync(path.join(REPO_ROOT, "src", "modules", "GlauxPqAccountFactsLens.sol"), "utf8");
const LENS_TEST_SOURCE = readFileSync(path.join(REPO_ROOT, "test", "modules", "GlauxPqAccountFactsLens.t.sol"), "utf8");
const COMMIT_SOURCE = readFileSync(path.join(REPO_ROOT, "src", "lib", "GlauxCommit.sol"), "utf8");
const MODULE_SOURCE = readFileSync(path.join(SDK_ROOT, "src", "pqAccountFacts.ts"), "utf8");

const W = (value: bigint | number): string => BigInt(value).toString(16).padStart(64, "0");
const A = (address: string): string => address.slice(2).toLowerCase().padStart(64, "0");
const R = (digits: string): string => digits.padEnd(Math.ceil(digits.length / 64) * 64, "0");
const textHex = (text: string): string => Buffer.from(text, "utf8").toString("hex");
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
const codec = (fn: () => unknown, message?: RegExp): void => {
  assert.throws(fn, (thrown: unknown) => {
    assert.ok(thrown instanceof CodecError, `expected a CodecError, got ${String(thrown)}`);
    assert.ok(thrown instanceof GlauxError && thrown.code === "CODEC");
    if (message !== undefined) assert.match(thrown.message, message);
    return true;
  });
};

function assertDeepFrozen(value: unknown, where = "value"): void {
  if (typeof value !== "object" || value === null) return;
  assert.ok(Object.isFrozen(value), `${where} is not frozen`);
  for (const key of Reflect.ownKeys(value)) {
    assertDeepFrozen((value as Record<PropertyKey, unknown>)[key], `${where}.${String(key)}`);
  }
}

/** The body of the first block that follows `header`, by brace matching. */
function blockOf(source: string, header: string): string {
  const at = source.indexOf(header);
  assert.notEqual(at, -1, `missing ${header}`);
  const open = source.indexOf("{", at);
  let depth = 0;
  for (let index = open; index < source.length; index++) {
    const char = source[index];
    if (char === "{") {
      depth++;
    } else if (char === "}") {
      depth--;
      if (depth === 0) return source.slice(open + 1, index);
    }
  }
  throw new Error(`unbalanced block after ${header}`);
}

const LENS_BODY = blockOf(LENS_SOURCE, "contract GlauxPqAccountFactsLens is");
const READER_BODY = blockOf(LENS_SOURCE, "abstract contract GlauxPqAccountFactsReader {");
const MIXIN_BODY = blockOf(LENS_SOURCE, "abstract contract GlauxPqAccountFactsAccountMixin is");
const SHIM_BODY = blockOf(LENS_SOURCE, "contract GlauxPqAccountFactsShim is");
const INTERFACE_BODY = blockOf(LENS_SOURCE, "interface IPostQuantumAccount {");
const GETTERS_BODY = blockOf(LENS_SOURCE, "interface IGlauxAccountPqViews {");

/** The ABI tuple of `struct PqAccountFacts`, from the lens. */
function structTuple(): string {
  const match = /struct PqAccountFacts \{([^}]*)\}/.exec(LENS_BODY);
  assert.ok(match, "struct PqAccountFacts not found");
  const types = (match[1] ?? "")
    .split(";")
    .map((member) => member.trim())
    .filter((member) => member.length > 0)
    .map((member) => member.split(/\s+/)[0] ?? "");
  return `(${types.join(",")})`;
}

/** The external or public view and pure functions and the public state variables of a body, as signatures. */
function viewsOf(body: string): Map<string, string> {
  const tuple = structTuple();
  const out = new Map<string, string>();
  for (const match of body.matchAll(/function\s+(\w+)\s*\(([^)]*)\)([^{;]*)/g)) {
    const name = match[1] ?? "";
    const modifiers = match[3] ?? "";
    if (!/\b(?:external|public)\b/.test(modifiers) || !/\b(?:view|pure)\b/.test(modifiers)) continue;
    const types = (match[2] ?? "")
      .split(",")
      .map((param) => param.trim())
      .filter((param) => param.length > 0)
      .map((param) => param.split(/\s+/)[0] ?? "")
      .map((type) => (type === "PqAccountFacts" ? tuple : type));
    out.set(name, `${name}(${types.join(",")})`);
  }
  for (const match of body.matchAll(/\b\w+ public (?:immutable|constant) (\w+);/g)) {
    const name = match[1] ?? "";
    out.set(name, `${name}()`);
  }
  return out;
}

const sorted = (values: Iterable<string>): string[] => [...values].sort();

// ---------------------------------------------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------------------------------------------

const IMPL: Address = `0x${"1a".repeat(20)}`;
const ACC: Address = `0x${"ac".repeat(20)}`;
const OTHER: Address = `0x${"07".repeat(20)}`;
const SIGNER: Address = `0x${"51".repeat(20)}`;
const ZERO_ADDR: Address = `0x${"00".repeat(20)}`;
const ROOT: Hex = `0x${"5e".repeat(31)}01`;
const ZERO32: Hex = `0x${"00".repeat(32)}`;
const CHECKSUMMED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const BAD_CHECKSUM = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const SCHEME = "SLH-DSA-SHA2-128s";
const SCHEME_HEX = textHex(SCHEME);

/** The three rows of the mapping, written by hand. */
const CLASSICAL_ONLY: PqAccountFacts = {
  pqScheme: "",
  pqKeyCommitment: ZERO32,
  pqKeyIndex: 0n,
  classicalAuthorities: [ACC],
  classicalCosigners: [],
  upgradeAuthorities: [],
};
const RESERVE: PqAccountFacts = {
  pqScheme: SCHEME,
  pqKeyCommitment: ROOT,
  pqKeyIndex: 0n,
  classicalAuthorities: [ACC],
  classicalCosigners: [],
  upgradeAuthorities: [ACC],
};
const PQ_ONLY: PqAccountFacts = {
  pqScheme: SCHEME,
  pqKeyCommitment: ROOT,
  pqKeyIndex: 0n,
  classicalAuthorities: [],
  classicalCosigners: [],
  upgradeAuthorities: [ACC],
};

/** The return data of factsOf for each row, word by word. */
const CLASSICAL_ONLY_HEX: Hex = `0x${
  W(0x20) +
  W(0xc0) + W(0) + W(0) + W(0xe0) + W(0x120) + W(0x140) +
  W(0) +
  W(1) + A(ACC) +
  W(0) +
  W(0)
}`;
const RESERVE_HEX: Hex = `0x${
  W(0x20) +
  W(0xc0) + ROOT.slice(2) + W(0) + W(0x100) + W(0x140) + W(0x160) +
  W(17) + R(SCHEME_HEX) +
  W(1) + A(ACC) +
  W(0) +
  W(1) + A(ACC)
}`;
const PQ_ONLY_HEX: Hex = `0x${
  W(0x20) +
  W(0xc0) + ROOT.slice(2) + W(0) + W(0x100) + W(0x120) + W(0x140) +
  W(17) + R(SCHEME_HEX) +
  W(0) +
  W(0) +
  W(1) + A(ACC)
}`;
/** Byte positions in PQ_ONLY_HEX. */
const AT = {
  outer: 0,
  schemeOffset: 32,
  commitment: 64,
  index: 96,
  classicalOffset: 128,
  cosignersOffset: 160,
  upgradeOffset: 192,
  schemeLength: 224,
  schemeBytes: 256,
  schemePadding: 273,
  classicalLength: 288,
  cosignersLength: 320,
  upgradeLength: 352,
  upgradeFirst: 384,
  end: 416,
} as const;

const NO_ARG_METHODS: readonly PqAccountFactsNoArgMethod[] = [
  "pqScheme",
  "pqKeyCommitment",
  "pqKeyIndex",
  "classicalAuthorities",
  "classicalCosigners",
  "upgradeAuthorities",
  "GLAUX_IMPLEMENTATION",
  "ACCOUNT",
];

// ---------------------------------------------------------------------------------------------------------------
// Parity with the Solidity sources.
// ---------------------------------------------------------------------------------------------------------------

test("IPostQuantumAccount: the six signatures, their selectors and the event match the interface", () => {
  assert.deepEqual(Object.fromEntries(viewsOf(INTERFACE_BODY)), { ...PQ_ACCOUNT_SIGNATURES });
  for (const [name, signature] of Object.entries(PQ_ACCOUNT_SIGNATURES)) {
    assert.equal(PQ_ACCOUNT_SELECTORS[name as keyof typeof PQ_ACCOUNT_SELECTORS], selector(signature), name);
  }
  const events = [...INTERFACE_BODY.matchAll(/event (\w+)\(([^)]*)\);/g)].map((match) => {
    const types = (match[2] ?? "").split(",").map((param) => param.trim().split(/\s+/)[0] ?? "");
    return [match[1] ?? "", `${match[1] ?? ""}(${types.join(",")})`] as const;
  });
  assert.deepEqual(Object.fromEntries(events), { ...PQ_ACCOUNT_EVENT_SIGNATURES });
  assert.equal(PQ_ACCOUNT_EVENT_TOPICS.PQKeyRotated, bytesToHex(keccak_256(utf8ToBytes("PQKeyRotated(uint256,bytes32)"))));
  assert.ok(Object.isFrozen(PQ_ACCOUNT_SIGNATURES) && Object.isFrozen(PQ_ACCOUNT_SELECTORS));
  assert.ok(Object.isFrozen(PQ_ACCOUNT_EVENT_SIGNATURES) && Object.isFrozen(PQ_ACCOUNT_EVENT_TOPICS));
});

test("the interface id is 0xe8c2c2bc, the XOR of the six selectors, as the Solidity test pins it", () => {
  let xor = 0;
  for (const signature of Object.values(PQ_ACCOUNT_SIGNATURES)) {
    xor = (xor ^ Number.parseInt(selector(signature).slice(2), 16)) >>> 0;
  }
  assert.equal(`0x${xor.toString(16).padStart(8, "0")}`, "0xe8c2c2bc");
  assert.equal(PQ_ACCOUNT_INTERFACE_ID, "0xe8c2c2bc");
  const pinned = /bytes4\(0x([0-9a-f]{8})\)\), "ERCs PR 2327 interface id"/.exec(LENS_TEST_SOURCE);
  assert.ok(pinned, "the Solidity test no longer pins the interface id");
  assert.equal(`0x${pinned[1] ?? ""}`, PQ_ACCOUNT_INTERFACE_ID);
  assert.match(LENS_SOURCE, /bytes4 constant PQ_ACCOUNT_INTERFACE_ID = type\(IPostQuantumAccount\)\.interfaceId;/);
});

test("supportsInterface is true for exactly ERC-165 and the facts id, as in the mixin", () => {
  const answer = /interfaceId == (0x[0-9a-f]{8}) \|\| interfaceId == PQ_ACCOUNT_INTERFACE_ID/.exec(MIXIN_BODY);
  assert.ok(answer, "supportsInterface of the mixin changed shape");
  assert.equal(answer[1], ERC165_INTERFACE_ID);
  assert.equal(ERC165_INTERFACE_ID, "0x01ffc9a7");
  assert.equal(ERC165_INTERFACE_ID, selector("supportsInterface(bytes4)"));
  assert.equal(PQ_ACCOUNT_FACTS_SELECTORS.supportsInterface, ABI_SUPPORTS_INTERFACE);
});

test("every view of the lens and of the shim has its exact Solidity signature and selector", () => {
  assert.equal(structTuple(), PQ_ACCOUNT_FACTS_TUPLE_ABI);
  const reader = viewsOf(READER_BODY);
  const lens = new Map([...reader, ...viewsOf(LENS_BODY)]);
  const shim = new Map([...reader, ...viewsOf(MIXIN_BODY), ...viewsOf(SHIM_BODY)]);
  assert.deepEqual(sorted(lens.keys()), sorted(PQ_ACCOUNT_FACTS_LENS_METHODS));
  assert.deepEqual(sorted(shim.keys()), sorted(PQ_ACCOUNT_FACTS_SHIM_METHODS));
  const all = Object.fromEntries([...lens, ...shim].sort(([left], [right]) => left.localeCompare(right)));
  const expected = Object.fromEntries(
    Object.entries(PQ_ACCOUNT_FACTS_SIGNATURES).sort(([left], [right]) => left.localeCompare(right)),
  );
  assert.deepEqual(all, expected);
  assert.equal(PQ_ACCOUNT_FACTS_SIGNATURES.labelFacts, "labelFacts(address,(string,bytes32,uint256,address[],address[],address[]))");
  for (const [name, signature] of Object.entries(PQ_ACCOUNT_FACTS_SIGNATURES)) {
    assert.equal(PQ_ACCOUNT_FACTS_SELECTORS[name as PqAccountFactsMethod], selector(signature), name);
  }
  assert.equal(new Set(Object.values(PQ_ACCOUNT_FACTS_SELECTORS)).size, Object.keys(PQ_ACCOUNT_FACTS_SELECTORS).length);
  for (const name of Object.keys(PQ_ACCOUNT_SIGNATURES) as (keyof typeof PQ_ACCOUNT_SELECTORS)[]) {
    assert.equal(PQ_ACCOUNT_FACTS_SELECTORS[name], PQ_ACCOUNT_SELECTORS[name]);
  }
  for (const table of [PQ_ACCOUNT_FACTS_SIGNATURES, PQ_ACCOUNT_FACTS_SELECTORS, PQ_ACCOUNT_FACTS_LENS_METHODS, PQ_ACCOUNT_FACTS_SHIM_METHODS]) {
    assert.ok(Object.isFrozen(table));
  }
});

test("the custom errors match the file-level errors of the source", () => {
  const errors = [...LENS_SOURCE.matchAll(/^error (\w+)\(([^)]*)\);/gm)].map(
    (match) => [match[1] ?? "", `${match[1] ?? ""}(${match[2] ?? ""})`] as const,
  );
  assert.deepEqual(Object.fromEntries(errors), { ...PQ_ACCOUNT_FACTS_ERROR_SIGNATURES });
  for (const [name, signature] of Object.entries(PQ_ACCOUNT_FACTS_ERROR_SIGNATURES)) {
    assert.equal(PQ_ACCOUNT_FACTS_ERROR_SELECTORS[name as keyof typeof PQ_ACCOUNT_FACTS_ERROR_SELECTORS], selector(signature));
  }
  assert.ok(Object.isFrozen(PQ_ACCOUNT_FACTS_ERROR_SIGNATURES) && Object.isFrozen(PQ_ACCOUNT_FACTS_ERROR_SELECTORS));
});

test("the labels, scheme, probe gas, designator and getters match the source", () => {
  const labels = /enum PqAccountLabel \{([^}]*)\}/.exec(LENS_BODY);
  assert.ok(labels);
  const kebab = (labels[1] ?? "")
    .split(",")
    .map((member) => member.trim())
    .filter((member) => member.length > 0)
    .map((member) => member.replace(/([a-z])([A-Z])/g, "$1-$2").toLowerCase());
  assert.deepEqual([...PQ_ACCOUNT_LABELS], kebab);
  PQ_ACCOUNT_LABELS.forEach((label, value) => assert.equal(pqAccountLabelValue(label), value));
  assert.ok(Object.isFrozen(PQ_ACCOUNT_LABELS));

  assert.equal(/string internal constant PQ_SCHEME = "([^"]*)";/.exec(READER_BODY)?.[1], PQ_ACCOUNT_SCHEME);
  assert.equal(PQ_ACCOUNT_SCHEME, SCHEME);
  const constant = (name: string): number =>
    Number((new RegExp(`constant ${name} = ([\\d_]+);`).exec(READER_BODY)?.[1] ?? "").replaceAll("_", ""));
  assert.equal(constant("PROBE_GAS"), PQ_ACCOUNT_PROBE_GAS);
  assert.equal(constant("PROBE_GAS_FLOOR"), PQ_ACCOUNT_PROBE_GAS_FLOOR);
  assert.equal(/EIP7702_PREFIX = (0x[0-9a-f]+);/.exec(READER_BODY)?.[1], PQ_ACCOUNT_EIP7702_PREFIX);
  assert.equal(Number(/account\.code\.length == (\d+)/.exec(READER_BODY)?.[1]), PQ_ACCOUNT_EIP7702_CODE_LENGTH);

  const getters = viewsOf(GETTERS_BODY);
  assert.equal(selector(getters.get("isPqMode") ?? ""), ABI_IS_PQ_MODE);
  assert.equal(selector(getters.get("pqRoot") ?? ""), ABI_PQ_ROOT);
});

test("the clone runtime is the deployed part of GlauxCommit.cloneInitCode", () => {
  const body = blockOf(COMMIT_SOURCE, "function cloneInitCode(address impl)");
  const parts = body.split(/\bimpl\b/);
  assert.equal(parts.length, 2, "cloneInitCode must embed impl once");
  const hexes = (text: string): string => [...text.matchAll(/hex"([0-9a-f]*)"/g)].map((match) => match[1] ?? "").join("");
  const creation = hexes(parts[0] ?? "");
  const tail = hexes(parts[1] ?? "");
  assert.equal(Number.parseInt(creation.slice(4, 6), 16), 52, "creation code must copy 52 bytes");
  for (const implementation of [IMPL, OTHER, ZERO_ADDR]) {
    const runtime = glauxCloneRuntimeCode(implementation);
    assert.equal(runtime, `0x${creation.slice(20)}${implementation.slice(2)}${tail}`);
    assert.equal(hexToBytes(runtime).length, 52);
  }
  assert.equal(glauxCloneRuntimeCode(CHECKSUMMED), glauxCloneRuntimeCode(CHECKSUMMED.toLowerCase()));
  codec(() => glauxCloneRuntimeCode(BAD_CHECKSUM), /checksum/);
});

// ---------------------------------------------------------------------------------------------------------------
// Return data.
// ---------------------------------------------------------------------------------------------------------------

test("the factsOf return data of the three rows matches the hand-written ABI and round-trips", () => {
  const rows: readonly (readonly [PqAccountFacts, Hex])[] = [
    [CLASSICAL_ONLY, CLASSICAL_ONLY_HEX],
    [RESERVE, RESERVE_HEX],
    [PQ_ONLY, PQ_ONLY_HEX],
  ];
  for (const [facts, hex] of rows) {
    assert.equal(encodePqAccountFacts(facts), hex);
    const decoded = decodePqAccountFacts(hex);
    assert.deepEqual(decoded, facts);
    assertDeepFrozen(decoded);
    assert.deepEqual(decodePqAccountFacts(hexToBytes(hex)), facts);
  }
  assert.equal(hexToBytes(PQ_ONLY_HEX).length, AT.end);
});

test("every view of the lens and of the shim round-trips its return data", () => {
  const views: readonly (readonly [PqAccountFactsMethod, unknown, unknown, Hex])[] = [
    ["pqScheme", SCHEME, SCHEME, `0x${W(32)}${W(17)}${R(SCHEME_HEX)}`],
    ["pqKeyCommitment", ROOT, ROOT, ROOT],
    ["pqKeyIndex", 7n, 7n, `0x${W(7)}`],
    ["classicalAuthorities", [ACC], [ACC], `0x${W(32)}${W(1)}${A(ACC)}`],
    ["classicalCosigners", [], [], `0x${W(32)}${W(0)}`],
    ["upgradeAuthorities", [ACC, OTHER], [ACC, OTHER], `0x${W(32)}${W(2)}${A(ACC)}${A(OTHER)}`],
    ["supportsInterface", true, true, `0x${W(1)}`],
    ["GLAUX_IMPLEMENTATION", IMPL, IMPL, `0x${A(IMPL)}`],
    ["ACCOUNT", CHECKSUMMED, CHECKSUMMED.toLowerCase(), `0x${A(CHECKSUMMED)}`],
    ["factsOf", RESERVE, RESERVE, RESERVE_HEX],
    ["labelOf", "classical", "classical", `0x${W(1)}`],
    ["labelFacts", 4, "post-quantum-only", `0x${W(4)}`],
  ];
  assert.deepEqual(sorted(views.map(([method]) => method)), sorted(Object.keys(PQ_ACCOUNT_FACTS_SIGNATURES)));
  for (const [method, input, expected, hex] of views) {
    assert.equal(encodePqAccountFactsViewReturn(method, input as never), hex, method);
    const decoded = decodePqAccountFactsViewReturn(method, hex);
    assert.deepEqual(decoded, expected, method);
    assertDeepFrozen(decoded);
  }
  codec(() => decodePqAccountFactsViewReturn("toString" as PqAccountFactsMethod, `0x${W(0)}`), /method/);
  codec(() => encodePqAccountFactsViewReturn("__proto__" as PqAccountFactsMethod, 0 as never), /method/);
});

test("address lists larger than the JavaScript argument limit encode in order", () => {
  const count = 131_072;
  const list = new Array<Address>(count).fill(ACC);
  list[count - 1] = OTHER;
  const encoded = encodePqAccountAddressListReturn(list);
  assert.equal(encoded.length, 2 + 64 * (2 + count));
  assert.equal(encoded.slice(0, 2 + 3 * 64), `0x${W(32)}${W(count)}${A(ACC)}`);
  assert.equal(encoded.slice(-64), A(OTHER));
});

test("the single-type return codecs", () => {
  assert.equal(encodePqAccountStringReturn(""), `0x${W(32)}${W(0)}`);
  assert.equal(decodePqAccountStringReturn(`0x${W(32)}${W(0)}`), "");
  const unicode = "é-\u{1f510}-ü";
  assert.equal(encodePqAccountStringReturn(unicode), `0x${W(32)}${W(textHex(unicode).length / 2)}${R(textHex(unicode))}`);
  assert.equal(decodePqAccountStringReturn(encodePqAccountStringReturn(unicode)), unicode);
  const long = "x".repeat(65);
  assert.equal(decodePqAccountStringReturn(encodePqAccountStringReturn(long)), long);

  assert.equal(encodePqAccountWordReturn(hexToBytes(ROOT)), ROOT);
  assert.equal(decodePqAccountWordReturn(ZERO32), ZERO32);
  const max = (1n << 256n) - 1n;
  assert.equal(encodePqAccountUintReturn(max), `0x${"ff".repeat(32)}`);
  assert.equal(decodePqAccountUintReturn(`0x${"ff".repeat(32)}`), max);
  assert.equal(encodePqAccountBoolReturn(false), `0x${W(0)}`);
  assert.equal(decodePqAccountBoolReturn(`0x${W(0)}`), false);
  assert.equal(decodePqAccountBoolReturn(`0x${W(1)}`), true);
  assert.equal(decodePqAccountAddressReturn(`0x${A(OTHER)}`), OTHER);
  assert.deepEqual(decodePqAccountAddressListReturn(encodePqAccountAddressListReturn([CHECKSUMMED])), [CHECKSUMMED.toLowerCase()]);
  PQ_ACCOUNT_LABELS.forEach((label, value) => {
    assert.equal(encodePqAccountLabelReturn(label), `0x${W(value)}`);
    assert.equal(encodePqAccountLabelReturn(value), `0x${W(value)}`);
    assert.equal(decodePqAccountLabelReturn(`0x${W(value)}`), label);
  });
});

test("non-canonical factsOf return data is a CodecError", () => {
  const vectors: readonly (readonly [string, Hex])[] = [
    ["outer offset", withWord(PQ_ONLY_HEX, AT.outer, 0x40n)],
    ["scheme offset", withWord(PQ_ONLY_HEX, AT.schemeOffset, 0xe0n)],
    ["classical offset", withWord(PQ_ONLY_HEX, AT.classicalOffset, 0x120n)],
    ["cosigners offset", withWord(PQ_ONLY_HEX, AT.cosignersOffset, 0x100n)],
    ["upgrade offset", withWord(PQ_ONLY_HEX, AT.upgradeOffset, 0x160n)],
    ["dirty string padding", withByte(PQ_ONLY_HEX, AT.schemePadding + 6, 1)],
    ["dirty address word", withByte(PQ_ONLY_HEX, AT.upgradeFirst, 1)],
    ["dirty address word, last high byte", withByte(PQ_ONLY_HEX, AT.upgradeFirst + 11, 0x80)],
    ["invalid UTF-8", withByte(PQ_ONLY_HEX, AT.schemeBytes, 0xff)],
    ["string longer than the data", withWord(PQ_ONLY_HEX, AT.schemeLength, 1n << 64n)],
    ["string overlaps the next tail", withWord(PQ_ONLY_HEX, AT.schemeLength, 33n)],
    ["list longer than the data", withWord(PQ_ONLY_HEX, AT.upgradeLength, 2n)],
    ["huge list", withWord(PQ_ONLY_HEX, AT.upgradeLength, 1n << 255n)],
    ["one trailing byte", `${PQ_ONLY_HEX}00`],
    ["one trailing word", `${PQ_ONLY_HEX}${W(0)}`],
    ["one byte short", PQ_ONLY_HEX.slice(0, -2) as Hex],
    ["head only", PQ_ONLY_HEX.slice(0, 2 + 2 * AT.schemeLength) as Hex],
    ["empty", "0x"],
  ];
  for (const [name, hex] of vectors) {
    codec(() => decodePqAccountFacts(hex));
    assert.throws(() => decodePqAccountFacts(hex), CodecError, name);
  }
  // The control: the canonical encoding decodes.
  assert.deepEqual(decodePqAccountFacts(PQ_ONLY_HEX), PQ_ONLY);
});

test("non-canonical words, strings and lists are a CodecError", () => {
  // Booleans: 0 or 1 in exactly one word.
  for (const hex of [`0x${W(2)}`, `0x${W(1n << 255n)}`, withByte(`0x${W(1)}`, 0, 1), `0x${W(1)}00`, `0x${"00".repeat(31)}`]) {
    codec(() => decodePqAccountBoolReturn(hex as Hex));
  }
  // Labels: 0 to 4 in exactly one word.
  for (const hex of [`0x${W(5)}`, `0x${W(255)}`, `0x${W(256)}`, `0x${W(0)}${W(0)}`]) {
    codec(() => decodePqAccountLabelReturn(hex as Hex));
  }
  // Addresses: the twelve high bytes are zero.
  codec(() => decodePqAccountAddressReturn(withByte(`0x${A(ACC)}`, 0, 1)));
  codec(() => decodePqAccountAddressReturn(`0x${A(ACC)}00`));
  // Words: exactly 32 bytes.
  for (const hex of [`0x${"00".repeat(31)}`, `0x${"00".repeat(33)}`, "0x"]) {
    codec(() => decodePqAccountWordReturn(hex as Hex));
    codec(() => decodePqAccountUintReturn(hex as Hex));
  }
  // Strings: canonical offset, padding, UTF-8 and no trailing bytes.
  const scheme: Hex = `0x${W(32)}${W(17)}${R(SCHEME_HEX)}`;
  assert.equal(decodePqAccountStringReturn(scheme), SCHEME);
  const strings: readonly Hex[] = [
    `0x${W(64)}${W(0)}${W(17)}${R(SCHEME_HEX)}`,
    `0x${W(32)}${W(17)}${SCHEME_HEX}`,
    withByte(scheme, 64 + 17, 0x20),
    `0x${scheme.slice(2)}${W(0)}`,
    `0x${W(32)}${W(2)}${R("c080")}`,
    `0x${W(32)}${W(3)}${R("eda080")}`,
    `0x${W(32)}${W(4)}${R("f4908080")}`,
    `0x${W(32)}${W(2)}${R("e282")}`,
    `0x${W(32)}${W(1)}${R("80")}`,
    `0x${W(32)}`,
  ];
  for (const hex of strings) codec(() => decodePqAccountStringReturn(hex));
  // Lists.
  const list: Hex = `0x${W(32)}${W(2)}${A(ACC)}${A(OTHER)}`;
  assert.deepEqual(decodePqAccountAddressListReturn(list), [ACC, OTHER]);
  for (const hex of [withWord(list, 0, 0x40n), withWord(list, 32, 3n), withByte(list, 64, 1), `${list}00` as Hex, `0x${W(32)}`]) {
    codec(() => decodePqAccountAddressListReturn(hex as Hex));
  }
  // Bytes must be canonical lowercase hex or a genuine Uint8Array.
  codec(() => decodePqAccountWordReturn(`0x${ROOT.slice(2).toUpperCase()}` as Hex));
  codec(() => decodePqAccountBoolReturn(new Uint16Array(16) as unknown as Uint8Array));
});

test("revert data decodes to exactly UnsupportedAccount() or ProbeGasTooLow()", () => {
  assert.equal(decodePqAccountFactsRevert(selector("UnsupportedAccount()")), "UnsupportedAccount");
  assert.equal(decodePqAccountFactsRevert(selector("ProbeGasTooLow()")), "ProbeGasTooLow");
  assert.equal(decodePqAccountFactsRevert(`${selector("UnsupportedAccount()")}00`), undefined);
  assert.equal(decodePqAccountFactsRevert(selector("NoModule()")), undefined);
  assert.equal(decodePqAccountFactsRevert("0x"), undefined);
  codec(() => decodePqAccountFactsRevert("0xZZ" as Hex));
});

// ---------------------------------------------------------------------------------------------------------------
// Calldata.
// ---------------------------------------------------------------------------------------------------------------

test("the calldata of every view matches the hand-written ABI and round-trips", () => {
  const facts: PqAccountFactsParams = { ...PQ_ONLY, pqKeyCommitment: hexToBytes(ROOT), upgradeAuthorities: [CHECKSUMMED] };
  const canonicalFacts: PqAccountFacts = { ...PQ_ONLY, upgradeAuthorities: [CHECKSUMMED.toLowerCase() as Address] };
  const tuple = encodePqAccountFacts(canonicalFacts).slice(2 + 64);
  const calls: (readonly [Hex, Hex, PqAccountFactsCall])[] = NO_ARG_METHODS.map((method) => [
    encodePqAccountViewCalldata(method),
    selector(PQ_ACCOUNT_FACTS_SIGNATURES[method]),
    { method },
  ] as const);
  calls.push(
    [
      encodePqAccountSupportsInterfaceCalldata(PQ_ACCOUNT_INTERFACE_ID),
      `${selector("supportsInterface(bytes4)")}e8c2c2bc${"00".repeat(28)}`,
      { method: "supportsInterface", interfaceId: PQ_ACCOUNT_INTERFACE_ID },
    ],
    [
      encodePqAccountSupportsInterfaceCalldata(Uint8Array.of(1, 0xff, 0xc9, 0xa7)),
      `${selector("supportsInterface(bytes4)")}01ffc9a7${"00".repeat(28)}`,
      { method: "supportsInterface", interfaceId: ERC165_INTERFACE_ID },
    ],
    [encodePqAccountFactsOfCalldata(ACC), `${selector("factsOf(address)")}${A(ACC)}`, { method: "factsOf", account: ACC }],
    [
      encodePqAccountLabelOfCalldata(CHECKSUMMED),
      `${selector("labelOf(address)")}${A(CHECKSUMMED)}`,
      { method: "labelOf", account: CHECKSUMMED.toLowerCase() as Address },
    ],
    [
      encodePqAccountLabelFactsCalldata(ACC, facts),
      `${selector(`labelFacts(address,${PQ_ACCOUNT_FACTS_TUPLE_ABI})`)}${A(ACC)}${W(0x40)}${tuple}`,
      { method: "labelFacts", account: ACC, facts: canonicalFacts },
    ],
  );
  assert.deepEqual(
    sorted(new Set(calls.map(([, , call]) => call.method))),
    sorted(Object.keys(PQ_ACCOUNT_FACTS_SIGNATURES)),
  );
  for (const [encoded, expected, call] of calls) {
    assert.equal(encoded, expected, call.method);
    const decoded = decodePqAccountFactsCall(encoded);
    assert.deepEqual(decoded, call, call.method);
    assertDeepFrozen(decoded);
    assert.deepEqual(decodePqAccountFactsCall(hexToBytes(encoded)), call);
  }
});

test("non-canonical calldata is a CodecError", () => {
  const factsOf = encodePqAccountFactsOfCalldata(ACC);
  const supports = encodePqAccountSupportsInterfaceCalldata(PQ_ACCOUNT_INTERFACE_ID);
  const labelFacts = encodePqAccountLabelFactsCalldata(ACC, RESERVE);
  const vectors: readonly Hex[] = [
    "0x",
    "0x01ffc9",
    "0xdeadbeef",
    `${encodePqAccountViewCalldata("pqScheme")}00`,
    `${encodePqAccountViewCalldata("ACCOUNT")}${W(0)}`,
    withByte(factsOf, 4, 1),
    `${factsOf}00`,
    factsOf.slice(0, -2) as Hex,
    withByte(supports, 4 + 31, 1),
    withByte(supports, 4 + 4, 1),
    `${supports}${W(0)}`,
    withWord(labelFacts, 4 + 32, 0x60n),
    withWord(labelFacts, 4 + 64, 0xe0n),
    withByte(labelFacts, 4, 1),
    withByte(labelFacts, 4 + 11, 1),
    `${labelFacts}00`,
    labelFacts.slice(0, -2) as Hex,
  ];
  for (const hex of vectors) codec(() => decodePqAccountFactsCall(hex));
  // Control: a change inside the twenty address bytes keeps the encoding canonical.
  assert.equal(decodePqAccountFactsCall(withByte(labelFacts, 4 + 12, 0)).method, "labelFacts");
});

test("calldata encoders refuse malformed arguments", () => {
  codec(() => encodePqAccountViewCalldata("factsOf" as PqAccountFactsNoArgMethod), /takes arguments/);
  codec(() => encodePqAccountViewCalldata("constructor" as PqAccountFactsNoArgMethod), /method/);
  codec(() => encodePqAccountSupportsInterfaceCalldata("0x01ffc9a7ff" as Hex));
  codec(() => encodePqAccountSupportsInterfaceCalldata("0x01FFC9A7" as Hex));
  codec(() => encodePqAccountFactsOfCalldata(BAD_CHECKSUM), /checksum/);
  codec(() => encodePqAccountFactsOfCalldata(`0x${"ac".repeat(19)}`));
  codec(() => encodePqAccountLabelOfCalldata(123 as unknown as string));
  codec(() => encodePqAccountLabelFactsCalldata(ACC, { ...RESERVE, pqKeyIndex: -1n }));
});

// ---------------------------------------------------------------------------------------------------------------
// Labels and classification.
// ---------------------------------------------------------------------------------------------------------------

const facts = (
  classicalAuthorities: readonly Address[],
  classicalCosigners: readonly Address[],
  upgradeAuthorities: readonly Address[],
): PqAccountFactsParams => ({
  pqScheme: SCHEME,
  pqKeyCommitment: ROOT,
  pqKeyIndex: 0n,
  classicalAuthorities,
  classicalCosigners,
  upgradeAuthorities,
});

test("labelFacts: steps 3 to 6 as in the Solidity cases", () => {
  const cases: readonly (readonly [PqAccountFactsParams, PqAccountLabel])[] = [
    [facts([SIGNER], [], []), "classical"],
    [facts([ACC], [], [ACC]), "classical"],
    [facts([SIGNER], [SIGNER], [OTHER]), "classical"],
    [facts([], [], [OTHER]), "upgradeable-by-others"],
    [facts([], [], [ACC, OTHER]), "upgradeable-by-others"],
    [facts([], [], [OTHER, ACC]), "upgradeable-by-others"],
    [facts([], [SIGNER], [OTHER]), "upgradeable-by-others"],
    [facts([], [], [ZERO_ADDR]), "upgradeable-by-others"],
    [facts([], [SIGNER], []), "hybrid"],
    [facts([], [ACC], [ACC]), "hybrid"],
    [facts([], [], []), "post-quantum-only"],
    [facts([], [], [ACC]), "post-quantum-only"],
    [facts([], [], [ACC, ACC]), "post-quantum-only"],
  ];
  for (const [input, label] of cases) {
    assert.equal(labelPqAccountFacts(ACC, input), label);
    assert.equal(classifyPqAccountFacts({ account: ACC, facts: input }).label, label);
  }
  // The account given with its EIP-55 checksum is the same account.
  const checksummed = CHECKSUMMED.toLowerCase() as Address;
  assert.equal(labelPqAccountFacts(CHECKSUMMED, facts([], [], [checksummed])), "post-quantum-only");
});

test("labelFacts follows the six steps on generated lists, and the facts round-trip through labelFacts calldata", () => {
  const pool: readonly Address[] = [ACC, OTHER, SIGNER, ZERO_ADDR];
  let seed = 0x2327;
  const next = (): number => {
    seed ^= seed << 13;
    seed >>>= 0;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    seed >>>= 0;
    return seed;
  };
  const list = (): Address[] => Array.from({ length: next() % 4 }, () => pool[next() % pool.length] as Address);
  const reference = (account: Address, input: PqAccountFacts): PqAccountLabel => {
    if (input.classicalAuthorities.length > 0) return "classical";
    for (const authority of input.upgradeAuthorities) if (authority !== account) return "upgradeable-by-others";
    if (input.classicalCosigners.length > 0) return "hybrid";
    return "post-quantum-only";
  };
  for (let round = 0; round < 300; round++) {
    const account = pool[next() % pool.length] as Address;
    const input: PqAccountFacts = {
      pqScheme: next() % 2 === 0 ? "" : SCHEME,
      pqKeyCommitment: next() % 2 === 0 ? ZERO32 : ROOT,
      pqKeyIndex: BigInt(next() % 3),
      classicalAuthorities: list(),
      classicalCosigners: list(),
      upgradeAuthorities: list(),
    };
    assert.equal(labelPqAccountFacts(account, input), reference(account, input));
    assert.deepEqual(decodePqAccountFacts(encodePqAccountFacts(input)), input);
    const call = decodePqAccountFactsCall(encodePqAccountLabelFactsCalldata(account, input));
    assert.deepEqual(call, { method: "labelFacts", account, facts: input });
  }
});

test("glauxPqAccountFacts states the three rows of the mapping", () => {
  assert.deepEqual(glauxPqAccountFacts({ account: ACC, pqMode: false, pqRoot: ZERO32 }), CLASSICAL_ONLY);
  assert.deepEqual(glauxPqAccountFacts({ account: ACC, pqMode: false, pqRoot: ROOT }), RESERVE);
  assert.deepEqual(glauxPqAccountFacts({ account: CHECKSUMMED, pqMode: true, pqRoot: hexToBytes(ROOT) }), {
    ...PQ_ONLY,
    upgradeAuthorities: [CHECKSUMMED.toLowerCase()],
  });
  assertDeepFrozen(glauxPqAccountFacts({ account: ACC, pqMode: true, pqRoot: ROOT }));
  codec(() => glauxPqAccountFacts({ account: ACC, pqMode: true, pqRoot: ZERO32 }), /UnsupportedAccount/);
  codec(() => glauxPqAccountFacts({ account: ACC, pqMode: 1 as unknown as boolean, pqRoot: ROOT }));
  codec(() => glauxPqAccountFacts({ account: ACC, pqMode: false } as unknown as { account: string; pqMode: boolean; pqRoot: Hex }));
});

test("classification: classical-only birth, dormant reserve, MIGRA and a native PQ-only birth", () => {
  const classical = classifyPqAccountFacts({ account: ACC, facts: CLASSICAL_ONLY });
  assert.equal(classical.mode, "classical-only");
  assert.equal(classical.label, "classical");
  assert.equal(classical.labelValue, 1);
  assert.equal(classical.reserveEnrolled, false);
  assert.equal(classical.pqRoot, ZERO32);
  assert.equal(classical.pqScheme, "");
  assert.equal(classical.selfUpgradeOnly, true);
  assert.equal(classical.code, null);

  const reserve = classifyPqAccountFacts({ account: ACC, facts: RESERVE });
  assert.equal(reserve.mode, "classical-with-reserve");
  assert.equal(reserve.label, "classical", "a dormant reserve is still classical");
  assert.equal(reserve.reserveEnrolled, true);
  assert.equal(reserve.pqRoot, ROOT);
  assert.equal(reserve.pqScheme, SCHEME);

  // MIGRA keeps the root and drops the classical authority.
  const migrated = classifyPqAccountFacts({
    account: ACC,
    facts: glauxPqAccountFacts({ account: ACC, pqMode: true, pqRoot: reserve.pqRoot }),
  });
  assert.equal(migrated.mode, "post-quantum-only");
  assert.equal(migrated.label, "post-quantum-only");
  assert.equal(migrated.labelValue, 4);
  assert.equal(migrated.pqRoot, ROOT);
  assert.equal(migrated.classicalAuthorityCount, 0);
  assert.equal(migrated.upgradeAuthorityCount, 1);
  assert.equal(migrated.selfUpgradeOnly, true);

  // A native PQ-only birth (no curve seat) states the same facts as the migrated account.
  const native = classifyPqAccountFacts({ account: ACC, facts: decodePqAccountFacts(PQ_ONLY_HEX) });
  assert.deepEqual(native, migrated);

  for (const summary of [classical, reserve, migrated, native]) {
    assertDeepFrozen(summary);
    assert.throws(() => {
      (summary as { mode: string }).mode = "post-quantum-only";
    }, TypeError);
    assert.throws(() => {
      (summary.facts.upgradeAuthorities as Address[]).push(OTHER);
    }, TypeError);
  }
});

test("classification: facts that no Glaux account states are unrecognized", () => {
  const unrecognized: readonly (readonly [PqAccountFactsParams, PqAccountLabel])[] = [
    // PQ mode over the zero root: the lens refuses it, the rule alone would say post-quantum-only.
    [{ ...CLASSICAL_ONLY, classicalAuthorities: [] }, "post-quantum-only"],
    [{ ...PQ_ONLY, upgradeAuthorities: [OTHER] }, "upgradeable-by-others"],
    [{ ...PQ_ONLY, classicalCosigners: [SIGNER] }, "hybrid"],
    [{ ...PQ_ONLY, pqKeyIndex: 1n }, "post-quantum-only"],
    [{ ...PQ_ONLY, pqScheme: "ML-DSA-65" }, "post-quantum-only"],
    [{ ...PQ_ONLY, upgradeAuthorities: [] }, "post-quantum-only"],
    [{ ...PQ_ONLY, upgradeAuthorities: [ACC, ACC] }, "post-quantum-only"],
    [{ ...RESERVE, classicalAuthorities: [SIGNER] }, "classical"],
    [{ ...CLASSICAL_ONLY, pqScheme: SCHEME }, "classical"],
    [{ ...CLASSICAL_ONLY, upgradeAuthorities: [ACC] }, "classical"],
  ];
  for (const [input, label] of unrecognized) {
    const summary = classifyPqAccountFacts({ account: ACC, facts: input });
    assert.equal(summary.mode, "unrecognized");
    assert.equal(summary.label, label);
  }
  // The rows of one account are not the rows of another.
  assert.equal(classifyPqAccountFacts({ account: OTHER, facts: PQ_ONLY }).mode, "unrecognized");
  assert.equal(classifyPqAccountFacts({ account: OTHER, facts: PQ_ONLY }).label, "upgradeable-by-others");
});

test("code classification follows _readAccount: designator first, then the exact clone of the pinned implementation", () => {
  const clone = classifyPqAccountCode(glauxCloneRuntimeCode(IMPL), IMPL);
  assert.deepEqual(clone, {
    kind: "glaux-clone",
    implementation: IMPL,
    cloneImplementation: IMPL,
    delegate: null,
    delegationPrefix: "none",
    hasActiveEcdsaRoot: null,
    requiresEip7851Activation: false,
    matchesPinnedImplementation: true,
    lensOutcome: "reads-getters",
  });
  assertDeepFrozen(clone);

  const foreign = classifyPqAccountCode(hexToBytes(glauxCloneRuntimeCode(OTHER)), IMPL);
  assert.equal(foreign.kind, "foreign-glaux-clone");
  assert.equal(foreign.cloneImplementation, OTHER);
  assert.equal(foreign.matchesPinnedImplementation, false);
  assert.equal(foreign.lensOutcome, "not-stated");

  const delegated = classifyPqAccountCode(`0xef0100${IMPL.slice(2)}`, IMPL);
  assert.equal(delegated.kind, "eip7702-delegation");
  assert.equal(delegated.delegate, IMPL);
  assert.equal(delegated.delegationPrefix, "eip7702");
  assert.equal(delegated.hasActiveEcdsaRoot, true);
  assert.equal(delegated.requiresEip7851Activation, false);
  assert.equal(delegated.lensOutcome, "classical");
  assert.equal(delegated.matchesPinnedImplementation, false);

  const others: readonly Hex[] = [
    `0x600000${IMPL.slice(2)}`,
    `0xef0100${IMPL.slice(2)}00`,
    `0xef01${IMPL.slice(2)}`,
    `${glauxCloneRuntimeCode(IMPL)}00`,
    glauxCloneRuntimeCode(IMPL).slice(0, -2) as Hex,
    withByte(glauxCloneRuntimeCode(IMPL), 0, 0x37),
    withByte(glauxCloneRuntimeCode(IMPL), 51, 0x01),
    "0x00",
  ];
  for (const code of others) {
    const summary = classifyPqAccountCode(code, IMPL);
    assert.equal(summary.kind, "other", code);
    assert.equal(summary.lensOutcome, "not-stated");
    assert.equal(summary.matchesPinnedImplementation, false);
  }
  assert.equal(classifyPqAccountCode("0x", IMPL).kind, "no-code");
  assert.equal(classifyPqAccountCode("0x", IMPL).lensOutcome, "not-stated");
  assert.equal(classifyPqAccountCode(glauxCloneRuntimeCode(CHECKSUMMED), CHECKSUMMED).kind, "glaux-clone");
  codec(() => classifyPqAccountCode("0xEF0100" as Hex, IMPL));
  codec(() => classifyPqAccountCode("0x", BAD_CHECKSUM));

  const summary = classifyPqAccountFacts({ account: ACC, facts: RESERVE, code: glauxCloneRuntimeCode(IMPL), implementation: IMPL });
  assert.equal(summary.code?.kind, "glaux-clone");
  assertDeepFrozen(summary);
  codec(() => classifyPqAccountFacts({ account: ACC, facts: RESERVE, code: "0x" }), /together/);
  codec(() => classifyPqAccountFacts({ account: ACC, facts: RESERVE, implementation: IMPL }), /together/);
});

test("draft EIP-7851 account code reports retired protocol authority without attesting to PQ facts", () => {
  const code: Hex = `0xef0101${IMPL.slice(2)}`;
  const result = classifyPqAccountFacts({ account: ACC, facts: RESERVE, code, implementation: IMPL });
  assert.deepEqual(result.code, {
    kind: "eip7851-delegation",
    implementation: IMPL,
    cloneImplementation: null,
    delegate: IMPL,
    delegationPrefix: "eip7851",
    hasActiveEcdsaRoot: false,
    requiresEip7851Activation: true,
    matchesPinnedImplementation: false,
    lensOutcome: "not-stated",
  });
  assert.equal(result.mode, "classical-with-reserve");
  for (const malformed of ["0xef0101", code.slice(0, -2), `${code}00`, `0xef0101${"00".repeat(20)}`] as Hex[]) {
    const classification = classifyPqAccountCode(malformed, IMPL);
    assert.equal(classification.delegationPrefix, "malformed");
    assert.equal(classification.kind, "other");
    assert.equal(classification.delegate, null);
    assert.equal(classification.hasActiveEcdsaRoot, null);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Strict input.
// ---------------------------------------------------------------------------------------------------------------

test("selector tables define own entries without invoking inherited setters at import", async () => {
  const previous = Object.getOwnPropertyDescriptor(Object.prototype, "pqScheme");
  let writes = 0;
  Object.defineProperty(Object.prototype, "pqScheme", {
    configurable: true,
    set() { writes++; },
  });
  try {
    // Load a fresh module so the setter is in place when the selector tables are built.
    const url = new URL("../src/pqAccountFacts.ts?fresh", import.meta.url);
    const fresh: typeof import("../src/pqAccountFacts.js") = await import(url.href);
    assert.equal(writes, 0);
    assert.equal(fresh.PQ_ACCOUNT_SELECTORS.pqScheme, selector("pqScheme()"));
    assert.equal(fresh.encodePqAccountViewCalldata("pqScheme"), selector("pqScheme()"));
  } finally {
    if (previous) Object.defineProperty(Object.prototype, "pqScheme", previous);
    else Reflect.deleteProperty(Object.prototype, "pqScheme");
  }
});

test("facts input is plain data: pollution, accessors, instances and foreign keys are refused", () => {
  const prototype = Object.prototype as unknown as Record<string, unknown>;
  const { pqKeyIndex: _dropped, ...missing } = RESERVE;
  prototype["pqKeyIndex"] = 0n;
  prototype["code"] = "0x";
  prototype["implementation"] = IMPL;
  try {
    codec(() => labelPqAccountFacts(ACC, missing as unknown as PqAccountFactsParams), /pqKeyIndex is missing/);
    codec(() => encodePqAccountFacts(missing as unknown as PqAccountFactsParams), /missing/);
    // An inherited code and implementation are never read.
    assert.equal(classifyPqAccountFacts({ account: ACC, facts: RESERVE }).code, null);
  } finally {
    delete prototype["pqKeyIndex"];
    delete prototype["code"];
    delete prototype["implementation"];
  }

  const ownProto = { ...RESERVE };
  Object.defineProperty(ownProto, "__proto__", { value: { pqScheme: "x" }, enumerable: true, configurable: true, writable: true });
  codec(() => readPqAccountFacts(ownProto), /__proto__ is not a field/);
  codec(() => readPqAccountFacts(JSON.parse(`{"__proto__":{}}`) as PqAccountFactsParams), /not a field/);
  codec(() => readPqAccountFacts({ ...RESERVE, extra: 1 } as PqAccountFactsParams), /extra is not a field/);
  codec(() => readPqAccountFacts({ ...RESERVE, [Symbol("tag")]: 1 } as PqAccountFactsParams), /symbol/);

  let invoked = false;
  const accessor = { ...RESERVE };
  Object.defineProperty(accessor, "pqScheme", {
    get() {
      invoked = true;
      return SCHEME;
    },
    enumerable: true,
  });
  codec(() => readPqAccountFacts(accessor), /data property/);
  assert.equal(invoked, false, "an accessor was invoked");

  class FactsInstance {
    pqScheme = SCHEME;
    pqKeyCommitment = ROOT;
    pqKeyIndex = 0n;
    classicalAuthorities = [ACC];
    classicalCosigners = [];
    upgradeAuthorities = [ACC];
  }
  codec(() => readPqAccountFacts(new FactsInstance()), /plain object/);
  codec(() => readPqAccountFacts([] as unknown as PqAccountFactsParams), /plain object/);
  codec(() => readPqAccountFacts(null as unknown as PqAccountFactsParams), /plain object/);
  codec(() => readPqAccountFacts(new Uint8Array(4) as unknown as PqAccountFactsParams), /plain object/);

  const nullPrototype = Object.assign(Object.create(null) as Record<string, unknown>, RESERVE);
  assert.deepEqual({ ...readPqAccountFacts(nullPrototype as unknown as PqAccountFactsParams) }, { ...RESERVE });

  // Lists are genuine, dense arrays with no extra keys.
  const extra = [ACC] as Address[] & { tag?: number };
  extra.tag = 1;
  const sparse = new Array<Address>(2);
  sparse[1] = ACC;
  class List extends Array<Address> {}
  const subclass = List.from([ACC]);
  const getterList: Address[] = [];
  Object.defineProperty(getterList, "0", { get: () => ACC, enumerable: true, configurable: true });
  for (const upgradeAuthorities of [extra, sparse, subclass, getterList, "0xac", { 0: ACC, length: 1 }]) {
    codec(() => readPqAccountFacts({ ...RESERVE, upgradeAuthorities } as unknown as PqAccountFactsParams));
  }
  // A frozen decoded value is accepted as input.
  assert.deepEqual(readPqAccountFacts(decodePqAccountFacts(RESERVE_HEX)), RESERVE);
});

test("facts fields are checked for type, width and canonical form", () => {
  const bad: readonly Partial<Record<keyof PqAccountFactsParams, unknown>>[] = [
    { pqScheme: 17 },
    { pqScheme: "\ud800" },
    { pqKeyCommitment: ROOT.toUpperCase().replace("0X", "0x") },
    { pqKeyCommitment: `0x${"00".repeat(31)}` },
    { pqKeyCommitment: new Uint8Array(33) },
    { pqKeyIndex: -1n },
    { pqKeyIndex: 1n << 256n },
    { pqKeyIndex: 1.5 },
    { pqKeyIndex: "0" },
    { pqKeyIndex: Number.MAX_SAFE_INTEGER + 1 },
    { classicalAuthorities: [BAD_CHECKSUM] },
    { classicalAuthorities: [`0x${"ac".repeat(21)}`] },
    { classicalCosigners: [7] },
  ];
  for (const patch of bad) {
    codec(() => readPqAccountFacts({ ...RESERVE, ...patch } as unknown as PqAccountFactsParams));
  }
  const max = readPqAccountFacts({ ...RESERVE, pqKeyIndex: (1n << 256n) - 1n, pqKeyCommitment: new Uint8Array(32).fill(0xab) });
  assert.equal(max.pqKeyIndex, (1n << 256n) - 1n);
  assert.equal(max.pqKeyCommitment, `0x${"ab".repeat(32)}`);
  assertDeepFrozen(max);

  codec(() => classifyPqAccountFacts({ account: ACC, facts: RESERVE, other: 1 } as unknown as Parameters<typeof classifyPqAccountFacts>[0]), /other is not a field/);
  codec(() => classifyPqAccountFacts({ facts: RESERVE } as unknown as Parameters<typeof classifyPqAccountFacts>[0]), /account is missing/);
  codec(() => encodePqAccountLabelReturn(5));
  codec(() => encodePqAccountLabelReturn("Hybrid" as PqAccountLabel));
  codec(() => pqAccountLabelValue("toString" as PqAccountLabel));
  codec(() => encodePqAccountBoolReturn(1 as unknown as boolean));
  codec(() => encodePqAccountUintReturn(-1));
  codec(() => encodePqAccountStringReturn("\udc00"));
  codec(() => encodePqAccountWordReturn("0x00"));
  codec(() => encodePqAccountAddressListReturn([ACC, BAD_CHECKSUM]));
});

// ---------------------------------------------------------------------------------------------------------------
// Hygiene.
// ---------------------------------------------------------------------------------------------------------------

test("the module imports only SDK modules, credits ERCs PR 2327 and Sirius, and carries no local paths", () => {
  assert.match(MODULE_SOURCE, /^\/\/ SPDX-License-Identifier: MIT\n/);
  assert.match(MODULE_SOURCE, /ERCs PR 2327/);
  assert.match(MODULE_SOURCE, /Sirius \(@siriusthemaster\)/);
  const imports = [...MODULE_SOURCE.matchAll(/^import [^;]* from "([^"]+)";$/gm)].map((match) => match[1] ?? "");
  assert.deepEqual(sorted(imports), ["./bytes.js", "./commitment.js", "./errors.js", "./preflightGuards.js", "./strict.js"]);
  assert.doesNotMatch(MODULE_SOURCE, /\bimport\(|\brequire\(/);
  assert.doesNotMatch(MODULE_SOURCE, /(?:\/Users\/|\/home\/|\b[A-Za-z]:\\)/);
});
