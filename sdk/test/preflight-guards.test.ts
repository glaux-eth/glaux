// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import { type Address, type Hex, type Hex32, bytesToHex, hexToBytes, utf8ToBytes } from "../src/bytes.js";
import { checkModuleCode, hasDelegationPrefix } from "../src/commitment.js";
import { entryPointAddress } from "../src/constants.js";
import { checksumAddress } from "../src/deployments.js";
import { CodecError, CommitmentError, GlauxError } from "../src/errors.js";
import {
  type AddressPoisoningParams,
  type Eip7702DelegatePinParams,
  type PostSweepStateParams,
  type SafeDestinationParams,
  DEFAULT_POISONING_PREFIX_NIBBLES,
  DEFAULT_POISONING_SUFFIX_NIBBLES,
  EIP7708_SYSTEM_ADDRESS,
  L1_TO_L2_ALIAS_OFFSET,
  applyL1ToL2Alias,
  assertNotPoisonedAddress,
  assertSafeDestination,
  checkAddressPoisoning,
  checkPostSweepState,
  checkSafeDestination,
  classifyDelegationPrefix,
  parseDelegationDesignator,
  parseEip7702Designator,
  undoL1ToL2Alias,
  verifyEip7702DelegatePin,
  verifyPostSweepState,
} from "../src/preflightGuards.js";

// ---------------------------------------------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------------------------------------------

const ZERO: Address = `0x${"0".repeat(40)}`;
const ALL_ONES: Address = `0x${"f".repeat(40)}`;
const NATIVE_TRANSFER_EMITTER: Address = "0xfffffffffffffffffffffffffffffffffffffffe";
const ZERO_PADDED_EMITTER: Address = "0x000000000000000000000000000000000000fffe";
const REAL: Address = "0x1234567890abcdef1234567890abcdef12345678";
/** Shares the first four and last four hex digits of `REAL`. */
const POISON: Address = `0x1234${"0".repeat(32)}5678`;
const OTHER: Address = "0x9999aaaabbbbccccddddeeeeffff000011112222";
const VAULT: Address = "0x5fbdb2315678afecb367f032d93f642f64180aa3";
const ACCOUNT: Address = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
const DELEGATE: Address = "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512";
const TOKEN: Address = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
const TOKEN2: Address = "0xdac17f958d2ee523a2206206994597c13d831ec7";
const NFT: Address = "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d";
const ATTACKER: Address = `0x${"bad".repeat(13)}0`;

const DELEGATE_CODE: Hex = "0x6080604052348015600f57600080fd5b50";
const DELEGATE_CODE_HASH: Hex32 = bytesToHex(keccak_256(hexToBytes(DELEGATE_CODE)));
const EMPTY_CODE_HASH: Hex32 = bytesToHex(keccak_256(new Uint8Array(0)));
const ZERO_WORD: Hex32 = `0x${"0".repeat(64)}`;

const TRANSFER = bytesToHex(keccak_256(utf8ToBytes("Transfer(address,address,uint256)")));
const TRANSFER_SINGLE = bytesToHex(keccak_256(utf8ToBytes("TransferSingle(address,address,address,uint256,uint256)")));
const TRANSFER_BATCH = bytesToHex(keccak_256(utf8ToBytes("TransferBatch(address,address,address,uint256[],uint256[])")));

function addressOf(value: bigint): Address {
  return `0x${value.toString(16).padStart(40, "0")}`;
}

function designator(delegate: string): Hex {
  return `0xef0100${delegate.slice(2)}`;
}

function addressTopic(address: string): Hex32 {
  return `0x${"0".repeat(24)}${address.slice(2)}`;
}

function uintWord(value: bigint): Hex32 {
  return `0x${value.toString(16).padStart(64, "0")}`;
}

function words(...values: bigint[]): Hex {
  return `0x${values.map(value => uintWord(value).slice(2)).join("")}`;
}

/** The EIP-55 form with one letter's case flipped, chosen so the text stays mixed case: a wrong checksum. */
function badChecksum(address: Address): string {
  const digits = [...checksumAddress(address).slice(2)];
  for (let index = 0; index < digits.length; index++) {
    const digit = digits[index] as string;
    if (!/[a-f]/i.test(digit)) {
      continue;
    }
    const copy = [...digits];
    copy[index] = digit === digit.toLowerCase() ? digit.toUpperCase() : digit.toLowerCase();
    const text = copy.join("");
    if (text !== text.toLowerCase() && text !== text.toUpperCase()) {
      return `0x${text}`;
    }
  }
  throw new Error(`${address} has too few letters for a wrong checksum`);
}

/** Run `body` with `fields` set on `Object.prototype`, removing them afterwards whatever happens. */
function withPollutedPrototype<T>(fields: Readonly<Record<string, unknown>>, body: () => T): T {
  const prototype = Object.prototype as Record<string, unknown>;
  try {
    for (const [key, value] of Object.entries(fields)) {
      prototype[key] = value;
    }
    return body();
  } finally {
    for (const key of Object.keys(fields)) {
      delete prototype[key];
    }
  }
}

function assertFrozenVerdict(verdict: { readonly reasons: readonly string[] }): void {
  assert.ok(Object.isFrozen(verdict));
  assert.ok(Object.isFrozen(verdict.reasons));
  assert.throws(() => {
    (verdict.reasons as string[]).push("tampered");
  }, TypeError);
}

const poisoning = (params: Record<string, unknown>) => checkAddressPoisoning(params as unknown as AddressPoisoningParams);
const destination = (params: Record<string, unknown>) => checkSafeDestination(params as unknown as SafeDestinationParams);
const pin = (params: Record<string, unknown>) => verifyEip7702DelegatePin(params as unknown as Eip7702DelegatePinParams);
const sweep = (params: Record<string, unknown>) => checkPostSweepState(params as unknown as PostSweepStateParams);

// ---------------------------------------------------------------------------------------------------------------
// Guard 1: address poisoning.
// ---------------------------------------------------------------------------------------------------------------

test("poisoning: the expected address and unrelated references are safe, with a frozen verdict", () => {
  assert.equal(DEFAULT_POISONING_PREFIX_NIBBLES, 4);
  assert.equal(DEFAULT_POISONING_SUFFIX_NIBBLES, 4);
  const verdict = checkAddressPoisoning({ candidate: REAL, expected: REAL, references: [OTHER, VAULT, REAL] });
  assert.deepEqual(verdict, { safe: true, reasons: [], matchedReferences: [] });
  assertFrozenVerdict(verdict);
  assert.ok(Object.isFrozen(verdict.matchedReferences));
  assert.equal(checkAddressPoisoning({ candidate: OTHER }).safe, true);
});

test("poisoning: a lookalike of a recent counterparty is refused", () => {
  const verdict = checkAddressPoisoning({ candidate: POISON, references: [OTHER, REAL] });
  assert.equal(verdict.safe, false);
  assert.deepEqual(verdict.matchedReferences, [REAL]);
  assert.equal(verdict.reasons.length, 1);
  assert.match(verdict.reasons[0] ?? "", /shares its first 4 and last 4 hex digits/);
  assert.throws(() => assertNotPoisonedAddress({ candidate: POISON, references: [REAL] }), (error: unknown) => {
    assert.ok(error instanceof CommitmentError);
    assert.ok(error instanceof GlauxError);
    assert.equal(error.code, "COMMITMENT");
    assert.match(error.message, /address poisoning guard refused/);
    return true;
  });
});

test("poisoning: a lookalike of the expected address is refused on both counts", () => {
  const verdict = checkAddressPoisoning({ candidate: POISON, expected: REAL });
  assert.equal(verdict.safe, false);
  assert.deepEqual(verdict.matchedReferences, [REAL]);
  assert.equal(verdict.reasons.length, 2);
  assert.match(verdict.reasons[0] ?? "", /is not the expected address/);
});

test("poisoning: any candidate other than the expected address is refused, even if dissimilar", () => {
  const verdict = checkAddressPoisoning({ candidate: OTHER, expected: REAL });
  assert.equal(verdict.safe, false);
  assert.deepEqual(verdict.matchedReferences, []);
  assert.match(verdict.reasons[0] ?? "", /not the expected address/);
});

test("poisoning: an exact match in the list does not clear a lookalike of another entry", () => {
  // The poisoned address was paid once by mistake, so it sits in the recent list next to the real one.
  const verdict = checkAddressPoisoning({ candidate: POISON, references: [POISON, REAL] });
  assert.equal(verdict.safe, false);
  assert.deepEqual(verdict.matchedReferences, [REAL]);
});

test("poisoning: comparison ignores case; checksummed input is normalized and a bad checksum refused", () => {
  const verdict = checkAddressPoisoning({ candidate: checksumAddress(POISON) as Address, references: [checksumAddress(REAL) as Address] });
  assert.deepEqual(verdict.matchedReferences, [REAL]);
  assert.equal(assertNotPoisonedAddress({ candidate: checksumAddress(REAL) as Address, expected: REAL }), REAL);
  assert.equal(assertNotPoisonedAddress({ candidate: REAL.toUpperCase().replace("0X", "0x") as Address }), REAL);
  assert.throws(() => poisoning({ candidate: badChecksum(REAL) }), CodecError);
  assert.throws(() => poisoning({ candidate: REAL, references: [badChecksum(OTHER)] }), CodecError);
});

test("poisoning: duplicate references are reported once", () => {
  const verdict = checkAddressPoisoning({ candidate: POISON, references: [REAL, checksumAddress(REAL) as Address, REAL] });
  assert.deepEqual(verdict.matchedReferences, [REAL]);
  assert.equal(verdict.reasons.length, 1);
});

test("poisoning: prefix and suffix widths are configurable, including a zero-width end", () => {
  // Shares 4 + 4 digits only: safe at 6 + 6.
  assert.equal(checkAddressPoisoning({ candidate: POISON, references: [REAL], prefixNibbles: 6, suffixNibbles: 6 }).safe, true);
  const sixAndSix: Address = `0x123456${"0".repeat(28)}345678`;
  assert.equal(checkAddressPoisoning({ candidate: sixAndSix, references: [REAL], prefixNibbles: 6, suffixNibbles: 6 }).safe, false);

  // A zero-width suffix compares the prefix only (and must not compare the whole address, as `slice(-0)` would).
  const prefixOnly: Address = `0x1234${"0".repeat(36)}`.replace(/0$/, "1") as Address;
  const prefixVerdict = checkAddressPoisoning({ candidate: prefixOnly, references: [REAL], prefixNibbles: 4, suffixNibbles: 0 });
  assert.deepEqual(prefixVerdict.matchedReferences, [REAL]);
  assert.match(prefixVerdict.reasons[0] ?? "", /first 4 and last 0/);
  assert.equal(checkAddressPoisoning({ candidate: prefixOnly, references: [REAL] }).safe, true);

  const suffixOnly: Address = `0x9${"0".repeat(35)}5678`;
  assert.deepEqual(
    checkAddressPoisoning({ candidate: suffixOnly, references: [REAL], prefixNibbles: 0, suffixNibbles: 4 }).matchedReferences,
    [REAL],
  );
  assert.equal(checkAddressPoisoning({ candidate: suffixOnly, references: [REAL], prefixNibbles: 4, suffixNibbles: 0 }).safe, true);

  // The widest legal comparison: 20 + 19 digits.
  const oneOff: Address = `0x${REAL.slice(2, 22)}f${REAL.slice(23)}`;
  assert.equal(checkAddressPoisoning({ candidate: oneOff, references: [REAL], prefixNibbles: 20, suffixNibbles: 19 }).safe, false);
});

test("poisoning: invalid nibble widths are refused", () => {
  for (const bad of [-1, 1.5, 21, 256, 2 ** 53, "4", 4n * 100n]) {
    assert.throws(() => poisoning({ candidate: REAL, prefixNibbles: bad }), CodecError, String(bad));
    assert.throws(() => poisoning({ candidate: REAL, suffixNibbles: bad }), CodecError, String(bad));
  }
  assert.throws(() => poisoning({ candidate: REAL, prefixNibbles: 0, suffixNibbles: 0 }), CodecError);
  assert.throws(() => poisoning({ candidate: REAL, prefixNibbles: 20, suffixNibbles: 20 }), CodecError);
  assert.doesNotThrow(() => poisoning({ candidate: REAL, prefixNibbles: 4n, suffixNibbles: 0 }));
});

test("poisoning: zero and sentinel candidates are refused; sentinel references are ignored", () => {
  for (const sentinel of [ZERO, ALL_ONES, NATIVE_TRANSFER_EMITTER, addressOf(0xdeadn), addressOf(1n), addressOf(0x100n)]) {
    const verdict = checkAddressPoisoning({ candidate: sentinel });
    assert.equal(verdict.safe, false, sentinel);
    assert.equal(verdict.reasons.length, 1, sentinel);
  }
  // A vanity address with a run of leading and trailing zeros is not a lookalike of the zero address.
  const vanity: Address = `0x0000${"ab".repeat(16)}0000`;
  assert.equal(checkAddressPoisoning({ candidate: vanity, references: [ZERO, ALL_ONES] }).safe, true);
});

// ---------------------------------------------------------------------------------------------------------------
// Guard 2: unspendable destinations and L2 aliases.
// ---------------------------------------------------------------------------------------------------------------

test("destination: an ordinary address is safe, with a frozen verdict", () => {
  const verdict = checkSafeDestination({ destination: VAULT });
  assert.deepEqual(verdict, { safe: true, reasons: [] });
  assertFrozenVerdict(verdict);
  assert.equal(assertSafeDestination({ destination: checksumAddress(VAULT) as Address }), VAULT);
});

test("destination: the zero address is refused", () => {
  const verdict = checkSafeDestination({ destination: ZERO });
  assert.equal(verdict.safe, false);
  assert.match(verdict.reasons[0] ?? "", /the zero address/);
  assert.throws(() => assertSafeDestination({ destination: ZERO }), CommitmentError);
});

test("destination: the precompile range is 0x01 through 0x100 inclusive", () => {
  for (const value of [1n, 2n, 0x0an, 0x11n, 0xffn, 0x100n]) {
    const verdict = checkSafeDestination({ destination: addressOf(value) });
    assert.equal(verdict.safe, false, `0x${value.toString(16)}`);
    assert.match(verdict.reasons[0] ?? "", /precompile/);
  }
  for (const value of [0x101n, 0x102n, 0x1000n]) {
    assert.equal(checkSafeDestination({ destination: addressOf(value) }).safe, true, `0x${value.toString(16)}`);
  }
});

test("destination: burn, placeholder and system addresses are refused", () => {
  assert.equal(EIP7708_SYSTEM_ADDRESS, NATIVE_TRANSFER_EMITTER);
  const sentinels: readonly Address[] = [
    addressOf(0xdeadn),
    `0xdead${"0".repeat(16)}42069420694206942069`,
    ALL_ONES,
    NATIVE_TRANSFER_EMITTER,
    `0x${"e".repeat(40)}`,
    `0x7702${"0".repeat(36)}`,
  ];
  for (const sentinel of sentinels) {
    assert.equal(checkSafeDestination({ destination: sentinel }).safe, false, sentinel);
    assert.equal(checkSafeDestination({ destination: checksumAddress(sentinel) as Address }).safe, false, sentinel);
  }
});

test("alias: L1-to-L2 alias arithmetic, including 2^160 wraparound in both directions", () => {
  const mask = (1n << 160n) - 1n;
  const offset = BigInt(L1_TO_L2_ALIAS_OFFSET);
  assert.equal(L1_TO_L2_ALIAS_OFFSET, `0x1111${"0".repeat(32)}1111`);

  assert.equal(applyL1ToL2Alias(ZERO), L1_TO_L2_ALIAS_OFFSET);
  assert.equal(applyL1ToL2Alias(VAULT), "0x70ceb2315678afecb367f032d93f642f64181bb4");
  // A carry out of the low digits.
  assert.equal(applyL1ToL2Alias(`0x${"0".repeat(36)}ffff`), `0x1111${"0".repeat(28)}00011110`);
  // Overflow past 2^160 wraps.
  assert.equal(applyL1ToL2Alias(ALL_ONES), `0x1111${"0".repeat(32)}1110`);
  assert.equal(applyL1ToL2Alias(`0xeeee${"f".repeat(32)}eeee`), ALL_ONES);
  assert.equal(applyL1ToL2Alias(`0xeeee${"f".repeat(32)}eeef`), ZERO);

  assert.equal(undoL1ToL2Alias(L1_TO_L2_ALIAS_OFFSET), ZERO);
  // Underflow below zero wraps; it never produces a negative or overlong address.
  assert.equal(undoL1ToL2Alias(ZERO), `0xeeee${"f".repeat(32)}eeef`);
  assert.equal(undoL1ToL2Alias(addressOf(1n)), `0xeeee${"f".repeat(32)}eef0`);
  assert.equal(undoL1ToL2Alias(`0x1111${"0".repeat(32)}1110`), ALL_ONES);
  assert.equal(undoL1ToL2Alias(`0x1111${"0".repeat(32)}1110`).length, 42);

  for (const address of [ZERO, ALL_ONES, L1_TO_L2_ALIAS_OFFSET, VAULT, TOKEN, addressOf(1n), addressOf(offset - 1n)]) {
    const aliased = applyL1ToL2Alias(address);
    assert.equal(aliased, addressOf((BigInt(address) + offset) & mask), address);
    assert.equal(undoL1ToL2Alias(aliased), address, address);
    assert.equal(applyL1ToL2Alias(undoL1ToL2Alias(address)), address, address);
  }

  assert.equal(applyL1ToL2Alias(checksumAddress(VAULT) as Address), "0x70ceb2315678afecb367f032d93f642f64181bb4");
  assert.throws(() => applyL1ToL2Alias("0x1234"), CodecError);
  assert.throws(() => undoL1ToL2Alias(badChecksum(VAULT) as Address), CodecError);
});

test("destination: the L2 alias of a known L1 contract is refused, the L1 address itself is not", () => {
  const aliased = applyL1ToL2Alias(TOKEN);
  const verdict = checkSafeDestination({ destination: aliased, knownL1Contracts: [OTHER, TOKEN] });
  assert.equal(verdict.safe, false);
  assert.equal(verdict.aliasedL1Contract, TOKEN);
  assert.match(verdict.reasons[0] ?? "", /alias of the known L1 contract/);

  assert.equal(checkSafeDestination({ destination: aliased }).safe, true);
  assert.equal(checkSafeDestination({ destination: aliased, knownL1Contracts: [OTHER] }).safe, true);
  const plain = checkSafeDestination({ destination: TOKEN, knownL1Contracts: [TOKEN] });
  assert.equal(plain.safe, true);
  assert.equal("aliasedL1Contract" in plain, false);

  // Across the wraparound.
  const wrapped = checkSafeDestination({ destination: `0x1111${"0".repeat(32)}1110`, knownL1Contracts: [ALL_ONES] });
  assert.equal(wrapped.aliasedL1Contract, ALL_ONES);
});

test("destination: the alias of the zero address is refused without any known contract", () => {
  const verdict = checkSafeDestination({ destination: L1_TO_L2_ALIAS_OFFSET });
  assert.equal(verdict.safe, false);
  assert.match(verdict.reasons[0] ?? "", /alias of the zero address/);
  assert.equal("aliasedL1Contract" in verdict, false);
});

test("destination: EIP-7702 designator traps in the destination code", () => {
  assert.equal(checkSafeDestination({ destination: VAULT, destinationCode: "0x" }).safe, true);
  assert.equal(checkSafeDestination({ destination: VAULT, destinationCode: DELEGATE_CODE }).safe, true);
  assert.equal(checkSafeDestination({ destination: VAULT, destinationCode: hexToBytes(DELEGATE_CODE) }).safe, true);

  const delegated = checkSafeDestination({ destination: VAULT, destinationCode: designator(DELEGATE) });
  assert.equal(delegated.safe, false);
  assert.match(delegated.reasons[0] ?? "", /delegated account/);
  assert.equal(checkSafeDestination({ destination: VAULT, destinationCode: designator(DELEGATE), allowDelegated: true }).safe, true);

  const self = checkSafeDestination({ destination: VAULT, destinationCode: designator(VAULT), allowDelegated: true });
  assert.equal(self.safe, false);
  assert.match(self.reasons[0] ?? "", /delegates to itself/);

  const toPrecompile = checkSafeDestination({ destination: VAULT, destinationCode: designator(addressOf(0x100n)), allowDelegated: true });
  assert.equal(toPrecompile.safe, false);
  assert.match(toPrecompile.reasons[0] ?? "", /precompile/);

  const malformed: readonly Hex[] = [
    "0xef",
    "0xef01",
    "0xef0100",
    `0xef0100${DELEGATE.slice(2, 40)}`,
    `${designator(DELEGATE)}00`,
    `0xef0000${DELEGATE.slice(2)}`,
    `0xef0200${DELEGATE.slice(2)}`,
    designator(ZERO),
  ];
  for (const code of malformed) {
    const verdict = checkSafeDestination({ destination: VAULT, destinationCode: code, allowDelegated: true });
    assert.equal(verdict.safe, false, code);
    assert.match(verdict.reasons[0] ?? "", /not a valid EIP-7702 delegation designator/, code);
  }

  assert.throws(() => destination({ destination: VAULT, destinationCode: designator(DELEGATE).toUpperCase() }), CodecError);
  assert.throws(() => destination({ destination: VAULT, destinationCode: "0xabc" }), CodecError);
  assert.throws(() => destination({ destination: VAULT, allowDelegated: "yes" }), CodecError);
  assert.throws(() => destination({ destination: VAULT, allowDelegated: 1 }), CodecError);
});

test("destination: every reason is listed", () => {
  const verdict = checkSafeDestination({ destination: addressOf(0x100n), destinationCode: "0xef01" });
  assert.equal(verdict.safe, false);
  assert.equal(verdict.reasons.length, 2);
  assert.throws(() => assertSafeDestination({ destination: addressOf(0x100n), destinationCode: "0xef01" }), /precompile.*; destination code/);
});

test("destination: allowed delegation still requires a spendable target", () => {
  for (const [delegate, knownL1Contracts] of [
    [L1_TO_L2_ALIAS_OFFSET, []],
    [applyL1ToL2Alias(OTHER), [OTHER]],
    [ZERO_PADDED_EMITTER, []],
  ] as const) {
    const verdict = checkSafeDestination({
      destination: VAULT, destinationCode: designator(delegate), allowDelegated: true, knownL1Contracts,
    });
    assert.equal(verdict.safe, false);
    assert.match(verdict.reasons[0] ?? "", /alias|EIP-7708/);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Guard 3: the EIP-7702 designator and the pinned delegate.
// ---------------------------------------------------------------------------------------------------------------

test("designator: parses exactly 0xef0100 || address", () => {
  assert.equal(parseEip7702Designator(designator(DELEGATE)), DELEGATE);
  assert.equal(parseEip7702Designator(hexToBytes(designator(DELEGATE))), DELEGATE);
  assert.equal(parseEip7702Designator(designator(addressOf(1n))), addressOf(1n));
});

test("designator: truncated, oversized, foreign-prefix and zero-delegate codes are refused", () => {
  const cases: readonly [string, RegExp][] = [
    ["0x", /0 bytes, not 23/],
    ["0xef0100", /3 bytes, not 23/],
    [`0xef0100${DELEGATE.slice(2, 40)}`, /22 bytes, not 23/],
    [`${designator(DELEGATE)}00`, /24 bytes, not 23/],
    [`${designator(DELEGATE)}${DELEGATE.slice(2)}`, /43 bytes, not 23/],
    [`0xef0000${DELEGATE.slice(2)}`, /does not start with 0xef0100/],
    [`0xef0101${DELEGATE.slice(2)}`, /does not start with 0xef0100/],
    [`0xee0100${DELEGATE.slice(2)}`, /does not start with 0xef0100/],
    [`0x000000${DELEGATE.slice(2)}`, /does not start with 0xef0100/],
    [designator(ZERO), /zero address/],
  ];
  for (const [code, message] of cases) {
    assert.throws(() => parseEip7702Designator(code as Hex), (error: unknown) => {
      assert.ok(error instanceof CodecError, code);
      assert.ok(error instanceof GlauxError);
      assert.equal(error.code, "CODEC");
      assert.match(error.message, message, code);
      return true;
    });
  }
  assert.throws(() => parseEip7702Designator(designator(DELEGATE).toUpperCase() as Hex), CodecError);
  assert.throws(() => parseEip7702Designator(new Uint16Array(23) as unknown as Uint8Array), CodecError);
});

test("EIP-7851 detector cases distinguish exact designators from prefixes refused by module pins", () => {
  const file = new URL("../../test/vectors/eip7851/detector-cases.json", import.meta.url);
  const cases: Record<string, {
    code: Hex;
    expected: {
      callsExecuteDelegate: boolean;
      delegate: Address | null;
      ecdsaDisabled: boolean;
      extcodecopyFirst3: Hex;
      extcodehash: Hex32 | null;
      extcodesize: number;
    };
  }> = JSON.parse(readFileSync(file, "utf8")).cases;
  assert.equal(Object.keys(cases).length, 9);
  for (const [id, { code, expected }] of Object.entries(cases)) {
    const prefixed = expected.extcodecopyFirst3.startsWith("0xef01");
    const kind = expected.callsExecuteDelegate
      ? (expected.ecdsaDisabled ? "eip7851" : "eip7702")
      : (prefixed ? "malformed" : "none");
    assert.deepEqual(parseDelegationDesignator(code), { kind, delegate: expected.delegate }, id);
    assert.equal(hasDelegationPrefix(hexToBytes(code)), prefixed, id);
    if (prefixed) assert.throws(() => checkModuleCode(code), /delegation prefix/, id);
    else if (expected.extcodesize === 0) assert.throws(() => checkModuleCode(code), /empty/, id);
    else assert.equal(checkModuleCode(code), expected.extcodehash, id);
  }
});

test("delegation prefixes distinguish active ECDSA authority, retired authority and malformed code", () => {
  const active = designator(DELEGATE);
  const retired: Hex = `0xef0101${DELEGATE.slice(2)}`;
  assert.deepEqual(parseDelegationDesignator(active), { kind: "eip7702", delegate: DELEGATE });
  assert.deepEqual(parseDelegationDesignator(hexToBytes(retired)), { kind: "eip7851", delegate: DELEGATE });
  assert.deepEqual(parseDelegationDesignator("0x6000"), { kind: "none", delegate: null });
  assert.equal(classifyDelegationPrefix("0x"), "none");
  for (const code of ["0xef", "0xef01", "0xef0101", retired.slice(0, -2), `${retired}00`,
    `0xef0101${ZERO.slice(2)}`, `0xef0102${DELEGATE.slice(2)}`] as Hex[]) {
    assert.deepEqual(parseDelegationDesignator(code), { kind: "malformed", delegate: null });
    assert.equal(classifyDelegationPrefix(code), "malformed");
  }
  assert.throws(() => classifyDelegationPrefix("0xef010"), CodecError);
  assert.equal(parseEip7702Designator(active), DELEGATE);
  assert.throws(() => parseEip7702Designator(retired), CodecError);
  assert.throws(() => assertSafeDestination({ destination: VAULT, destinationCode: retired, allowDelegated: true }),
    /draft EIP-7851/);
});

test("runtime pins reject both delegation designators even when their raw bytes match the pin", () => {
  for (const delegateCode of [designator(OTHER), `0xef0101${OTHER.slice(2)}`, "0xef0101"] as const) {
    assert.throws(() => checkModuleCode(delegateCode), /delegation prefix/);
    assert.throws(() => verifyEip7702DelegatePin({
      accountCode: designator(DELEGATE), delegateCode,
      expectedDelegateCodeHash: bytesToHex(keccak_256(hexToBytes(delegateCode))),
    }), /chained delegation/);
  }
  assert.throws(() => verifyEip7702DelegatePin({
    accountCode: `0xef0101${DELEGATE.slice(2)}`, delegateCode: DELEGATE_CODE, expectedDelegateCodeHash: DELEGATE_CODE_HASH,
  }), /not an EIP-7702 delegation designator/);
});

test("delegate pin: the pinned delegate code is accepted", () => {
  const result = verifyEip7702DelegatePin({
    accountCode: designator(DELEGATE),
    delegateCode: DELEGATE_CODE,
    expectedDelegateCodeHash: DELEGATE_CODE_HASH,
    expectedDelegate: checksumAddress(DELEGATE) as Address,
  });
  assert.deepEqual(result, { delegate: DELEGATE, delegateCodeHash: DELEGATE_CODE_HASH });
  assert.ok(Object.isFrozen(result));
  assert.doesNotThrow(() =>
    verifyEip7702DelegatePin({
      accountCode: hexToBytes(designator(DELEGATE)),
      delegateCode: hexToBytes(DELEGATE_CODE),
      expectedDelegateCodeHash: DELEGATE_CODE_HASH,
    }),
  );
});

test("delegate pin: tampered delegate code is refused", () => {
  const tampered = hexToBytes(DELEGATE_CODE);
  tampered[tampered.length - 1] = (tampered[tampered.length - 1] as number) ^ 0x01;
  assert.throws(
    () => verifyEip7702DelegatePin({ accountCode: designator(DELEGATE), delegateCode: tampered, expectedDelegateCodeHash: DELEGATE_CODE_HASH }),
    (error: unknown) => {
      assert.ok(error instanceof CommitmentError);
      assert.match(error.message, /does not match the pinned/);
      return true;
    },
  );
  // The same code with one extra byte is also a different hash.
  assert.throws(
    () => pin({ accountCode: designator(DELEGATE), delegateCode: `${DELEGATE_CODE}00`, expectedDelegateCodeHash: DELEGATE_CODE_HASH }),
    CommitmentError,
  );
});

test("delegate pin: empty, chained and unexpected delegates are refused", () => {
  const base = { accountCode: designator(DELEGATE), delegateCode: DELEGATE_CODE, expectedDelegateCodeHash: DELEGATE_CODE_HASH };
  assert.throws(() => pin({ ...base, delegateCode: "0x" }), /has no code/);
  for (const chained of [designator(OTHER), "0xef01", `${designator(OTHER)}00`]) {
    assert.throws(() => pin({ ...base, delegateCode: chained }), (error: unknown) => {
      assert.ok(error instanceof CommitmentError, chained);
      assert.match(error.message, /chained delegation/, chained);
      return true;
    });
  }
  assert.throws(() => pin({ ...base, expectedDelegate: OTHER }), (error: unknown) => {
    assert.ok(error instanceof CommitmentError);
    assert.match(error.message, /not the expected delegate/);
    return true;
  });
  assert.throws(() => pin({ ...base, accountCode: "0x" }), (error: unknown) => {
    assert.ok(error instanceof CommitmentError);
    assert.match(error.message, /not delegated/);
    return true;
  });
  // The account runs ordinary contract code: not a designator.
  assert.throws(() => pin({ ...base, accountCode: DELEGATE_CODE }), CodecError);
  assert.throws(() => pin({ ...base, accountCode: `${designator(DELEGATE)}00` }), CodecError);
  assert.throws(() => pin({ ...base, accountCode: designator(ZERO) }), CodecError);
});

test("delegate pin: an unpinned or vacuous pin is refused", () => {
  const base = { accountCode: designator(DELEGATE), delegateCode: DELEGATE_CODE };
  assert.equal(EMPTY_CODE_HASH, "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.throws(() => pin(base), /unpinned delegate/);
  assert.throws(() => pin({ ...base, expectedDelegateCodeHash: undefined }), /unpinned delegate/);
  assert.throws(() => pin({ ...base, expectedDelegateCodeHash: ZERO_WORD }), CodecError);
  assert.throws(() => pin({ ...base, expectedDelegateCodeHash: EMPTY_CODE_HASH }), CodecError);
  assert.throws(() => pin({ ...base, expectedDelegateCodeHash: DELEGATE_CODE_HASH.slice(0, 64) }), CodecError);
  assert.throws(() => pin({ ...base, expectedDelegateCodeHash: DELEGATE_CODE_HASH.toUpperCase().replace("0X", "0x") }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// Guard 3: the post-sweep state.
// ---------------------------------------------------------------------------------------------------------------

const AMOUNT = 1_000_000n;

function transferLog(token: Address, from: Address, to: Address, amount: bigint): Record<string, unknown> {
  return { address: token, topics: [TRANSFER, addressTopic(from), addressTopic(to)], data: uintWord(amount) };
}

function baseSweep(): Record<string, unknown> {
  return {
    receipt: { status: 1, logs: [transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT)] },
    account: ACCOUNT,
    recipient: VAULT,
    finalAccountCode: "0x",
    native: {
      recipientBalanceBefore: 10n,
      recipientBalanceAfter: 5_010n,
      minAmount: 5_000n,
      accountBalanceAfter: 7n,
      maxAccountResidual: 10n,
    },
    erc20: [{ token: TOKEN, minAmount: AMOUNT }],
  };
}

function withLogs(...logs: readonly Record<string, unknown>[]): Record<string, unknown> {
  return { ...baseSweep(), receipt: { status: 1, logs: [transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT), ...logs] } };
}

function assertRefused(params: Record<string, unknown>, reason: RegExp): void {
  const verdict = sweep(params);
  assert.equal(verdict.safe, false, reason.source);
  assert.ok(verdict.reasons.some(item => reason.test(item)), `${reason.source} not in ${JSON.stringify(verdict.reasons)}`);
  assert.throws(() => verifyPostSweepState(params as unknown as PostSweepStateParams), CommitmentError);
}

test("post-sweep: a complete sweep passes, with a frozen report", () => {
  assert.equal(TRANSFER, "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
  const verdict = sweep(baseSweep());
  assert.deepEqual(verdict, { safe: true, reasons: [], tokensReceived: [{ token: TOKEN, amount: AMOUNT }], nativeDelta: 5_000n });
  assertFrozenVerdict(verdict);
  assert.ok(Object.isFrozen(verdict.tokensReceived));
  assert.ok(Object.isFrozen(verdict.tokensReceived[0]));
  assert.equal("finalDelegate" in verdict, false);
  assert.equal(verifyPostSweepState(baseSweep() as unknown as PostSweepStateParams).safe, true);

  // Checksummed account and recipient match lowercase topics.
  assert.equal(sweep({ ...baseSweep(), account: checksumAddress(ACCOUNT), recipient: checksumAddress(VAULT) }).safe, true);
  // Native only and ERC-20 only.
  const { erc20: _erc20, ...nativeOnly } = baseSweep();
  assert.equal(sweep(nativeOnly).safe, true);
  const { native: _native, ...tokenOnly } = baseSweep();
  const tokenVerdict = sweep(tokenOnly);
  assert.equal(tokenVerdict.safe, true);
  assert.equal("nativeDelta" in tokenVerdict, false);
});

test("post-sweep: native outflows are checked even without residual or native expectations", () => {
  for (const emitter of [NATIVE_TRANSFER_EMITTER, ZERO_PADDED_EMITTER]) {
    const logs = withLogs(transferLog(emitter, ACCOUNT, ATTACKER, 9n * 10n ** 18n));
    const reason = new RegExp(`unauthorized native outflow.*${ATTACKER}`);
    assertRefused({ ...logs, native: undefined }, reason);
    assertRefused({
      ...logs, native: { recipientBalanceBefore: 0n, recipientBalanceAfter: 5000n, minAmount: 5000n },
      allowedNativeSinks: [entryPointAddress("0.8")],
    }, reason);
  }
});

test("post-sweep: only the recipient and explicit native sinks may receive ETH from the account", () => {
  const entryPoint = entryPointAddress("0.8");
  for (const emitter of [NATIVE_TRANSFER_EMITTER, ZERO_PADDED_EMITTER]) {
    const toRecipient = transferLog(emitter, ACCOUNT, VAULT, 5_000n);
    const unrelated = transferLog(emitter, OTHER, ATTACKER, 1n);
    assert.deepEqual(sweep(withLogs(toRecipient, unrelated)), sweep(baseSweep()));
    const uppercaseEmitter: Address = `0x${emitter.slice(2).toUpperCase()}`;
    const params = withLogs(toRecipient, transferLog(uppercaseEmitter, ACCOUNT, entryPoint, 200n));
    assertRefused(params, /unauthorized native outflow/);
    assert.deepEqual(sweep({ ...params, allowedNativeSinks: [checksumAddress(entryPoint)] }), sweep(baseSweep()));
    assert.throws(() => sweep({ ...params, allowedNativeSinks: ["0x1234"] }), CodecError);
  }
});

test("post-sweep: EIP-7708 requires two canonical indexed addresses and one value word", () => {
  const log = transferLog(NATIVE_TRANSFER_EMITTER, ACCOUNT, VAULT, 5_000n);
  assertRefused(withLogs({ ...log, data: "0x" }), /EIP-7708/);
  assertRefused(withLogs({ ...log, topics: [TRANSFER, addressTopic(ACCOUNT), addressTopic(VAULT), ZERO_WORD], data: "0x" }), /EIP-7708/);
  assertRefused(withLogs({ ...log, topics: [TRANSFER, uintWord(1n << 160n), addressTopic(VAULT)] }), /non-canonical/);
});

test("post-sweep: ERC-20 outflows are refused alongside EIP-7708 transfers", () => {
  const entryPoint = entryPointAddress("0.8");
  const verdict = sweep({
    ...withLogs(transferLog(NATIVE_TRANSFER_EMITTER, ACCOUNT, entryPoint, 200n), transferLog(TOKEN2, ACCOUNT, entryPoint, 200n)),
    allowedNativeSinks: [entryPoint],
  });
  assert.equal(verdict.safe, false);
  assert.deepEqual(verdict.reasons, [
    `receipt log 2 moves assets from the account to ${entryPoint}, not to the recipient ${VAULT}`,
  ]);
});

test("post-sweep: EIP-7708 logs do not satisfy native balance or ERC-20 expectations", () => {
  const params = {
    ...baseSweep(),
    receipt: { status: 1, logs: [transferLog(NATIVE_TRANSFER_EMITTER, ACCOUNT, VAULT, AMOUNT)] },
    native: {
      recipientBalanceBefore: 10n,
      recipientBalanceAfter: 10n,
      minAmount: 5_000n,
      accountBalanceAfter: 11n,
      maxAccountResidual: 10n,
    },
  };
  assert.deepEqual(sweep(params).reasons, [
    "recipient native balance rose by 0 wei, below the minimum 5000",
    "account keeps 11 wei, above the allowed residual 10: the sweep is partial",
    `the receipt has no Transfer of ${TOKEN} from the account to the recipient`,
  ]);
});

test("post-sweep: the EIP-7708 system address is refused as an account, recipient or token", () => {
  const systemAddress = checksumAddress(NATIVE_TRANSFER_EMITTER);
  assert.throws(() => sweep({ ...baseSweep(), account: systemAddress }), /params\.account.*EIP-7708/);
  assert.throws(() => sweep({ ...baseSweep(), recipient: systemAddress }), /params\.recipient.*EIP-7708/);
  assert.throws(
    () => sweep({ ...baseSweep(), erc20: [{ token: systemAddress, minAmount: 1n }] }),
    /params\.erc20\[0\]\.token.*EIP-7708/,
  );
});

test("post-sweep: receipt status 0 is refused", () => {
  assertRefused({ ...baseSweep(), receipt: { status: 0, logs: [] } }, /status is 0/);
  assertRefused({ ...baseSweep(), receipt: { status: 0n, logs: [transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT)] } }, /reverted/);
});

test("post-sweep: a silent revert with status 1 and no transfers is refused", () => {
  const params = {
    ...baseSweep(),
    receipt: { status: 1, logs: [] },
    native: { recipientBalanceBefore: 10n, recipientBalanceAfter: 10n, minAmount: 5_000n },
  };
  assertRefused(params, /no Transfer of/);
  assertRefused(params, /rose by 0 wei, below the minimum 5000/);
  assert.equal(sweep(params).reasons.length, 2);
});

test("post-sweep: transfers to a wrong destination are refused", () => {
  assertRefused(withLogs(transferLog(TOKEN, ACCOUNT, ATTACKER, 1n)), new RegExp(`to ${ATTACKER}, not to the recipient`));
  assertRefused(withLogs(transferLog(TOKEN2, ACCOUNT, ATTACKER, 5n)), /moves assets from the account/);
  // A burn from the account is not a transfer to the recipient either.
  assertRefused(withLogs(transferLog(TOKEN, ACCOUNT, ZERO, 1n)), /moves assets from the account/);
  // ERC-721, token id indexed.
  assertRefused(
    withLogs({ address: NFT, topics: [TRANSFER, addressTopic(ACCOUNT), addressTopic(ATTACKER), uintWord(7n)], data: "0x" }),
    /moves assets from the account/,
  );
  // ERC-1155 single and batch.
  for (const [signature, data] of [
    [TRANSFER_SINGLE, words(1n, 2n)],
    [TRANSFER_BATCH, words(64n, 128n, 1n, 1n, 1n, 2n)],
  ]) {
    assertRefused(
      withLogs({
        address: NFT,
        topics: [signature, addressTopic(ATTACKER), addressTopic(ACCOUNT), addressTopic(ATTACKER)],
        data,
      }),
      /moves assets from the account/,
    );
  }
  // Transfers between other parties, and NFTs to the recipient, are fine.
  assert.equal(sweep(withLogs(transferLog(TOKEN, OTHER, ATTACKER, 9n))).safe, true);
  assert.equal(
    sweep(withLogs({ address: NFT, topics: [TRANSFER, addressTopic(ACCOUNT), addressTopic(VAULT), uintWord(7n)], data: "0x" })).safe,
    true,
  );
});

test("post-sweep: a partial token sweep is refused; split transfers are summed", () => {
  assertRefused(
    { ...baseSweep(), receipt: { status: 1, logs: [transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT - 1n)] } },
    /received 999999 of .*below the minimum 1000000/,
  );
  const split = sweep({
    ...baseSweep(),
    receipt: { status: 1, logs: [transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT / 2n), transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT / 2n)] },
  });
  assert.equal(split.safe, true);
  assert.deepEqual(split.tokensReceived, [{ token: TOKEN, amount: AMOUNT }]);

  // A second expected token that never moved.
  assertRefused({ ...baseSweep(), erc20: [{ token: TOKEN, minAmount: AMOUNT }, { token: TOKEN2, minAmount: 1n }] }, /no Transfer of 0xdac17f/);
});

test("post-sweep: Transfer logs from another contract are not counted", () => {
  // An impostor contract emits a Transfer naming the expected parties; only the token address counts.
  const params = { ...baseSweep(), receipt: { status: 1, logs: [transferLog(TOKEN2, ACCOUNT, VAULT, AMOUNT)] } };
  assertRefused(params, /no Transfer of 0xa0b869/);
  assert.deepEqual(sweep(params).tokensReceived, [{ token: TOKEN, amount: 0n }]);
});

test("post-sweep: removed, non-canonical and malformed transfer logs are refused", () => {
  assertRefused(withLogs({
    ...transferLog(NATIVE_TRANSFER_EMITTER, ACCOUNT, VAULT, 5_000n), removed: true,
  }), /removed by a chain reorganization/);
  const removed = { ...transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT), removed: true };
  const removedParams = { ...baseSweep(), receipt: { status: 1, logs: [removed] } };
  assertRefused(removedParams, /removed by a chain reorganization/);
  assertRefused(removedParams, /no Transfer of/);
  assert.equal(sweep(withLogs({ ...transferLog(TOKEN, ACCOUNT, VAULT, 1n), removed: false })).safe, true);

  const dirty: Hex32 = `0x01${"0".repeat(22)}${ACCOUNT.slice(2)}`;
  assertRefused(withLogs({ address: TOKEN, topics: [TRANSFER, dirty, addressTopic(ATTACKER)], data: uintWord(1n) }), /non-canonical address topic/);

  assertRefused(
    { ...baseSweep(), receipt: { status: 1, logs: [{ ...transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT), data: uintWord(AMOUNT).slice(0, 64) }] } },
    /data is 31 bytes, not 32/,
  );
});

test("post-sweep: recognized transfer signatures require the exact indexed fields", () => {
  const from = addressTopic(ACCOUNT);
  const to = addressTopic(VAULT);
  for (const topics of [[TRANSFER], [TRANSFER, from], [TRANSFER_SINGLE, from, to], [TRANSFER_BATCH, from, to]]) {
    assertRefused(withLogs({ address: NFT, topics, data: "0x" }), /topics/);
  }
  for (const topics of [[], [ZERO_WORD, from]]) {
    assert.equal(sweep(withLogs({ address: OTHER, topics, data: "0x01" })).safe, true);
  }
  assert.throws(() => sweep(withLogs({ address: NFT, topics: [TRANSFER, ACCOUNT, to], data: "0x" })), CodecError);
});

test("post-sweep: validate ERC-20 and ERC-721 data before filtering or counting", () => {
  const topics = [TRANSFER, addressTopic(ACCOUNT), addressTopic(VAULT)];
  for (const data of ["0x", words(1n, 2n)]) {
    assertRefused(withLogs({ address: TOKEN2, topics, data }), /ERC-20.*data/);
  }
  const nft = { address: TOKEN, topics: [...topics, uintWord(9n)], data: "0x" };
  assertRefused(withLogs({ ...nft, data: uintWord(1n) }), /ERC-721.*data/);
  assertRefused({ ...baseSweep(), receipt: { status: 1, logs: [nft] } }, /no Transfer of/);
});

test("post-sweep: ERC-1155 checks the operator and both TransferSingle words", () => {
  const parties = [addressTopic(ACCOUNT), addressTopic(VAULT)];
  const single = { address: NFT, topics: [TRANSFER_SINGLE, addressTopic(OTHER), ...parties], data: words(7n, 2n) };
  assert.equal(sweep(withLogs(single)).safe, true);
  for (const data of [uintWord(7n), words(7n, 2n, 0n)]) {
    assertRefused(withLogs({ ...single, data }), /TransferSingle.*data/);
  }
  assertRefused(withLogs({ ...single, topics: [TRANSFER_SINGLE, ALL_ONES.padEnd(66, "f"), ...parties] }), /non-canonical address topic/);
});

test("post-sweep: TransferBatch requires canonical offsets and equally sized arrays", () => {
  const topics = [TRANSFER_BATCH, addressTopic(OTHER), addressTopic(ACCOUNT), addressTopic(VAULT)];
  const batch = (data: Hex) => withLogs({ address: NFT, topics, data });
  assert.equal(sweep(batch(words(64n, 96n, 0n, 0n))).safe, true);
  assert.equal(sweep(batch(words(64n, 160n, 2n, 7n, 8n, 2n, 3n, 4n))).safe, true);
  for (const data of [
    words(1n, 2n),
    words(32n, 128n, 1n, 7n, 1n, 3n),
    words(64n, 64n, 1n, 7n, 1n, 3n),
    words(64n, 128n, 1n << 255n, 7n, 1n, 3n),
    words(64n, 128n, 1n, 7n, 0n, 3n),
    words(64n, 128n, 1n, 7n, 1n),
    words(64n, 128n, 1n, 7n, 1n, 3n, 0n),
  ]) {
    assertRefused(batch(data), /TransferBatch.*data/);
  }
});

test("post-sweep: a residual delegation is refused unless it is the expected final delegate", () => {
  const residual = sweep({ ...baseSweep(), finalAccountCode: designator(DELEGATE) });
  assert.equal(residual.safe, false);
  assert.equal(residual.finalDelegate, DELEGATE);
  assertRefused({ ...baseSweep(), finalAccountCode: designator(DELEGATE) }, /still delegates to .*not cleared/);

  const kept = sweep({ ...baseSweep(), finalAccountCode: designator(DELEGATE), expectedFinalDelegate: checksumAddress(DELEGATE) });
  assert.equal(kept.safe, true);
  assert.equal(kept.finalDelegate, DELEGATE);

  assertRefused({ ...baseSweep(), finalAccountCode: designator(OTHER), expectedFinalDelegate: DELEGATE }, /not the expected final delegate/);
  assertRefused({ ...baseSweep(), expectedFinalDelegate: DELEGATE }, /cleared, but a delegation to .* was expected/);
  assertRefused({ ...baseSweep(), finalAccountCode: DELEGATE_CODE }, /neither empty nor a valid EIP-7702 delegation designator/);
  assertRefused({ ...baseSweep(), finalAccountCode: `0xef0100${DELEGATE.slice(2, 40)}` }, /22 bytes, not 23/);
  assertRefused({ ...baseSweep(), finalAccountCode: designator(ZERO) }, /zero address/);
});

test("post-sweep: native balance traps", () => {
  const native = (fields: Record<string, unknown>) => ({ ...baseSweep(), native: { recipientBalanceBefore: 10n, recipientBalanceAfter: 5_010n, minAmount: 5_000n, ...fields } });
  assertRefused(native({ recipientBalanceAfter: 5_009n }), /rose by 4999 wei, below the minimum 5000/);
  assertRefused(native({ recipientBalanceAfter: 9n }), /fell by 1 wei/);
  assertRefused(native({ accountBalanceAfter: 11n, maxAccountResidual: 10n }), /keeps 11 wei, above the allowed residual 10: the sweep is partial/);
  assert.equal(sweep(native({ accountBalanceAfter: 10n, maxAccountResidual: 10n })).safe, true);
  assert.equal(sweep(native({ recipientBalanceAfter: 2n ** 256n - 1n })).safe, true);
});

test("post-sweep: malformed or vacuous parameters are refused with CodecError", () => {
  const { native: _native, erc20: _erc20, ...bare } = baseSweep();
  assert.throws(() => sweep(bare), /receipt status alone does not prove a sweep/);
  assert.throws(() => sweep({ ...bare, erc20: [] }), CodecError);
  assert.throws(() => sweep({ ...baseSweep(), recipient: ACCOUNT }), CodecError);
  assert.throws(() => sweep({ ...baseSweep(), recipient: checksumAddress(ACCOUNT) }), CodecError);
  assert.throws(() => sweep({ ...baseSweep(), erc20: [{ token: TOKEN, minAmount: 0n }] }), /at least 1/);
  assert.throws(() => sweep({ ...baseSweep(), erc20: [{ token: TOKEN, minAmount: 1n }, { token: checksumAddress(TOKEN), minAmount: 1n }] }), /listed twice/);
  assert.throws(() => sweep({ ...baseSweep(), native: { recipientBalanceBefore: 0n, recipientBalanceAfter: 1n, minAmount: 0 } }), CodecError);
  assert.throws(() => sweep({ ...baseSweep(), native: { recipientBalanceBefore: -1n, recipientBalanceAfter: 1n, minAmount: 1n } }), CodecError);
  assert.throws(() => sweep({ ...baseSweep(), native: { recipientBalanceBefore: 0n, recipientBalanceAfter: 2n ** 256n, minAmount: 1n } }), CodecError);
  assert.throws(
    () => sweep({ ...baseSweep(), native: { recipientBalanceBefore: 0n, recipientBalanceAfter: 1n, minAmount: 1n, accountBalanceAfter: 0n } }),
    /must be given together/,
  );
  assert.throws(
    () => sweep({ ...baseSweep(), native: { recipientBalanceBefore: 0n, recipientBalanceAfter: 1n, minAmount: 1n, maxAccountResidual: 0n } }),
    /must be given together/,
  );
  for (const status of [2, 255, 256, -1, "0x1", true, 1.5]) {
    assert.throws(() => sweep({ ...baseSweep(), receipt: { status, logs: [] } }), CodecError, String(status));
  }
  // A raw RPC receipt carries fields the check does not read: normalize it first.
  assert.throws(() => sweep({ ...baseSweep(), receipt: { status: 1, logs: [], blockHash: ZERO_WORD } }), /not a field of a transaction receipt/);
  assert.throws(() => sweep({ ...baseSweep(), receipt: { status: 1 } }), CodecError);
  const tooManyTopics = { address: TOKEN, topics: [TRANSFER, ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], data: "0x" };
  assert.throws(() => sweep(withLogs(tooManyTopics)), /at most 4 entries/);
  assert.throws(() => sweep(withLogs({ ...transferLog(TOKEN, ACCOUNT, VAULT, 1n), logIndex: 0 })), /not a field of a receipt log/);
  assert.throws(() => sweep(withLogs({ ...transferLog(TOKEN, ACCOUNT, VAULT, 1n), removed: "false" })), CodecError);
  assert.throws(() => sweep({ ...baseSweep(), finalAccountCode: undefined }), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// Strict input handling, for every entry point.
// ---------------------------------------------------------------------------------------------------------------

test("strict: unknown keys are refused everywhere", () => {
  assert.throws(() => poisoning({ candidate: REAL, threshold: 4 }), /not a field of address poisoning parameters/);
  assert.throws(() => destination({ destination: VAULT, chainId: 1 }), /not a field of safe destination parameters/);
  assert.throws(
    () => pin({ accountCode: designator(DELEGATE), delegateCode: DELEGATE_CODE, expectedDelegateCodeHash: DELEGATE_CODE_HASH, skip: true }),
    /not a field of an EIP-7702 delegate pin/,
  );
  assert.throws(() => sweep({ ...baseSweep(), strict: false }), /not a field of post-sweep state parameters/);
  assert.throws(() => sweep({ ...baseSweep(), native: { recipientBalanceBefore: 0n, recipientBalanceAfter: 1n, minAmount: 1n, fee: 1n } }), CodecError);
  assert.throws(() => sweep({ ...baseSweep(), erc20: [{ token: TOKEN, minAmount: 1n, decimals: 6 }] }), CodecError);
});

test("strict: a polluted Object.prototype cannot supply a field", () => {
  const injected = {
    expected: OTHER,
    allowDelegated: true,
    expectedFinalDelegate: DELEGATE,
    expectedDelegateCodeHash: DELEGATE_CODE_HASH,
    erc20: [{ token: TOKEN2, minAmount: 1n }],
  };
  const poisoned = withPollutedPrototype(injected, () => checkAddressPoisoning({ candidate: REAL }));
  const delegated = withPollutedPrototype(injected, () =>
    checkSafeDestination({ destination: VAULT, destinationCode: designator(DELEGATE) }),
  );
  const { erc20: _erc20, ...nativeOnly } = baseSweep();
  const residual = withPollutedPrototype(injected, () => sweep({ ...nativeOnly, finalAccountCode: designator(DELEGATE) }));
  const unpinned = withPollutedPrototype(injected, (): unknown => {
    try {
      pin({ accountCode: designator(DELEGATE), delegateCode: DELEGATE_CODE });
      return undefined;
    } catch (error) {
      return error;
    }
  });
  assert.equal(Object.hasOwn(Object.prototype, "expected"), false);
  assert.equal(poisoned.safe, true);
  assert.equal(delegated.safe, false);
  assert.equal(residual.safe, false);
  assert.match(residual.reasons[0] ?? "", /still delegates/);
  assert.deepEqual(residual.tokensReceived, []);
  assert.ok(unpinned instanceof CodecError);
  assert.match(unpinned.message, /unpinned delegate/);
});

test("strict: absent native residual limits cannot be inherited", () => {
  const native = { recipientBalanceBefore: 1n, recipientBalanceAfter: 2n, minAmount: 1n };
  const verdict = withPollutedPrototype({ residual: { balance: 2n, max: 1n } }, () => sweep({ ...baseSweep(), native }));
  assert.equal(verdict.safe, true);
});

test("strict: own __proto__ keys, accessors, class instances and foreign prototypes are refused", () => {
  const withProto = JSON.parse(`{"candidate":"${REAL}","__proto__":{"expected":"${OTHER}"}}`) as Record<string, unknown>;
  assert.throws(() => poisoning(withProto), /__proto__ is not a field/);

  let invoked = false;
  const accessor: Record<string, unknown> = {};
  Object.defineProperty(accessor, "destination", {
    enumerable: true,
    get() {
      invoked = true;
      return VAULT;
    },
  });
  assert.throws(() => destination(accessor), /must be a data property/);
  assert.equal(invoked, false);

  class Params {
    readonly candidate = REAL;
  }
  assert.throws(() => checkAddressPoisoning(new Params()), /not an instance of another type/);
  assert.throws(() => poisoning(Object.create({ candidate: REAL }) as Record<string, unknown>), CodecError);
  assert.doesNotThrow(() => poisoning(Object.assign(Object.create(null) as Record<string, unknown>, { candidate: REAL })));

  const symbolKeyed: Record<string | symbol, unknown> = { destination: VAULT, [Symbol("x")]: 1 };
  assert.throws(() => destination(symbolKeyed as Record<string, unknown>), /symbol key/);

  for (const bad of [null, undefined, "params", 1, [], new Uint8Array(1), new Map()]) {
    assert.throws(() => checkAddressPoisoning(bad as unknown as AddressPoisoningParams), CodecError);
    assert.throws(() => checkSafeDestination(bad as unknown as SafeDestinationParams), CodecError);
    assert.throws(() => verifyEip7702DelegatePin(bad as unknown as Eip7702DelegatePinParams), CodecError);
    assert.throws(() => checkPostSweepState(bad as unknown as PostSweepStateParams), CodecError);
  }
});

test("strict: sparse, decorated, foreign and oversized arrays are refused", () => {
  const sparse = new Array<unknown>(3);
  sparse[0] = REAL;
  sparse[2] = OTHER;
  assert.throws(() => poisoning({ candidate: POISON, references: sparse }), /dense array/);
  assert.throws(() => poisoning({ candidate: POISON, references: Object.assign([REAL], { extra: 1 }) }), /dense array/);
  assert.throws(() => poisoning({ candidate: POISON, references: { 0: REAL, length: 1 } }), /must be an array/);
  class Addresses extends Array<string> {}
  assert.throws(() => poisoning({ candidate: POISON, references: Addresses.from([REAL]) }), /plain array/);
  assert.throws(() => destination({ destination: VAULT, knownL1Contracts: new Array<string>(4097).fill(TOKEN) }), /at most 4096 entries/);
  assert.doesNotThrow(() => destination({ destination: VAULT, knownL1Contracts: new Array<string>(4096).fill(TOKEN) }));

  let read = false;
  const logs: unknown[] = [];
  Object.defineProperty(logs, 0, {
    enumerable: true,
    configurable: true,
    get() {
      read = true;
      return transferLog(TOKEN, ACCOUNT, VAULT, AMOUNT);
    },
  });
  assert.throws(() => sweep({ ...baseSweep(), receipt: { status: 1, logs } }), /must be a data property/);
  assert.equal(read, false);
});

test("delegate pin: reserved delegate targets and truncated delegation prefixes are refused", () => {
  for (const delegate of [addressOf(1n), ALL_ONES, ZERO_PADDED_EMITTER, L1_TO_L2_ALIAS_OFFSET]) {
    assert.throws(() => verifyEip7702DelegatePin({
      accountCode: designator(delegate), delegateCode: DELEGATE_CODE, expectedDelegateCodeHash: DELEGATE_CODE_HASH,
    }), CommitmentError);
  }
  for (const delegateCode of ["0xef", "0xef01", "0xef0100"] as const) {
    assert.throws(() => verifyEip7702DelegatePin({
      accountCode: designator(DELEGATE), delegateCode,
      expectedDelegateCodeHash: bytesToHex(keccak_256(hexToBytes(delegateCode))),
    }), CommitmentError);
  }
});

test("post-sweep: zero and reserved addresses cannot fill account, recipient, token or sink roles", () => {
  for (const address of [ZERO, addressOf(1n), ZERO_PADDED_EMITTER, L1_TO_L2_ALIAS_OFFSET]) {
    for (const change of [
      { account: address }, { recipient: address }, { erc20: [{ token: address, minAmount: 1n }] },
      { allowedNativeSinks: [address] }, { expectedFinalDelegate: address },
    ]) {
      assert.throws(() => sweep({ ...baseSweep(), ...change }), CodecError);
    }
  }
  for (const token of [ACCOUNT, VAULT]) {
    assert.throws(() => sweep({ ...baseSweep(), erc20: [{ token, minAmount: 1n }] }), /must differ/);
  }
});

test("post-sweep: self-delegation and reserved final delegates cannot satisfy the guard", () => {
  assertRefused({ ...baseSweep(), finalAccountCode: designator(ACCOUNT) }, /delegates to itself/);
  assertRefused({ ...baseSweep(), finalAccountCode: designator(L1_TO_L2_ALIAS_OFFSET) }, /alias of the zero address/);
  assert.throws(() => sweep({
    ...baseSweep(), finalAccountCode: designator(ACCOUNT), expectedFinalDelegate: checksumAddress(ACCOUNT),
  }), CodecError);
});

test("post-sweep: uint256 balances preserve one wei at the upper bound and enforce zero residual", () => {
  const max = (1n << 256n) - 1n;
  const native = {
    recipientBalanceBefore: max - 1n, recipientBalanceAfter: max, minAmount: 1n,
    accountBalanceAfter: 0n, maxAccountResidual: 0n,
  };
  const params = { ...baseSweep(), native };
  assert.equal(sweep(params).nativeDelta, 1n);
  assert.equal(sweep(params).safe, true);
  assertRefused({ ...params, native: { ...native, accountBalanceAfter: 1n } }, /sweep is partial/);
  assertRefused({ ...params, native: { ...native, recipientBalanceAfter: max - 1n } }, /below the minimum/);
  assert.throws(() => sweep({ ...params, native: { ...native, maxAccountResidual: max + 1n } }), CodecError);
});

test("strict: malformed hex and detached byte views cannot stand in for empty code or data", () => {
  const empty = new Uint8Array(0);
  const detached = Uint8Array.of(0xef);
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  assert.equal(classifyDelegationPrefix(empty), "none");
  assert.equal(classifyDelegationPrefix("0x"), "none");
  assert.equal(classifyDelegationPrefix("0xef01"), "malformed");
  assert.equal(classifyDelegationPrefix("0x6000"), "none");
  for (const code of ["0xef0", "0xEF01", "0xEf01", "0Xef01", " 0x", "0x\n", "0x00 ", detached] as const) {
    assert.throws(() => classifyDelegationPrefix(code as Hex | Uint8Array), CodecError);
    assert.throws(() => sweep({ ...baseSweep(), finalAccountCode: code }), CodecError);
    assert.throws(() => destination({ destination: VAULT, destinationCode: code }), CodecError);
  }
  assert.throws(() => sweep(withLogs({ ...transferLog(TOKEN, ACCOUNT, VAULT, 1n), data: detached })), CodecError);
});

test("strict: diagnostics omit unknown keys, reflection errors and raw code pins", () => {
  const marker = "diagnostic-marker";
  const record = new Proxy({ destination: VAULT }, { ownKeys() { throw new Error(marker); } });
  const list = new Proxy([OTHER], { ownKeys() { throw new Error(marker); } });
  for (const run of [
    () => destination({ destination: VAULT, [marker]: 1 }),
    () => checkSafeDestination(record),
    () => checkSafeDestination({ destination: VAULT, knownL1Contracts: list }),
    () => parseEip7702Designator("0x", marker),
  ]) {
    assert.throws(run, (error: unknown) =>
      error instanceof CodecError && !error.message.includes(marker) && !Object.hasOwn(error, "cause"));
  }
  const wrongPin = uintWord(1n);
  assert.throws(() => verifyEip7702DelegatePin({
    accountCode: designator(DELEGATE), delegateCode: DELEGATE_CODE, expectedDelegateCodeHash: wrongPin,
  }), (error: unknown) => error instanceof CommitmentError && !error.message.includes(wrongPin));
});
