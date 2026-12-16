// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  type Address, type Hex, type PlanStealthReceiveSweepParams,
  ANCHORED, LOCK, MODE_PQ, UPGRADED, ZERO_ADDRESS, ZERO_WORD,
  CodecError, ERC5564_ANNOUNCE_SELECTOR, ERC6538_REGISTER_KEYS_SELECTOR,
  bytesToHex, encodeErc5564AnnounceCall, encodeErc6538RegisterKeysCall, glauxCloneRuntimeCode,
  hexToBytes, parseStealthMetaAddress, planStealthReceiveSweep, utf8ToBytes,
} from "../src/index.js";

const SOURCE: Address = `0x${"11".repeat(20)}`;
const VAULT: Address = `0x${"22".repeat(20)}`;
const TOKEN: Address = `0x${"33".repeat(20)}`;
const IMPLEMENTATION: Address = `0x${"44".repeat(20)}`;
const ANCHOR: Address = `0x${"55".repeat(20)}`;
const IMPLEMENTATION_CODE = "0x6000";
const CLONE = glauxCloneRuntimeCode(IMPLEMENTATION);
const SPENDING = bytesToHex(secp256k1.Point.BASE.toBytes(true));
const VIEWING = bytesToHex(secp256k1.Point.BASE.double().toBytes(true));
const META: Hex = `${SPENDING}${VIEWING.slice(2)}`;
const HYBRID: Hex = `${META}${"11".repeat(1184)}`;

const word = (value: bigint) => value.toString(16).padStart(64, "0");
const state = (value: bigint): Hex => `0x${word(value)}`;
const sigHash = (signature: string) => bytesToHex(keccak_256(utf8ToBytes(signature))).slice(0, 10);

test("ERC-6538 encodes registerKeys with the correct selector, bytes offset and padding", () => {
  assert.equal(sigHash("registerKeys(uint256,bytes)"), "0x042c7aa3");
  assert.equal(ERC6538_REGISTER_KEYS_SELECTOR, "0x042c7aa3");
  assert.deepEqual(encodeErc6538RegisterKeysCall(1, `st:eth:${META}`), {
    target: "0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538",
    value: 0n,
    data: `0x042c7aa3${word(1n)}${word(64n)}${word(66n)}${META.slice(2)}${"00".repeat(30)}`,
  });
  assert.deepEqual(encodeErc6538RegisterKeysCall(3n, HYBRID, TOKEN), {
    target: TOKEN, value: 0n,
    data: `0x042c7aa3${word(3n)}${word(64n)}${word(1250n)}${HYBRID.slice(2)}${"00".repeat(30)}`,
  });
  assert.throws(() => encodeErc6538RegisterKeysCall(0, META), CodecError);
  assert.throws(() => encodeErc6538RegisterKeysCall(1, "0x1234"), /66 bytes/);
});

test("ERC-5564 encodes announce with the correct selector and two independent dynamic offsets", () => {
  assert.equal(sigHash("announce(uint256,address,bytes,bytes)"), "0x4d1f9583");
  assert.equal(ERC5564_ANNOUNCE_SELECTOR, "0x4d1f9583");
  assert.deepEqual(encodeErc5564AnnounceCall(1, SOURCE, hexToBytes(SPENDING), "0xaabb"), {
    target: "0x55649e01b5df198d18d95b5cc5051630cfd45564",
    value: 0n,
    data: `0x4d1f9583${word(1n)}${SOURCE.slice(2).padStart(64, "0")}${word(128n)}${word(224n)}` +
      `${word(33n)}${SPENDING.slice(2)}${"00".repeat(31)}${word(2n)}aabb${"00".repeat(30)}`,
  });
  const ephemeral: Hex = `${SPENDING}${"11".repeat(1088)}`;
  assert.deepEqual(encodeErc5564AnnounceCall(3, SOURCE, ephemeral, "0x00", ANCHOR), {
    target: ANCHOR, value: 0n,
    data: `0x4d1f9583${word(3n)}${SOURCE.slice(2).padStart(64, "0")}${word(128n)}${word(1312n)}` +
      `${word(1121n)}${ephemeral.slice(2)}${"00".repeat(31)}${word(1n)}${"00".repeat(32)}`,
  });
  assert.throws(() => encodeErc5564AnnounceCall(0, SOURCE, SPENDING, "0xaa"), CodecError);
  assert.throws(() => encodeErc5564AnnounceCall(1, ZERO_ADDRESS, SPENDING, "0xaa"), /zero address/);
  assert.throws(() => encodeErc5564AnnounceCall(1, SOURCE, "0x", "0xaa"), /ephemeralPubKey/);
  assert.throws(() => encodeErc5564AnnounceCall(1, SOURCE, SPENDING, "0x"), /view tag/);
});

test("announcements validate compressed points and the exact hybrid ciphertext length", () => {
  const announce = (scheme: bigint, key: Hex | Uint8Array) => encodeErc5564AnnounceCall(scheme, SOURCE, key, "0xaa");
  const offCurve: Hex = `0x02${"00".repeat(32)}`;
  const ciphertext = "ab".repeat(1088);
  const hybrid: Hex = `${SPENDING}${ciphertext}`;
  assert.throws(() => announce(1n, secp256k1.Point.BASE.toBytes(false)), CodecError);
  assert.throws(() => announce(1n, `0x00${SPENDING.slice(4)}`), CodecError);
  assert.throws(() => announce(1n, `0x01${SPENDING.slice(4)}`), CodecError);
  assert.throws(() => announce(1n, new Uint8Array(33)), CodecError);
  assert.throws(() => announce(1n, hexToBytes(SPENDING).subarray(0, 32)), CodecError);
  assert.throws(() => announce(1n, offCurve), CodecError);
  assert.throws(() => announce(3n, hexToBytes(hybrid).subarray(0, -1)), CodecError);
  assert.throws(() => announce(3n, `${hybrid}00`), CodecError);
  assert.throws(() => announce(3n, `0x04${hybrid.slice(4)}`), CodecError);
  assert.throws(() => announce(3n, `${offCurve}${ciphertext}`), CodecError);
  assert.throws(() => encodeErc5564AnnounceCall(3n, SOURCE, hybrid, "0x"), /view tag/);
  assert.doesNotThrow(() => announce(42n, "0x01"));
  assert.throws(() => announce(42n, "0x"), CodecError);
});

test("meta-address parser identifies the two-key ERC-5564 and hybrid ERC-8441 formats", () => {
  for (const input of [`st:eth:${META}`, hexToBytes(META), META] as const) {
    assert.deepEqual(parseStealthMetaAddress(input), { schemeId: 1n, stealthMetaAddress: META });
  }
  assert.deepEqual(parseStealthMetaAddress(`st:eth:${HYBRID}`), { schemeId: 3n, stealthMetaAddress: HYBRID });
  assert.deepEqual(parseStealthMetaAddress(hexToBytes(HYBRID), 3), { schemeId: 3n, stealthMetaAddress: HYBRID });
  for (const raw of ["0x0102", `0x${"ab".repeat(1201)}`] as const) {
    assert.deepEqual(parseStealthMetaAddress(`st:eth:${raw}`, 42), { schemeId: 42n, stealthMetaAddress: raw });
  }
});

test("meta-address parser rejects malformed inputs, invalid points and wrong known-scheme lengths", () => {
  for (const input of ["", "st:eth:", "st:eth:0x", "st:arb:0xabc0", "0xabc", "0xzz", new Uint8Array(0),
    SPENDING, `${META}ff`, `0x04${META.slice(4)}`, `0x02${"ff".repeat(32)}${VIEWING.slice(2)}`]) {
    assert.throws(() => parseStealthMetaAddress(input), CodecError);
  }
  assert.throws(() => parseStealthMetaAddress("0x", 2), /empty/);
  assert.throws(() => parseStealthMetaAddress(META, 3), /1250 bytes/);
  assert.throws(() => parseStealthMetaAddress(HYBRID, 1), /66 bytes/);
  assert.throws(() => parseStealthMetaAddress(META, -1), CodecError);
  assert.throws(() => parseStealthMetaAddress(META, 1n << 256n), CodecError);
});

const base = {
  stealthAddress: SOURCE, stealthCode: "0x", destination: VAULT, expectedDestination: VAULT,
  destinationCode: CLONE, destinationState: state(ANCHORED),
  implementation: IMPLEMENTATION, implementationCode: IMPLEMENTATION_CODE,
  expectedImplementationCodeHash: bytesToHex(keccak_256(hexToBytes(IMPLEMENTATION_CODE))),
} as const satisfies PlanStealthReceiveSweepParams;
const erc20 = { token: TOKEN, tokenCode: "0x6001", amount: 25n } as const;

test("stealth receive plans direct unsigned ETH and ERC-20 transactions, with ETH last", () => {
  const eth = { from: SOURCE, to: VAULT, value: 100n, data: "0x" };
  const token = { from: SOURCE, to: TOKEN, value: 0n, data: `0xa9059cbb${VAULT.slice(2).padStart(64, "0")}${word(25n)}` };
  assert.deepEqual(planStealthReceiveSweep({ ...base, nativeValueWei: 100n }).transactions, [eth]);
  assert.deepEqual(planStealthReceiveSweep({ ...base, erc20Transfers: [erc20] }).transactions, [token]);
  const both = planStealthReceiveSweep({ ...base, nativeValueWei: 100n, erc20Transfers: [erc20] });
  assert.deepEqual(both, { source: SOURCE, destination: VAULT, transactions: [token, eth] });
  assert.ok(Object.isFrozen(both) && Object.isFrozen(both.transactions) && both.transactions.every(Object.isFrozen));
});

test("stealth sweep accepts a draft EIP-7851 vault only with activation, PQ mode and a verified Glaux anchor", () => {
  const retired = {
    ...base, nativeValueWei: 100n, destinationCode: `0xef0101${ANCHOR.slice(2)}`,
    destinationDelegateCode: CLONE, eip7851Active: true, destinationState: state(ANCHORED | MODE_PQ),
  } as const;
  const plan = planStealthReceiveSweep(retired);
  assert.equal(plan.transactions[0]?.to, VAULT);
  assert.throws(() => planStealthReceiveSweep({ ...retired, eip7851Active: false }), /activation/);
  assert.throws(() => planStealthReceiveSweep({ ...retired, destinationState: state(ANCHORED) }), /PQ mode/);
  assert.throws(() => planStealthReceiveSweep({ ...retired, destinationDelegateCode: "0x" }), /anchor clone/);
  assert.throws(() => planStealthReceiveSweep({ ...retired, destinationCode: `0xef0101${VAULT.slice(2)}` }), /anchor clone/);
});

test("stealth sweep rejects delegated sources, invalid vault evidence, bad addresses and zero amounts", () => {
  const native = { ...base, nativeValueWei: 100n };
  for (const stealthCode of ["0xef01", `0xef0100${ANCHOR.slice(2)}`, "0xef0101", "0x6000"] as const) {
    assert.throws(() => planStealthReceiveSweep({ ...native, stealthCode }), /empty code/);
  }
  assert.throws(() => planStealthReceiveSweep({ ...native, stealthCode: `0xef0101${ANCHOR.slice(2)}` }), /retired ECDSA authority/);
  assert.throws(() => planStealthReceiveSweep({ ...native, stealthAddress: "0x12" }), CodecError);
  assert.throws(() => planStealthReceiveSweep({ ...native, stealthAddress: VAULT }), /must differ/);
  assert.throws(() => planStealthReceiveSweep({ ...native, destination: ZERO_ADDRESS }), /zero address/);
  assert.throws(() => planStealthReceiveSweep({ ...native, destination: ANCHOR }), /expected address/);
  for (const destinationCode of ["0x", `0xef0100${ANCHOR.slice(2)}`, glauxCloneRuntimeCode(ANCHOR)] as const) {
    assert.throws(() => planStealthReceiveSweep({ ...native, destinationCode }), /clone runtime/);
  }
  for (const destinationState of [ZERO_WORD, state(ANCHORED | UPGRADED), state(ANCHORED | LOCK)]) {
    assert.throws(() => planStealthReceiveSweep({ ...native, destinationState }), /Vault state/);
  }
  assert.throws(() => planStealthReceiveSweep({ ...native, implementationCode: "0x6001" }), /runtime pin/);
  assert.throws(() => planStealthReceiveSweep({ ...native, nativeValueWei: 0n }), /greater than zero/);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [{ ...erc20, amount: 0n }] }), /greater than zero/);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [{ ...erc20, token: "0x12" }] }), CodecError);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [{ ...erc20, tokenCode: "0x" }] }), /deployed token/);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [{ ...erc20, tokenCode: `0xef0101${ANCHOR.slice(2)}` }] }),
    /EIP-7851 delegation/);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [erc20, erc20] }), /listed twice/);
  assert.throws(() => planStealthReceiveSweep(base), /transfer is required/);
});
