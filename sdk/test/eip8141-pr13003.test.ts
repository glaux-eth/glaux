// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type Eip8141Pr13003KeystoreRead,
  type Hex,
  CodecError,
  EIP8141_PR13003_DEFAULT_ACCOUNT,
  EIP8141_PR13003_ERC1271_SELECTOR,
  EIP8141_PR13003_KEYSTORE_ROWS_SLOT,
  EIP8141_PR13003_SET_DELEGATE_SELECTOR,
  EIP8141_PR13003_VOUCH_SELECTOR,
  ZERO_ADDRESS,
  ZERO_WORD,
  classifyEip8141Pr13003DefaultAccountCall,
  decodeEip8141Pr13003KeystoreRow,
  decodeEip8141Pr13003VerifyData,
  deriveEip8141Pr13003KeystoreRowSlot,
  encodeEip8141Pr13003SetDelegateData,
  encodeEip8141Pr13003VerifyData,
  hexToBytes,
  verifyEip8141Pr13003Handover,
} from "../src/index.js";

const ACCOUNT = "0x1234567890123456789012345678901234567890";
const OTHER_ACCOUNT = "0x1234567890123456789012345678901234567891";
const KEYSTORE = "0x1111111111111111111111111111111111111111";
const VERIFIER = "0x2222222222222222222222222222222222222222";
const GLAUX = "0x3333333333333333333333333333333333333333";
const FULL_CONFIG = `0x${"00".repeat(12)}` as const;
const SCOPED_CONFIG = `0x01${"00".repeat(11)}` as const;
const FULL_ROW = `${FULL_CONFIG}${VERIFIER.slice(2)}` as const;
const SCOPED_ROW = `${SCOPED_CONFIG}${VERIFIER.slice(2)}` as const;

function publicBytes(length: number): Hex {
  return `0x${"00".repeat(length - 1)}ab`;
}

// Independently computed with cast keccak (long keys), cast index bytes32, and cast index address.
const vectors = [
  {
    length: 32, id: publicBytes(32),
    slot: "0x2abe54373ecbb613daa9ae08cb83602e5fec4fa6606272becb5e562a8cd8f445",
  },
  {
    length: 33, id: "0x89c99ac903cc6c8506f43adfa7a888f15948947c1ce7ab5bcf39941263e6704f",
    slot: "0x76cd9f936db0449be891ca229506186420b1a5cff75f84c88da7b64e6fb44b5c",
  },
  {
    length: 64, id: "0xc5d43c4a2513442e32494a8634f103d73dcf3a2851465bd0d02221eac0820c02",
    slot: "0xb8490c5de20228fa97babd651fae230d31951d254cf8afa4b2227b89f63f0911",
  },
] as const;

const defaultRead = {
  account: ACCOUNT, keystore: KEYSTORE, key: publicBytes(64), slot: vectors[2].slot, word: FULL_ROW,
} satisfies Eip8141Pr13003KeystoreRead;

test("PR #13003 exposes the draft default account, mapping root and selectors", () => {
  assert.equal(EIP8141_PR13003_DEFAULT_ACCOUNT, "0x0000000000000000000000000000000000008141");
  assert.equal(EIP8141_PR13003_KEYSTORE_ROWS_SLOT, 2n);
  assert.equal(EIP8141_PR13003_SET_DELEGATE_SELECTOR, "0x00");
  assert.equal(EIP8141_PR13003_VOUCH_SELECTOR, "0x02");
  assert.equal(EIP8141_PR13003_ERC1271_SELECTOR, "0x1626ba7e");
});

for (const { length, id, slot } of vectors) {
  test(`VERIFY names the exact ${length}-byte key and resolves the draft row slot`, () => {
    const key = publicBytes(length);
    assert.equal(encodeEip8141Pr13003VerifyData(key), key);
    assert.equal(encodeEip8141Pr13003VerifyData(hexToBytes(key)), key);
    assert.deepEqual(decodeEip8141Pr13003VerifyData(ACCOUNT, hexToBytes(key)), { key, keyId: id, slot });
    assert.equal(deriveEip8141Pr13003KeystoreRowSlot(ACCOUNT, id), slot);
  });
}

test("row slots are bound to both the account and the row ID", () => {
  assert.notEqual(deriveEip8141Pr13003KeystoreRowSlot(OTHER_ACCOUNT, vectors[0].id), vectors[0].slot);
  assert.notEqual(deriveEip8141Pr13003KeystoreRowSlot(ACCOUNT, ZERO_WORD), vectors[0].slot);
  assert.equal(deriveEip8141Pr13003KeystoreRowSlot(ACCOUNT, vectors[1].id), vectors[1].slot);
  for (const invalid of ["0x", "0x1234", publicBytes(31), publicBytes(33)] as const) {
    assert.throws(() => deriveEip8141Pr13003KeystoreRowSlot(ACCOUNT, invalid), CodecError);
    assert.throws(() => deriveEip8141Pr13003KeystoreRowSlot(invalid, vectors[0].id), CodecError);
  }
});

test("delegated VERIFY rejects empty, out-of-range and noncanonical key encodings", () => {
  for (const invalid of [
    "0x", publicBytes(31), publicBytes(65), "0xabc", "0xgg", `0x${"AB".repeat(32)}`,
    new Uint8Array(31), new Uint8Array(65), null, 32, new Uint16Array(32),
  ]) {
    const key = invalid as Hex;
    assert.throws(() => encodeEip8141Pr13003VerifyData(key), CodecError);
    assert.throws(() => decodeEip8141Pr13003VerifyData(ACCOUNT, key), CodecError);
  }
});

test("Keystore row decoding separates a 12-byte config from a 20-byte verifier", () => {
  assert.deepEqual(decodeEip8141Pr13003KeystoreRow(FULL_ROW), { config: FULL_CONFIG, verifier: VERIFIER });
  assert.deepEqual(decodeEip8141Pr13003KeystoreRow(hexToBytes(SCOPED_ROW)), {
    config: SCOPED_CONFIG, verifier: VERIFIER,
  });
  assert.equal(decodeEip8141Pr13003KeystoreRow(ZERO_WORD), null);
  for (const row of ["0x", "0x1234", publicBytes(31), publicBytes(33), "0xz0"] as const) {
    assert.throws(() => decodeEip8141Pr13003KeystoreRow(row), CodecError);
  }
});

test("set-delegate names the Keystore key during initial delegation and Glaux handover", () => {
  const firstDelegate = encodeEip8141Pr13003SetDelegateData(EIP8141_PR13003_DEFAULT_ACCOUNT, publicBytes(32));
  assert.equal(firstDelegate, `0x00${EIP8141_PR13003_DEFAULT_ACCOUNT.slice(2)}${publicBytes(32).slice(2)}`);
  assert.equal(firstDelegate.length, 2 + 2 * 53);
  const handover = encodeEip8141Pr13003SetDelegateData(GLAUX, hexToBytes(publicBytes(64)));
  assert.equal(handover, `0x00${GLAUX.slice(2)}${publicBytes(64).slice(2)}`);
  assert.equal(handover.length, 2 + 2 * 85);
  for (const delegate of [ZERO_ADDRESS, "0x12"] as const) {
    assert.throws(() => encodeEip8141Pr13003SetDelegateData(delegate, publicBytes(32)), CodecError);
  }
  for (const key of ["0x", publicBytes(31), publicBytes(65)] as const) {
    assert.throws(() => encodeEip8141Pr13003SetDelegateData(GLAUX, key), CodecError);
  }
});

test("a Glaux wallet reading the same full row preserves the named key", () => {
  assert.equal(verifyEip8141Pr13003Handover(defaultRead, { ...defaultRead, key: hexToBytes(defaultRead.key) }), true);
});

test("handover rejects changes to the account, Keystore, key, slot or row", () => {
  const otherSlot = deriveEip8141Pr13003KeystoreRowSlot(OTHER_ACCOUNT, vectors[2].id);
  for (const change of [
    { account: OTHER_ACCOUNT },
    { account: OTHER_ACCOUNT, slot: otherSlot },
    { keystore: GLAUX },
    { key: publicBytes(63) },
    { slot: vectors[1].slot },
    { word: `${FULL_CONFIG}${GLAUX.slice(2)}` as const },
  ] as const) {
    assert.equal(verifyEip8141Pr13003Handover(defaultRead, { ...defaultRead, ...change }), false);
  }
  const wrongSlot = { ...defaultRead, slot: vectors[1].slot };
  assert.equal(verifyEip8141Pr13003Handover(wrongSlot, wrongSlot), false);
});

test("the 32-byte ID alias of a longer key identifies the same row but fails key continuity", () => {
  assert.equal(decodeEip8141Pr13003VerifyData(ACCOUNT, vectors[2].id).slot, defaultRead.slot);
  assert.equal(verifyEip8141Pr13003Handover(defaultRead, { ...defaultRead, key: vectors[2].id }), false);
});

test("a shared absent, scoped or verifierless row cannot establish handover continuity", () => {
  for (const word of [ZERO_WORD, SCOPED_ROW, `${SCOPED_CONFIG}${ZERO_ADDRESS.slice(2)}` as const]) {
    const read = { ...defaultRead, word };
    assert.equal(verifyEip8141Pr13003Handover(read, read), false);
  }
  const absentStore = { ...defaultRead, keystore: ZERO_ADDRESS };
  assert.equal(verifyEip8141Pr13003Handover(absentStore, absentStore), false);
});

test("handover refuses malformed observations without invoking getters", () => {
  const getter = Object.defineProperty({ ...defaultRead }, "word", { get: () => assert.fail() });
  const { keystore, ...missing } = defaultRead;
  for (const read of [
    null, Object.create(defaultRead), getter, missing, { ...defaultRead, chainId: 1 },
    { ...defaultRead, [Symbol("extra")]: 1 }, { ...defaultRead, word: "0x" }, { ...defaultRead, slot: "0x" },
    { ...defaultRead, key: publicBytes(31) }, { ...defaultRead, account: "0x12" },
  ]) {
    assert.throws(() => verifyEip8141Pr13003Handover(defaultRead, read), CodecError);
    assert.throws(() => verifyEip8141Pr13003Handover(read, defaultRead), CodecError);
  }
});

test("classifies ERC-1271 and compact VOUCH selectors by enclosing transaction type", () => {
  const signature = `0x1626ba7e${ZERO_WORD.slice(2)}${"0".repeat(62)}40${"0".repeat(62)}20${publicBytes(32).slice(2)}` as const;
  const vouch = `0x02${ZERO_WORD.slice(2)}${"0".repeat(63)}1${publicBytes(64).slice(2)}` as const;
  for (const [data, kind] of [[signature, "erc1271"], [vouch, "vouch"]] as const) {
    assert.deepEqual(classifyEip8141Pr13003DefaultAccountCall("0x6", data), { kind, context: "frame" });
    assert.deepEqual(classifyEip8141Pr13003DefaultAccountCall("0x2", data), { kind, context: "non-frame" });
    assert.deepEqual(classifyEip8141Pr13003DefaultAccountCall(null, hexToBytes(data)), { kind, context: "non-frame" });
  }
});

test("selector classification follows dispatch at the calldata boundaries", () => {
  for (const data of ["0x", "0x01", "0x00", "0x16", "0x1626ba", "0x1626ba7f", "0xa5", "0xff1626ba7e"] as const) {
    assert.deepEqual(classifyEip8141Pr13003DefaultAccountCall("0x6", data), { kind: "other", context: "frame" });
  }
  assert.deepEqual(classifyEip8141Pr13003DefaultAccountCall("0x6", "0x1626ba7e"), { kind: "erc1271", context: "frame" });
  assert.deepEqual(classifyEip8141Pr13003DefaultAccountCall("0x6", "0x02"), { kind: "vouch", context: "frame" });
});

test("classification rejects malformed calldata and noncanonical transaction types", () => {
  for (const type of ["0x06", "0x", "0xg", "0x-6", "0X6", "0x6\n", "0x100", "0x106", 6, 6n, undefined]) {
    assert.throws(() => classifyEip8141Pr13003DefaultAccountCall(type as Hex, "0x"), CodecError);
  }
  for (const data of ["0x02f", "0x02gg", "1626ba7e", "0x1626BA7E", null, 2, new Uint16Array([2])]) {
    assert.throws(() => classifyEip8141Pr13003DefaultAccountCall("0x6", data as Hex), CodecError);
  }
});

test("only transaction type 0x6 gives a frame context", () => {
  for (const type of ["0x0", "0x4", "0x5", "0x7", "0x16", "0x60", "0x66", "0xff"] as const) {
    assert.deepEqual(classifyEip8141Pr13003DefaultAccountCall(type, "0x02"), { kind: "vouch", context: "non-frame" });
  }
});

test("addresses are lowercased and a wrong EIP-55 checksum is refused", () => {
  // Vector from EIP-55. The invalid form changes the case of the last digit.
  const checksummed = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
  const lower = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
  const invalid = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD";
  const key = publicBytes(32);
  assert.equal(deriveEip8141Pr13003KeystoreRowSlot(checksummed, key), deriveEip8141Pr13003KeystoreRowSlot(lower, key));
  assert.equal(encodeEip8141Pr13003SetDelegateData(checksummed, key), `0x00${lower.slice(2)}${key.slice(2)}`);
  const read = { ...defaultRead, keystore: lower } as const;
  assert.equal(verifyEip8141Pr13003Handover(read, { ...read, keystore: checksummed }), true);
  assert.throws(() => deriveEip8141Pr13003KeystoreRowSlot(invalid, key), CodecError);
  assert.throws(() => decodeEip8141Pr13003VerifyData(invalid, key), CodecError);
  assert.throws(() => encodeEip8141Pr13003SetDelegateData(invalid, key), CodecError);
  assert.throws(() => verifyEip8141Pr13003Handover(read, { ...read, keystore: invalid }), CodecError);
});
