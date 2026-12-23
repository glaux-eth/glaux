// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  type CapabilityFragmentKey, type CapabilityFragmentTransfer, type Hex, ZERO_ADDRESS, CodecError,
  buildCapabilityFragmentProof, bytesToHex, computeUserOpHash, concatBytes,
  encodeCapabilityFragmentExecute, encodeCapabilityFragmentFallbackSignature,
  encodeCapabilityFragmentFastSignature, encodeRotateClassRoot, hexToBytes,
  packAccountGasLimits, packGasFees, rotationDigest, uintToBytes,
} from "../src/index.js";

const vectors = JSON.parse(readFileSync(
  new URL("../../test/vectors/capability-fragments/calendar.json", import.meta.url), "utf8",
)) as {
  freshPub: Hex;
  asset0: { hash: Hex; sig: Hex };
  asset1: { hash: Hex; sig: Hex };
  fallback0: { hash: Hex; sig: Hex };
  native0: { hash: Hex; sig: Hex };
};
const address = (n: number) => bytesToHex(uintToBytes(n, 20));
const hash = (data: Hex) => bytesToHex(keccak_256(hexToBytes(data)));
const sender = "0xfd3aa96f4a21f51673dd1014df0e54ba20aea38e";
const recipient = address(0xa11ce);
const asset = address(0x70ce0);
const recipients = [recipient, address(0xbeef), address(0x1234)];
const day = 1728000000;
const fresh = hexToBytes(vectors.freshPub);
const next: CapabilityFragmentKey = {
  calendarP: fresh.slice(0, 20), calendarStart: day - 18000, calendarRoot: fresh.slice(20, 40),
  leanSphincsPk: { p: fresh.slice(40, 60), root: fresh.slice(60, 80) },
};
const a = { signer: 0, signature: new Uint8Array(6772).fill(0x11) };
const b = { signer: 2, signature: new Uint8Array(6772).fill(0x22) };
const payment = {
  lane: 0, windowStart: day, maxFee: 600_000_000_000_000n, target: asset, value: 0,
  data: concatBytes(hexToBytes("0xa9059cbb"), uintToBytes(0xa11ce, 32), uintToBytes(40, 32)), proof: [],
} satisfies CapabilityFragmentTransfer;

test("sorted recipient proofs and execute calldata match Solidity testSdkParity", () => {
  const { root, proof } = buildCapabilityFragmentProof(asset, recipients, recipient);
  assert.equal(root, "0x6dad05ebcb9251ec24acdb47ae4c9cbb08cc3f89802bdce44a7c131cea26e91c");
  assert.deepEqual(proof, [
    "0x13e75ee7b136246bbf70997c47f0450cc0c7b413e91b09ca4f4ee03c6b1261ff",
    "0xb05a8e5181ce47a57d7759a09d25dd773b896bd7e4fec81b0e4ffba2a1a49f36",
  ]);
  assert.deepEqual(buildCapabilityFragmentProof(asset, recipients.slice().reverse(), recipient), { root, proof });
  const call = encodeCapabilityFragmentExecute({ ...payment, proof });
  assert.equal(hash(call), "0x63d1311496825e633458e341bbd6774790111b299013dfc08590cc4b69b52254");
});

test("proofs bind the asset, promote the odd leaf and support all eight levels", () => {
  const singleton = buildCapabilityFragmentProof(ZERO_ADDRESS, [recipient], recipient);
  assert.deepEqual(singleton.proof, []);
  assert.equal(singleton.root, hash(`${ZERO_ADDRESS}${recipient.slice(2)}`));
  assert.notEqual(singleton.root, buildCapabilityFragmentProof(asset, [recipient], recipient).root);
  assert.equal(buildCapabilityFragmentProof(asset, recipients, address(0x1234)).proof.length, 1);
  const all = Array.from({ length: 256 }, (_, i) => address(i + 1));
  assert.equal(buildCapabilityFragmentProof(asset, all, address(1)).proof.length, 8);
});

test("fast and fallback ERC-20 and native operations match signed v0.7 hashes", () => {
  function digest(t: CapabilityFragmentTransfer) {
    return computeUserOpHash({
      sender, nonce: BigInt(t.lane) << 64n, initCode: "0x", callData: encodeCapabilityFragmentExecute(t),
      accountGasLimits: packAccountGasLimits(300000, 200000), preVerificationGas: 100000n,
      gasFees: packGasFees(1000000000, 1000000000), paymasterAndData: "0x", signature: "0x",
    }, 31337, address(0xe4337));
  }
  assert.equal(digest(payment), vectors.asset0.hash);
  assert.equal(digest(payment), vectors.fallback0.hash);
  assert.equal(digest({ ...payment, lane: 1, target: address(0xbeef), value: 10n ** 18n, data: "0x" }), vectors.native0.hash);
});

test("rotation digest and both dynamic endorsement offsets match Solidity testSdkParity", () => {
  const digest = rotationDigest(31337, sender, 0, 0, next);
  assert.equal(digest, "0x5a311e629eb629d9a2a90244904c70796e68a78a42583f1a376d65c625f96c0a");
  assert.notEqual(digest, rotationDigest(31337, sender, 0, 1, next));
  assert.notEqual(digest, rotationDigest(1, sender, 0, 0, next));
  const call = encodeRotateClassRoot(0, next, a, b);
  assert.equal(hexToBytes(call).length, 14020);
  assert.equal(hash(call), "0x6c71207923a8900d3341e2af8c189f4e155cbe7fc2781e34c2a644bb6687470d");
});

test("only a fully zero fragment encodes revocation", () => {
  const zero = { calendarP: ZERO_ADDRESS, calendarStart: 0, calendarRoot: ZERO_ADDRESS,
    leanSphincsPk: { p: ZERO_ADDRESS, root: ZERO_ADDRESS } };
  const call = hexToBytes(encodeRotateClassRoot(1, zero, a, b));
  assert.deepEqual(call.slice(36, 196), new Uint8Array(160));
  assert.throws(() => encodeRotateClassRoot(1, { ...zero, calendarStart: 1 }, a, b), CodecError);
});

test("wire helpers preserve the inner tags and the restart fixture advances the leaf", () => {
  const fast = encodeCapabilityFragmentFastSignature(vectors.asset0.sig);
  assert.equal(hexToBytes(fast).length, 2261);
  assert.equal(fast, `0x01${vectors.asset0.sig.slice(2)}`);
  assert.equal(encodeCapabilityFragmentFastSignature(vectors.asset1.sig).slice(0, 16), "0x01000001030001");
  const fallback = encodeCapabilityFragmentFallbackSignature(vectors.fallback0.sig);
  assert.equal(hexToBytes(fallback).length, 6834);
  assert.equal(fallback, `0x02${vectors.fallback0.sig.slice(2)}`);
});

test("wire helpers reject wrong modes, lengths, coordinates and reserved bits", () => {
  for (const [at, value] of [[0, 1], [1, 32], [3, 8], [4, 128], [11, 1]] as const) {
    const raw = hexToBytes(vectors.asset0.sig);
    raw[at] = value;
    assert.throws(() => encodeCapabilityFragmentFastSignature(raw), CodecError);
  }
  assert.throws(() => encodeCapabilityFragmentFastSignature(vectors.fallback0.sig), CodecError);
  assert.throws(() => encodeCapabilityFragmentFallbackSignature(vectors.asset0.sig), CodecError);
  assert.throws(() => encodeCapabilityFragmentFallbackSignature(new Uint8Array(6833)), CodecError);
});

test("allowlist rejects zero, missing, duplicate and excessive recipients", () => {
  for (const list of [[], [asset], [recipient, recipient], [recipient, ZERO_ADDRESS],
    Array.from({ length: 257 }, (_, i) => address(i + 1))]) {
    assert.throws(() => buildCapabilityFragmentProof(asset, list, recipient), CodecError);
  }
});

test("execute rejects noncanonical transfers, oversized lanes, fees and proof paths", () => {
  const badPadding = payment.data.slice();
  badPadding[4] = 1;
  for (const changes of [
    { lane: 1n << 72n }, { windowStart: -1 }, { maxFee: 1n << 128n }, { value: 1 }, { target: ZERO_ADDRESS },
    { data: "0x095ea7b3" }, { data: badPadding }, { proof: [asset] }, { proof: Array(9).fill(hash(asset)) },
  ] as const) {
    assert.throws(() => encodeCapabilityFragmentExecute({ ...payment, ...changes }), CodecError);
  }
});

test("execute rejects charges that exceed every uint128 account limit", () => {
  const max = (1n << 128n) - 1n;
  const erc20 = (amount: bigint): CapabilityFragmentTransfer => ({
    ...payment, data: concatBytes(hexToBytes("0xa9059cbb"), uintToBytes(0xa11ce, 32), uintToBytes(amount, 32)),
  });
  const native = (value: bigint, maxFee: bigint): CapabilityFragmentTransfer => ({
    ...payment, target: recipient, data: "0x", value, maxFee,
  });
  // The fee counts toward the ETH limit but not toward the token limit.
  for (const t of [erc20(max), native(max - payment.maxFee, payment.maxFee), native(max, 0n)]) {
    assert.doesNotThrow(() => encodeCapabilityFragmentExecute(t));
  }
  for (const t of [erc20(max + 1n), erc20((1n << 256n) - 1n), native(max - payment.maxFee + 1n, payment.maxFee),
    native(max + 1n, 0n)]) {
    assert.throws(() => encodeCapabilityFragmentExecute(t), CodecError);
  }
});

test("rotation rejects malformed components, invalid epochs and invalid quorums", () => {
  for (const changes of [{ calendarP: "0x" }, { calendarStart: 2 ** 48 - 1 },
    { calendarRoot: next.leanSphincsPk.root }, { calendarP: ZERO_ADDRESS }] as const) {
    assert.throws(() => rotationDigest(31337, sender, 0, 0, { ...next, ...changes }), CodecError);
  }
  assert.throws(() => rotationDigest(31337, sender, 256, 0, next), CodecError);
  assert.throws(() => rotationDigest(31337, sender, 0, 1n << 64n, next), CodecError);
  assert.throws(() => encodeRotateClassRoot(0, next, a, a), CodecError);
  assert.throws(() => encodeRotateClassRoot(0, next, a, { ...b, signer: 3 }), CodecError);
  assert.throws(() => encodeRotateClassRoot(0, next, a, { ...b, signature: "0x" }), CodecError);
});
