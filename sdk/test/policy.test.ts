// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  type AddressLike,
  type BytesLike,
  type CompactPolicy,
  type Hex,
  type ModuleInit,
  type UintLike,
  COMPACT_V2_SELECTORS,
  CodecError,
  bytesToHex,
  compute7579BootstrapOpeningV2,
  compute7579BootstrapPolicyHash,
  compute7579MigratedBootstrapPolicyHash,
  compute7579Namespace,
  compute7579NamespaceV2,
  computeCompactPolicyHash,
  computeModuleActivationCommitment,
  computeModuleActivationSpace,
  encodeCompactEnrollment,
  hexToBytes,
} from "../src/index.js";

function repeatByte(byte: string, length: number): Hex {
  return `0x${byte.repeat(length)}`;
}

const salt = repeatByte("11", 32);
const validator: ModuleInit = {
  typeId: 1, module: repeatByte("ab", 20), codeHash: repeatByte("22", 32), initData: "0x",
};
const hook: ModuleInit = {
  typeId: 4, module: repeatByte("cd", 20), codeHash: repeatByte("33", 32), initData: repeatByte("42", 33),
};
const policy: CompactPolicy = {
  verifier: repeatByte("ab", 20), verifierCodeHash: salt, suiteId: 2, keysHash: repeatByte("22", 32),
  verifierGas: 0xffffffff, validAfter: 0x0102030405, validUntil: 0xffffffffff, domainTag: repeatByte("33", 32),
};

// Expected values were computed using an independent Solidity ABI encoder and Ethereum Keccak-256.
test("bootstrap hash covers the array offset, tuple order, dynamic data and its padding", () => {
  assert.equal(compute7579BootstrapPolicyHash(salt, []),
    "0x943234307b82a2b3b5478dece119f8b8bb5c0d3ffc3c8e45086f16b423e6a0c9");
  assert.equal(compute7579BootstrapPolicyHash(salt, [validator]),
    "0x3f7091a15b8ea2123c9062684cf2da5c614f9499ab7fa9e78e3f0aadced59c64");
  assert.equal(compute7579BootstrapPolicyHash(salt, [validator, hook]),
    "0x9c7dc8797921953cc2c5495d99f099f2e0516913deafe9048b518c1e11b56dd2");
  assert.equal(compute7579BootstrapPolicyHash(salt, [hook, validator]),
    "0xa7692aa1762326bfd3d92277f3feeda2b7912ef0c8c15bfde220dc9d10a3186a");
});

test("namespace binds mode, module epoch, and policy commitment", () => {
  const classic = compute7579Namespace(false, 0xffffffff, salt);
  assert.equal(classic, "0xae6c27ec232f8dbf40a2fca3579ae4981749cb13f789864bffd5be0405c1f0aa");
  assert.equal(compute7579Namespace(true, 0xffffffff, salt),
    "0x6af5d905bad95c77a20c52d2ceeef62abdcc0f41c6762458ab798ec8413d2d54");
  assert.notEqual(compute7579Namespace(false, 0, salt), classic);
  assert.notEqual(compute7579Namespace(false, 0xffffffff, repeatByte("00", 32)), classic);
});

// Python eth_abi.encode and eth_hash.auto.keccak vectors for the migrated Solidity branches.
// The public fixture salt is keccak256("adapter bootstrap salt") from GlauxV060Core.t.sol.
const migratedSalt = "0x73e89dccbba6e47664519104ad48b3ba8c9fd513dea5e966957f37e5196b405c";
const account = "0x0102030405060708090a0b0c0d0e0f1011121314";
const opening = "0xb02eda6ebb18bdfee5bc2c1849a3229cb5aa7e18fb283eeb8687100ef049a18b";
const policyHash = "0x91e801690bceb67f5d6b713468a55a1efe52f65f26acf85dd3855905e14be91c";

test("v2 bootstrap opening matches ABI encoding for empty and ordered module tuples", () => {
  assert.equal(compute7579BootstrapOpeningV2(migratedSalt, []),
    "0x0bb8a57033e1915d4da5348d1ce8e1f438f3ebfb59422dbc1cd3884df173e726");
  assert.equal(compute7579BootstrapOpeningV2(migratedSalt, [validator]),
    "0x914999ce9646e5adcc326ff4b42d54addf0f86722d0765442ca0d23634bab32a");
  assert.equal(compute7579BootstrapOpeningV2(hexToBytes(migratedSalt), [validator, hook]), opening);
  assert.equal(compute7579BootstrapOpeningV2(migratedSalt, [hook, validator]),
    "0x9009010b4cc2aca2d9c470d0b0be8cb564316a4e34c639789c6857e97f6cc567");
  assert.notEqual(compute7579BootstrapOpeningV2(salt, [validator, hook]), opening);
});

test("activation commitment matches Solidity and binds the chain, account and opening", () => {
  assert.equal(computeModuleActivationCommitment(31337n, hexToBytes(account), hexToBytes(opening)), policyHash);
  assert.equal(computeModuleActivationCommitment((1n << 256n) - 1n, account, opening),
    "0x763b40d1c5ad610abbce71410df243f3e82d9006d226f372d3f873cfc7e06a7d");
  assert.equal(computeModuleActivationCommitment(0, account, opening),
    "0x83678735537707e71cd28e50db5d53ee8e3a65a5914d4bd42fd65fce58b5df90");
  assert.notEqual(computeModuleActivationCommitment(31337, validator.module, opening), policyHash);
  assert.notEqual(computeModuleActivationCommitment(31337, account, migratedSalt), policyHash);
});

test("activation space encodes uint32 epochs as full ABI words", () => {
  assert.equal(computeModuleActivationSpace(0, opening),
    "0x5ca6cf73610abececcac26808da4f1007248e39c98669e1f1dcc6c43b51456fb");
  assert.equal(computeModuleActivationSpace(1, opening),
    "0x4e41d59526569769e0e8800d5edbf7afca019bf689ebbb1b202a69f31a30e582");
  assert.equal(computeModuleActivationSpace(0xffffffffn, hexToBytes(opening)),
    "0x9e5d9e371321b6eb99cd2e156ca9d39c1c7e87f8c4dddabaf64b1c093817304d");
  assert.notEqual(computeModuleActivationSpace(1, migratedSalt), computeModuleActivationSpace(1, opening));
});

test("migrated bootstrap follows the policy and namespace derivation in GlauxV060Core", () => {
  const result = compute7579MigratedBootstrapPolicyHash(31337, account, migratedSalt, [validator, hook]);
  assert.deepEqual(result, { opening, policyHash });
  assert.equal(compute7579NamespaceV2(1, result.policyHash, result.opening),
    "0xad575dc055a93caec06336b940769bd8168a7a9d4d1b641d1a273ac8fee4f13d");
});

test("v2 namespace matches uint32 boundaries and binds both policy hash and opening", () => {
  assert.equal(compute7579NamespaceV2(0, policyHash, opening),
    "0x335e48153a371ed62e2d5b1da09ad5e6d0603b894231899f65b11e14317b0b63");
  const maxEpochNamespace = compute7579NamespaceV2(0xffffffffn, hexToBytes(policyHash), hexToBytes(opening));
  assert.equal(maxEpochNamespace, "0x58244b613e13011e3b8b89f28059af49d7d9ad5f7a1f75fcb352b63bb39d9cfe");
  assert.notEqual(compute7579NamespaceV2(0xffffffff, salt, opening), maxEpochNamespace);
  assert.notEqual(compute7579NamespaceV2(0xffffffff, policyHash, salt), maxEpochNamespace);
});

test("migrated policy helpers reject invalid chain IDs, addresses, and epochs", () => {
  for (const chainId of [-1, 1n << 256n, Number.MAX_SAFE_INTEGER + 1, 1.5, "1"]) {
    assert.throws(() => computeModuleActivationCommitment(chainId as UintLike, account, opening), CodecError);
  }
  for (const invalidAccount of [new Uint8Array(19), new Uint8Array(21), account.toUpperCase(), 1]) {
    assert.throws(() => computeModuleActivationCommitment(1, invalidAccount as AddressLike, opening), CodecError);
  }
  for (const epoch of [-1, 1n << 32n, 1.5, true]) {
    assert.throws(() => computeModuleActivationSpace(epoch as UintLike, opening), CodecError);
    assert.throws(() => compute7579NamespaceV2(epoch as UintLike, policyHash, opening), CodecError);
  }
});

test("migrated policy helpers reject malformed bytes32 inputs", () => {
  for (const value of ["0x0", repeatByte("ab", 31), new Uint8Array(33), Array<number>(32).fill(0)]) {
    const invalid = value as BytesLike;
    assert.throws(() => computeModuleActivationCommitment(1, account, invalid), CodecError);
    assert.throws(() => computeModuleActivationSpace(1, invalid), CodecError);
    assert.throws(() => compute7579BootstrapOpeningV2(invalid, []), CodecError);
    assert.throws(() => compute7579NamespaceV2(1, invalid, opening), CodecError);
    assert.throws(() => compute7579NamespaceV2(1, policyHash, invalid), CodecError);
  }
});

test("migrated bootstrap rejects malformed module init arrays and tuple fields", () => {
  const invalidInits: unknown[] = [
    null,
    [null],
    [{ ...validator, typeId: 1n << 256n }],
    [{ ...validator, module: "0x12" }],
    [{ ...validator, codeHash: "0x12" }],
    [{ ...validator, initData: "0x1" }],
  ];
  for (const inits of invalidInits) {
    assert.throws(() => compute7579BootstrapOpeningV2(migratedSalt, inits as readonly ModuleInit[]), CodecError);
  }
});

test("compact singleton policy hash binds the verifier, suite, key blob, gas, validity and domain", () => {
  assert.equal(computeCompactPolicyHash(policy),
    "0x8b1bd4bdff0720f9e8c1af508410d467bf87c6f32f8c6cf70a9a4afa14f63019");
});

test("compact enrollment matches the canonical ABI tuple and padded bytes tail", () => {
  const keysHash = "0x22ae6da6b482f9b1b19b0b897c3fd43884180a1c5ee361e1107a1bc635649dda";
  const enrollmentPolicy = { ...policy, keysHash } as const;
  // cast abi-encode for (Policy, bytes) with blob 0x0102.
  const expected = [
    "000000000000000000000000abababababababababababababababababababab",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "00000000000000000000000000000000000000000000000000000000ffffffff",
    "0000000000000000000000000000000000000000000000000000000102030405",
    "000000000000000000000000000000000000000000000000000000ffffffffff",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "22ae6da6b482f9b1b19b0b897c3fd43884180a1c5ee361e1107a1bc635649dda",
    "3333333333333333333333333333333333333333333333333333333333333333",
    "0000000000000000000000000000000000000000000000000000000000000120",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "0102000000000000000000000000000000000000000000000000000000000000",
  ];
  assert.equal(bytesToHex(encodeCompactEnrollment(enrollmentPolicy, "0x0102")), "0x" + expected.join(""));
  assert.throws(() => encodeCompactEnrollment(enrollmentPolicy, "0x0103"), CodecError);
  assert.throws(() => encodeCompactEnrollment({ ...enrollmentPolicy, validUntil: 1n << 40n }, "0x0102"), CodecError);
});

test("compact selectors match the singleton entry points", () => {
  assert.deepEqual(COMPACT_V2_SELECTORS, {
    SEL_ENROLL_POLICY: "0x3e4d6499", SEL_ENROLL_AND_SPEND: "0xf04b7382",
    SEL_COMPACT_SPEND: "0x6b43db6f", SEL_COMPACT_EXEC4337: "0xb53d6683",
  });
});

test("policy hashes reject malformed ABI values before encoding", () => {
  assert.throws(() => compute7579BootstrapPolicyHash("0x", []), CodecError);
  assert.throws(() => compute7579BootstrapPolicyHash(salt, [{ ...validator, typeId: 1n << 256n }]), CodecError);
  assert.throws(() => compute7579BootstrapPolicyHash(salt, [{ ...validator, module: "0x12" }]), CodecError);
  assert.throws(() => compute7579BootstrapPolicyHash(salt, [{ ...validator, codeHash: "0x12" }]), CodecError);
  assert.throws(() => compute7579Namespace(1 as unknown as boolean, 0, salt), CodecError);
  assert.throws(() => compute7579Namespace(false, 1n << 32n, salt), CodecError);
  assert.throws(() => compute7579Namespace(false, 0, "0x"), CodecError);
  assert.throws(() => computeCompactPolicyHash({ ...policy, suiteId: 256 }), CodecError);
  assert.throws(() => computeCompactPolicyHash({ ...policy, verifierGas: 1n << 32n }), CodecError);
  assert.throws(() => computeCompactPolicyHash({ ...policy, validAfter: -1 }), CodecError);
  assert.throws(() => computeCompactPolicyHash({ ...policy, validUntil: 1n << 40n }), CodecError);
});
