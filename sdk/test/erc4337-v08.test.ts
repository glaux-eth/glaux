// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type EntryPointVersion,
  type Hex,
  type PackedUserOperation,
  CodecError,
  CommitmentError,
  ENTRYPOINT,
  ENTRYPOINT_V07,
  ENTRYPOINT_V08,
  ENTRYPOINT_V09,
  ERC4337_DOMAIN_NAME,
  ERC4337_DOMAIN_VERSION,
  INITCODE_EIP7702_MARKER,
  PACKED_USEROP_TYPEHASH,
  ZERO_ADDRESS,
  computeUserOpHash,
  entryPointAddress,
  entryPointDomainSeparator,
  packedUserOpStructHash,
  userOpHash,
  userOpHashForVersion,
  userOpHashV08,
} from "../src/index.js";

const CHAIN = 11155111n;
const DELEGATE: Address = "0x1234567890abcdef1234567890abcdef12345678";
const MARKER: Hex = `0x7702${"00".repeat(18)}`;
const OP: PackedUserOperation = {
  sender: "0x0123456789abcdef0123456789abcdef01234567",
  nonce: (1n << 192n) + 42n,
  initCode: `0x${"ab".repeat(20)}010203`,
  callData: "0xdeadbeef0001",
  accountGasLimits: "0x0000000000000000000000000003d0900000000000000000000000000001d4c0",
  preVerificationGas: 50_000n,
  gasFees: "0x0000000000000000000000003b9aca00000000000000000000000002540be400",
  paymasterAndData: `0x${"cd".repeat(52)}aabbcc`,
  signature: "0x1234",
};

// Build the ABI words independently in hex, using no SDK encoders or hash constants.
function hash(hex: string): string {
  return Buffer.from(keccak_256(Buffer.from(hex, "hex"))).toString("hex");
}

function textHash(text: string): string {
  return hash(Buffer.from(text, "utf8").toString("hex"));
}

function word(value: bigint | Address): string {
  return (typeof value === "bigint" ? value.toString(16) : value.slice(2)).padStart(64, "0");
}

const TYPE_HASH = textHash(
  "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)",
);

function domain(entryPoint: Address, chainId: bigint): string {
  return hash(
    textHash("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)") +
      textHash("ERC4337") + textHash("1") + word(chainId) + word(entryPoint),
  );
}

function struct(op: PackedUserOperation): string {
  return hash([
    TYPE_HASH,
    word(op.sender),
    word(op.nonce),
    hash(op.initCode.slice(2)),
    hash(op.callData.slice(2)),
    op.accountGasLimits.slice(2),
    word(op.preVerificationGas),
    op.gasFees.slice(2),
    hash(op.paymasterAndData.slice(2)),
  ].join(""));
}

function digest(op: PackedUserOperation, entryPoint: Address, chainId = CHAIN): Hex {
  return `0x${hash("1901" + domain(entryPoint, chainId) + struct(op))}`;
}

describe("EntryPoint user operation hashes", () => {
  it("pins the deployment addresses, domain strings, type hash and marker", () => {
    assert.equal(ENTRYPOINT, "0x0000000071727de22e5e9d8baf0edac6f37da032");
    assert.equal(ENTRYPOINT_V07, ENTRYPOINT);
    assert.equal(ENTRYPOINT_V08, "0x4337084d9e255ff0702461cf8895ce9e3b5ff108");
    assert.equal(ENTRYPOINT_V09, "0x433709009b8330fda32311df1c2afa402ed8d009");
    assert.equal(entryPointAddress("0.7"), ENTRYPOINT_V07);
    assert.equal(entryPointAddress("0.8"), ENTRYPOINT_V08);
    assert.equal(entryPointAddress("0.9"), ENTRYPOINT_V09);
    assert.equal(ERC4337_DOMAIN_NAME, "ERC4337");
    assert.equal(ERC4337_DOMAIN_VERSION, "1");
    assert.equal(PACKED_USEROP_TYPEHASH, `0x${TYPE_HASH}`);
    assert.equal(INITCODE_EIP7702_MARKER, MARKER);
  });

  it("preserves v0.7 hashing even for custom addresses and marker bytes", () => {
    for (const op of [OP, { ...OP, initCode: MARKER }]) {
      assert.equal(userOpHash(op, CHAIN), computeUserOpHash(op, CHAIN));
      assert.equal(userOpHashForVersion(op, CHAIN, "0.7"), userOpHash(op, CHAIN));
      assert.equal(userOpHashForVersion(op, CHAIN, "0.7", { entryPoint: ENTRYPOINT_V08 }),
        computeUserOpHash(op, CHAIN, ENTRYPOINT_V08));
    }
    const hashes = (["0.7", "0.8", "0.9"] as const).map((v) => userOpHashForVersion(OP, CHAIN, v));
    assert.equal(new Set(hashes).size, 3);
    assert.notEqual(userOpHash(OP, CHAIN, ENTRYPOINT_V08), userOpHashV08(OP, CHAIN));
    assert.throws(() => userOpHashForVersion(OP, CHAIN, "0.7", { eip7702Delegate: DELEGATE }), CommitmentError);
  });

  for (const [version, address] of [["0.8", ENTRYPOINT_V08], ["0.9", ENTRYPOINT_V09]] as const) {
    it(`matches independent v${version} domain, struct and digest calculations`, () => {
      assert.equal(entryPointDomainSeparator(address, CHAIN), `0x${domain(address, CHAIN)}`);
      assert.equal(packedUserOpStructHash(OP), `0x${struct(OP)}`);
      const expected = digest(OP, address);
      assert.equal(userOpHashV08(OP, CHAIN, address), expected);
      assert.equal(userOpHashForVersion(OP, CHAIN, version), expected);
      assert.equal(userOpHashForVersion({ ...OP, signature: "0x" }, CHAIN, version), expected);
    });

    it(`binds v${version} to both the chain and the verifying contract`, () => {
      const value = userOpHashForVersion(OP, CHAIN, version);
      const otherChain = userOpHashForVersion(OP, 1, version);
      const otherAddress = userOpHashForVersion(OP, CHAIN, version, { entryPoint: DELEGATE });
      assert.equal(otherChain, digest(OP, address, 1n));
      assert.equal(otherAddress, digest(OP, DELEGATE));
      assert.notEqual(value, otherChain);
      assert.notEqual(value, otherAddress);
    });

    it(`replaces only the EIP-7702 marker for v${version}, including ABI-padded short forms`, () => {
      for (const initCode of ["0x7702", "0x77020000", MARKER, `${MARKER}00abcdef`] as const) {
        const op = { ...OP, initCode };
        const effective: PackedUserOperation = { ...op, initCode: `${DELEGATE}${initCode.slice(42)}` };
        const options = { eip7702Delegate: DELEGATE };
        assert.equal(packedUserOpStructHash(op, options), `0x${struct(effective)}`);
        assert.equal(userOpHashV08(op, CHAIN, address, options), digest(effective, address));
        assert.equal(userOpHashForVersion(op, CHAIN, version, options), digest(effective, address));
        assert.throws(() => packedUserOpStructHash(op), CommitmentError);
        assert.throws(() => userOpHashForVersion(op, CHAIN, version), CommitmentError);
        assert.throws(() => userOpHashV08(op, CHAIN, address, { eip7702Delegate: ZERO_ADDRESS }), CommitmentError);
      }
    });
  }

  it("uses v0.8 by default and rejects unexpected delegates for ordinary initCode", () => {
    for (const initCode of ["0x", "0x77", OP.initCode, `0x7702${"00".repeat(17)}01`] as const) {
      const op = { ...OP, initCode };
      assert.equal(packedUserOpStructHash(op), `0x${struct(op)}`);
      assert.equal(userOpHashV08(op, CHAIN), digest(op, ENTRYPOINT_V08));
      assert.throws(() => packedUserOpStructHash(op, { eip7702Delegate: DELEGATE }), CommitmentError);
    }
  });

  it("omits a tagged paymaster signature and its length only for v0.9, retaining the magic", () => {
    const magic = "22e325a297439656";
    const signed: PackedUserOperation = { ...OP, paymasterAndData: `${OP.paymasterAndData}deadbeef0004${magic}` };
    const effective: PackedUserOperation = { ...OP, paymasterAndData: `${OP.paymasterAndData}${magic}` };
    assert.equal(userOpHashV08(signed, CHAIN), digest(signed, ENTRYPOINT_V08));
    assert.equal(userOpHashV08(signed, CHAIN, ENTRYPOINT_V09), digest(effective, ENTRYPOINT_V09));
    assert.equal(userOpHashForVersion(signed, CHAIN, "0.9", { entryPoint: DELEGATE }), digest(effective, DELEGATE));
    const invalid: PackedUserOperation = { ...OP, paymasterAndData: `${OP.paymasterAndData}0004${magic}` };
    assert.throws(() => userOpHashForVersion(invalid, CHAIN, "0.9"), CommitmentError);
    const empty: PackedUserOperation = { ...OP, paymasterAndData: `${OP.paymasterAndData}0000${magic}` };
    assert.equal(userOpHashForVersion(empty, CHAIN, "0.9"), digest(empty, ENTRYPOINT_V09));
  });

  it("rejects invalid domains, malformed inputs and unknown versions even with an explicit address", () => {
    assert.throws(() => entryPointDomainSeparator(ENTRYPOINT_V08, 0), CodecError);
    assert.throws(() => userOpHashV08(OP, CHAIN, ZERO_ADDRESS), CodecError);
    assert.throws(() => userOpHashV08(OP, CHAIN, ENTRYPOINT_V07), CommitmentError);
    assert.throws(() => packedUserOpStructHash({ ...OP, gasFees: "0x01" }), CodecError);
    assert.throws(() => userOpHashForVersion(OP, CHAIN, "1" as EntryPointVersion, { entryPoint: DELEGATE }), CodecError);
  });
});
