// SPDX-License-Identifier: MIT

import { keccak_256 } from "@noble/hashes/sha3";
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type Address, type CheckModuleCodeOptions, type Hex, CodecError, CommitmentError, ZERO_ADDRESS,
  assertModuleCodeStable, bytesToHex, checkModuleCode, hexToBytes,
} from "../src/index.js";

const hash = (code: Hex) => bytesToHex(keccak_256(hexToBytes(code)));
const address: Address = `0x${"be".repeat(20)}`;
const pinned: CheckModuleCodeOptions = { allowPinnedDelegatecall: true, pinnedDelegatecallTargets: [address] };
const literal = `0x73${address.slice(2)}` as const;

test("module checks refuse empty, delegated and EOF runtimes and forbidden executable opcodes", () => {
  for (const code of ["0x", "0xef01", "0xef0100", "0xef00", "0xef0001"] as const) {
    assert.throws(() => checkModuleCode(code), CommitmentError);
  }
  for (const [opcode, name] of [["ff", "SELFDESTRUCT"], ["f2", "CALLCODE"], ["f4", "unpinned DELEGATECALL"]]) {
    assert.throws(() => checkModuleCode(`0x6000${opcode}`, pinned), {
      name: "CommitmentError", message: `module bytecode contains ${name} (0x${opcode})`,
    });
  }
});

test("PUSH1 through PUSH32 skip their entire immediate and resume at the next opcode", () => {
  for (let size = 1; size <= 32; size++) {
    for (const byte of ["ff", "f2", "f4"]) {
      const code: Hex = `0x${(0x5f + size).toString(16)}${byte.repeat(size)}`;
      assert.equal(checkModuleCode(code), hash(code));
      assert.throws(() => checkModuleCode(`${code}ff`), /SELFDESTRUCT/);
    }
  }
});

test("unreachable CBOR bytes stay in the hash and PUSH data cannot resume execution", () => {
  const withMetadata = "0x00a1617843fff4f20007";
  assert.equal(checkModuleCode(hexToBytes(withMetadata)), hash(withMetadata));
  const pushedJumpdest = "0x00a1605bff0004";
  assert.equal(checkModuleCode(pushedJumpdest), hash(pushedJumpdest));
  for (const code of ["0x600081ff0002", "0x6000a0ff0010", "0xa1ff0002", "0xffa00001",
    "0x6000a1617843fff4f20007", "0x60a1ff0002"] as const) {
    assert.throws(() => checkModuleCode(code), /SELFDESTRUCT/);
  }
});

test("JUMPDEST inside a candidate CBOR trailer resumes opcode screening", () => {
  for (const code of ["0x61000556a15b33ff0004", "0x61000556a15b33f40004", "0x61000556a15b33f20004"] as const) {
    assert.throws(() => checkModuleCode(code, pinned), CommitmentError);
  }
});

test("a pinned gas operand cannot authorize the target of DELEGATECALL", () => {
  for (const code of [`${literal}f4`, `0x5f5f5f5f600435${literal.slice(2)}f4`] as const) {
    assert.throws(() => checkModuleCode(code, pinned), /unpinned DELEGATECALL/);
  }
});

test("delegatecall requires opt-in and a matching PUSH20 within eight stack instructions", () => {
  const call: Hex = `${literal}5af4`;
  for (const options of [undefined, { pinnedDelegatecallTargets: [address] }, { allowPinnedDelegatecall: true },
    { ...pinned, pinnedDelegatecallTargets: [ZERO_ADDRESS] }]) {
    assert.throws(() => checkModuleCode(call, options), CommitmentError);
  }
  for (const prep of ["5a", "61ffff", "8080808080808080"]) {
    const code: Hex = `${literal}${prep}f4`;
    assert.equal(checkModuleCode(code, pinned), hash(code));
  }
  for (const prep of ["35", "54", "51", "5b", "50", "5f5a", "80".repeat(9), "5af4"]) {
    assert.throws(() => checkModuleCode(`${literal}${prep}f4`, pinned), /unpinned DELEGATECALL/);
  }
});

test("module options reject unknown own keys and non-plain objects", () => {
  for (const options of [{ deployedAt: 1n, current: 2n }, { [Symbol()]: true },
    Object.defineProperty({}, "typo", { value: undefined }), Object.create(pinned), new Date(), [], null]) {
    assert.throws(() => checkModuleCode("0x00", options as CheckModuleCodeOptions), CodecError);
  }
});

test("inherited options cannot enable pinned DELEGATECALL", () => {
  Object.defineProperty(Object.prototype, "allowPinnedDelegatecall", { configurable: true, value: true });
  try {
    assert.throws(() => checkModuleCode(`${literal}5af4`, { pinnedDelegatecallTargets: [address] }),
      /unpinned DELEGATECALL/);
  } finally {
    Reflect.deleteProperty(Object.prototype, "allowPinnedDelegatecall");
  }
});

test("the deployment guard requires both block numbers and a later block", () => {
  for (const currentBlock of [9n, 10n]) {
    assert.throws(() => assertModuleCodeStable(10n, currentBlock), CommitmentError);
    assert.throws(() => checkModuleCode("0x00", { deployedAtBlock: 10n, currentBlock }), /EIP-6780/);
  }
  assert.throws(() => checkModuleCode("0x00", { deployedAtBlock: 10n }), CodecError);
  assert.throws(() => checkModuleCode("0x00", { currentBlock: 11n }), CodecError);
  assertModuleCodeStable(10n, 11n);
  assert.equal(checkModuleCode("0x00", { deployedAtBlock: 10n, currentBlock: 11n }), hash("0x00"));
});
