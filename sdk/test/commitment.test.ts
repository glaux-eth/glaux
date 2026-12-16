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

test("CBOR map trailers are excluded from scanning but included in the hash", () => {
  const withMetadata = "0x6000a1617843fff4f20007";
  assert.equal(checkModuleCode(hexToBytes(withMetadata)), hash(withMetadata));
  for (const code of ["0x600081ff0002", "0x6000a0ff0010", "0xa1ff0002", "0xffa00001"] as const) {
    assert.throws(() => checkModuleCode(code), /SELFDESTRUCT/);
  }
});

test("delegatecall requires opt-in and a matching PUSH20 within eight stack instructions", () => {
  const call: Hex = `${literal}5af4`;
  for (const options of [undefined, { pinnedDelegatecallTargets: [address] }, { allowPinnedDelegatecall: true },
    { ...pinned, pinnedDelegatecallTargets: [ZERO_ADDRESS] }]) {
    assert.throws(() => checkModuleCode(call, options), CommitmentError);
  }
  for (const prep of ["", "5a", "61ffff", "8080808080808080"]) {
    const code: Hex = `${literal}${prep}f4`;
    assert.equal(checkModuleCode(code, pinned), hash(code));
  }
  for (const prep of ["35", "54", "51", "5b", "50", "5f5a", "80".repeat(9), "5af4"]) {
    assert.throws(() => checkModuleCode(`${literal}${prep}f4`, pinned), /unpinned DELEGATECALL/);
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
