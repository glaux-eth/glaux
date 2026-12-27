// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import { keccak_256 } from "@noble/hashes/sha3";

import {
  type CoaPolicyVerdict,
  type Hex,
  COA_HEADER_BYTES,
  COA_MAX_DOMAINS,
  COA_MAX_NODES,
  COA_MAX_POLICY_BYTES,
  COA_MAX_THRESHOLD_SUM,
  COA_MAX_WORK,
  COA_MODE_EXACT,
  COA_MODE_SAFETY,
  COA_REASON_BLOCKING,
  COA_REASON_LOSS,
  COA_REASON_OK,
  COA_REASON_SAFETY,
  CodecError,
  OP_AND,
  OP_OR,
  OP_SEAT,
  OP_THRESHOLD,
  checkSmallPolicy,
  checkSmallPolicyExact,
  decodeCoaPolicy,
  encodeCheckSmallPolicyCalldata,
  encodeCoaPolicy,
  encodeGlauxThresholdPolicy,
  evaluateCoaPolicy,
} from "../src/index.js";

const rosterRoot: Hex = `0x${"a1".repeat(32)}`;
const zeroRoot: Hex = `0x${"00".repeat(32)}`;
const ok = { accepted: true, reasonCode: 0, witnessMask: 0 };
const rejected = (reasonCode: number, witnessMask: number) => ({ accepted: false, reasonCode, witnessMask });

function quorum(domainCount: number, threshold: number, seatDomains: readonly number[]) {
  return encodeGlauxThresholdPolicy({ domainCount, rosterRoot, threshold, seatDomains });
}

function encode(domainCount: number, seats: readonly number[], program: readonly number[]) {
  return encodeCoaPolicy({ domainCount, rosterRoot, seats, program });
}

// Independent ABI assembly for fixtures, including malformed policies with correctly committed payloads.
const word = (value: number) => value.toString(16).padStart(64, "0");
const hex = (bytes: readonly number[] | Uint8Array) => Buffer.from(bytes).toString("hex");
const hash = (data: string) => hex(keccak_256(Buffer.from(data, "hex")));
const tail = (data: string) => word(data.length / 2) + data.padEnd(Math.ceil(data.length / 64) * 64, "0");

function wire(seats: readonly number[], program: readonly number[], roster = rosterRoot): Uint8Array {
  const seatTail = tail(hex(seats));
  const seatRoot = hash(word(32) + seatTail);
  const policyRoot = hash(roster.slice(2) + word(seats.length) + word(128) + word(128 + seatTail.length / 2)
    + seatTail + tail(hex(program)));
  return Uint8Array.from(Buffer.from(policyRoot + seatRoot + roster.slice(2)
    + hex([seats.length]) + hex(seats) + hex(program), "hex"));
}

test("reference constants and opcode values", () => {
  assert.deepEqual(
    [COA_MAX_DOMAINS, COA_MAX_NODES, COA_MAX_THRESHOLD_SUM, COA_MAX_WORK, COA_MAX_POLICY_BYTES, COA_HEADER_BYTES],
    [12, 32, 255, 1536, 449, 97],
  );
  assert.deepEqual([COA_REASON_OK, COA_REASON_SAFETY, COA_REASON_BLOCKING, COA_REASON_LOSS], [0, 1, 2, 3]);
  assert.deepEqual([COA_MODE_SAFETY, COA_MODE_EXACT, OP_SEAT, OP_AND, OP_OR, OP_THRESHOLD], [1, 2, 0, 1, 2, 3]);
});

test("policy round trips and matches both Solidity ABI root vectors", () => {
  // Root hashes from cast abi-encode followed by cast keccak.
  const fixtures = [
    {
      seats: [0, 1, 2],
      program: [1, OP_THRESHOLD, 2, 3],
      seatRoot: "0x7a116a30096b738950f6295e6c51ac158bc4189dd9479bc8641453372c86edf6",
      policyRoot: "0x02186500e77b1198cd173337bbf06694bc9af0f0a57ca12279418daba4a51bd6",
    },
    {
      seats: Array.from({ length: 33 }, (_, i) => i % 3),
      program: [1, OP_THRESHOLD, 16, 33],
      seatRoot: "0xf66ae7dd8cfdfb12256cd572ddb2a33dc194288d600996c4c36d1d3eaacd4896",
      policyRoot: "0x059189a5b79397be7094a4bb098fd5b11c58878d29474e3d55eb6843d02aaca3",
    },
  ];
  for (const { seats, program, seatRoot, policyRoot } of fixtures) {
    const blob = encode(3, seats, program);
    assert.deepEqual(blob, wire(seats, program));
    const decoded = decodeCoaPolicy(`0x${hex(blob)}`, 3);
    assert.deepEqual(decoded, {
      rosterRoot, seatRoot, policyRoot, seats: Uint8Array.from(seats), program: Uint8Array.from(program),
    });
    assert.deepEqual(encodeCoaPolicy({ domainCount: 3, ...decoded }), blob);
  }
});

test("decode verifies each root and the payload independently", () => {
  const valid = quorum(3, 2, [0, 1, 2]);
  for (const [offset, error] of [
    [0, /policyRoot mismatch/],
    [32, /seatRoot mismatch/],
    [64, /policyRoot mismatch/],
    [97, /seatRoot mismatch/],
    [103, /policyRoot mismatch/],
  ] as const) {
    const tampered = Uint8Array.from(valid);
    tampered[offset] = tampered[offset]! ^ 1;
    assert.throws(() => decodeCoaPolicy(tampered, 3), error);
    assert.throws(() => checkSmallPolicy(3, valid, tampered, 0), error);
  }
  const program = [1, OP_THRESHOLD, 2, 3];
  assert.throws(() => decodeCoaPolicy(wire([0, 1, 2], program, zeroRoot), 3), /rosterRoot/);
  assert.throws(() => encodeCoaPolicy({ domainCount: 3, seats: [0, 1, 2], program, rosterRoot: zeroRoot }), /rosterRoot/);
});

test("strict encode and decode reject malformed headers, seat streams and programs", () => {
  const cases: readonly (readonly [string, readonly number[], readonly number[], RegExp])[] = [
    ["empty seats", [], [1, OP_SEAT], /seats length/],
    ["empty program", [0], [], /nodeCount/],
    ["zero nodes", [0], [0], /nodeCount/],
    ["too many nodes", [0], [33, OP_SEAT], /nodeCount/],
    ["out-of-range domain", [3], [1, OP_SEAT], /seat domain/],
    ["unknown opcode", [0], [1, 4], /opcode/],
    ["truncated node", [0], [1, OP_THRESHOLD, 1], /truncated/],
    ["seat overrun", [0], [2, OP_SEAT, OP_SEAT], /truncated/],
    ["trailing program", [0], [1, OP_SEAT, 0], /program.*trailing/],
    ["trailing seats", [0, 1], [1, OP_SEAT], /seats.*trailing/],
    ["unreferenced node", [0, 1], [3, OP_SEAT, OP_SEAT, OP_OR, 1, 1], /unreferenced/],
    ["forward reference", [0], [2, OP_AND, 1, 1, OP_SEAT], /earlier nodes/],
    ["self reference", [0], [2, OP_SEAT, OP_OR, 0, 1], /earlier nodes/],
    ["zero threshold", [0], [1, OP_THRESHOLD, 0, 1], /threshold k/],
    ["empty threshold", [0], [1, OP_THRESHOLD, 1, 0], /threshold k/],
    ["threshold greater than seat count", [0, 1], [1, OP_THRESHOLD, 3, 2], /threshold k/],
    ["threshold seat overrun", [0, 1], [1, OP_THRESHOLD, 2, 3], /truncated/],
    // A sum above 255 necessarily requests more seats than the header can carry.
    ["thresholdSum 256", Array(255).fill(0), [3, OP_THRESHOLD, 255, 255, OP_THRESHOLD, 1, 1, OP_AND, 0, 1],
      /threshold seats.*truncated/],
  ];
  for (const [label, seats, program, message] of cases) {
    const error = { name: "CodecError", message };
    assert.throws(() => encode(3, seats, program), error, `encode: ${label}`);
    assert.throws(() => decodeCoaPolicy(wire(seats, program), 3), error, `decode: ${label}`);
  }
  const valid = quorum(3, 2, [0, 1, 2]);
  for (const length of [0, 96, 97, 99]) assert.throws(() => decodeCoaPolicy(valid.slice(0, length), 3), CodecError);
  for (const n of [0, 13, -1, 2.5, NaN]) {
    assert.throws(() => quorum(n, 2, [0, 1, 2]), /domainCount/);
    assert.throws(() => decodeCoaPolicy(valid, n), /domainCount/);
  }
  for (const byte of [-1, 256, 1.5, NaN]) {
    assert.throws(() => encode(3, [byte], [1, OP_SEAT]), CodecError);
    assert.throws(() => encode(3, [0], [1, byte]), CodecError);
  }
  assert.throws(() => encode(3, Array(256).fill(0), [1, OP_THRESHOLD, 255, 255]), CodecError);
  assert.throws(() => quorum(3, 256, [0, 1, 2]), CodecError);
});

test("work, threshold sum, node and wire limits are inclusive", () => {
  const distributed = Array.from({ length: 255 }, (_, i) => i % 12);
  const exactWork = quorum(12, 128, distributed);
  assert.deepEqual(checkSmallPolicyExact(12, exactWork, exactWork, 6), ok);
  assert.deepEqual(checkSmallPolicyExact(12, exactWork, exactWork, 7), rejected(COA_REASON_BLOCKING, 0x3f));
  assert.throws(() => quorum(12, 129, distributed), /maximum work/);
  assert.throws(() => decodeCoaPolicy(wire(distributed, [1, OP_THRESHOLD, 129, 255]), 12), /maximum work/);
  const aggregateSeats = distributed.slice(0, 130);
  const aggregateProgram = [3, OP_THRESHOLD, 65, 65, OP_THRESHOLD, 65, 65, OP_AND, 0, 1];
  assert.throws(() => encode(12, aggregateSeats, aggregateProgram), /maximum work/);
  assert.throws(() => decodeCoaPolicy(wire(aggregateSeats, aggregateProgram), 12), /maximum work/);

  // A 255-seat unanimous node followed by 31 ANDs reaches all three size limits.
  const seats = Array<number>(255).fill(11);
  const program = [32, OP_THRESHOLD, 255, 255];
  for (let i = 0; i < 31; i++) program.push(OP_AND, i, i);
  const blob = encode(12, seats, program);
  assert.equal(blob.length, 449);
  assert.deepEqual(blob, wire(seats, program));
  const table = evaluateCoaPolicy(blob, 12);
  assert.equal(table.length, 4096);
  assert.ok(table.every((wins, mask) => wins === (mask >>> 11)));
  assert.throws(() => encode(12, seats, [...program, 0]), /449 bytes/);
  assert.throws(() => decodeCoaPolicy(wire(seats, [...program, 0]), 12), /449 bytes/);
});

test("Glaux custody rotations preserve the reference verdict and comparison order", () => {
  const old = quorum(5, 2, [0, 1, 2]);
  const sharedThreeOfFive = quorum(5, 3, [0, 0, 1, 1, 2]);
  const independentThreeOfFive = quorum(5, 3, [0, 1, 2, 3, 4]);
  const guardedThreeOfFive = encode(5, [0, 1, 2, 3, 4, 0, 1, 2], [
    3, OP_THRESHOLD, 3, 5, OP_THRESHOLD, 2, 3, OP_AND, 0, 1,
  ]);
  assert.deepEqual(checkSmallPolicy(5, old, sharedThreeOfFive, 2), ok);
  assert.deepEqual(checkSmallPolicyExact(5, old, sharedThreeOfFive, 2), ok);
  assert.deepEqual(checkSmallPolicy(5, old, independentThreeOfFive, 0), rejected(COA_REASON_SAFETY, 0x19));
  assert.deepEqual(checkSmallPolicyExact(5, old, independentThreeOfFive, 2), rejected(COA_REASON_SAFETY, 0x19));
  assert.deepEqual(checkSmallPolicy(5, old, guardedThreeOfFive, 2), ok);
  assert.deepEqual(checkSmallPolicyExact(5, old, guardedThreeOfFive, 2), rejected(COA_REASON_LOSS, 0x03));

  const twoOfFour = quorum(4, 2, [0, 1, 2, 3]);
  assert.deepEqual(checkSmallPolicy(4, old, twoOfFour, 2), rejected(COA_REASON_SAFETY, 0x09));
  assert.deepEqual(checkSmallPolicyExact(4, old, twoOfFour, 2), rejected(COA_REASON_SAFETY, 0x09));

  const threeOfThree = quorum(3, 3, [0, 1, 2]);
  assert.deepEqual(checkSmallPolicy(3, old, threeOfThree, 1), ok);
  assert.deepEqual(checkSmallPolicy(3, old, threeOfThree, 2), rejected(COA_REASON_BLOCKING, 0x01));
  assert.deepEqual(checkSmallPolicyExact(3, old, threeOfThree, 2), rejected(COA_REASON_LOSS, 0x03));
  assert.deepEqual(checkSmallPolicy(3, old, old, 255), rejected(COA_REASON_BLOCKING, 0x03));
  for (const floor of [-1, 256, 1.5]) {
    assert.throws(() => checkSmallPolicy(3, old, old, floor), /minBlocking/);
    assert.throws(() => encodeCheckSmallPolicyCalldata(3, old, old, floor), /minBlocking/);
  }
});

test("seat permutations change both roots but preserve duplicate-seat voting weights", () => {
  const weighted = quorum(4, 2, [0, 0, 1, 3]);
  const permuted = quorum(4, 2, [3, 0, 1, 0]);
  const doubled = quorum(4, 4, [0, 0, 0, 0, 1, 1, 3, 3]);
  const original = decodeCoaPolicy(weighted, 4);
  const reordered = decodeCoaPolicy(permuted, 4);
  assert.notEqual(original.seatRoot, reordered.seatRoot);
  assert.notEqual(original.policyRoot, reordered.policyRoot);
  const expected = Uint8Array.from({ length: 16 }, (_, mask) => Number((mask & 1) !== 0 || (mask & 10) === 10));
  for (const policy of [weighted, permuted, doubled]) {
    assert.deepEqual(evaluateCoaPolicy(policy, 4), expected);
    assert.deepEqual(checkSmallPolicyExact(4, weighted, policy, 2), ok);
  }
});

test("witness rank uses the ascending domain list across truth-table words", () => {
  // (0 AND 11) OR (1 AND 2). The list [0, 11] precedes [1, 2].
  const pairs = encode(12, [0, 11, 1, 2], [5, OP_THRESHOLD, 2, 2, OP_SEAT, OP_SEAT, OP_AND, 1, 2, OP_OR, 0, 3]);
  const strict = encode(12, [0, 11, 1, 2, 0, 11, 1, 2], [
    7, OP_THRESHOLD, 2, 2, OP_SEAT, OP_SEAT, OP_AND, 1, 2, OP_OR, 0, 3,
    OP_THRESHOLD, 3, 4, OP_AND, 4, 5,
  ]);
  assert.deepEqual(checkSmallPolicyExact(12, strict, pairs, 0), rejected(COA_REASON_SAFETY, 0x801));
  assert.deepEqual(checkSmallPolicyExact(12, pairs, strict, 0), rejected(COA_REASON_LOSS, 0x801));

  // (0 OR 11) AND (1 OR 2) is blocked by either of those failure pairs.
  const blocking = encode(12, [0, 11, 1, 2], [5, OP_THRESHOLD, 1, 2, OP_SEAT, OP_SEAT, OP_OR, 2, 1, OP_AND, 0, 3]);
  assert.deepEqual(checkSmallPolicyExact(12, blocking, blocking, 2), ok);
  assert.deepEqual(checkSmallPolicyExact(12, blocking, blocking, 3), rejected(COA_REASON_BLOCKING, 0x801));

  const high = quorum(12, 1, [11]);
  const low = quorum(12, 1, [0]);
  assert.deepEqual(checkSmallPolicyExact(12, low, high, 2), rejected(COA_REASON_SAFETY, 0x800));
});

test("calldata has canonical selectors, dynamic offsets, lengths and right padding", () => {
  const old = quorum(3, 2, [0, 1, 2]);
  const proposal = quorum(3, 16, Array.from({ length: 33 }, (_, i) => i % 3));
  const body = word(3) + word(128) + word(288) + word(255) + tail(hex(old)) + tail(hex(proposal));
  // Selectors from cast sig, with the complete calldata body checked separately.
  assert.equal(encodeCheckSmallPolicyCalldata(3, old, proposal, 255), `0xa5d88b7f${body}`);
  assert.equal(encodeCheckSmallPolicyCalldata(3, old, proposal, 255, false), `0xa5d88b7f${body}`);
  assert.equal(encodeCheckSmallPolicyCalldata(3, `0x${hex(old)}`, proposal, 255, true), `0x37c763a5${body}`);
});

type Predicate = (domains: readonly number[]) => boolean;

function referenceVerdict(
  ranked: readonly { mask: number; domains: readonly number[] }[],
  old: Predicate,
  proposal: Predicate,
  floor: number,
  exact: boolean,
): CoaPolicyVerdict {
  const gained = ranked.find(({ domains }) => proposal(domains) && !old(domains));
  if (gained) return { accepted: false, reasonCode: 1, witnessMask: gained.mask };
  if (exact) {
    const lost = ranked.find(({ domains }) => old(domains) && !proposal(domains));
    if (lost) return { accepted: false, reasonCode: 3, witnessMask: lost.mask };
  }
  const all = ranked[ranked.length - 1]!.domains;
  const blocked = ranked.find(({ domains }) => !proposal(all.filter((domain) => !domains.includes(domain))));
  if (blocked && blocked.domains.length < floor) return { accepted: false, reasonCode: 2, witnessMask: blocked.mask };
  return { accepted: true, reasonCode: 0, witnessMask: 0 };
}

test("differential enumeration of weighted DAGs and verdicts at every domain count", () => {
  let state = 0x6c617578;
  function draw(limit: number): number {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return (state >>> 16) % limit;
  }

  for (let n = 1; n <= 12; n++) {
    const all = Array.from({ length: n }, (_, i) => i);
    const coalitions = Array.from({ length: 1 << n }, (_, mask) => ({
      mask, domains: all.filter((domain) => (mask & (1 << domain)) !== 0),
    }));
    const ranked = [...coalitions].sort((a, b) => {
      if (a.domains.length !== b.domains.length) return a.domains.length - b.domains.length;
      for (const [i, domain] of a.domains.entries()) {
        if (domain !== b.domains[i]) return domain - b.domains[i]!;
      }
      return 0;
    });

    for (let sample = 0; sample < 8; sample++) {
      const a = [n - 1, n - 1, ...Array.from({ length: 1 + draw(6) }, () => draw(n))];
      const b = Array.from({ length: 1 + draw(8) }, () => draw(n));
      const ka = 1 + draw(a.length);
      const kb = 1 + draw(b.length);
      const seat = draw(n);
      const added = draw(n);
      const program = [
        5, OP_THRESHOLD, ka, a.length, OP_THRESHOLD, kb, b.length, OP_SEAT, OP_AND, 2, 1, OP_OR, 0, 3,
      ];
      const base = encode(n, [...a, ...b, seat], program);
      const permit: Predicate = (domains) => a.filter((d) => domains.includes(d)).length >= ka
        || (domains.includes(seat) && b.filter((d) => domains.includes(d)).length >= kb);
      const tightened = encode(n, [...a, ...b, seat, added], [7, ...program.slice(1), OP_SEAT, OP_AND, 4, 5]);
      const restrict: Predicate = (domains) => permit(domains) && domains.includes(added);
      const permuted = encode(n, [...a].reverse().concat([...b].reverse(), seat), program);

      for (const [blob, predicate] of [[base, permit], [tightened, restrict], [permuted, permit]] as const) {
        assert.deepEqual(evaluateCoaPolicy(blob, n),
          Uint8Array.from(coalitions, ({ domains }) => Number(predicate(domains))), `n=${n}, sample=${sample}`);
      }
      for (const [old, proposal, oldPred, newPred] of [
        [base, tightened, permit, restrict],
        [tightened, base, restrict, permit],
        [base, permuted, permit, permit],
      ] as const) {
        const floor = sample % (n + 2);
        assert.deepEqual(checkSmallPolicy(n, old, proposal, floor),
          referenceVerdict(ranked, oldPred, newPred, floor, false), `safety n=${n}, sample=${sample}`);
        assert.deepEqual(checkSmallPolicyExact(n, old, proposal, floor),
          referenceVerdict(ranked, oldPred, newPred, floor, true), `exact n=${n}, sample=${sample}`);
      }
    }
  }
});
