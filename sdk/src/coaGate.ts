// SPDX-License-Identifier: MIT

import { keccak_256 } from "@noble/hashes/sha3";

import { type BytesLike, type Hex, WORD_LENGTH, bytesEqual, bytesToHex, concatBytes, hexToBytes } from "./bytes.js";
import { ByteReader } from "./codec/cursor.js";
import { CodecError } from "./errors.js";
import { bytesTail, readPlainArray, requireBytes, selectorOf, uintWord } from "./strict.js";

export const COA_MAX_DOMAINS = 12;
export const COA_MAX_NODES = 32;
export const COA_MAX_THRESHOLD_SUM = 255;
export const COA_MAX_WORK = 1536;
export const COA_MAX_POLICY_BYTES = 449;
export const COA_HEADER_BYTES = 97;

export const COA_REASON_OK = 0;
export const COA_REASON_SAFETY = 1;
export const COA_REASON_BLOCKING = 2;
export const COA_REASON_LOSS = 3;

export const COA_MODE_SAFETY = 1;
export const COA_MODE_EXACT = 2;

export const OP_SEAT = 0;
export const OP_AND = 1;
export const OP_OR = 2;
export const OP_THRESHOLD = 3;

const UINT8_MAX = 255;
const CHECK_SELECTOR = selectorOf("checkSmallPolicy(uint8,bytes,bytes,uint8)");
const CHECK_EXACT_SELECTOR = selectorOf("checkSmallPolicyExact(uint8,bytes,bytes,uint8)");

export interface CoaPolicyInput {
  readonly rosterRoot: Hex;
  readonly domainCount: number;
  readonly seats: BytesLike | readonly number[];
  readonly program: BytesLike | readonly number[];
}

export interface DecodedCoaPolicy {
  readonly policyRoot: Hex;
  readonly seatRoot: Hex;
  readonly rosterRoot: Hex;
  readonly seats: Uint8Array;
  readonly program: Uint8Array;
}

export interface GlauxThresholdPolicyOptions {
  readonly rosterRoot: Hex;
  readonly threshold: number;
  readonly seatDomains: readonly number[];
  readonly domainCount: number;
}

export type CoaPolicyVerdict =
  | { readonly accepted: true; readonly reasonCode: typeof COA_REASON_OK; readonly witnessMask: 0 }
  | {
    readonly accepted: false;
    readonly reasonCode: typeof COA_REASON_SAFETY | typeof COA_REASON_LOSS | typeof COA_REASON_BLOCKING;
    readonly witnessMask: number;
  };

type Node =
  | { op: typeof OP_SEAT; domain: number }
  | { op: typeof OP_AND; left: number; right: number }
  | { op: typeof OP_OR; left: number; right: number }
  | { op: typeof OP_THRESHOLD; threshold: number; weights: ReadonlyMap<number, number> };

function boundedInteger(value: unknown, min: number, max: number, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new CodecError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function validateDomainCount(domainCount: number): void {
  boundedInteger(domainCount, 1, COA_MAX_DOMAINS, "domainCount");
}

function boundedBytes(value: unknown, max: number, name: string): Uint8Array {
  if (typeof value === "string" && value.length > 2 + 2 * max) {
    throw new CodecError(`${name} exceeds ${max} bytes`);
  }
  const bytes = requireBytes(value, name);
  if (bytes.length > max) throw new CodecError(`${name} exceeds ${max} bytes`);
  return bytes;
}

function policyPart(value: BytesLike | readonly number[], max: number, name: string): Uint8Array {
  if (Array.isArray(value)) {
    return Uint8Array.from(readPlainArray(value, name, max), (byte) => boundedInteger(byte, 0, UINT8_MAX, name));
  }
  return boundedBytes(value, max, name);
}

function parseProgram(seats: Uint8Array, program: Uint8Array, domainCount: number): Node[] {
  if (seats.some((domain) => domain >= domainCount)) throw new CodecError("seat domain is outside domainCount");

  const code = new ByteReader(program, "program");
  const assigned = new ByteReader(seats, "seats");
  const count = boundedInteger(code.uint8("nodeCount"), 1, COA_MAX_NODES, "nodeCount");
  const nodes: Node[] = [];
  let referenced = 0;
  let thresholdSum = 0;
  let work = 0;

  for (let i = 0; i < count; i++) {
    const op = code.uint8("opcode");
    switch (op) {
      case OP_SEAT:
        nodes.push({ op, domain: assigned.uint8("seat") });
        break;
      case OP_AND:
      case OP_OR: {
        const left = code.uint8("left child");
        const right = code.uint8("right child");
        if (left >= i || right >= i) throw new CodecError("child indices must refer to earlier nodes");
        referenced |= (1 << left) | (1 << right);
        nodes.push({ op, left, right });
        break;
      }
      case OP_THRESHOLD: {
        const threshold = code.uint8("threshold k");
        const size = code.uint8("threshold m");
        boundedInteger(threshold, 1, size, "threshold k");
        const weights = new Map<number, number>();
        for (const domain of assigned.bytes(size, "threshold seats")) {
          weights.set(domain, (weights.get(domain) ?? 0) + 1);
        }
        thresholdSum += threshold;
        work += threshold * weights.size;
        nodes.push({ op, threshold, weights });
        break;
      }
      default:
        throw new CodecError(`unknown policy opcode ${op}`);
    }
  }

  code.assertEof();
  assigned.assertEof();
  // Only indices 0 through 30 can be referenced, including in a 32-node program.
  if (referenced !== 2 ** (count - 1) - 1) throw new CodecError("policy contains unreferenced nodes");
  if (thresholdSum > COA_MAX_THRESHOLD_SUM) throw new CodecError("policy exceeds maximum thresholdSum");
  if (work > COA_MAX_WORK) throw new CodecError("policy exceeds maximum work");
  return nodes;
}

function policyRoots(rosterRoot: Uint8Array, seats: Uint8Array, program: Uint8Array) {
  if (rosterRoot.every((byte) => byte === 0)) throw new CodecError("rosterRoot must be nonzero");
  const seatTail = bytesTail(seats);
  const headSize = 4 * WORD_LENGTH;
  return {
    seatRoot: keccak_256(concatBytes(uintWord(WORD_LENGTH), seatTail)),
    policyRoot: keccak_256(concatBytes(
      rosterRoot, uintWord(seats.length), uintWord(headSize), uintWord(headSize + seatTail.length),
      seatTail, bytesTail(program),
    )),
  };
}

/** Encode a policy from its seat stream and topologically ordered program, validating both. */
export function encodeCoaPolicy(input: CoaPolicyInput): Uint8Array {
  validateDomainCount(input.domainCount);
  const rosterRoot = hexToBytes(input.rosterRoot, "rosterRoot", WORD_LENGTH);
  const seats = policyPart(input.seats, UINT8_MAX, "seats");
  const program = policyPart(input.program, COA_MAX_POLICY_BYTES - COA_HEADER_BYTES, "program");
  boundedInteger(seats.length, 1, UINT8_MAX, "seats length");
  if (COA_HEADER_BYTES + seats.length + program.length > COA_MAX_POLICY_BYTES) {
    throw new CodecError(`policy exceeds ${COA_MAX_POLICY_BYTES} bytes`);
  }
  parseProgram(seats, program, input.domainCount);
  const { policyRoot, seatRoot } = policyRoots(rosterRoot, seats, program);
  return concatBytes(policyRoot, seatRoot, rosterRoot, Uint8Array.of(seats.length), seats, program);
}

function readPolicy(policy: BytesLike, domainCount: number) {
  validateDomainCount(domainCount);
  const reader = new ByteReader(boundedBytes(policy, COA_MAX_POLICY_BYTES, "policy"), "policy");
  const policyRoot = reader.bytes(WORD_LENGTH, "policyRoot");
  const seatRoot = reader.bytes(WORD_LENGTH, "seatRoot");
  const rosterRoot = reader.bytes(WORD_LENGTH, "rosterRoot");
  const seatsLength = boundedInteger(reader.uint8("seats length"), 1, UINT8_MAX, "seats length");
  const seats = reader.bytes(seatsLength, "seats");
  const program = reader.bytes(reader.remaining, "program");
  const roots = policyRoots(rosterRoot, seats, program);
  if (!bytesEqual(seatRoot, roots.seatRoot)) throw new CodecError("seatRoot mismatch");
  if (!bytesEqual(policyRoot, roots.policyRoot)) throw new CodecError("policyRoot mismatch");
  const nodes = parseProgram(seats, program, domainCount);
  return { policyRoot, seatRoot, rosterRoot, seats, program, nodes };
}

/** Decode a wire policy, verifying both roots and requiring exact seat and program consumption. */
export function decodeCoaPolicy(policy: BytesLike, domainCount: number): DecodedCoaPolicy {
  const { policyRoot, seatRoot, rosterRoot, seats, program } = readPolicy(policy, domainCount);
  return {
    policyRoot: bytesToHex(policyRoot),
    seatRoot: bytesToHex(seatRoot),
    rosterRoot: bytesToHex(rosterRoot),
    seats,
    program,
  };
}

/** Encode a single threshold node. Repeated domains each contribute one seat. */
export function encodeGlauxThresholdPolicy(opts: GlauxThresholdPolicyOptions): Uint8Array {
  return encodeCoaPolicy({
    rosterRoot: opts.rosterRoot,
    domainCount: opts.domainCount,
    seats: opts.seatDomains,
    program: [1, OP_THRESHOLD, opts.threshold, opts.seatDomains.length],
  });
}

/** Return a truth table indexed by coalition mask, with 1 for winning coalitions and 0 for losing coalitions. */
export function evaluateCoaPolicy(policy: BytesLike, domainCount: number): Uint8Array {
  const { nodes } = readPolicy(policy, domainCount);
  const table = new Uint8Array(1 << domainCount);
  const values = new Uint8Array(nodes.length);
  for (let mask = 0; mask < table.length; mask++) {
    for (const [i, node] of nodes.entries()) {
      switch (node.op) {
        case OP_SEAT:
          values[i] = (mask >> node.domain) & 1;
          break;
        case OP_AND:
          values[i] = values[node.left]! & values[node.right]!;
          break;
        case OP_OR:
          values[i] = values[node.left]! | values[node.right]!;
          break;
        case OP_THRESHOLD: {
          let votes = 0;
          for (const [domain, weight] of node.weights) {
            if ((mask & (1 << domain)) !== 0) votes += weight;
          }
          values[i] = Number(votes >= node.threshold);
          break;
        }
      }
    }
    table[mask] = values[nodes.length - 1]!;
  }
  return table;
}

function popcount(mask: number): number {
  let size = 0;
  for (; mask !== 0; mask &= mask - 1) size++;
  return size;
}

function firstWitness(count: number, matches: (mask: number) => boolean): number | undefined {
  let best: number | undefined;
  let bestSize = Infinity;
  for (let mask = 0; mask < count; mask++) {
    if (!matches(mask)) continue;
    const size = popcount(mask);
    if (best !== undefined) {
      const difference = mask ^ best;
      const listedBefore = (difference & -difference & mask) !== 0;
      if (size > bestSize || (size === bestSize && !listedBefore)) continue;
    }
    best = mask;
    bestSize = size;
  }
  return best;
}

function comparePolicies(
  domainCount: number, oldPolicy: BytesLike, newPolicy: BytesLike, minBlocking: number, exact: boolean,
): CoaPolicyVerdict {
  boundedInteger(minBlocking, 0, UINT8_MAX, "minBlocking");
  const incumbent = evaluateCoaPolicy(oldPolicy, domainCount);
  const proposal = evaluateCoaPolicy(newPolicy, domainCount);
  const count = proposal.length;
  const gain = firstWitness(count, (mask) => proposal[mask] === 1 && incumbent[mask] === 0);
  if (gain !== undefined) return { accepted: false, reasonCode: COA_REASON_SAFETY, witnessMask: gain };
  if (exact) {
    const loss = firstWitness(count, (mask) => incumbent[mask] === 1 && proposal[mask] === 0);
    if (loss !== undefined) return { accepted: false, reasonCode: COA_REASON_LOSS, witnessMask: loss };
  }
  if (minBlocking > 0) {
    const allDomains = count - 1;
    const blocking = firstWitness(count, (failed) => proposal[allDomains ^ failed] === 0);
    if (blocking !== undefined && popcount(blocking) < minBlocking) {
      return { accepted: false, reasonCode: COA_REASON_BLOCKING, witnessMask: blocking };
    }
  }
  return { accepted: true, reasonCode: COA_REASON_OK, witnessMask: 0 };
}

/**
 * Check for new winning coalitions, then enforce the blocking floor.
 * Both policies must use the same domain indices. A blocking witness lists failed domains.
 */
export function checkSmallPolicy(
  domainCount: number, oldPolicy: BytesLike, newPolicy: BytesLike, minBlocking: number,
): CoaPolicyVerdict {
  return comparePolicies(domainCount, oldPolicy, newPolicy, minBlocking, false);
}

/**
 * Check for new winning coalitions, lost winning coalitions, and then the blocking floor.
 * Both policies must use the same domain indices. A blocking witness lists failed domains.
 */
export function checkSmallPolicyExact(
  domainCount: number, oldPolicy: BytesLike, newPolicy: BytesLike, minBlocking: number,
): CoaPolicyVerdict {
  return comparePolicies(domainCount, oldPolicy, newPolicy, minBlocking, true);
}

/** ABI-encode the supplied wire policies as arguments to the on-chain verifier. */
export function encodeCheckSmallPolicyCalldata(
  domainCount: number, oldPolicy: BytesLike, newPolicy: BytesLike, minBlocking: number, exact = false,
): Hex {
  validateDomainCount(domainCount);
  boundedInteger(minBlocking, 0, UINT8_MAX, "minBlocking");
  const oldTail = bytesTail(boundedBytes(oldPolicy, COA_MAX_POLICY_BYTES, "oldPolicy"));
  const newTail = bytesTail(boundedBytes(newPolicy, COA_MAX_POLICY_BYTES, "newPolicy"));
  const headSize = 4 * WORD_LENGTH;
  return bytesToHex(concatBytes(
    hexToBytes(exact ? CHECK_EXACT_SELECTOR : CHECK_SELECTOR),
    uintWord(domainCount), uintWord(headSize), uintWord(headSize + oldTail.length), uintWord(minBlocking),
    oldTail, newTail,
  ));
}
