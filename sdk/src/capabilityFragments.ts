// SPDX-License-Identifier: MIT

/** Pure encoders for the experimental, opt-in GlauxCapabilityFragmentAccount. */
import { keccak_256 } from "@noble/hashes/sha3";
import {
  type Address, type BytesLike, type Hex, type Hex32, type UintLike,
  bytesToHex, bytesToUint, concatBytes, hexToBytes, toUint,
} from "./bytes.js";
import { ZERO_ADDRESS } from "./constants.js";
import { CodecError } from "./errors.js";
import {
  addressWord, bytesTail, hashText, readPlainArray, readPlainObject, requireAddress,
  requireBytes, requireWord, selectorOf, uintWord, wordArrayTail,
} from "./strict.js";
import { requireChainId } from "./support.js";

/** Each public component is bytes20. Only the entirely zero key revokes a class. */
export interface CapabilityFragmentKey {
  readonly calendarP: BytesLike;
  readonly calendarStart: UintLike;
  readonly calendarRoot: BytesLike;
  readonly leanSphincsPk: { readonly p: BytesLike; readonly root: BytesLike };
}

interface Limits {
  readonly maxPerTx: UintLike;
  readonly epochCap: UintLike;
}

/** Limits apply across the current and previous aligned windows. ETH spend includes the signed maximum fee. */
export interface CapabilityFragmentPolicy {
  readonly asset: Address;
  readonly epochDuration: UintLike;
  readonly allowedTargetsRoot: Hex32;
  readonly spend: Limits;
  readonly gas: Limits;
}

export interface CapabilityFragmentTransfer {
  /** (classEpoch << 8) | classId, also the nonce above the low 64 sequence bits. */
  readonly lane: UintLike;
  readonly windowStart: UintLike;
  /** Exact v0.7 maximum prefund in wei, even for an already funded account. */
  readonly maxFee: UintLike;
  readonly target: Address;
  readonly value: UintLike;
  /** Empty for ETH or canonical ERC-20 transfer(address,uint256) with zero ETH value. */
  readonly data: BytesLike;
  readonly proof: readonly BytesLike[];
}

export interface CapabilityFragmentEndorsement {
  readonly signer: UintLike;
  /** Raw 6,772-byte leanSPHINCS-160 signature over rotationDigest || "CFRG4KEY". */
  readonly signature: BytesLike;
}

function nonzeroAddress(value: unknown, name: string): Address {
  const address = requireAddress(value, name);
  if (address === ZERO_ADDRESS) throw new CodecError(`${name} must be nonzero`);
  return address;
}

function pair(a: Hex32, b: Hex32): Hex32 {
  const [left, right] = a < b ? [a, b] : [b, a];
  return bytesToHex(keccak_256(concatBytes(hexToBytes(left), hexToBytes(right))));
}

/**
 * Build a deterministic recipient proof for one asset (zero for ETH). Leaves hash the two
 * packed addresses. Sort leaves once, hash each pair in ascending order and promote an
 * unpaired node unchanged. Exclude the account and EntryPoint from the recipient list.
 */
export function buildCapabilityFragmentProof(
  asset: Address, recipients: readonly Address[], recipient: Address,
): { root: Hex32; proof: Hex32[] } {
  const prefix = hexToBytes(requireAddress(asset, "asset"));
  const leaf = (address: unknown) =>
    bytesToHex(keccak_256(concatBytes(prefix, hexToBytes(nonzeroAddress(address, "recipient")))));
  let level = readPlainArray(recipients, "recipients", 256).map(leaf).sort();
  if (new Set(level).size !== level.length) throw new CodecError("duplicate recipient");
  let index = level.indexOf(leaf(recipient));
  if (index < 0) throw new CodecError("recipient is absent from the allowlist");
  const proof: Hex32[] = [];
  while (level.length > 1) {
    const sibling = level[index ^ 1];
    if (sibling !== undefined) proof.push(sibling);
    const parents: Hex32[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1];
      parents.push(right === undefined ? left : pair(left, right));
    }
    level = parents;
    index >>= 1;
  }
  return { root: level[0]!, proof };
}

const DISABLED_ROOT = hashText("CALSHRINCS:DISABLED:CALENDAR:v1").slice(0, 42);
const LAST_START = (1n << 48n) - 1n - 8192n * 21600n - 600n;

function fragmentWords(next: CapabilityFragmentKey): Uint8Array {
  const k = readPlainObject(next, ["calendarP", "calendarStart", "calendarRoot", "leanSphincsPk"], "next", "FragmentKey");
  const pk = readPlainObject(k.leanSphincsPk, ["p", "root"], "leanSphincsPk", "Key");
  const start = toUint(k.calendarStart, 48, "calendarStart");
  const parts = [k.calendarP, k.calendarRoot, pk.p, pk.root].map((part) =>
    bytesToHex(requireBytes(part, "public component", 20)),
  );
  const [, calendarRoot, , fallbackRoot] = parts;
  if (calendarRoot === ZERO_ADDRESS) {
    if (start !== 0n || parts.some((v) => v !== ZERO_ADDRESS)) throw new CodecError("revocation requires a zero key");
  } else if (parts.includes(ZERO_ADDRESS) || calendarRoot === DISABLED_ROOT ||
             calendarRoot === fallbackRoot || start > LAST_START) {
    throw new CodecError("invalid fragment key");
  }
  // ABI bytes20 values are left-aligned, unlike addresses.
  const words = parts.map((v) => concatBytes(hexToBytes(v), new Uint8Array(12)));
  return concatBytes(words[0]!, uintWord(start), words[1]!, words[2]!, words[3]!);
}

/** Matches rotationDigest on the account. Use the current class epoch before rotation. */
export function rotationDigest(
  chainId: UintLike, account: Address, id: UintLike, classEpoch: UintLike, next: CapabilityFragmentKey,
): Hex32 {
  return bytesToHex(keccak_256(concatBytes(
    uintWord(requireChainId(chainId, "chainId")), addressWord(nonzeroAddress(account, "account")),
    uintWord(toUint(id, 8, "id")), uintWord(toUint(classEpoch, 64, "classEpoch")), fragmentWords(next),
  )));
}

const EXECUTE = selectorOf("execute((uint72,uint48,uint128,address,uint256,bytes,bytes32[]))");
const ROTATE = selectorOf("rotateClassRoot(uint8,(bytes20,uint48,bytes20,(bytes20,bytes20)),(uint8,bytes),(uint8,bytes))");

/**
 * Encode execute(Transfer). The account checks the configured asset, recipient proof and remaining budget.
 * Its limits are uint128, so a larger token amount or ETH value plus maximum fee can never succeed and is refused.
 */
export function encodeCapabilityFragmentExecute(transfer: CapabilityFragmentTransfer): Hex {
  const fields = ["lane", "windowStart", "maxFee", "target", "value", "data", "proof"];
  const t = readPlainObject(transfer, fields, "transfer", "Transfer");
  const maxFee = toUint(t.maxFee, 128, "maxFee");
  const value = toUint(t.value, 128, "value");
  const data = requireBytes(t.data, "data");
  if (data.length !== 0 && (value !== 0n || data.length !== 68 || bytesToHex(data.subarray(0, 4)) !== "0xa9059cbb" ||
      bytesToUint(data.subarray(4, 16)) !== 0n || bytesToUint(data.subarray(16, 36)) === 0n)) {
    throw new CodecError("expected a canonical ERC-20 transfer to a nonzero recipient with zero ETH value");
  }
  toUint(data.length === 0 ? value + maxFee : bytesToUint(data.subarray(36)), 128, "charged amount");
  const proof = readPlainArray(t.proof, "proof", 8).map((s) => requireWord(s, "sibling"));
  const tail = bytesTail(data);
  const headSize = 7 * 32;
  return bytesToHex(concatBytes(
    hexToBytes(EXECUTE), uintWord(32), uintWord(toUint(t.lane, 72, "lane")),
    uintWord(toUint(t.windowStart, 48, "windowStart")), uintWord(maxFee),
    addressWord(nonzeroAddress(t.target, "target")), uintWord(value), uintWord(headSize),
    uintWord(headSize + tail.length), tail, wordArrayTail(proof),
  ));
}

function endorsement(input: CapabilityFragmentEndorsement) {
  const e = readPlainObject(input, ["signer", "signature"], "endorsement", "Endorsement");
  const signer = toUint(e.signer, 8, "signer");
  if (signer >= 3n) throw new CodecError("guardian index must be 0, 1 or 2");
  const signature = requireBytes(e.signature, "guardian signature", 6772);
  return { signer, tail: concatBytes(uintWord(signer), uintWord(64), bytesTail(signature)) };
}

/** Encode a rotation or revocation authorized by two different guardians. */
export function encodeRotateClassRoot(
  id: UintLike, next: CapabilityFragmentKey, a: CapabilityFragmentEndorsement, b: CapabilityFragmentEndorsement,
): Hex {
  const first = endorsement(a);
  const second = endorsement(b);
  if (first.signer === second.signer) throw new CodecError("duplicate guardian");
  const headSize = 8 * 32; // id, five static key words and two endorsement offsets
  return bytesToHex(concatBytes(
    hexToBytes(ROTATE), uintWord(toUint(id, 8, "id")), fragmentWords(next),
    uintWord(headSize), uintWord(headSize + first.tail.length), first.tail, second.tail,
  ));
}

/**
 * Prefix a 2,260-byte Calendar-SHRINCS proof (inner tag 0) with 0x01 for a 2,261-byte signature.
 * This only checks framing. Before signing, durably reserve the next leaf under an exclusive
 * replica lock with a monotonic, rollback-protected cursor bound to the key, start and replica.
 * A trusted mobile restart resumes at the next unused leaf. Never retry a reservation, even
 * after a crash or a dropped operation. The on-chain bitmap cannot prevent signing twice.
 *
 * On first boot or untrusted restore, fence other writers and quarantine the current six-hour
 * epoch and, within ten minutes of the boundary, the next epoch. Use fallback during quarantine.
 * Rotate if exclusive ownership or clock integrity cannot be established.
 */
export function encodeCapabilityFragmentFastSignature(proof: BytesLike): Hex {
  const raw = requireBytes(proof, "fast proof", 2260);
  if (raw[0] !== 0 || raw[1]! >= 32 || raw[3]! >= 8 || raw[4]! >= 128 || raw.subarray(6, 12).some(Boolean)) {
    throw new CodecError("invalid fast proof header");
  }
  return bytesToHex(concatBytes(Uint8Array.of(1), raw));
}

/**
 * Prefix the intact 6,833-byte fallback proof (inner tag 1) with 0x02 for a 6,834-byte signature.
 * Stateless leanSPHINCS verification consumes no Calendar leaf. Persist the fallback count before
 * signing and reconcile its budget across replicas after recovery. This encoder checks framing only.
 */
export function encodeCapabilityFragmentFallbackSignature(proof: BytesLike): Hex {
  const raw = requireBytes(proof, "fallback proof", 6833);
  if (raw[0] !== 1) throw new CodecError("invalid fallback proof tag");
  return bytesToHex(concatBytes(Uint8Array.of(2), raw));
}
