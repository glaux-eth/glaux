// SPDX-License-Identifier: MIT

/**
 * Parity of the L1 -> L2 keystore client with `src/modules/GlauxKeystoreAnchor.sol`,
 * `src/modules/GlauxL2KeystoreAdapter.sol` and `scripts/tools/verify_l1_l2_proof.py`.
 *
 * Every tag, error, struct, function, event and bound is read from the Solidity and Python sources. Every
 * commitment is recomputed here from flat ABI words and Keccak-256, as the Solidity suite does, and every trie is
 * built here with an RLP writer and a Merkle Patricia builder written for this test. A defective proof carries its
 * defect inside the hashed nodes, so the walk reaches the check under test instead of a hash mismatch.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import { type Hex, bytesEqual, bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "../src/bytes.js";
import { initHash as cloneInitHash } from "../src/commitment.js";
import { CodecError, CommitmentError } from "../src/errors.js";
import {
  type KeystoreBirthParams,
  type KeystoreProofFailure,
  type KeystoreStateParams,
  type RlpInput,
  type VerifyL1KeystoreProofParams,
  EMPTY_TRIE_ROOT,
  KEYSTORE_ACTION_MIGRA,
  KEYSTORE_ACTION_RESERVE_CERT,
  KEYSTORE_ADAPTER_ERROR_SELECTORS,
  KEYSTORE_ADAPTER_ERROR_SIGNATURES,
  KEYSTORE_ANCHORS_SELECTOR,
  KEYSTORE_ANCHOR_ERROR_SELECTORS,
  KEYSTORE_ANCHOR_ERROR_SIGNATURES,
  KEYSTORE_ANCHOR_MAPPING_SLOT,
  KEYSTORE_APPLY_L1_CHECKPOINT_PROOF_SELECTOR,
  KEYSTORE_CHECKPOINT_OF_SELECTOR,
  KEYSTORE_CHECKPOINT_PUBLISHED_TOPIC,
  KEYSTORE_CHECKPOINT_SLOT_SELECTOR,
  KEYSTORE_DOMAIN_SEPARATOR_SELECTOR,
  KEYSTORE_EFFECTIVE_STATE_SELECTOR,
  KEYSTORE_EFFECTIVE_STATE_WITH_BLOCK_SELECTOR,
  KEYSTORE_ENROLLED_TOPIC,
  KEYSTORE_ENROLL_SELECTOR,
  KEYSTORE_IS_REVOKED_OR_MIGRATED_SELECTOR,
  KEYSTORE_L1_CHECKPOINT_APPLIED_TOPIC,
  KEYSTORE_L1_STATE_ROOT_SELECTOR,
  KEYSTORE_MIGRA_POLICY_HASH,
  KEYSTORE_MIRRORS_SELECTOR,
  KEYSTORE_PUBLISH_CHECKPOINT_SELECTOR,
  KEYSTORE_SLH_PK_LENGTH,
  KEYSTORE_SLH_SIG_LENGTH,
  KEYSTORE_SLH_VERIFY_PURE_SELECTOR,
  KEYSTORE_TAGS,
  KEYSTORE_VERSION,
  L1_ORACLE_ERROR_SELECTORS,
  L1_ORACLE_SELECTORS,
  L1_ORACLE_TOPICS,
  MPT_MAX_NODE_BYTES,
  MPT_MAX_PROOF_NODES,
  RLP_MAX_BYTES,
  RLP_MAX_DEPTH,
  applyL1ToL2Alias,
  decodeKeystoreAnchorRecordResult,
  decodeKeystoreApplyL1CheckpointProofCalldata,
  decodeKeystoreCheckpointOfResult,
  decodeKeystoreEffectiveStateResult,
  decodeKeystoreEffectiveStateWithBlockResult,
  decodeKeystoreEnrollCalldata,
  decodeKeystoreIsRevokedOrMigratedResult,
  decodeKeystoreMirrorsResult,
  decodeKeystorePublishCheckpointCalldata,
  decodeL1ExecutionHeader,
  decodeRlpCanonical,
  encodeCacheL1HeaderCalldata,
  encodeCacheL1OriginCalldata,
  encodeKeystoreAnchorsCalldata,
  encodeKeystoreApplyL1CheckpointProofCalldata,
  encodeKeystoreCheckpointOfCalldata,
  encodeKeystoreEffectiveStateCalldata,
  encodeKeystoreEffectiveStateWithBlockCalldata,
  encodeKeystoreEnrollCalldata,
  encodeKeystoreIsRevokedOrMigratedCalldata,
  encodeKeystoreMirrorsCalldata,
  encodeKeystorePublishCheckpointCalldata,
  encodePushL1BlockHashCalldata,
  encodeReceiveL1BlockHashCalldata,
  encodeRlp,
  encodeRlpUint,
  hashKeystoreCheckpointHead,
  keystoreAccountKey,
  keystoreBirthAccount,
  keystoreBirthCommitment,
  keystoreCheckpointSlot,
  keystoreConsentDigest,
  keystoreDomain,
  keystoreEnrollCommitment,
  keystoreHeadWord,
  keystoreIncomingSeats,
  keystorePossessionDigest,
  keystoreStepCommitment,
  keystoreStepDigest,
  keystoreStorageKey,
  undoL1ToL2Alias,
  verifyAccountProof,
  verifyL1KeystoreProof,
  verifyL1KeystoreProofWithHeader,
  verifyMptProof,
  verifyStorageProof,
} from "../src/l1L2Keystore.js";

// ---------------------------------------------------------------------------------------------------------------
// Sources.
// ---------------------------------------------------------------------------------------------------------------

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const REPO_ROOT = path.resolve(HERE, "..", "..");
const ANCHOR_SOURCE = readFileSync(path.join(REPO_ROOT, "src", "modules", "GlauxKeystoreAnchor.sol"), "utf8");
const ADAPTER_SOURCE = readFileSync(path.join(REPO_ROOT, "src", "modules", "GlauxL2KeystoreAdapter.sol"), "utf8");
const CONSTANTS_SOURCE = readFileSync(path.join(REPO_ROOT, "src", "lib", "GlauxConstants.sol"), "utf8");
const PYTHON_SOURCE = readFileSync(path.join(REPO_ROOT, "scripts", "tools", "verify_l1_l2_proof.py"), "utf8");

describe("execution headers and rollup oracle ABI", () => {
  for (const [name, fieldCount] of [["mainnet-cancun", 20], ["mainnet-osaka", 21], ["sepolia", 20]] as const) {
    it(`opens the recorded ${name} header`, () => {
      const fixture = JSON.parse(readFileSync(path.join(REPO_ROOT, "test/vectors/l1-headers", `${name}.json`), "utf8"));
      assert.deepEqual(decodeL1ExecutionHeader(fixture.rlp), {
        blockHash: fixture.hash, stateRoot: fixture.stateRoot, number: BigInt(fixture.number),
        timestamp: BigInt(fixture.timestamp), fieldCount,
      });
      assert.throws(() => decodeL1ExecutionHeader(concatBytes(hexToBytes(fixture.rlp), Uint8Array.of(0))), /InvalidHeader/);
    });
  }

  it("encodes the two cache calls, a retryable payload, and the pusher call", () => {
    const header = "0xf90100";
    const headerArgs = `${bytesToHex(concatBytes(word(32n), word(3n))).slice(2)}f90100${"00".repeat(29)}`;
    assert.equal(encodeCacheL1OriginCalldata(header), `${selector("cacheL1Origin(bytes)")}${headerArgs}`);
    assert.equal(encodeCacheL1HeaderCalldata(header), `${selector("cacheL1Header(bytes)")}${headerArgs}`);
    assert.equal(encodeReceiveL1BlockHashCalldata(42, SIBLING),
      `${selector("receiveL1BlockHash(uint256,bytes32)")}${bytesToHex(concatBytes(word(42n), w32(SIBLING))).slice(2)}`);
    const pushSelector = selector("pushL1BlockHash(address,address,uint256,uint256,uint256,uint256)");
    const pushArgs = bytesToHex(concatBytes(addr(GHOST), addr(ANCHOR), word(42n), word(3n), word(4n), word(5n)));
    assert.equal(encodePushL1BlockHashCalldata(GHOST, ANCHOR, 42, 3, 4, 5), `${pushSelector}${pushArgs.slice(2)}`);
    assert.throws(() => encodePushL1BlockHashCalldata(GHOST, "0x1234", 42, 3, 4, 5), /refundTo/);
    assert.equal(L1_ORACLE_SELECTORS.cacheL1Origin, selector("cacheL1Origin(bytes)"));
    assert.equal(L1_ORACLE_ERROR_SELECTORS.HashConflict, selector("HashConflict()"));
    assert.equal(L1_ORACLE_TOPICS.l1StateRootCached, text("L1StateRootCached(uint64,bytes32,bytes32,uint64)"));
    const pusher = "0xffffffffffffffffffffffffffffffffffffffff";
    const aliased = applyL1ToL2Alias(pusher);
    assert.equal(aliased, "0x1111000000000000000000000000000000001110");
    assert.equal(undoL1ToL2Alias(aliased), pusher);
  });

  it("decodes the mirror state and L1 height in one call", () => {
    assert.equal(KEYSTORE_EFFECTIVE_STATE_WITH_BLOCK_SELECTOR, selector("effectiveStateWithBlock(address)"));
    assert.equal(encodeKeystoreEffectiveStateWithBlockCalldata(GHOST), `${KEYSTORE_EFFECTIVE_STATE_WITH_BLOCK_SELECTOR}${bytesToHex(addr(GHOST)).slice(2)}`);
    const result = bytesToHex(concatBytes(w32(SIBLING), word(3n), word(1n), w32(ZERO), word(4n), word(5n)));
    assert.deepEqual(decodeKeystoreEffectiveStateWithBlockResult(result), {
      pqRoot: SIBLING, revocationEpoch: 3n, modePq: true, checkpointHash: ZERO, updatedAt: 4n, l1BlockNumber: 5n,
    });
  });

  it("verifies the existing state proof under the trusted header", () => {
    const opening = syntheticOpening(3, true);
    const { stateRoot, l1BlockNumber, ...proof } = applyParams(GHOST, opening, world(GHOST, headValue(GHOST, opening)));
    const fields = Array<Hex>(21).fill("0x");
    fields[3] = bytesToHex(hexToBytes(stateRoot));
    fields[6] = bytesToHex(new Uint8Array(256));
    const number = decodeRlpCanonical(encodeRlpUint(l1BlockNumber));
    assert.equal(typeof number, "string");
    fields[8] = number as Hex;
    const header = encodeRlp(fields);
    const trustedBlockHash = bytesToHex(keccak_256(hexToBytes(header)));
    assert.deepEqual(verifyL1KeystoreProofWithHeader({ ...proof, header, trustedBlockHash }),
      verifyL1KeystoreProof({ ...proof, stateRoot, l1BlockNumber }));
    assert.throws(() => verifyL1KeystoreProofWithHeader({ ...proof, header, trustedBlockHash: ZERO }), /HeaderHashMismatch/);
    fields[8] = "0x00";
    assert.throws(() => decodeL1ExecutionHeader(encodeRlp(fields)), /InvalidHeader/);
  });
});

function capture(source: string, pattern: RegExp, what: string): string {
  const match = pattern.exec(source);
  assert.ok(match, `${what} not found in source`);
  return match[1] as string;
}

function errorNames(source: string): string[] {
  return [...source.matchAll(/^\s*error (\w+)\(\);/gm)].map((match) => match[1] as string);
}

/** `struct Name { type field; ... }` as `[type, field]` pairs. */
function structs(...sources: string[]): Map<string, [string, string][]> {
  const out = new Map<string, [string, string][]>();
  for (const source of sources) {
    for (const match of source.matchAll(/struct (\w+) \{([^}]*)\}/g)) {
      const fields = (match[2] as string)
        .split(";")
        .map((field) => field.trim())
        .filter((field) => field.length > 0)
        .map((field) => field.split(/\s+/) as [string, string]);
      out.set(match[1] as string, fields);
    }
  }
  return out;
}

const STRUCTS = structs(ANCHOR_SOURCE, ADAPTER_SOURCE);

function fieldNames(name: string): string[] {
  const fields = STRUCTS.get(name);
  assert.ok(fields, `struct ${name}`);
  return fields.map(([, field]) => field);
}

/** The canonical ABI type of a Solidity type, with every struct expanded to its tuple. */
function abiType(type: string): string {
  const match = /^(\w+)(.*)$/.exec(type);
  assert.ok(match, `type ${type}`);
  const fields = STRUCTS.get(match[1] as string);
  if (fields === undefined) return type;
  return `(${fields.map(([fieldType]) => abiType(fieldType)).join(",")})${match[2] as string}`;
}

/** The canonical signature of `function name(...)` as declared in `source`. */
function functionSignature(source: string, name: string): string {
  const params = capture(source, new RegExp(`function ${name}\\(([^)]*)\\)`), `function ${name}`);
  const types = params
    .split(",")
    .map((param) => param.trim())
    .filter((param) => param.length > 0)
    .map((param) => abiType(param.split(/\s+/)[0] as string));
  return `${name}(${types.join(",")})`;
}

function eventSignature(source: string, name: string): string {
  const params = capture(source, new RegExp(`event ${name}\\(([^)]*)\\);`), `event ${name}`);
  return `${name}(${params.split(",").map((param) => param.trim().split(/\s+/)[0] as string).join(",")})`;
}

// ---------------------------------------------------------------------------------------------------------------
// Flat ABI words and Keccak-256, written for this test.
// ---------------------------------------------------------------------------------------------------------------

const ZERO: Hex = `0x${"00".repeat(32)}`;
const ZERO_ADDRESS: Hex = `0x${"00".repeat(20)}`;
const NICK: Hex = "0x4e59b44847b379578588920ca78fbf26c0b4956c";

function keccak(...parts: Uint8Array[]): Hex {
  return bytesToHex(keccak_256(concatBytes(...parts)));
}

function text(value: string): Hex {
  return keccak(utf8ToBytes(value));
}

function selector(signature: string): Hex {
  return bytesToHex(keccak_256(utf8ToBytes(signature)).subarray(0, 4));
}

function word(value: bigint | number): Uint8Array {
  const out = new Uint8Array(32);
  let rest = BigInt(value);
  for (let index = 31; index >= 0; index--) {
    out[index] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

function w32(value: Hex): Uint8Array {
  const bytes = hexToBytes(value);
  assert.equal(bytes.length, 32);
  return bytes;
}

function addr(value: Hex): Uint8Array {
  return concatBytes(new Uint8Array(12), hexToBytes(value));
}

function bool(value: boolean): Uint8Array {
  return word(value ? 1 : 0);
}

function last20(value: Hex): Hex {
  return `0x${value.slice(26)}`;
}

function uint32(value: number): Uint8Array {
  return Uint8Array.of(value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
}

const tag = (name: string): Hex => text(`glaux.l1-anchor.v1.${name}`);

// ---------------------------------------------------------------------------------------------------------------
// Fixture: profile, keys, signatures.
// ---------------------------------------------------------------------------------------------------------------

const CHAIN_ID = 31_337n;
const START = 1_700_000_000n;
const L1_BLOCK = 21_000_000n;
const IMPLEMENTATION = last20(text("glaux.test.keystore.implementation"));
const ANCHOR = last20(text("glaux.test.keystore.anchor"));
const ANCHOR_CODE_HASH = text("glaux.test.keystore.anchor-runtime");
const PROFILE_HASH = text("glaux.test.keystore.profile");
const INIT_HASH = cloneInitHash(IMPLEMENTATION);
const GHOST: Hex = "0x00000000000000000000000000000000000a11ce";
const SIBLING = text("glaux.test.keystore.sibling");

const HEAD_PROFILE = { l1ChainId: CHAIN_ID, anchor: ANCHOR, profileHash: PROFILE_HASH, initHash: INIT_HASH };
const PROFILE = { ...HEAD_PROFILE, anchorCodeHash: ANCHOR_CODE_HASH };

const pkOf = (n: number): Hex => keccak(utf8ToBytes("glaux.l1-l2.fixture.pk"), Uint8Array.of(n >> 8, n & 0xff));
const idOf = (n: number): Hex => (n === 0 ? ZERO : keccak(hexToBytes(pkOf(n))));
const idsOf = (seats: readonly number[]): Hex[] => seats.map(idOf);

/** The digest-bound 7,856-byte filler of the Solidity suite. */
function sigOf(key: Hex, digest: Hex): Hex {
  const filler = keccak_256(concatBytes(utf8ToBytes("glaux.l1-l2.fixture.sig"), hexToBytes(key), hexToBytes(digest)));
  const out = new Uint8Array(KEYSTORE_SLH_SIG_LENGTH);
  for (let offset = 0; offset < out.length; offset += 32) {
    out.set(filler.subarray(0, Math.min(32, out.length - offset)), offset);
  }
  return bytesToHex(out);
}

function voteOf(keyNumber: number, index: number, digest: Hex): { index: number; pk: Hex; sig: Hex } {
  return { index, pk: pkOf(keyNumber), sig: sigOf(pkOf(keyNumber), digest) };
}

// ---------------------------------------------------------------------------------------------------------------
// Commitments recomputed from flat words.
// ---------------------------------------------------------------------------------------------------------------

type State3 = readonly [boolean, number, Hex];

const stateWords = ([modePq, pqEpoch, pqRoot]: State3): Uint8Array[] => [bool(modePq), word(pqEpoch), w32(pqRoot)];

function domainRef(account: Hex, c: Hex, chainId: bigint = CHAIN_ID, anchor: Hex = ANCHOR): Hex {
  return keccak(
    w32(tag("DOMAIN")),
    word(1),
    word(chainId),
    addr(anchor),
    addr(account),
    w32(PROFILE_HASH),
    w32(c),
    w32(INIT_HASH),
  );
}

function enrollRef(d: Hex, s: State3): Hex {
  const history = keccak(w32(tag("BIRTH")), w32(d), ...stateWords(s));
  return keccak(w32(tag("ENROLL")), w32(d), word(0), w32(history), ...stateWords(s));
}

function stepRef(d: Hex, sequence: bigint | number, prevC: Hex, s0: State3, s1: State3): Hex {
  const migra = s0[0] !== s1[0];
  const policy = migra ? w32(keccak(w32(tag("POLICY")), new Uint8Array(96))) : new Uint8Array(32);
  return keccak(w32(tag("STEP")), w32(d), word(sequence), w32(prevC), ...stateWords(s0), word(migra ? 2 : 1), ...stateWords(s1), policy);
}

function headWordRef(d: Hex, c: Hex, writtenAt: bigint): Hex {
  return keccak(w32(tag("HEAD")), w32(d), w32(c), word(writtenAt));
}

function pqRootRef(epoch: number, ids: readonly Hex[]): Hex {
  if (ids.every((id) => id === ZERO)) return ZERO;
  return keccak(Uint8Array.of(0x12), uint32(epoch), ...ids.map(w32));
}

const slotRef = (account: Hex): Hex => keccak(addr(account), word(0));
const storageKeyRef = (account: Hex): Hex => keccak(w32(slotRef(account)));

interface Opening {
  readonly birthCommitment: Hex;
  readonly revocationEpoch: number;
  readonly prevCheckpointHash: Hex;
  readonly prevModePq: boolean;
  readonly prevPqEpoch: number;
  readonly prevPqRoot: Hex;
  readonly modePq: boolean;
  readonly pqEpoch: number;
  readonly pqRoot: Hex;
  readonly updatedAt: bigint;
}

function headRef(account: Hex, o: Opening): { domain: Hex; commitment: Hex; head: Hex } {
  const d = domainRef(account, o.birthCommitment);
  const next: State3 = [o.modePq, o.pqEpoch, o.pqRoot];
  const commitment =
    o.revocationEpoch === 0
      ? enrollRef(d, next)
      : stepRef(d, o.revocationEpoch, o.prevCheckpointHash, [o.prevModePq, o.prevPqEpoch, o.prevPqRoot], next);
  return { domain: d, commitment, head: headWordRef(d, commitment, o.updatedAt) };
}

function syntheticOpening(epoch: number, modePq: boolean): Opening {
  return {
    birthCommitment: text("glaux.test.keystore.synthetic.birth"),
    revocationEpoch: epoch,
    prevCheckpointHash: keccak(utf8ToBytes("glaux.test.keystore.synthetic.prev"), word(epoch)),
    prevModePq: false,
    prevPqEpoch: epoch,
    prevPqRoot: keccak(utf8ToBytes("glaux.test.keystore.synthetic.root"), word(epoch)),
    modePq,
    pqEpoch: epoch + 1,
    pqRoot: keccak(utf8ToBytes("glaux.test.keystore.synthetic.root"), word(epoch + 1)),
    updatedAt: START,
  };
}

const SLOT_HASHES: Hex[] = [0, 1, 2, 3].map((i) => keccak(utf8ToBytes("glaux.l1-l2.fixture.slot"), Uint8Array.of(i)));

interface Wallet {
  readonly account: Hex;
  readonly c: Hex;
  readonly birth: KeystoreBirthParams;
  readonly keyIds: readonly Hex[];
  readonly domain: Hex;
  readonly state: State3;
  readonly commitment: Hex;
}

/** A hybrid birth over the fixture slots, its CREATE2 account and its enrollment commitment. */
function hybridWallet(seats: readonly number[], n = 4): Wallet {
  const keyIds = idsOf(seats);
  const root = pqRootRef(1, keyIds);
  const x = keccak(Uint8Array.of(0x11), w32(root), new Uint8Array(32));
  const c = keccak(Uint8Array.of(0x10, n), ...SLOT_HASHES.slice(0, n).map(w32), w32(x));
  const account = last20(keccak(Uint8Array.of(0xff), hexToBytes(NICK), w32(c), w32(INIT_HASH)));
  const domain = domainRef(account, c);
  const state: State3 = [false, 1, root];
  return {
    account,
    c,
    birth: { n, slotHashes: SLOT_HASHES, module: ZERO_ADDRESS, moduleCodeHash: ZERO, initPolicyHash: ZERO, keyIds },
    keyIds,
    domain,
    state,
    commitment: enrollRef(domain, state),
  };
}

function enrollmentOpening(w: Wallet, updatedAt: bigint): Opening {
  return {
    birthCommitment: w.c,
    revocationEpoch: 0,
    prevCheckpointHash: ZERO,
    prevModePq: false,
    prevPqEpoch: 0,
    prevPqRoot: ZERO,
    modePq: w.state[0],
    pqEpoch: w.state[1],
    pqRoot: w.state[2],
    updatedAt,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// RLP and a Merkle Patricia trie builder, written for this test.
// ---------------------------------------------------------------------------------------------------------------

function header(length: number, base: number): Uint8Array {
  if (length < 56) return Uint8Array.of(base + length);
  if (length < 256) return Uint8Array.of(base + 56, length);
  return Uint8Array.of(base + 57, length >> 8, length & 0xff);
}

function str(data: Uint8Array): Uint8Array {
  if (data.length === 1 && (data[0] as number) < 0x80) return data;
  return concatBytes(header(data.length, 0x80), data);
}

function list(...items: Uint8Array[]): Uint8Array {
  const payload = concatBytes(...items);
  return concatBytes(header(payload.length, 0xc0), payload);
}

function int(value: bigint): Uint8Array {
  const out: number[] = [];
  for (let rest = value; rest > 0n; rest >>= 8n) out.unshift(Number(rest & 0xffn));
  return str(Uint8Array.from(out));
}

const EMPTY = Uint8Array.of(0x80);

function nib(key: Uint8Array, index: number): number {
  const byte = key[index >> 1] as number;
  return index % 2 === 0 ? byte >> 4 : byte & 0x0f;
}

/** Hex-prefix path of `count` nibbles of `key` from nibble `from`: flag 0/1 extension, 2/3 leaf. */
function hexPrefix(key: Uint8Array, from: number, count: number, leaf: boolean): Uint8Array {
  const out = new Uint8Array(1 + (count >> 1));
  const flag = leaf ? 2 : 0;
  let next = from;
  if (count % 2 === 1) {
    out[0] = ((flag + 1) << 4) | nib(key, from);
    next = from + 1;
  } else {
    out[0] = flag << 4;
  }
  for (let index = 1; index < out.length; index++) {
    out[index] = (nib(key, next) << 4) | nib(key, next + 1);
    next += 2;
  }
  return out;
}

interface Entry {
  readonly key: Uint8Array;
  /** The leaf value payload: the RLP of the stored value. */
  readonly value: Uint8Array;
}

function reference(node: Uint8Array): Uint8Array {
  return node.length < 32 ? node : str(keccak_256(node));
}

function sharedNibbles(entries: readonly Entry[], depth: number): number {
  const first = (entries[0] as Entry).key;
  let count = 0;
  for (;;) {
    const nibble = nib(first, depth + count);
    if (entries.some((entry) => nib(entry.key, depth + count) !== nibble)) return count;
    count++;
  }
}

function buildNode(entries: readonly Entry[], depth: number, target: Uint8Array, onPath: (Uint8Array | undefined)[]): Uint8Array {
  const holdsTarget = entries.some((entry) => bytesEqual(entry.key, target));
  const position = onPath.length;
  if (holdsTarget) onPath.push(undefined);
  let node: Uint8Array;
  if (entries.length === 1) {
    const only = entries[0] as Entry;
    node = list(str(hexPrefix(only.key, depth, 64 - depth, true)), str(only.value));
  } else {
    const shared = sharedNibbles(entries, depth);
    if (shared > 0) {
      const child = buildNode(entries, depth + shared, target, onPath);
      node = list(str(hexPrefix((entries[0] as Entry).key, depth, shared, false)), reference(child));
    } else {
      const children: Uint8Array[] = [];
      for (let nibble = 0; nibble < 16; nibble++) {
        const sub = entries.filter((entry) => nib(entry.key, depth) === nibble);
        children.push(sub.length === 0 ? EMPTY : reference(buildNode(sub, depth + 1, target, onPath)));
      }
      node = list(...children, EMPTY);
    }
  }
  if (holdsTarget) onPath[position] = node;
  return node;
}

/** The root of the secure trie over `entries` and the hashed nodes on the path to `target`, root first. */
function prove(entries: readonly Entry[], target: Uint8Array): { root: Hex; proof: Hex[] } {
  const onPath: (Uint8Array | undefined)[] = [];
  const rootNode = buildNode(entries, 0, target, onPath);
  const proof = onPath
    .filter((node, index): node is Uint8Array => node !== undefined && (index === 0 || node.length >= 32))
    .map((node) => bytesToHex(node));
  return { root: bytesToHex(keccak_256(rootNode)), proof };
}

/** A key that shares its first byte with `target`, or one under another first nibble. */
function neighbour(target: Uint8Array, sharesFirstByte: boolean, seed: string): Uint8Array {
  for (let index = 0; ; index++) {
    const key = keccak_256(concatBytes(utf8ToBytes(seed), word(index)));
    const first = key[0] as number;
    const wanted = target[0] as number;
    if (sharesFirstByte ? first === wanted : first >> 4 !== wanted >> 4) return key;
  }
}

function withNeighbours(target: Uint8Array, seed: string): Entry[] {
  return [
    { key: neighbour(target, true, seed), value: str(keccak_256(utf8ToBytes(`${seed}.shared`))) },
    { key: neighbour(target, false, seed), value: str(keccak_256(utf8ToBytes(`${seed}.other`))) },
  ];
}

function accountLeaf(storageRoot: Hex, codeHash: Hex = ANCHOR_CODE_HASH, nonce = 1n, balance = 0n): Uint8Array {
  return list(int(nonce), int(balance), str(w32(storageRoot)), str(w32(codeHash)));
}

/** A state trie that holds the anchor account with this leaf and two neighbours. */
function stateTrie(leaf: Uint8Array): { root: Hex; proof: Hex[] } {
  const target = keccak_256(hexToBytes(ANCHOR));
  return prove([{ key: target, value: leaf }, ...withNeighbours(target, "glaux.test.keystore.state")], target);
}

interface World {
  readonly stateRoot: Hex;
  readonly storageRoot: Hex;
  readonly accountProof: Hex[];
  readonly storageProof: Hex[];
}

/** Anchor storage that holds `slotValue` at the head slot of `account`, under an honest state trie. */
function world(account: Hex, slotValue: Uint8Array, neighbours = false, leafOf: (root: Hex) => Uint8Array = accountLeaf): World {
  const target = hexToBytes(storageKeyRef(account));
  const entries: Entry[] = [{ key: target, value: slotValue }];
  if (neighbours) entries.push(...withNeighbours(target, "glaux.test.keystore.neighbour"));
  const storage = prove(entries, target);
  const state = stateTrie(leafOf(storage.root));
  return { stateRoot: state.root, storageRoot: storage.root, accountProof: state.proof, storageProof: storage.proof };
}

/** The storage world of `world` whose head slot holds a raw storage trie proven by `nodes`. */
function storageNodesWorld(nodes: readonly Uint8Array[]): World {
  const storageRoot = bytesToHex(keccak_256(nodes[0] as Uint8Array));
  const state = stateTrie(accountLeaf(storageRoot));
  return { stateRoot: state.root, storageRoot, accountProof: state.proof, storageProof: nodes.map((node) => bytesToHex(node)) };
}

function applyParams(account: Hex, opening: Opening, w: World, l1BlockNumber = L1_BLOCK): VerifyL1KeystoreProofParams {
  return {
    ...PROFILE,
    stateRoot: w.stateRoot,
    l1BlockNumber,
    account,
    opening,
    accountProof: w.accountProof,
    storageProof: w.storageProof,
  };
}

function headValue(account: Hex, opening: Opening): Uint8Array {
  return int(BigInt(headRef(account, opening).head));
}

/** The error of a failed proof, or `ok`. */
function errorOf(result: { readonly ok: true } | KeystoreProofFailure): string {
  return result.ok ? "ok" : result.error;
}

function throwsCommitment(fn: () => unknown, pattern: RegExp): void {
  assert.throws(fn, (error: unknown) => error instanceof CommitmentError && pattern.test(error.message));
}

/** The five words of an anchor record, as `_store` writes them. */
function recordEntries(account: Hex, words: readonly bigint[]): Entry[] {
  const base = BigInt(slotRef(account));
  return words.map((value, index) => ({ key: keccak_256(word(base + BigInt(index))), value: int(value) }));
}

function packed(epoch: bigint, updatedAt: bigint, pqEpoch: number, modePq: boolean): bigint {
  return epoch | (updatedAt << 64n) | (BigInt(pqEpoch) << 128n) | (modePq ? 1n << 160n : 0n);
}

// ===============================================================================================================
// Source parity.
// ===============================================================================================================

describe("source parity", () => {
  it("type tags are keccak256 of the literal strings of GlauxKeystoreAnchor.sol and the Python verifier", () => {
    const solidity = new Map(
      [...ANCHOR_SOURCE.matchAll(/bytes32 internal constant (\w+) = keccak256\("([^"]+)"\);/g)].map((m) => [m[1] as string, m[2] as string]),
    );
    assert.deepEqual([...solidity.keys()], Object.keys(KEYSTORE_TAGS));
    for (const [name, literal] of solidity) {
      assert.equal(KEYSTORE_TAGS[name as keyof typeof KEYSTORE_TAGS], text(literal), name);
      assert.equal(literal, `glaux.l1-anchor.v1.${name}`);
    }
    const python = new Map(
      [...PYTHON_SOURCE.matchAll(/^(\w+) = keccak\(b"(glaux\.l1-anchor\.v1\.\w+)"\)$/gm)].map((m) => [m[1] as string, m[2] as string]),
    );
    for (const name of Object.keys(KEYSTORE_TAGS)) {
      assert.equal(python.get(name), `glaux.l1-anchor.v1.${name}`, `Python tag ${name}`);
    }
    // The migration policy commits to the all-zero module triple.
    assert.equal(KEYSTORE_MIGRA_POLICY_HASH, keccak(w32(tag("POLICY")), new Uint8Array(96)));
    assert.match(ANCHOR_SOURCE, /keccak256\(abi\.encode\(POLICY, address\(0\), bytes32\(0\), bytes32\(0\)\)\)/);
  });

  it("version, actions, signature sizes and trie bounds equal the Solidity and Python constants", () => {
    assert.equal(Number(capture(ANCHOR_SOURCE, /uint32 internal constant VERSION = (\d+);/, "VERSION")), KEYSTORE_VERSION);
    assert.equal(Number(capture(ANCHOR_SOURCE, /ACTION_RESERVE_CERT = (\d+);/, "ACTION_RESERVE_CERT")), KEYSTORE_ACTION_RESERVE_CERT);
    assert.equal(Number(capture(ANCHOR_SOURCE, /ACTION_MIGRA = (\d+);/, "ACTION_MIGRA")), KEYSTORE_ACTION_MIGRA);
    assert.equal(Number(capture(CONSTANTS_SOURCE, /uint256 constant SLH_SIG_LEN = (\d+);/, "SLH_SIG_LEN")), KEYSTORE_SLH_SIG_LENGTH);
    assert.equal(Number(capture(PYTHON_SOURCE, /^SLH_SIG_LEN = (\d+)$/m, "SLH_SIG_LEN")), KEYSTORE_SLH_SIG_LENGTH);
    assert.equal(Number(capture(PYTHON_SOURCE, /^SLH_PK_LEN = (\d+)$/m, "SLH_PK_LEN")), KEYSTORE_SLH_PK_LENGTH);
    assert.equal(Number(capture(PYTHON_SOURCE, /^ANCHOR_SLOT = (\d+)$/m, "ANCHOR_SLOT")), KEYSTORE_ANCHOR_MAPPING_SLOT);
    assert.equal(Number(capture(ADAPTER_SOURCE, /uint256 public constant MAX_NODE_BYTES = (\d+);/, "MAX_NODE_BYTES")), MPT_MAX_NODE_BYTES);
    assert.equal(Number(capture(ADAPTER_SOURCE, /uint256 private constant MAX_PROOF_NODES = (\d+);/, "MAX_PROOF_NODES")), MPT_MAX_PROOF_NODES);
    assert.equal(Number(capture(PYTHON_SOURCE, /^MAX_NODE_BYTES = (\d+)$/m, "MAX_NODE_BYTES")), MPT_MAX_NODE_BYTES);
    assert.equal(Number(capture(PYTHON_SOURCE, /^MAX_PROOF_NODES = (\d+)/m, "MAX_PROOF_NODES")), MPT_MAX_PROOF_NODES);
    assert.equal(Number(capture(PYTHON_SOURCE, /^MAX_RLP_DEPTH = (\d+)$/m, "MAX_RLP_DEPTH")), RLP_MAX_DEPTH);
    assert.equal(2 ** Number(capture(PYTHON_SOURCE, /^MAX_RLP_BYTES = 1 << (\d+)$/m, "MAX_RLP_BYTES")), RLP_MAX_BYTES);
    // Known-answer vector: the root of the empty trie.
    assert.equal(EMPTY_TRIE_ROOT, "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
  });

  it("error tables list every custom error of both contracts, in declaration order, with their selectors", () => {
    const anchorErrors = errorNames(ANCHOR_SOURCE);
    const adapterErrors = errorNames(ADAPTER_SOURCE);
    assert.equal(anchorErrors.length, 18);
    assert.equal(adapterErrors.length, 17);
    assert.deepEqual(Object.keys(KEYSTORE_ANCHOR_ERROR_SIGNATURES), anchorErrors);
    assert.deepEqual(Object.keys(KEYSTORE_ADAPTER_ERROR_SIGNATURES), adapterErrors);
    for (const name of anchorErrors) {
      const key = name as keyof typeof KEYSTORE_ANCHOR_ERROR_SELECTORS;
      assert.equal(KEYSTORE_ANCHOR_ERROR_SIGNATURES[key], `${name}()`);
      assert.equal(KEYSTORE_ANCHOR_ERROR_SELECTORS[key], selector(`${name}()`));
    }
    for (const name of adapterErrors) {
      const key = name as keyof typeof KEYSTORE_ADAPTER_ERROR_SELECTORS;
      assert.equal(KEYSTORE_ADAPTER_ERROR_SELECTORS[key], selector(`${name}()`));
    }
    assert.ok(Object.isFrozen(KEYSTORE_ANCHOR_ERROR_SELECTORS) && Object.isFrozen(KEYSTORE_ADAPTER_ERROR_SELECTORS));
  });

  it("function selectors follow the struct and function declarations of the Solidity sources", () => {
    const cases: [Hex, string, string][] = [
      [KEYSTORE_ENROLL_SELECTOR, ANCHOR_SOURCE, "enroll"],
      [KEYSTORE_PUBLISH_CHECKPOINT_SELECTOR, ANCHOR_SOURCE, "publishCheckpoint"],
      [KEYSTORE_CHECKPOINT_SLOT_SELECTOR, ANCHOR_SOURCE, "checkpointSlot"],
      [KEYSTORE_CHECKPOINT_OF_SELECTOR, ANCHOR_SOURCE, "checkpointOf"],
      [KEYSTORE_DOMAIN_SEPARATOR_SELECTOR, ANCHOR_SOURCE, "domainSeparator"],
      [KEYSTORE_SLH_VERIFY_PURE_SELECTOR, ANCHOR_SOURCE, "verifyPure"],
      [KEYSTORE_APPLY_L1_CHECKPOINT_PROOF_SELECTOR, ADAPTER_SOURCE, "applyL1CheckpointProof"],
      [KEYSTORE_EFFECTIVE_STATE_SELECTOR, ADAPTER_SOURCE, "effectiveState"],
      [KEYSTORE_IS_REVOKED_OR_MIGRATED_SELECTOR, ADAPTER_SOURCE, "isRevokedOrMigrated"],
      [KEYSTORE_L1_STATE_ROOT_SELECTOR, ADAPTER_SOURCE, "l1StateRoot"],
    ];
    for (const [actual, source, name] of cases) {
      assert.equal(actual, selector(functionSignature(source, name)), name);
    }
    assert.equal(
      functionSignature(ANCHOR_SOURCE, "enroll"),
      "enroll(address,(uint8,bytes32[4],address,bytes32,bytes32,bytes32[4]),(uint8,bytes32,bytes)[2])",
    );
    assert.equal(
      functionSignature(ADAPTER_SOURCE, "applyL1CheckpointProof"),
      "applyL1CheckpointProof(address,uint64,(bytes32,uint64,bytes32,bool,uint32,bytes32,bool,uint32,bytes32,uint64),bytes[],bytes[])",
    );
    // The adapter's slot view is the anchor's, and both public mappings have an address-keyed getter.
    assert.equal(functionSignature(ADAPTER_SOURCE, "checkpointSlot"), "checkpointSlot(address)");
    assert.match(ANCHOR_SOURCE, /mapping\(address => AnchorRecord\) public anchors;/);
    assert.match(ADAPTER_SOURCE, /mapping\(address => Mirror\) public mirrors;/);
    assert.equal(KEYSTORE_ANCHORS_SELECTOR, selector("anchors(address)"));
    assert.equal(KEYSTORE_MIRRORS_SELECTOR, selector("mirrors(address)"));
  });

  it("event topics follow the event declarations", () => {
    assert.equal(KEYSTORE_ENROLLED_TOPIC, text(eventSignature(ANCHOR_SOURCE, "Enrolled")));
    assert.equal(KEYSTORE_CHECKPOINT_PUBLISHED_TOPIC, text(eventSignature(ANCHOR_SOURCE, "CheckpointPublished")));
    assert.equal(KEYSTORE_L1_CHECKPOINT_APPLIED_TOPIC, text(eventSignature(ADAPTER_SOURCE, "L1CheckpointApplied")));
  });

  it("decoded records follow the field order of AnchorRecord, Mirror, CheckpointOpening and the view returns", () => {
    const words = (count: number): Hex => bytesToHex(concatBytes(...Array.from({ length: count }, (_, i) => word(i % 2))));
    assert.deepEqual(Object.keys(decodeKeystoreAnchorRecordResult(words(8))), fieldNames("AnchorRecord"));
    assert.deepEqual(Object.keys(decodeKeystoreMirrorsResult(words(7))), fieldNames("Mirror"));
    const returns = capture(ANCHOR_SOURCE, /function checkpointOf\(address account\)[^{]*returns \(([^)]*)\)/, "checkpointOf returns")
      .split(",")
      .map((param) => param.trim().split(/\s+/)[1] as string);
    assert.deepEqual(Object.keys(decodeKeystoreCheckpointOfResult(words(5))), returns);
    assert.deepEqual(Object.keys(decodeKeystoreEffectiveStateResult(words(5))), returns);
    assert.match(ADAPTER_SOURCE, /returns \(bytes32 pqRoot, uint64 revocationEpoch, bool modePq, bytes32 checkpointHash, uint64 updatedAt\)/);

    const o = syntheticOpening(1, false);
    const w = world(GHOST, headValue(GHOST, o));
    const call = decodeKeystoreApplyL1CheckpointProofCalldata(
      encodeKeystoreApplyL1CheckpointProofCalldata({ account: GHOST, l1BlockNumber: L1_BLOCK, opening: o, accountProof: w.accountProof, storageProof: w.storageProof }),
    );
    assert.deepEqual(Object.keys(call.opening), fieldNames("CheckpointOpening"));
  });
});

// ===============================================================================================================
// Slot, domain, commitments and digests.
// ===============================================================================================================

describe("slot and digests", () => {
  it("checkpoint slot, storage key and anchor account key", () => {
    for (const source of [ANCHOR_SOURCE, ADAPTER_SOURCE]) {
      assert.match(source, /return keccak256\(abi\.encode\(account, uint256\(0\)\)\);/);
    }
    assert.match(ADAPTER_SOURCE, /keccak256\(abi\.encodePacked\(checkpointSlot\(account\)\)\)/);
    assert.match(ADAPTER_SOURCE, /keccak256\(abi\.encodePacked\(L1_KEYSTORE_ANCHOR\)\)/);
    for (const account of [GHOST, ANCHOR, last20(text("glaux.test.keystore.other"))]) {
      assert.equal(keystoreCheckpointSlot(account), slotRef(account));
      assert.equal(keystoreStorageKey(account), storageKeyRef(account));
      assert.equal(keystoreAccountKey(account), keccak(hexToBytes(account)));
    }
    // Single-case hex text is the same account; a short address is refused.
    assert.equal(keystoreCheckpointSlot("0x00000000000000000000000000000000000A11CE"), slotRef(GHOST));
    assert.throws(() => keystoreCheckpointSlot("0x1234"), CodecError);
    assert.throws(() => keystoreCheckpointSlot(42 as never), CodecError);
  });

  it("the domain binds version 1, chain, anchor, account, profile, birth commitment and INIT_HASH", () => {
    const c = text("glaux.test.keystore.c");
    const params = { ...HEAD_PROFILE, account: GHOST, birthCommitment: c };
    const d = keystoreDomain(params);
    assert.equal(d, domainRef(GHOST, c));
    const variants = [
      keystoreDomain({ ...params, l1ChainId: CHAIN_ID + 1n }),
      keystoreDomain({ ...params, anchor: GHOST }),
      keystoreDomain({ ...params, account: ANCHOR }),
      keystoreDomain({ ...params, profileHash: SIBLING }),
      keystoreDomain({ ...params, birthCommitment: SIBLING }),
      keystoreDomain({ ...params, initHash: SIBLING }),
    ];
    assert.equal(new Set([d, ...variants]).size, 7);
    assert.equal(variants[0], domainRef(GHOST, c, CHAIN_ID + 1n));
    throwsCommitment(() => keystoreDomain({ ...params, l1ChainId: 0 }), /at least 1/);
    assert.throws(() => keystoreDomain({ ...params, l1ChainId: -1 }), CodecError);
  });

  it("the enrollment commitment folds H(BIRTH, D, S0) into H(ENROLL, D, 0, history, S0)", () => {
    const d = text("glaux.test.keystore.domain");
    const root = text("glaux.test.keystore.root");
    assert.equal(keystoreEnrollCommitment(d, { modePq: false, pqEpoch: 1, pqRoot: root }), enrollRef(d, [false, 1, root]));
    assert.equal(keystoreEnrollCommitment(d, { modePq: true, pqEpoch: 1n, pqRoot: root }), enrollRef(d, [true, 1, root]));
    assert.notEqual(enrollRef(d, [true, 1, root]), enrollRef(d, [false, 1, root]));
    assert.throws(() => keystoreEnrollCommitment(d, { modePq: false, pqEpoch: 2 ** 32, pqRoot: root }), CodecError);
  });

  it("a step is action 1 with a zero policy, a mode change action 2 with the zero-triple policy", () => {
    const d = text("glaux.test.keystore.domain");
    const prevC = text("glaux.test.keystore.prev");
    const r1 = text("glaux.test.keystore.root1");
    const r2 = text("glaux.test.keystore.root2");
    const rotation = keystoreStepCommitment({
      domain: d,
      sequence: 3,
      prevCommitment: prevC,
      prev: { modePq: false, pqEpoch: 1, pqRoot: r1 },
      next: { modePq: false, pqEpoch: 2, pqRoot: r2 },
    });
    assert.equal(rotation, stepRef(d, 3, prevC, [false, 1, r1], [false, 2, r2]));
    const migration = keystoreStepCommitment({
      domain: d,
      sequence: 4,
      prevCommitment: rotation,
      prev: { modePq: false, pqEpoch: 2, pqRoot: r2 },
      next: { modePq: true, pqEpoch: 2, pqRoot: r2 },
    });
    assert.equal(migration, stepRef(d, 4, rotation, [false, 2, r2], [true, 2, r2]));
    // The preimage is twelve static words, as `abi.encode(StepPreimage)`.
    const flat = keccak(
      w32(tag("STEP")), w32(d), word(4), w32(rotation), word(0), word(2), w32(r2), word(2), word(1), word(2), w32(r2), w32(KEYSTORE_MIGRA_POLICY_HASH),
    );
    assert.equal(migration, flat);
    const maxSequence = keystoreStepCommitment({ domain: d, sequence: 2n ** 64n - 1n, prevCommitment: prevC, prev: { modePq: true, pqEpoch: 1, pqRoot: r1 }, next: { modePq: true, pqEpoch: 2, pqRoot: r2 } });
    assert.equal(maxSequence, stepRef(d, 2n ** 64n - 1n, prevC, [true, 1, r1], [true, 2, r2]));
    throwsCommitment(
      () => keystoreStepCommitment({ domain: d, sequence: 0, prevCommitment: prevC, prev: { modePq: false, pqEpoch: 1, pqRoot: r1 }, next: { modePq: false, pqEpoch: 2, pqRoot: r2 } }),
      /enrollment/,
    );
    assert.throws(
      () => keystoreStepCommitment({ domain: d, sequence: 2n ** 64n, prevCommitment: prevC, prev: { modePq: false, pqEpoch: 1, pqRoot: r1 }, next: { modePq: false, pqEpoch: 2, pqRoot: r2 } }),
      CodecError,
    );
  });

  it("consent, step vote, possession and head digests", () => {
    const d = text("glaux.test.keystore.domain");
    const c = text("glaux.test.keystore.commitment");
    const id = idOf(4);
    assert.equal(keystoreConsentDigest(d, c), keccak(w32(tag("CONSENT")), w32(d), w32(c)));
    assert.equal(keystoreStepDigest(d, c), keccak(w32(tag("AUTHORIZE")), w32(d), w32(c)));
    assert.notEqual(keystoreConsentDigest(d, c), keystoreStepDigest(d, c));
    for (let seat = 0; seat < 4; seat++) {
      assert.equal(keystorePossessionDigest(d, c, seat, id), keccak(w32(tag("POSSESSION")), w32(d), w32(c), word(seat), w32(id)));
    }
    throwsCommitment(() => keystorePossessionDigest(d, c, 4, id), /seat/);
    assert.throws(() => keystorePossessionDigest(d, c, 256, id), CodecError);
    assert.equal(keystoreHeadWord(d, c, START), headWordRef(d, c, START));
    assert.equal(keystoreHeadWord(d, c, 2n ** 64n - 1n), headWordRef(d, c, 2n ** 64n - 1n));
    assert.throws(() => keystoreHeadWord(d, c, 2n ** 64n), CodecError);
    // Bytes and hex text are the same input.
    assert.equal(keystoreStepDigest(hexToBytes(d), hexToBytes(c)), keystoreStepDigest(d, c));
  });

  it("hashKeystoreCheckpointHead opens the enrollment and step heads exactly as _open", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const enrollment = enrollmentOpening(w, START);
    const opened = hashKeystoreCheckpointHead({ ...HEAD_PROFILE, account: w.account, opening: enrollment });
    assert.deepEqual(opened, headRef(w.account, enrollment));
    assert.equal(opened.commitment, w.commitment);
    // At epoch zero the predecessor fields are ignored.
    const noisy = { ...enrollment, prevCheckpointHash: SIBLING, prevModePq: true, prevPqEpoch: 9, prevPqRoot: SIBLING };
    assert.deepEqual(hashKeystoreCheckpointHead({ ...HEAD_PROFILE, account: w.account, opening: noisy }), opened);

    const step = syntheticOpening(3, false);
    const head = hashKeystoreCheckpointHead({ ...HEAD_PROFILE, account: GHOST, opening: step });
    assert.deepEqual(head, headRef(GHOST, step));
    assert.equal(head.head, keystoreHeadWord(head.domain, head.commitment, step.updatedAt));
    assert.throws(() => hashKeystoreCheckpointHead({ ...PROFILE, account: GHOST, opening: step } as never), CodecError);
  });

  it("birth commitment and account: hybrid n = 4 and 3, native PQ, and every birth rule", () => {
    const w4 = hybridWallet([1, 2, 3, 0]);
    const w3 = hybridWallet([1, 2, 3, 0], 3);
    assert.equal(keystoreBirthCommitment(w4.birth), w4.c);
    assert.equal(keystoreBirthCommitment(w3.birth), w3.c);
    assert.equal(keystoreBirthAccount(w4.birth, INIT_HASH), w4.account);
    assert.notEqual(w3.account, w4.account);

    const keyIds = idsOf([7, 8, 0, 9]);
    const native: KeystoreBirthParams = { n: 0, slotHashes: [ZERO, ZERO, ZERO, ZERO], module: ZERO_ADDRESS, moduleCodeHash: ZERO, initPolicyHash: ZERO, keyIds };
    const x = keccak(Uint8Array.of(0x11), w32(pqRootRef(1, keyIds)), new Uint8Array(32));
    assert.equal(keystoreBirthCommitment(native), keccak(Uint8Array.of(0x10, 0), new Uint8Array(20), new Uint8Array(64), w32(x)));
    const module = last20(text("glaux.test.keystore.module"));
    const codeHash = text("glaux.test.keystore.module-runtime");
    const withModule = { ...native, module, moduleCodeHash: codeHash };
    assert.equal(keystoreBirthCommitment(withModule), keccak(Uint8Array.of(0x10, 0), hexToBytes(module), w32(codeHash), new Uint8Array(32), w32(x)));

    throwsCommitment(() => keystoreBirthCommitment({ ...native, initPolicyHash: SIBLING }), /InvalidBirth/);
    throwsCommitment(() => keystoreBirthCommitment({ ...native, module }), /InvalidBirth/);
    throwsCommitment(() => keystoreBirthCommitment({ ...withModule, moduleCodeHash: text("") }), /InvalidBirth/);
    throwsCommitment(() => keystoreBirthCommitment({ ...w4.birth, n: 2 }), /BadEncoding/);
    throwsCommitment(() => keystoreBirthCommitment({ ...w4.birth, n: 5 }), /BadEncoding/);
    throwsCommitment(() => keystoreBirthCommitment({ ...w4.birth, slotHashes: [SLOT_HASHES[0] as Hex, ZERO, SLOT_HASHES[2] as Hex, SLOT_HASHES[3] as Hex] }), /InvalidBirth/);
    throwsCommitment(() => keystoreBirthCommitment({ ...w4.birth, slotHashes: [SLOT_HASHES[0] as Hex, SLOT_HASHES[0] as Hex, SLOT_HASHES[2] as Hex, SLOT_HASHES[3] as Hex] }), /InvalidBirth/);
    // A three-slot birth ignores the fourth slot hash.
    assert.equal(keystoreBirthCommitment({ ...w3.birth, slotHashes: [...SLOT_HASHES.slice(0, 3), ZERO] }), w3.c);
    throwsCommitment(() => keystoreBirthCommitment({ ...w4.birth, keyIds: idsOf([1, 1, 3, 0]) }), /InvalidReserve/);
    throwsCommitment(() => keystoreBirthCommitment({ ...w4.birth, keyIds: idsOf([1, 0, 0, 0]) }), /InvalidReserve/);
  });

  it("incoming seats follow _requirePossession: new, nonzero, absent from all four old seats, ascending", () => {
    assert.deepEqual(keystoreIncomingSeats(idsOf([1, 2, 3, 0]), idsOf([1, 2, 4, 0])), [2]);
    assert.deepEqual(keystoreIncomingSeats(idsOf([1, 2, 4, 0]), idsOf([5, 2, 4, 6])), [0, 3]);
    assert.deepEqual(keystoreIncomingSeats(idsOf([5, 2, 4, 6]), idsOf([4, 5, 2, 0])), []);
    assert.deepEqual(keystoreIncomingSeats(idsOf([1, 2, 4, 0]), idsOf([1, 2, 4, 3])), [3]);
  });
});

// ===============================================================================================================
// Calldata.
// ===============================================================================================================

/** Word `index` of the arguments of `data`, after the selector. */
function argWord(data: Hex, index: number): Hex {
  const bytes = hexToBytes(data);
  return bytesToHex(bytes.subarray(4 + 32 * index, 4 + 32 * (index + 1)));
}

function patched(data: Hex, byteIndex: number, value: number): Hex {
  const bytes = hexToBytes(data);
  bytes[byteIndex] = value;
  return bytesToHex(bytes);
}

/** A rotation of `w` to the given seats, signed by its two lowest seats, with every possession proof. */
function rotation(w: Wallet, seats: readonly number[]) {
  const newKeyIds = idsOf(seats);
  const next: State3 = [w.state[0], w.state[1] + 1, pqRootRef(w.state[1] + 1, newKeyIds)];
  const commitment = stepRef(w.domain, 1, w.commitment, w.state, next);
  const vote = keystoreStepDigest(w.domain, commitment);
  const oldSeats = w.keyIds.map((id) => [1, 2, 3, 4, 5, 6, 7, 8, 9].find((n) => idOf(n) === id) ?? 0);
  const quorum = oldSeats
    .map((n, seat) => ({ n, seat }))
    .filter(({ n }) => n !== 0)
    .slice(0, 2)
    .map(({ n, seat }) => voteOf(n, seat, vote));
  const possession = keystoreIncomingSeats(w.keyIds, newKeyIds).map((seat) =>
    voteOf(seats[seat] as number, seat, keystorePossessionDigest(w.domain, commitment, seat, newKeyIds[seat] as Hex)),
  );
  const update = {
    prevCheckpointHash: w.commitment,
    newEpoch: 1,
    prevKeyIds: w.keyIds,
    newModePq: next[0],
    newPqEpoch: next[1],
    newKeyIds,
  };
  return { update, quorum, possession, commitment, next };
}

describe("calldata", () => {
  it("enroll has the canonical ABI layout and round-trips", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const digest = keystoreConsentDigest(w.domain, w.commitment);
    const consent = [voteOf(1, 0, digest), voteOf(2, 1, digest)];
    const data = encodeKeystoreEnrollCalldata({ account: w.account, birth: w.birth, consent });
    const bytes = hexToBytes(data);
    const voteLength = 3 * 32 + 32 + 7872;
    assert.equal(voteLength, 8000);
    assert.equal(bytes.length, 4 + 14 * 32 + 2 * 32 + 2 * voteLength);
    assert.equal(bytesToHex(bytes.subarray(0, 4)), KEYSTORE_ENROLL_SELECTOR);
    const expectedHead = [
      addr(w.account),
      word(4),
      ...SLOT_HASHES.map(w32),
      word(0),
      word(0),
      word(0),
      ...w.keyIds.map(w32),
      word(448),
      word(64),
      word(64 + voteLength),
      word(0),
      w32(pkOf(1)),
      word(96),
      word(KEYSTORE_SLH_SIG_LENGTH),
    ];
    expectedHead.forEach((expected, index) => assert.equal(argWord(data, index), bytesToHex(expected), `word ${index}`));
    const sigStart = 4 + 20 * 32;
    assert.equal(bytesToHex(bytes.subarray(sigStart, sigStart + KEYSTORE_SLH_SIG_LENGTH)), consent[0]?.sig);
    assert.ok(bytes.subarray(sigStart + KEYSTORE_SLH_SIG_LENGTH, sigStart + 7872).every((b) => b === 0), "zero padding");

    const decoded = decodeKeystoreEnrollCalldata(data);
    assert.equal(decoded.birthCommitment, w.c);
    assert.deepEqual(decoded, {
      account: w.account,
      birth: { n: 4, slotHashes: SLOT_HASHES, module: ZERO_ADDRESS, moduleCodeHash: ZERO, initPolicyHash: ZERO, keyIds: w.keyIds },
      consent,
      birthCommitment: w.c,
    });
    assert.equal(encodeKeystoreEnrollCalldata({ account: decoded.account, birth: decoded.birth, consent: decoded.consent }), data);
    // The decoded call also carries the derived birth commitment, which is not an argument of `enroll`.
    assert.throws(() => encodeKeystoreEnrollCalldata(decoded as never), CodecError);
  });

  it("enroll refuses what the anchor refuses whatever its state", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const digest = keystoreConsentDigest(w.domain, w.commitment);
    const a = voteOf(1, 0, digest);
    const b = voteOf(2, 1, digest);
    const call = (consent: unknown[], birth: KeystoreBirthParams = w.birth) =>
      encodeKeystoreEnrollCalldata({ account: w.account, birth, consent: consent as never });
    throwsCommitment(() => call([b, a]), /InvalidQuorum/);
    throwsCommitment(() => call([a, a]), /InvalidQuorum/);
    throwsCommitment(() => call([a, { ...b, index: 4 }]), /InvalidQuorum/);
    throwsCommitment(() => call([a, { ...b, index: 3 }]), /InvalidKey/); // a vacant seat
    throwsCommitment(() => call([a, { ...b, index: 2 }]), /InvalidKey/); // another seat's key
    throwsCommitment(() => call([{ ...a, pk: pkOf(9) }, b]), /InvalidKey/);
    throwsCommitment(() => call([a, { ...b, sig: b.sig.slice(0, -2) as Hex }]), /InvalidSignature/);
    throwsCommitment(() => call([a, b], { ...w.birth, keyIds: idsOf([1, 1, 3, 0]) }), /InvalidReserve/);
    throwsCommitment(() => call([a, b], { ...w.birth, n: 2 }), /BadEncoding/);
    assert.throws(() => call([a]), CodecError);
    assert.throws(() => call([a, b, b]), CodecError);
  });

  it("publishCheckpoint has the canonical layout and round-trips with zero, one and two possession proofs", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const cases: [number[], number[]][] = [
      [[2, 1, 3, 0], []],
      [[1, 2, 4, 0], [2]],
      [[5, 2, 3, 6], [0, 3]],
    ];
    for (const [seats, incoming] of cases) {
      const r = rotation(w, seats);
      assert.deepEqual(r.possession.map((p) => p.index), incoming);
      assert.equal(
        keystoreStepCommitment({
          domain: w.domain,
          sequence: 1,
          prevCommitment: w.commitment,
          prev: { modePq: w.state[0], pqEpoch: w.state[1], pqRoot: w.state[2] },
          next: { modePq: r.next[0], pqEpoch: r.next[1], pqRoot: r.next[2] },
        }),
        r.commitment,
      );
      const data = encodeKeystorePublishCheckpointCalldata({ account: w.account, update: r.update, quorum: r.quorum, possession: r.possession });
      const quorumLength = 64 + 2 * 8000;
      assert.equal(hexToBytes(data).length, 4 + 15 * 32 + quorumLength + 32 + incoming.length * (32 + 8000));
      assert.equal(argWord(data, 2), bytesToHex(word(1)), "newEpoch");
      assert.equal(argWord(data, 7), bytesToHex(word(0)), "newModePq");
      assert.equal(argWord(data, 8), bytesToHex(word(2)), "newPqEpoch");
      assert.equal(argWord(data, 13), bytesToHex(word(480)), "quorum offset");
      assert.equal(argWord(data, 14), bytesToHex(word(480 + quorumLength)), "possession offset");
      assert.equal(argWord(data, 15 + quorumLength / 32), bytesToHex(word(incoming.length)), "possession length");
      const decoded = decodeKeystorePublishCheckpointCalldata(data);
      assert.deepEqual(decoded, {
        account: w.account,
        update: { ...r.update, newEpoch: 1n },
        quorum: r.quorum,
        possession: r.possession,
      });
      assert.equal(encodeKeystorePublishCheckpointCalldata(decoded), data);
    }
  });

  it("publishCheckpoint refuses missing, extra, misordered and misbound proofs and invalid steps", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const r = rotation(w, [5, 2, 3, 6]);
    const call = (patch: Record<string, unknown>) =>
      encodeKeystorePublishCheckpointCalldata({ account: w.account, update: r.update, quorum: r.quorum, possession: r.possession, ...patch } as never);
    const [p0, p3] = r.possession as [ReturnType<typeof voteOf>, ReturnType<typeof voteOf>];
    throwsCommitment(() => call({ possession: [p0] }), /InvalidPossession/);
    throwsCommitment(() => call({ possession: [p0, p3, p3] }), /InvalidPossession/);
    throwsCommitment(() => call({ possession: [p3, p0] }), /InvalidPossession/);
    throwsCommitment(() => call({ possession: [{ ...p0, pk: pkOf(9) }, p3] }), /InvalidPossession/);
    throwsCommitment(() => call({ possession: [p0, { ...p3, sig: "0x00" }] }), /InvalidSignature/);
    throwsCommitment(() => call({ quorum: [r.quorum[1], r.quorum[0]] }), /InvalidQuorum/);
    throwsCommitment(() => call({ quorum: [r.quorum[0], { ...r.quorum[1], index: 3 }] }), /InvalidKey/);
    throwsCommitment(() => call({ update: { ...r.update, newEpoch: 0 } }), /NonSequentialEpoch/);
    throwsCommitment(() => call({ update: { ...r.update, prevCheckpointHash: ZERO } }), /StaleCheckpoint/);
    throwsCommitment(() => call({ update: { ...r.update, newKeyIds: idsOf([5, 0, 0, 0]) } }), /InvalidReserve/);
    throwsCommitment(() => call({ update: { ...r.update, prevKeyIds: idsOf([1, 1, 0, 0]) } }), /InvalidOpening/);
  });

  it("publishCheckpoint only accepts epoch pairs reachable from the birth reserve", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const r = rotation(w, [1, 2, 4, 0]);
    const publish = (newEpoch: bigint, newPqEpoch: number, newModePq: boolean) =>
      encodeKeystorePublishCheckpointCalldata({
        account: w.account, quorum: r.quorum, possession: r.possession,
        update: { ...r.update, newEpoch, newPqEpoch, newModePq },
      });
    throwsCommitment(() => publish(1n, 0, true), /InvalidStep/);
    throwsCommitment(() => publish(1n, 3, false), /InvalidStep/);
    throwsCommitment(() => publish(2n, 2, false), /InvalidStep/);
    throwsCommitment(() => publish(2n ** 32n, 1, true), /InvalidStep/);
    // At step one, epoch one in PQ mode can only be a migration of the unchanged reserve.
    throwsCommitment(() => publish(1n, 1, true), /InvalidStep/);
    const migration = encodeKeystorePublishCheckpointCalldata({
      account: w.account, quorum: r.quorum, possession: [],
      update: { ...r.update, newPqEpoch: 1, newModePq: true, newKeyIds: w.keyIds },
    });
    assert.equal(decodeKeystorePublishCheckpointCalldata(migration).update.newPqEpoch, 1);
    // A native PQ birth can rotate immediately. A migrated reserve can rotate again.
    assert.equal(decodeKeystorePublishCheckpointCalldata(publish(1n, 2, true)).update.newPqEpoch, 2);
    assert.equal(decodeKeystorePublishCheckpointCalldata(publish(2n, 2, true)).update.newPqEpoch, 2);
    const data = publish(1n, 2, false);
    throwsCommitment(() => decodeKeystorePublishCheckpointCalldata(patched(data, 4 + 8 * 32 + 31, 0)), /InvalidStep/);
  });

  it("decoders refuse every non-canonical ABI encoding", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const r = rotation(w, [1, 2, 4, 0]);
    const data = encodeKeystorePublishCheckpointCalldata({ account: w.account, update: r.update, quorum: r.quorum, possession: r.possession });
    // Arguments: 0 account, 1-12 update, 13-14 offsets, 15-16 quorum offsets, 17 index, 18 pk, 19 sig offset,
    // 20 sig length, 21 the signature of the first vote.
    const arg = (index: number): number => 4 + 32 * index;
    assert.equal(argWord(data, 19), bytesToHex(word(96)));
    assert.equal(argWord(data, 20), bytesToHex(word(KEYSTORE_SLH_SIG_LENGTH)));
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(`${KEYSTORE_ENROLL_SELECTOR}${data.slice(10)}` as Hex), CodecError);
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(0), 1)), CodecError); // dirty address
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(2), 1)), CodecError); // dirty uint64
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(7) + 31, 2)), CodecError); // bool 2
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(8), 1)), CodecError); // dirty uint32
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(13) + 31, 0x00)), CodecError); // head offset
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(15) + 31, 0x60)), CodecError); // element offset
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(17), 1)), CodecError); // dirty uint8 index
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(19) + 31, 0x80)), CodecError); // sig offset
    const sigEnd = arg(21) + KEYSTORE_SLH_SIG_LENGTH;
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(patched(data, sigEnd + 1, 1)), CodecError); // padding
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(`${data}00`), CodecError); // trailing byte
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(data.slice(0, -2) as Hex), CodecError); // short
    assert.throws(() => decodeKeystorePublishCheckpointCalldata(data.toUpperCase().replace("0X", "0x") as Hex), CodecError);
    assert.throws(() => decodeKeystoreEnrollCalldata(data), CodecError);
    // A well-formed encoding of a call the anchor refuses is a CommitmentError.
    throwsCommitment(() => decodeKeystorePublishCheckpointCalldata(patched(data, arg(2) + 31, 0)), /NonSequentialEpoch/);
  });

  it("applyL1CheckpointProof has the canonical layout, round-trips and enforces the node bounds", () => {
    const o = syntheticOpening(1, false);
    const w = world(GHOST, headValue(GHOST, o), true);
    const params = { account: GHOST, l1BlockNumber: L1_BLOCK, opening: o, accountProof: w.accountProof, storageProof: w.storageProof };
    const data = encodeKeystoreApplyL1CheckpointProofCalldata(params);
    const arrayLength = (nodes: readonly Hex[]): number =>
      32 + 32 * nodes.length + nodes.reduce((sum, node) => sum + 32 + Math.ceil((node.length - 2) / 64) * 32, 0);
    assert.equal(hexToBytes(data).length, 4 + 14 * 32 + arrayLength(w.accountProof) + arrayLength(w.storageProof));
    assert.equal(argWord(data, 0), bytesToHex(addr(GHOST)));
    assert.equal(argWord(data, 1), bytesToHex(word(L1_BLOCK)));
    const openingWords = [w32(o.birthCommitment), word(1), w32(o.prevCheckpointHash), word(0), word(1), w32(o.prevPqRoot), word(0), word(2), w32(o.pqRoot), word(START)];
    openingWords.forEach((expected, index) => assert.equal(argWord(data, 2 + index), bytesToHex(expected), `opening word ${index}`));
    assert.equal(argWord(data, 12), bytesToHex(word(448)));
    assert.equal(argWord(data, 13), bytesToHex(word(448 + arrayLength(w.accountProof))));
    assert.equal(argWord(data, 14), bytesToHex(word(w.accountProof.length)));
    assert.equal(argWord(data, 15), bytesToHex(word(32 * w.accountProof.length)));

    const decoded = decodeKeystoreApplyL1CheckpointProofCalldata(data);
    assert.deepEqual(decoded, { ...params, opening: { ...o, revocationEpoch: 1n } });
    assert.equal(encodeKeystoreApplyL1CheckpointProofCalldata(decoded), data);

    const node32 = bytesToHex(new Uint8Array(32));
    throwsCommitment(() => encodeKeystoreApplyL1CheckpointProofCalldata({ ...params, accountProof: [] }), /IncompleteProof/);
    throwsCommitment(() => encodeKeystoreApplyL1CheckpointProofCalldata({ ...params, accountProof: Array(66).fill(node32) }), /InvalidNode/);
    assert.equal(encodeKeystoreApplyL1CheckpointProofCalldata({ ...params, accountProof: Array(65).fill(node32) }).slice(0, 10), KEYSTORE_APPLY_L1_CHECKPOINT_PROOF_SELECTOR);
    throwsCommitment(() => encodeKeystoreApplyL1CheckpointProofCalldata({ ...params, storageProof: [bytesToHex(new Uint8Array(1025))] }), /InvalidNode/);
    throwsCommitment(() => encodeKeystoreApplyL1CheckpointProofCalldata({ ...params, storageProof: [node32, "0xc0"] }), /InvalidNode/);
    // A decoded proof array is bounded before any node is read.
    const storageAt = 4 + 448 + arrayLength(w.accountProof);
    throwsCommitment(() => decodeKeystoreApplyL1CheckpointProofCalldata(patched(data, storageAt + 31, 66)), /InvalidNode/);
    assert.throws(() => decodeKeystoreApplyL1CheckpointProofCalldata(patched(data, 4 + 32 * 5 + 31, 2)), CodecError); // bool 2
  });

  it("view calldata and answers: checkpointOf, effectiveState, isRevokedOrMigrated, mirrors, anchors", () => {
    const account = hybridWallet([1, 2, 3, 0]).account;
    const call = (sel: Hex): Hex => bytesToHex(concatBytes(hexToBytes(sel), addr(account)));
    assert.equal(encodeKeystoreCheckpointOfCalldata(account), call(selector("checkpointOf(address)")));
    assert.equal(encodeKeystoreEffectiveStateCalldata(account), call(selector("effectiveState(address)")));
    assert.equal(encodeKeystoreMirrorsCalldata(account), call(KEYSTORE_MIRRORS_SELECTOR));
    assert.equal(encodeKeystoreAnchorsCalldata(account), call(KEYSTORE_ANCHORS_SELECTOR));
    assert.equal(
      encodeKeystoreIsRevokedOrMigratedCalldata(account, 7),
      bytesToHex(concatBytes(hexToBytes(selector("isRevokedOrMigrated(address,uint64)")), addr(account), word(7))),
    );
    assert.throws(() => encodeKeystoreIsRevokedOrMigratedCalldata(account, 2n ** 64n), CodecError);

    const root = text("glaux.test.keystore.root");
    const hash = text("glaux.test.keystore.checkpoint");
    const view = bytesToHex(concatBytes(w32(root), word(3), word(1), w32(hash), word(START)));
    const expected = { pqRoot: root, revocationEpoch: 3n, modePq: true, checkpointHash: hash, updatedAt: START };
    assert.deepEqual(decodeKeystoreCheckpointOfResult(view), expected);
    assert.deepEqual(decodeKeystoreEffectiveStateResult(view), expected);
    assert.throws(() => decodeKeystoreCheckpointOfResult(patched(view, 95, 2)), CodecError); // bool 2
    assert.throws(() => decodeKeystoreCheckpointOfResult(patched(view, 32, 1)), CodecError); // dirty uint64
    assert.throws(() => decodeKeystoreCheckpointOfResult(view.slice(0, -2) as Hex), CodecError);
    assert.throws(() => decodeKeystoreEffectiveStateResult(`${view}00`), CodecError);

    assert.equal(decodeKeystoreIsRevokedOrMigratedResult(bytesToHex(word(1))), true);
    assert.equal(decodeKeystoreIsRevokedOrMigratedResult(bytesToHex(word(0))), false);
    assert.throws(() => decodeKeystoreIsRevokedOrMigratedResult(bytesToHex(word(2))), CodecError);

    const mirror = bytesToHex(concatBytes(w32(root), w32(hash), word(2), word(START), word(L1_BLOCK), word(3), word(0)));
    assert.deepEqual(decodeKeystoreMirrorsResult(mirror), {
      pqRoot: root, checkpointHash: hash, revocationEpoch: 2n, updatedAt: START, l1BlockNumber: L1_BLOCK, pqEpoch: 3, modePq: false,
    });
    assert.throws(() => decodeKeystoreMirrorsResult(patched(mirror, 160 + 27, 1)), CodecError); // dirty uint32

    const head = text("glaux.test.keystore.head");
    const record = bytesToHex(concatBytes(w32(head), w32(hash), w32(root), w32(SIBLING), word(2), word(START), word(3), word(1)));
    assert.deepEqual(decodeKeystoreAnchorRecordResult(record), {
      head, checkpointHash: hash, pqRoot: root, birthCommitment: SIBLING, revocationEpoch: 2n, updatedAt: START, pqEpoch: 3, modePq: true,
    });
  });
});

// ===============================================================================================================
// RLP.
// ===============================================================================================================

describe("canonical RLP", () => {
  const lorem = "Lorem ipsum dolor sit amet, consectetur adipisicing elit";

  it("encodes the canonical vectors", () => {
    const ascii = (value: string): Hex => bytesToHex(utf8ToBytes(value));
    assert.equal(encodeRlp("0x"), "0x80");
    assert.equal(encodeRlp("0x00"), "0x00");
    assert.equal(encodeRlp("0x7f"), "0x7f");
    assert.equal(encodeRlp("0x80"), "0x8180");
    assert.equal(encodeRlp(ascii("dog")), "0x83646f67");
    assert.equal(encodeRlp([ascii("cat"), ascii("dog")]), "0xc88363617483646f67");
    assert.equal(encodeRlp([]), "0xc0");
    assert.equal(encodeRlp([[], [[]], [[], [[]]]]), "0xc7c0c1c0c3c0c1c0");
    assert.equal(encodeRlp(ascii(lorem)), `0xb838${ascii(lorem).slice(2)}`);
    assert.equal(encodeRlp(bytesToHex(new Uint8Array(55).fill(0xaa))), `0xb7${"aa".repeat(55)}`);
    assert.equal(encodeRlp(bytesToHex(new Uint8Array(256).fill(0xbb))), `0xb90100${"bb".repeat(256)}`);
    assert.equal(encodeRlp([bytesToHex(new Uint8Array(55).fill(0xaa))]), `0xf838b7${"aa".repeat(55)}`);
    assert.equal(encodeRlp(new Uint8Array([1, 2, 3])), "0x83010203");
    // The writer of this test agrees.
    assert.equal(encodeRlp([ascii(lorem), [ascii("dog")]]), bytesToHex(list(str(utf8ToBytes(lorem)), list(str(utf8ToBytes("dog"))))));
  });

  it("writes minimal RLP integers", () => {
    assert.equal(encodeRlpUint(0), "0x80");
    assert.equal(encodeRlpUint(15), "0x0f");
    assert.equal(encodeRlpUint(127), "0x7f");
    assert.equal(encodeRlpUint(128), "0x8180");
    assert.equal(encodeRlpUint(1024), "0x820400");
    assert.equal(encodeRlpUint(2n ** 256n - 1n), `0xa0${"ff".repeat(32)}`);
    assert.throws(() => encodeRlpUint(2n ** 256n), CodecError);
    assert.throws(() => encodeRlpUint(-1), CodecError);
  });

  it("decodes canonical RLP and round-trips nested items", () => {
    const vectors: RlpInput[] = [
      "0x",
      "0x00",
      "0x7f",
      "0x80",
      "0xff",
      [],
      [[], [[]], [[], [[]]]],
      [bytesToHex(utf8ToBytes(lorem)), ["0x01", "0x"], bytesToHex(new Uint8Array(300).fill(7))],
    ];
    for (const vector of vectors) {
      assert.deepEqual(decodeRlpCanonical(encodeRlp(vector)), vector);
    }
    assert.deepEqual(decodeRlpCanonical("0xc88363617483646f67"), ["0x636174", "0x646f67"]);
    let deep: RlpInput = [];
    for (let level = 1; level < RLP_MAX_DEPTH; level++) deep = [deep];
    assert.deepEqual(decodeRlpCanonical(encodeRlp(deep)), deep);
    assert.throws(() => encodeRlp([deep]), CodecError);
  });

  it("refuses every non-canonical encoding", () => {
    const rejects: Hex[] = [
      "0x8105", // a byte below 0x80 encodes as itself
      "0x817f",
      "0xb801ff", // long form for a payload under 56 bytes
      "0xf801c0",
      `0xb90040${"00".repeat(64)}`, // length with a leading zero byte
      `0xf90040${"c0".repeat(64)}`,
      "0x8000", // trailing byte after a string
      "0xc000", // trailing byte after a list
      "0xc280", // payload past the end
      "0x", // no item
      "0xf900", // length bytes past the end
      "0xb8", // missing length
      "0xc28105", // a non-canonical item inside a list
      "0xc28201", // an item past the end of its list
      `0x${Array.from({ length: RLP_MAX_DEPTH + 1 }, (_, i) => (0xc0 + RLP_MAX_DEPTH - i).toString(16)).join("")}`, // too deep
    ];
    for (const data of rejects) {
      assert.throws(() => decodeRlpCanonical(data), CodecError, data);
    }
    assert.throws(() => decodeRlpCanonical(new Uint8Array(RLP_MAX_BYTES + 1)), CodecError);
    assert.throws(() => encodeRlp(5 as never), CodecError);
    assert.throws(() => encodeRlp({} as never), CodecError);
    assert.throws(() => encodeRlp("0xABCD" as Hex), CodecError);
  });
});

// ===============================================================================================================
// Merkle Patricia proofs.
// ===============================================================================================================

describe("Merkle Patricia proofs", () => {
  const key = hexToBytes(storageKeyRef(GHOST));
  const slot = slotRef(GHOST);
  const VALUE = concatBytes(Uint8Array.of(0xa0), new Uint8Array(32).fill(0x11)); // a canonical 32-byte integer

  const storage = (nodes: readonly Uint8Array[]) =>
    verifyStorageProof({ storageRoot: bytesToHex(keccak_256(nodes[0] as Uint8Array)), slot, proof: nodes.map((n) => bytesToHex(n)) });

  /** A single-leaf storage trie with these parts. */
  const leaf = (path: Uint8Array, valueItem: Uint8Array = str(VALUE)): Uint8Array => list(str(path), valueItem);
  const fullPath = (): Uint8Array => hexPrefix(key, 0, 64, true);
  /** The honest leaf of the key one nibble down, as the child of a wrapper. */
  const inner = list(str(hexPrefix(key, 1, 63, true)), str(VALUE));
  const innerRef = str(keccak_256(inner));
  /** A branch with these children, every other slot empty, then the value item (none for `null`) and extra items. */
  const branch = (items: ReadonlyMap<number, Uint8Array>, value: Uint8Array | null = EMPTY, extra: Uint8Array[] = []): Uint8Array => {
    const slots = Array.from({ length: 16 }, (_, i) => items.get(i) ?? EMPTY);
    return list(...slots, ...(value === null ? [] : [value]), ...extra);
  };
  const children = (...entries: [number, Uint8Array][]): Map<number, Uint8Array> => new Map(entries);
  const first = nib(key, 0);

  it("a single-leaf storage proof yields the stored word, and verifyMptProof the raw value", () => {
    const node = leaf(fullPath());
    const result = storage([node]);
    assert.equal(errorOf(result), "ok");
    assert.equal(result.ok && result.value, `0x${"11".repeat(32)}`);
    const raw = verifyMptProof({ root: bytesToHex(keccak_256(node)), key: bytesToHex(key), proof: [bytesToHex(node)] });
    assert.equal(raw.ok && raw.value, bytesToHex(VALUE));
    // A word with leading zero bytes is stored without them.
    const short = storage([leaf(fullPath(), str(int(5n)))]);
    assert.equal(short.ok && short.value, bytesToHex(word(5)));
  });

  it("end to end: anchor storage of two accounts, a state trie with neighbours and the mirror update", () => {
    const a = hybridWallet([1, 2, 3, 0]);
    const b = hybridWallet([4, 5, 6, 0]);
    const record = (w: Wallet, opening: Opening, epoch: bigint): Entry[] => {
      const { commitment, head } = headRef(w.account, opening);
      return recordEntries(w.account, [
        BigInt(head),
        BigInt(commitment),
        BigInt(opening.pqRoot),
        BigInt(w.c),
        packed(epoch, opening.updatedAt, opening.pqEpoch, opening.modePq),
      ]);
    };
    const anchorWorld = (entries: Entry[], account: Hex): World => {
      const target = keccak_256(w32(slotRef(account)));
      const storageTrie = prove(entries, target);
      const state = stateTrie(accountLeaf(storageTrie.root));
      return { stateRoot: state.root, storageRoot: storageTrie.root, accountProof: state.proof, storageProof: storageTrie.proof };
    };

    // The enrollment head of `a`.
    const o0 = enrollmentOpening(a, START);
    const bRecord = record(b, enrollmentOpening(b, START), 0n);
    let w = anchorWorld([...record(a, o0, 0n), ...bRecord], a.account);
    assert.equal(w.accountProof.length, 4, "branch, extension, branch, leaf");
    const enrolled = verifyL1KeystoreProof(applyParams(a.account, o0, w));
    assert.equal(errorOf(enrolled), "ok");
    assert.ok(enrolled.ok);
    assert.equal(enrolled.commitment, a.commitment);
    assert.equal(enrolled.storageRoot, w.storageRoot);
    assert.equal(enrolled.nonce, 1n);
    assert.deepEqual(enrolled.mirror, {
      pqRoot: a.state[2], checkpointHash: a.commitment, revocationEpoch: 0n, updatedAt: START, l1BlockNumber: L1_BLOCK, pqEpoch: 1, modePq: false,
    });
    const account = verifyAccountProof({ stateRoot: w.stateRoot, address: ANCHOR, proof: w.accountProof, expectedCodeHash: ANCHOR_CODE_HASH });
    assert.deepEqual(account, { ok: true, nonce: 1n, balance: 0n, storageRoot: w.storageRoot, codeHash: ANCHOR_CODE_HASH });

    // A rotation of `a` on L1: its calldata encodes, and the mirror advances to the new head.
    const r = rotation(a, [1, 2, 7, 0]);
    encodeKeystorePublishCheckpointCalldata({ account: a.account, update: r.update, quorum: r.quorum, possession: r.possession });
    const o1: Opening = {
      birthCommitment: a.c, revocationEpoch: 1, prevCheckpointHash: a.commitment, prevModePq: false, prevPqEpoch: 1, prevPqRoot: a.state[2],
      modePq: false, pqEpoch: 2, pqRoot: r.next[2], updatedAt: START + 12n,
    };
    assert.equal(headRef(a.account, o1).commitment, r.commitment);
    w = anchorWorld([...record(a, o1, 1n), ...bRecord], a.account);
    const second = verifyL1KeystoreProof({ ...applyParams(a.account, o1, w, L1_BLOCK + 2n), mirror: enrolled.mirror });
    assert.ok(second.ok, errorOf(second));
    assert.equal(second.commitment, r.commitment);
    assert.equal(second.mirror.l1BlockNumber, L1_BLOCK + 2n);

    // The migration latches PQ mode on the unchanged reserve.
    const o2: Opening = {
      ...o1, revocationEpoch: 2, prevCheckpointHash: r.commitment, prevModePq: false, prevPqEpoch: 2, prevPqRoot: r.next[2], modePq: true, updatedAt: START + 24n,
    };
    assert.equal(headRef(a.account, o2).commitment, stepRef(a.domain, 2, r.commitment, [false, 2, r.next[2]], [true, 2, r.next[2]]));
    w = anchorWorld([...record(a, o2, 2n), ...bRecord], a.account);
    const third = verifyL1KeystoreProof({ ...applyParams(a.account, o2, w, L1_BLOCK + 3n), mirror: second.mirror });
    assert.ok(third.ok, errorOf(third));
    assert.equal(third.mirror.modePq, true);

    // `b` is proven by the same world, and `a`'s opening does not open `b`'s head.
    const bWorld = anchorWorld([...record(a, o2, 2n), ...bRecord], b.account);
    assert.equal(errorOf(verifyL1KeystoreProof(applyParams(b.account, enrollmentOpening(b, START), bWorld))), "ok");
    assert.equal(errorOf(verifyL1KeystoreProof(applyParams(b.account, o2, bWorld))), "CheckpointMismatch");
    // `a`'s proof does not follow `b`'s key.
    assert.equal(errorOf(verifyL1KeystoreProof({ ...applyParams(a.account, o2, w), storageProof: bWorld.storageProof })), "NodeHashMismatch");
  });

  it("an embedded branch with embedded leaves resolves inside one node", () => {
    const selected = nib(key, 63);
    const embedded = branch(children([selected, hexToBytes("0xc22005")], [selected ^ 1, hexToBytes("0xc22006")]));
    assert.ok(embedded.length < 32, "the branch is embedded");
    const root = list(str(hexPrefix(key, 0, 63, false)), embedded);
    const result = storage([root]);
    assert.equal(result.ok && result.value, bytesToHex(word(5)));
    // The inline path resolves to integer 5 and reaches the head-word comparison.
    const o = syntheticOpening(1, false);
    assert.equal(errorOf(verifyL1KeystoreProof(applyParams(GHOST, o, storageNodesWorld([root])))), "CheckpointMismatch");
    // The sibling leaf with the wrong value under the key's nibble is the other integer.
    const swapped = list(
      str(hexPrefix(key, 0, 63, false)),
      branch(children([selected, hexToBytes("0xc22006")], [selected ^ 1, hexToBytes("0xc22005")])),
    );
    const other = storage([swapped]);
    assert.equal(other.ok && other.value, bytesToHex(word(6)));
  });

  it("a branch with an empty slot under the key is PathMismatch", () => {
    const node = branch(children([first ^ 1, str(w32(SIBLING))], [first ^ 2, str(w32(SIBLING))]));
    assert.equal(errorOf(storage([node])), "PathMismatch");
  });

  it("a branch below the full key (depth 64) is InvalidBranch", () => {
    const last = nib(key, 63);
    const deepest = branch(children([0, str(w32(SIBLING))], [1, str(w32(SIBLING))]));
    const lastBranch = branch(children([last, str(keccak_256(deepest))], [last ^ 1, str(w32(SIBLING))]));
    const root = list(str(hexPrefix(key, 0, 63, false)), str(keccak_256(lastBranch)));
    assert.equal(errorOf(storage([root, lastBranch, deepest])), "InvalidBranch");
  });

  it("proof length and node size: 65 nodes at most, 1,024 bytes at most, 32 bytes below the root", () => {
    const o = syntheticOpening(1, false);
    const w = world(GHOST, headValue(GHOST, o), true);
    assert.equal(w.storageProof.length, 4);
    const base = applyParams(GHOST, o, w);
    assert.equal(errorOf(verifyL1KeystoreProof(base)), "ok");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, accountProof: Array(66).fill("0x") })), "InvalidNode");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, accountProof: [bytesToHex(new Uint8Array(1025))] })), "InvalidNode");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, accountProof: [w.accountProof[0] as Hex, "0xc0", ...w.accountProof.slice(2)] })), "InvalidNode");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, accountProof: [] })), "IncompleteProof");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, accountProof: w.accountProof.slice(0, 3) })), "IncompleteProof");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, accountProof: [...w.accountProof, w.accountProof[0] as Hex] })), "IncompleteProof");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, storageProof: w.storageProof.slice(0, 3) })), "IncompleteProof");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, storageProof: [...w.storageProof, w.storageProof[0] as Hex] })), "IncompleteProof");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, storageProof: [] })), "IncompleteProof");
    const truncated = (w.accountProof[0] as Hex).slice(0, -2) as Hex;
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, accountProof: [truncated, ...w.accountProof.slice(1)] })), "NodeHashMismatch");
    assert.throws(() => verifyL1KeystoreProof({ ...base, accountProof: Array(1025).fill("0x") }), CodecError);
  });

  it("the adapter's root node vectors: non-canonical RLP, node size and node shape", () => {
    const rootNode = (node: Hex): string =>
      errorOf(verifyMptProof({ root: bytesToHex(keccak_256(hexToBytes(node))), key: bytesToHex(key), proof: [node] }));
    const invalidRlp: Hex[] = [
      "0x8105", "0xb801ff", `0xb90040${"00".repeat(64)}`, "0x8000", "0xc280", "0x", "0x80", "0xf900", "0xc000", "0xc28105", "0xc28201",
      `0xd2${"80".repeat(18)}`, bytesToHex(new Uint8Array(1024)),
    ];
    for (const node of invalidRlp) assert.equal(rootNode(node), "InvalidRlp", node);
    assert.equal(rootNode(bytesToHex(new Uint8Array(1025))), "InvalidNode");
    assert.equal(rootNode("0xc180"), "InvalidNode");
    assert.equal(rootNode("0xc3808080"), "InvalidNode");
    assert.equal(rootNode("0xc0"), "InvalidNode");
    assert.equal(rootNode("0xc28080"), "InvalidPath");
    assert.equal(rootNode("0xc3c18080"), "InvalidPath");
  });

  it("tampered leaves, nodes and roots are NodeHashMismatch or CheckpointMismatch", () => {
    const o = syntheticOpening(1, false);
    const w = world(GHOST, headValue(GHOST, o), true);
    const base = applyParams(GHOST, o, w);
    const flipLast = (node: Hex): Hex => {
      const bytes = hexToBytes(node);
      bytes[bytes.length - 1] = (bytes[bytes.length - 1] as number) ^ 1;
      return bytesToHex(bytes);
    };
    const s = w.storageProof.length - 1;
    const a = w.accountProof.length - 1;
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, storageProof: [...w.storageProof.slice(0, s), flipLast(w.storageProof[s] as Hex)] })), "NodeHashMismatch");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, accountProof: [...w.accountProof.slice(0, a), flipLast(w.accountProof[a] as Hex)] })), "NodeHashMismatch");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...base, stateRoot: SIBLING })), "NodeHashMismatch");
    // A consistent world whose head slot holds another word.
    const forged = world(GHOST, int(BigInt(headRef(GHOST, o).head) ^ 1n), true);
    assert.equal(errorOf(verifyL1KeystoreProof(applyParams(GHOST, o, forged))), "CheckpointMismatch");
    // A storage root of the leaf that is not the anchor's.
    assert.equal(errorOf(verifyStorageProof({ storageRoot: SIBLING, slot, proof: w.storageProof })), "NodeHashMismatch");
  });

  it("malformed leaves", () => {
    const withFirst = (value: number): Uint8Array => {
      const p = fullPath();
      p[0] = value;
      return p;
    };
    const flipped = fullPath();
    flipped[flipped.length - 1] = (flipped[flipped.length - 1] as number) ^ 1;
    const payload = concatBytes(str(fullPath()), str(VALUE));
    assert.equal(errorOf(storage([leaf(fullPath())])), "ok");
    assert.equal(errorOf(storage([leaf(withFirst(0x20 | 0x40))])), "InvalidPath"); // flag 6
    assert.equal(errorOf(storage([leaf(withFirst(0x21))])), "InvalidPath"); // nonzero pad nibble
    assert.equal(errorOf(storage([leaf(withFirst(0x00))])), "InvalidPath"); // an extension that consumes the key
    assert.equal(errorOf(storage([leaf(fullPath().slice(0, -1))])), "InvalidPath"); // two nibbles short
    assert.equal(errorOf(storage([leaf(flipped)])), "PathMismatch");
    assert.equal(errorOf(storage([leaf(fullPath(), EMPTY)])), "InvalidNode"); // empty value
    assert.equal(errorOf(storage([leaf(fullPath(), Uint8Array.of(0xc0))])), "InvalidNode"); // a list value
    assert.equal(errorOf(storage([leaf(fullPath(), concatBytes(Uint8Array.of(0xb8, VALUE.length), VALUE))])), "InvalidRlp"); // long form
    assert.equal(errorOf(storage([concatBytes(Uint8Array.of(0xf9, 0x00, payload.length), payload)])), "InvalidRlp"); // leading zero
    assert.equal(errorOf(storage([concatBytes(Uint8Array.of(0xf8, payload.length + 1), payload)])), "InvalidRlp"); // overrun
    assert.equal(errorOf(storage([concatBytes(list(payload), Uint8Array.of(0))])), "InvalidRlp"); // trailing
    // The same defect seen through the full replay.
    assert.equal(errorOf(verifyL1KeystoreProof(applyParams(GHOST, syntheticOpening(1, false), storageNodesWorld([leaf(flipped)])))), "PathMismatch");
  });

  it("malformed extensions", () => {
    const extPath = hexPrefix(key, 0, 1, false);
    assert.equal(errorOf(storage([branch(children([first, innerRef], [first ^ 1, str(w32(SIBLING))])), inner])), "ok");
    assert.equal(errorOf(storage([list(str(extPath), innerRef), inner])), "InvalidNode"); // an extension over a leaf
    const flippedPath = Uint8Array.of((extPath[0] as number) ^ 1);
    assert.equal(errorOf(storage([list(str(flippedPath), innerRef), inner])), "PathMismatch");
    assert.equal(errorOf(storage([list(str(Uint8Array.of(0x00)), innerRef), inner])), "InvalidPath"); // no nibbles
    assert.equal(errorOf(storage([list(str(extPath), EMPTY), inner])), "InvalidNode"); // an empty child
    assert.equal(errorOf(storage([list(str(extPath), Uint8Array.of(0x05)), inner])), "InvalidNode"); // a one-byte child
  });

  it("malformed branches", () => {
    const target: [number, Uint8Array] = [first, innerRef];
    const sibling: [number, Uint8Array] = [first ^ 1, str(w32(SIBLING))];
    const honest = children(target, sibling);
    // Neither the key's nibble nor the sibling's: (first + 2) mod 16 differs from first and from first ^ 1.
    const spare = (first + 2) % 16;
    assert.equal(errorOf(storage([branch(honest), inner])), "ok");
    assert.equal(errorOf(storage([branch(children(target)), inner])), "InvalidBranch"); // one child
    assert.equal(errorOf(storage([branch(honest, Uint8Array.of(0x01)), inner])), "InvalidBranch"); // a value
    assert.equal(errorOf(storage([branch(children(target, sibling, [spare, Uint8Array.of(0x05)])), inner])), "InvalidBranch");
    assert.equal(errorOf(storage([branch(children(target, sibling, [spare, hexToBytes("0x8105")])), inner])), "InvalidRlp");
    assert.equal(errorOf(storage([branch(children([first, hexToBytes("0xc22001")], sibling))])), "InvalidPath");
    assert.equal(errorOf(storage([branch(honest, null), inner])), "InvalidNode"); // sixteen items
    assert.equal(errorOf(storage([branch(honest, EMPTY, [EMPTY]), inner])), "InvalidRlp"); // eighteen items
    assert.equal(errorOf(storage([branch(honest), inner, inner])), "IncompleteProof"); // a node after the leaf
  });

  it("storage value rules: one nonzero canonical integer of at most 32 bytes", () => {
    const value = (payload: Uint8Array): string => errorOf(storage([leaf(fullPath(), str(payload))]));
    assert.equal(value(EMPTY), "InvalidStorageValue"); // zero is absence
    assert.equal(value(Uint8Array.of(0x00)), "InvalidStorageValue");
    assert.equal(value(concatBytes(Uint8Array.of(0xa0), word(1))), "InvalidStorageValue"); // leading zero bytes
    assert.equal(value(concatBytes(Uint8Array.of(0xa1), new Uint8Array(32).fill(0xff), Uint8Array.of(1))), "InvalidStorageValue");
    assert.equal(value(Uint8Array.of(0xc0)), "InvalidStorageValue"); // a list
    assert.equal(value(Uint8Array.of(0x01, 0x01)), "InvalidStorageValue"); // a trailing byte
    assert.equal(value(Uint8Array.of(0x81, 0x01)), "InvalidRlp"); // a non-canonical byte
    const five = storage([leaf(fullPath(), str(Uint8Array.of(0x05)))]);
    assert.equal(five.ok && five.value, bytesToHex(word(5)));
    const short = storage([leaf(fullPath(), str(concatBytes(Uint8Array.of(0x9f), new Uint8Array(31).fill(0x22))))]);
    assert.equal(short.ok && short.value, `0x00${"22".repeat(31)}`);
  });

  it("account rules: four canonical fields and the pinned code hash", () => {
    const o = syntheticOpening(1, false);
    const head = headValue(GHOST, o);
    const accountCase = (fields: (root: Hex) => Uint8Array[], asList = true): string =>
      errorOf(
        verifyL1KeystoreProof(
          applyParams(GHOST, o, world(GHOST, head, false, (root) => (asList ? list(...fields(root)) : concatBytes(...fields(root))))),
        ),
      );
    const honest = (root: Hex): Uint8Array[] => [int(1n), int(0n), str(w32(root)), str(w32(ANCHOR_CODE_HASH))];
    const replace = (index: number, item: Uint8Array) => (root: Hex): Uint8Array[] => honest(root).map((field, i) => (i === index ? item : field));
    assert.equal(accountCase(honest), "ok");
    assert.equal(accountCase(replace(0, hexToBytes("0x820001"))), "InvalidAccount"); // nonce with a leading zero
    assert.equal(accountCase(replace(0, concatBytes(Uint8Array.of(0x89, 0x01), new Uint8Array(8)))), "InvalidAccount"); // nine bytes
    assert.equal(accountCase(replace(0, Uint8Array.of(0x00))), "InvalidAccount"); // zero as a byte
    assert.equal(accountCase(replace(1, hexToBytes("0x820001"))), "InvalidAccount");
    assert.equal(accountCase(replace(1, concatBytes(Uint8Array.of(0xa1, 0x01), new Uint8Array(32)))), "InvalidAccount"); // 33 bytes
    assert.equal(accountCase((root) => replace(2, concatBytes(Uint8Array.of(0x9f), w32(root).subarray(0, 31)))(root)), "InvalidAccount");
    assert.equal(accountCase(replace(3, concatBytes(Uint8Array.of(0x9f), w32(ANCHOR_CODE_HASH).subarray(0, 31)))), "InvalidAccount");
    assert.equal(accountCase((root) => honest(root).slice(0, 3)), "InvalidAccount");
    assert.equal(accountCase((root) => [...honest(root), EMPTY]), "InvalidAccount");
    assert.equal(accountCase(honest, false), "InvalidRlp");
    assert.equal(accountCase(replace(3, str(w32(text("glaux.test.keystore.other-anchor"))))), "AnchorCodeHashMismatch");

    // A two-byte nonce and a nonzero balance are canonical.
    const rich = world(GHOST, head, false, (root) => accountLeaf(root, ANCHOR_CODE_HASH, 0x0102n, 10n ** 18n));
    assert.equal(errorOf(verifyL1KeystoreProof(applyParams(GHOST, o, rich))), "ok");
    assert.deepEqual(verifyAccountProof({ stateRoot: rich.stateRoot, address: ANCHOR, proof: rich.accountProof }), {
      ok: true, nonce: 0x0102n, balance: 10n ** 18n, storageRoot: rich.storageRoot, codeHash: ANCHOR_CODE_HASH,
    });
    assert.equal(errorOf(verifyAccountProof({ stateRoot: rich.stateRoot, address: ANCHOR, proof: rich.accountProof, expectedCodeHash: SIBLING })), "AnchorCodeHashMismatch");
  });

  it("the mirror refreshes the same checkpoint or advances the epoch from a later block", () => {
    const pq1 = syntheticOpening(1, true);
    const first = verifyL1KeystoreProof(applyParams(GHOST, pq1, world(GHOST, headValue(GHOST, pq1))));
    assert.ok(first.ok, errorOf(first));
    const mirror = first.mirror;
    const verifyAt = (opening: Opening, block: bigint) =>
      verifyL1KeystoreProof({ ...applyParams(GHOST, opening, world(GHOST, headValue(GHOST, opening)), block), mirror });
    const at = (opening: Opening, block: bigint) => errorOf(verifyAt(opening, block));
    assert.equal(at(pq1, L1_BLOCK), "StaleCheckpoint");
    const refresh = verifyAt({ ...pq1, updatedAt: pq1.updatedAt + 1n }, L1_BLOCK + 1n);
    assert.ok(refresh.ok, errorOf(refresh));
    assert.deepEqual(refresh.mirror, { ...mirror, l1BlockNumber: L1_BLOCK + 1n });
    assert.equal(at({ ...pq1, pqRoot: SIBLING }, L1_BLOCK + 1n), "StaleCheckpoint");
    assert.equal(at(syntheticOpening(0, true), L1_BLOCK + 1n), "StaleCheckpoint");
    assert.equal(at(syntheticOpening(2, true), L1_BLOCK), "StaleL1Block");
    assert.equal(at(syntheticOpening(2, true), L1_BLOCK - 1n), "StaleL1Block");
    assert.equal(at(syntheticOpening(2, false), L1_BLOCK + 1n), "ModeDowngrade");
    assert.equal(at(syntheticOpening(2, true), L1_BLOCK + 1n), "ok");
    // An unset mirror accepts anything proven, and so does a decoded `mirrors` answer of zeros.
    const unset = decodeKeystoreMirrorsResult(bytesToHex(new Uint8Array(224)));
    const zeroBlock = verifyL1KeystoreProof({ ...applyParams(GHOST, syntheticOpening(2, false), world(GHOST, headValue(GHOST, syntheticOpening(2, false))), 0n), mirror: unset });
    assert.equal(errorOf(zeroBlock), "ok");
  });

  it("every field of the opening is bound by the proven head", () => {
    const o = syntheticOpening(3, false);
    const w = world(GHOST, headValue(GHOST, o), true);
    assert.equal(errorOf(verifyL1KeystoreProof(applyParams(GHOST, o, w))), "ok");
    const damaged: Opening[] = [
      { ...o, birthCommitment: SIBLING },
      { ...o, revocationEpoch: 4 },
      { ...o, revocationEpoch: 0 },
      { ...o, prevCheckpointHash: SIBLING },
      { ...o, prevModePq: true },
      { ...o, prevPqEpoch: o.prevPqEpoch + 1 },
      { ...o, prevPqRoot: SIBLING },
      { ...o, modePq: true },
      { ...o, pqEpoch: o.pqEpoch + 1 },
      { ...o, pqRoot: SIBLING },
      { ...o, updatedAt: o.updatedAt + 1n },
    ];
    for (const [index, opening] of damaged.entries()) {
      assert.equal(errorOf(verifyL1KeystoreProof(applyParams(GHOST, opening, w))), "CheckpointMismatch", `field ${index}`);
    }
    // Another account, chain, anchor or profile gives another domain.
    assert.equal(errorOf(verifyL1KeystoreProof({ ...applyParams(GHOST, o, w), l1ChainId: CHAIN_ID + 1n })), "CheckpointMismatch");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...applyParams(GHOST, o, w), profileHash: SIBLING })), "CheckpointMismatch");
    assert.equal(errorOf(verifyL1KeystoreProof({ ...applyParams(GHOST, o, w), initHash: SIBLING })), "CheckpointMismatch");
  });

  it("an undeployable configuration is a CommitmentError and an unknown state root a result", () => {
    const o = syntheticOpening(1, false);
    const base = applyParams(GHOST, o, world(GHOST, headValue(GHOST, o)));
    throwsCommitment(() => verifyL1KeystoreProof({ ...base, l1ChainId: 0 }), /InvalidConfig/);
    throwsCommitment(() => verifyL1KeystoreProof({ ...base, anchor: ZERO_ADDRESS }), /InvalidConfig/);
    throwsCommitment(() => verifyL1KeystoreProof({ ...base, anchorCodeHash: ZERO }), /InvalidConfig/);
    throwsCommitment(() => verifyL1KeystoreProof({ ...base, anchorCodeHash: text("") }), /InvalidConfig/);
    throwsCommitment(() => verifyL1KeystoreProof({ ...base, profileHash: ZERO }), /InvalidConfig/);
    throwsCommitment(() => verifyL1KeystoreProof({ ...base, initHash: ZERO }), /InvalidConfig/);
    const unknown = verifyL1KeystoreProof({ ...base, stateRoot: ZERO });
    assert.equal(errorOf(unknown), "UnknownL1StateRoot");
    assert.ok(!unknown.ok && /UnknownL1StateRoot/.test(unknown.detail));
    assert.throws(() => verifyL1KeystoreProof({ ...base, l1BlockNumber: 2n ** 64n }), CodecError);
  });
});

// ===============================================================================================================
// Strict inputs.
// ===============================================================================================================

describe("strict inputs", () => {
  const d = text("glaux.test.keystore.domain");
  const root = text("glaux.test.keystore.root");
  const state = { modePq: false, pqEpoch: 1, pqRoot: root };

  it("freezes proof decisions and the mirror used by the next verification", () => {
    const opening = syntheticOpening(1, true);
    const w = world(GHOST, headValue(GHOST, opening));
    const params = applyParams(GHOST, opening, w);
    const result = verifyL1KeystoreProof(params);
    assert.ok(result.ok);
    assert.equal(Reflect.set(result.mirror, "modePq", false), false);
    const failed = verifyL1KeystoreProof({ ...params, accountProof: [] });
    assert.equal(Reflect.set(failed, "ok", true), false);
    assert.equal(errorOf(failed), "IncompleteProof");
    for (const output of [
      result, result.mirror, failed, verifyL1KeystoreProof({ ...params, mirror: result.mirror }),
      verifyMptProof({ root: w.stateRoot, key: keystoreAccountKey(ANCHOR), proof: w.accountProof }),
      verifyAccountProof({ stateRoot: w.stateRoot, address: ANCHOR, proof: w.accountProof }),
      verifyStorageProof({ storageRoot: w.storageRoot, slot: slotRef(GHOST), proof: w.storageProof }),
      hashKeystoreCheckpointHead({ ...HEAD_PROFILE, account: GHOST, opening }),
    ]) assert.ok(Object.isFrozen(output));
    assert.ok(!Object.isFrozen(opening));
  });

  it("freezes decoded records, votes, proof arrays and nested RLP lists", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const r = rotation(w, [1, 2, 4, 0]);
    const enrolled = decodeKeystoreEnrollCalldata(encodeKeystoreEnrollCalldata({
      account: w.account, birth: w.birth, consent: r.quorum,
    }));
    const published = decodeKeystorePublishCheckpointCalldata(encodeKeystorePublishCheckpointCalldata({
      account: w.account, update: r.update, quorum: r.quorum, possession: r.possession,
    }));
    const opening = enrollmentOpening(w, START);
    const proof = world(w.account, headValue(w.account, opening));
    const applied = decodeKeystoreApplyL1CheckpointProofCalldata(encodeKeystoreApplyL1CheckpointProofCalldata({
      account: w.account, opening, l1BlockNumber: L1_BLOCK, accountProof: proof.accountProof, storageProof: proof.storageProof,
    }));
    const lists = decodeRlpCanonical("0xc1c0");
    assert.ok(Array.isArray(lists));
    for (const output of [
      enrolled, enrolled.birth, enrolled.birth.slotHashes, enrolled.birth.keyIds, enrolled.consent, ...enrolled.consent,
      published, published.update, published.quorum, ...published.quorum, published.possession, ...published.possession,
      applied, applied.opening, applied.accountProof, applied.storageProof, lists, lists[0],
      keystoreIncomingSeats(w.keyIds, r.update.newKeyIds),
      decodeKeystoreCheckpointOfResult(new Uint8Array(160)), decodeKeystoreEffectiveStateResult(new Uint8Array(160)),
      decodeKeystoreMirrorsResult(new Uint8Array(224)), decodeKeystoreAnchorRecordResult(new Uint8Array(256)),
    ]) assert.ok(Object.isFrozen(output));
    assert.ok(!Object.isFrozen(r.quorum) && !Object.isFrozen(w.birth));
  });

  it("refuses polluted prototypes, unknown keys, accessors, symbols and foreign prototypes", () => {
    assert.equal(keystoreEnrollCommitment(d, state), enrollRef(d, [false, 1, root]));
    const proto = Object.prototype as unknown as Record<string, unknown>;
    proto["modePq"] = false;
    try {
      assert.throws(() => keystoreEnrollCommitment(d, { pqEpoch: 1, pqRoot: root } as unknown as KeystoreStateParams), CodecError);
    } finally {
      delete proto["modePq"];
    }
    // A polluted `mirror` is never read: an unset mirror stays unset.
    const o = syntheticOpening(1, false);
    const params = applyParams(GHOST, o, world(GHOST, headValue(GHOST, o)));
    proto["mirror"] = { pqRoot: ZERO, checkpointHash: SIBLING, revocationEpoch: 9, updatedAt: 0, l1BlockNumber: 2n ** 63n, pqEpoch: 0, modePq: true };
    try {
      assert.equal(errorOf(verifyL1KeystoreProof(params)), "ok");
    } finally {
      delete proto["mirror"];
    }

    assert.throws(() => keystoreEnrollCommitment(d, { ...state, extra: 1 } as unknown as KeystoreStateParams), CodecError);
    const ownProto: unknown = JSON.parse(`{"modePq":false,"pqEpoch":1,"pqRoot":"${root}","__proto__":{}}`);
    assert.throws(() => keystoreEnrollCommitment(d, ownProto as KeystoreStateParams), CodecError);
    assert.throws(() => keystoreEnrollCommitment(d, { ...state, [Symbol("x")]: 1 } as unknown as KeystoreStateParams), CodecError);
    let invoked = false;
    const accessor: Record<string, unknown> = { pqEpoch: 1, pqRoot: root };
    Object.defineProperty(accessor, "modePq", {
      enumerable: true,
      get: () => {
        invoked = true;
        return false;
      },
    });
    assert.throws(() => keystoreEnrollCommitment(d, accessor as unknown as KeystoreStateParams), CodecError);
    assert.equal(invoked, false, "an accessor is never invoked");
    class State {
      modePq = false;
      pqEpoch = 1;
      pqRoot = root;
    }
    assert.throws(() => keystoreEnrollCommitment(d, new State() as unknown as KeystoreStateParams), CodecError);
    assert.throws(() => keystoreEnrollCommitment(d, [false, 1, root] as unknown as KeystoreStateParams), CodecError);
    assert.throws(() => keystoreEnrollCommitment(d, null as unknown as KeystoreStateParams), CodecError);
    const bare = Object.assign(Object.create(null) as object, state) as KeystoreStateParams;
    assert.equal(keystoreEnrollCommitment(d, bare), enrollRef(d, [false, 1, root]));
    assert.throws(() => keystoreEnrollCommitment(d, { ...state, modePq: 0 } as unknown as KeystoreStateParams), CodecError);
    assert.throws(() => keystoreEnrollCommitment(d, { ...state, modePq: "false" } as unknown as KeystoreStateParams), CodecError);
    assert.throws(() => verifyL1KeystoreProof({ ...params, opening: { ...o, extra: true } } as unknown as VerifyL1KeystoreProofParams), CodecError);
    assert.throws(() => verifyL1KeystoreProof({ ...params, unknown: 1 } as unknown as VerifyL1KeystoreProofParams), CodecError);
  });

  it("arrays are dense plain arrays of the exact length; hex is canonical lowercase; integers are in range", () => {
    const w = hybridWallet([1, 2, 3, 0]);
    const sparse: Hex[] = [...w.keyIds];
    delete sparse[2];
    assert.equal(sparse.length, 4);
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, keyIds: sparse }), CodecError);
    const extra: Hex[] = [...w.keyIds];
    Object.defineProperty(extra, "note", { value: "x", enumerable: true });
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, keyIds: extra }), CodecError);
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, keyIds: w.keyIds.slice(0, 3) }), CodecError);
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, keyIds: [...w.keyIds, ZERO] }), CodecError);
    class Ids extends Array<Hex> {}
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, keyIds: Ids.from(w.keyIds) }), CodecError);
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, keyIds: [(w.keyIds[0] as Hex).toUpperCase().replace("0X", "0x") as Hex, ...w.keyIds.slice(1)] }), CodecError);
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, keyIds: [(w.keyIds[0] as Hex).slice(0, -2) as Hex, ...w.keyIds.slice(1)] }), CodecError);
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, keyIds: [new Uint16Array(16) as never, ...w.keyIds.slice(1)] }), CodecError);
    // A genuine Uint8Array is the same as its hex text.
    assert.equal(keystoreBirthCommitment({ ...w.birth, keyIds: w.keyIds.map((id) => hexToBytes(id)) }), w.c);
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, n: 256 }), CodecError);
    assert.throws(() => keystoreBirthCommitment({ ...w.birth, n: 1.5 }), CodecError);
    assert.throws(() => keystoreHeadWord(d, d, Number.MAX_SAFE_INTEGER + 1), CodecError);
    assert.throws(() => keystoreHeadWord(d, d, "1" as never), CodecError);
    assert.throws(() => verifyMptProof({ root: d, key: d, proof: "0x80" as never }), CodecError);
    assert.throws(() => verifyMptProof({ root: d, key: "0x1234", proof: [] }), CodecError);
  });
});
