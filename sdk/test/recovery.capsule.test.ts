// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import {
  existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, symlinkSync,
  unlinkSync, writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { umask } from "node:process";
import { type TestContext, test } from "node:test";
import { setImmediate as nextTurn } from "node:timers/promises";

import {
  type Ballot, type CapsuleLineageStore, type CurveSigner, type DeploymentManifest, type Eip1193Provider, type Hex,
  type RecoveryCapsule,
  type RecoveryDescriptor, type StoredCapsuleHead, type UpdateOpName, type VerifyCapsuleLiveOptions,
  ANCHORED, CAPSULE_MAGIC, CAPSULE_SCHEMA, CodecError, CommitmentError, DEFAULT_PROTOCOL_VERSION, DESCRIPTOR_SCHEMA,
  EquivocationError, GlauxError, INIT_POLICY_SLOT, InMemoryCapsuleStore, InMemorySlhCounterStore, LocalSlhSigner,
  MAX_CAPSULE_FRAME_BYTES, MAX_CAPSULE_LINEAGE_STEPS, MODE_PQ, MODULE_HASH_SLOT, MODULE_SLOT,
  NonCanonicalManifestError, OP_ADD, OP_INIT_RESERVE,
  OP_REMOVE, OP_REPLACE, OP_SET_MODULE, P256RawSigner, PQ_ROOT_SLOT, ROTATED, RecoveryCapsuleGuard, STATE_SLOT,
  Secp256k1RawSigner, StaleCapsuleError, TESTNET_CANDIDATE_MANIFESTS, UPDATE_NONCE_SHIFT, UPGRADED, WebAuthnP256Signer, ZERO_ADDRESS,
  ZERO_WORD, birthpqDigest, buildRecoveryCapsule, bytesToHex, checkModuleCode, cloneRuntime, commitC, commitX,
  computePqBirthCommitment, concatBytes, configBallot, configStructHash, create2Address, decodePqCertificate,
  decodeRecoveryCapsule, decodeUpdateBlock, decryptRecoveryBackup, deploymentInitHash, encodeMigraCalldata,
  encodePqBirthSegment, encodePqCertificate, encodeRecoveryCapsule, encodeUpdateBlock, encryptRecoveryBackup,
  migraDigest, moduleConfigBallot, planMultichainFanout, pqRoot, pqcertDigest, pqreservekeyDigest,
  reserveConfigBallot, slhKeygen, uintToBytes, utf8ToBytes, verifyEip4444Completeness, verifyRecoveryCapsuleLive,
  verifyRecoveryCapsuleOffline,
} from "../src/index.js";
import { FileCapsuleStore } from "../src/node/index.js";
import { classicalBirth } from "./fixtures/classical-birth.js";

const manifest = TESTNET_CANDIDATE_MANIFESTS[DEFAULT_PROTOCOL_VERSION];
const IMPLEMENTATION_CODE: Hex = "0x6001";
const deploymentOf = (manifest: DeploymentManifest) => ({
  deployer: manifest.deployer, implementation: manifest.addresses.I, entry: manifest.addresses.Entry,
  p256_soft: manifest.addresses.F, slh_verifier: manifest.addresses.V, checks: manifest.addresses.C,
  cold: manifest.addresses.R, init_hash: deploymentInitHash(manifest),
});
const trustOf = (manifest: DeploymentManifest) => ({
  trustedManifest: {
    ...manifest,
    nick_dag: {
      ...manifest.nick_dag,
      nodes: manifest.nick_dag.nodes.map((node) =>
        node.role === "I" ? { ...node, runtime_codehash: checkModuleCode(IMPLEMENTATION_CODE) } : node),
    },
  },
  allowNonCanonical: true,
});
const deployment = deploymentOf(manifest);
const trust = trustOf(manifest);
const word = (tag: number): Hex => bytesToHex(new Uint8Array(32).fill(tag));
const MODULE_CODE: Hex = "0x6000";
const moduleCodeHash = checkModuleCode(MODULE_CODE);

// ---------------------------------------------------------------------------------------------------------------
// Signed histories. Each step returns a new history, so that branches share their beginning.
// ---------------------------------------------------------------------------------------------------------------

interface History {
  readonly descriptor: RecoveryDescriptor;
  readonly seats: readonly CurveSigner[];
  readonly salt: Hex;
  readonly pqEpoch: number;
  readonly keyIds: readonly Hex[];
}

const keyOf = (signer: CurveSigner) => ({ kind: signer.kind, key: signer.key });
const rootOf = (history: History): Hex => pqRoot(history.pqEpoch, history.keyIds);
const nextNonce = (history: History): number => history.descriptor.updates.length + 1;

/** The fields every update block shares: the opened configuration, the next salt and the votes of seats 0 and 1. */
async function quorumOf(history: History, ballot: Ballot, newSalt: Hex) {
  const [first, second] = history.seats as readonly [CurveSigner, CurveSigner];
  const root = rootOf(history);
  return {
    pqRoot: root, oldSalt: history.salt, newSalt,
    opening: {
      n: history.seats.length, slotHashes: history.seats.map((seat) => seat.slotHash), i0: 0, i1: 1,
      key0: keyOf(first), key1: keyOf(second), x: commitX(root, history.salt),
    },
    sig0: await first.signVote(ballot, 0, first.slotHash),
    sig1: await second.signVote(ballot, 1, second.slotHash),
  };
}

function withUpdate(history: History, op: UpdateOpName, block: Uint8Array, change: Partial<History>): History {
  const { descriptor } = history;
  const record = { update_nonce: nextNonce(history), op, block_bytes: bytesToHex(block), published_on: [] };
  return { ...history, ...change, descriptor: { ...descriptor, updates: [...descriptor.updates, record] } };
}

async function seatKey(history: History, op: typeof OP_REPLACE | typeof OP_ADD, signer: CurveSigner, salt: Hex) {
  const index = op === OP_ADD ? 3 : 2;
  const { account } = history.descriptor;
  const nonce = nextNonce(history);
  const quorum = await quorumOf(history, configBallot(account, nonce, op, index, signer.slotHash, salt), salt);
  const tail = {
    index, newKey: keyOf(signer),
    newSig: await signer.signProof(account, configStructHash(nonce, op, index, signer.slotHash, salt)),
  };
  const block = op === OP_ADD
    ? encodeUpdateBlock({ op: OP_ADD, ...quorum, ...tail })
    : encodeUpdateBlock({ op: OP_REPLACE, ...quorum, ...tail });
  const seats = [...history.seats];
  seats[index] = signer;
  return withUpdate(history, op === OP_ADD ? "ADD" : "REPLACE", block, { seats, salt });
}

async function removeSeat(history: History, salt: Hex): Promise<History> {
  const ballot = configBallot(history.descriptor.account, nextNonce(history), OP_REMOVE, 3, ZERO_WORD, salt);
  const block = encodeUpdateBlock({ op: OP_REMOVE, index: 3, ...(await quorumOf(history, ballot, salt)) });
  return withUpdate(history, "REMOVE", block, { seats: history.seats.slice(0, 3), salt });
}

async function initReserve(history: History, keys: readonly LocalSlhSigner[], keyIds: readonly Hex[], salt: Hex) {
  const { account } = history.descriptor;
  const oldRoot = rootOf(history);
  const pqEpoch = history.pqEpoch + 1;
  const newRoot = pqRoot(pqEpoch, keyIds);
  const ballot = reserveConfigBallot(account, nextNonce(history), oldRoot, pqEpoch, keyIds, salt);
  const block = encodeUpdateBlock({
    op: OP_INIT_RESERVE, index: 0, ...(await quorumOf(history, ballot, salt)),
    oldPqOpening: { pqEpoch: history.pqEpoch, keyIds: history.keyIds }, newKeyIds: keyIds,
    reserveProofs: await Promise.all(keys.map((key, index) =>
      key.signPqLeg(index, pqreservekeyDigest(account, ballot.digest, oldRoot, newRoot, index, key.keyId)))),
  });
  return withUpdate(history, "INIT_RESERVE", block, { salt, pqEpoch, keyIds });
}

async function pairOf(keys: readonly LocalSlhSigner[], digest: Hex) {
  return { a: await keys[0]!.signPqLeg(0, digest), b: await keys[1]!.signPqLeg(1, digest) };
}

/** A certificate that keeps the two keys and moves the epoch of the reserve. */
async function certify(history: History, keys: readonly LocalSlhSigner[]): Promise<History> {
  const { descriptor, keyIds } = history;
  const pqEpoch = history.pqEpoch + 1;
  const certificate = encodePqCertificate({
    opening: { pqEpoch: history.pqEpoch, keyIds }, newKeyIds: keyIds, proofs: [],
    pair: await pairOf(keys, pqcertDigest(descriptor.account, rootOf(history), pqRoot(pqEpoch, keyIds))),
  });
  const change = {
    after_update_nonce: descriptor.updates.length, pq_epoch: pqEpoch, key_ids: keyIds,
    certificate: bytesToHex(certificate),
  };
  return { ...history, pqEpoch, descriptor: { ...descriptor, pq_changes: [...descriptor.pq_changes, change] } };
}

async function setModule(history: History, salt: Hex, initPolicyHash = ZERO_WORD): Promise<History> {
  const triple = { module: deployment.entry, moduleCodeHash, initPolicyHash };
  const ballot = moduleConfigBallot(history.descriptor.account, nextNonce(history), triple, salt);
  const quorum = await quorumOf(history, ballot, salt);
  return withUpdate(history, "SET_MODULE", encodeUpdateBlock({ op: OP_SET_MODULE, index: 0, ...triple, ...quorum }), { salt });
}

async function nativeBirth(keys: readonly LocalSlhSigner[], keyIds: readonly Hex[]): Promise<RecoveryDescriptor> {
  const opening = {
    n: 0 as const, slotHashes: [] as Hex[], pqEpoch: 1, keyIds, salt: ZERO_WORD,
    initialModule: ZERO_ADDRESS, initialModuleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD,
  };
  const commitment = computePqBirthCommitment(opening);
  const account = create2Address(commitment, deployment.init_hash);
  const pqProofs = await Promise.all(keys.map((key, index) =>
    key.signPqLeg(index, birthpqDigest(account, commitment, index, key.keyId))));
  return {
    schema: DESCRIPTOR_SCHEMA, protocol_version: DEFAULT_PROTOCOL_VERSION, account, deployment,
    birth: {
      commitment, anchor: null,
      segment_bytes: bytesToHex(encodePqBirthSegment({ opening, pqProofs, curveProofs: [] })),
    },
    updates: [], pq_changes: [], snapshots: [],
  };
}

const packed = (descriptor: RecoveryDescriptor) => {
  const capsule = buildRecoveryCapsule(descriptor, trust);
  return { capsule, frame: encodeRecoveryCapsule(capsule) };
};

async function signedFixture() {
  const birth = await classicalBirth(deployment.init_hash);
  const keys = [0x45, 0x46].map((tag) => new LocalSlhSigner(slhKeygen(new Uint8Array(48).fill(tag)).sk, {
    counterStore: new InMemorySlhCounterStore(), deterministic: true,
  }));
  const keyIds = [keys[0]!.keyId, keys[1]!.keyId, ZERO_WORD, ZERO_WORD];
  const curve = (tag: number) => new Secp256k1RawSigner(new Uint8Array(32).fill(tag));

  const born: History = {
    descriptor: {
      schema: DESCRIPTOR_SCHEMA, protocol_version: DEFAULT_PROTOCOL_VERSION, account: birth.account, deployment,
      birth: { commitment: birth.commitment, segment_bytes: birth.birthSegment, anchor: null },
      updates: [], pq_changes: [], snapshots: [],
    },
    seats: birth.signers, salt: ZERO_WORD, pqEpoch: 0, keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD],
  };
  const one = await seatKey(born, OP_REPLACE, new P256RawSigner(new Uint8Array(32).fill(4)), word(0x21));
  const two = await seatKey(one, OP_ADD, curve(5), word(0x22));
  const three = await removeSeat(two, word(0x23));
  const four = await initReserve(three, keys, keyIds, word(0x24));
  const certified = await certify(four, keys);
  const twiceCertified = await certify(certified, keys);
  const full = await setModule(twiceCertified, word(0x25));
  const reservedFirst = await initReserve(born, keys, keyIds, word(0x26));
  const updatedAfterReserve = await setModule(reservedFirst, word(0x27));

  // Another branch signed by the same seats from the same birth.
  const forkOne = await seatKey(born, OP_REPLACE, curve(6), word(0x31));
  const forkTwo = await seatKey(forkOne, OP_ADD, curve(7), word(0x32));
  const forkThree = await removeSeat(forkTwo, word(0x33));

  const { account } = born.descriptor;
  const migration = {
    opening: { pqEpoch: twiceCertified.pqEpoch, keyIds }, certificates: [],
    module: ZERO_ADDRESS, moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD,
    pair: await pairOf(keys, migraDigest(account, rootOf(twiceCertified), ZERO_ADDRESS, ZERO_WORD, ZERO_WORD)),
  };
  const migra = bytesToHex(encodeMigraCalldata(migration));
  const bundledMigra = bytesToHex(encodeMigraCalldata({
    ...migration, certificates: [decodePqCertificate(twiceCertified.descriptor.pq_changes[1]!.certificate!)],
  }));

  return {
    account, genesis: birth.commitment, history: { certified, twiceCertified, full, one },
    born: packed(born.descriptor), one: packed(one.descriptor), two: packed(two.descriptor),
    three: packed(three.descriptor), four: packed(four.descriptor), certified: packed(certified.descriptor),
    twiceCertified: packed(twiceCertified.descriptor), full: packed(full.descriptor),
    updatedAfterReserve: packed(updatedAfterReserve.descriptor),
    forkOne: packed(forkOne.descriptor), forkTwo: packed(forkTwo.descriptor), forkThree: packed(forkThree.descriptor),
    migrated: packed({ ...twiceCertified.descriptor, migra }),
    migratedWithCertificate: packed({ ...twiceCertified.descriptor, migra: bundledMigra }),
    native: packed(await nativeBirth(keys, keyIds)),
    offline: { expectedGenesisCommitment: birth.commitment, ...trust },
  };
}

// SLH-DSA signatures are slow: every test reads the same signed histories.
const fixture = signedFixture();

// ---------------------------------------------------------------------------------------------------------------
// A second implementation of the wire format, so that the tests do not check the module against itself.
// ---------------------------------------------------------------------------------------------------------------

function referenceJson(value: unknown): string {
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return `[${value.map((item: unknown) => referenceJson(item)).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${referenceJson(record[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function referenceDigest(domain: string, value: unknown): Hex {
  const preimage = Buffer.concat([
    Buffer.from(`glaux.recovery-capsule.v1/${domain}`), Buffer.from([0]), Buffer.from(referenceJson(value)),
  ]);
  return `0x${createHash("sha256").update(preimage).digest("hex")}`;
}

/** The capsule with the digest that its other fields have, right or wrong. */
function sealed(capsule: RecoveryCapsule): RecoveryCapsule {
  const { capsule_digest: _replaced, ...content } = capsule;
  return { ...content, capsule_digest: referenceDigest("capsule", content) };
}

const textOf = (frame: Uint8Array): string => Buffer.from(frame.subarray(8)).toString("latin1");
const frameOf = (text: string): Uint8Array =>
  concatBytes(CAPSULE_MAGIC, uintToBytes(text.length, 4), utf8ToBytes(text));

/** The capsule with the first vote of its update `at` taken from the update `from`: well formed and not valid. */
function withForeignVote(capsule: RecoveryCapsule, at: number, from: number): Uint8Array {
  const { descriptor } = capsule;
  const { sig0 } = decodeUpdateBlock(descriptor.updates[from]!.block_bytes);
  const updates = descriptor.updates.map((record, index) => index === at
    ? { ...record, block_bytes: bytesToHex(encodeUpdateBlock({ ...decodeUpdateBlock(record.block_bytes), sig0 })) }
    : record);
  return encodeRecoveryCapsule(sealed({ ...capsule, descriptor: { ...descriptor, updates } }));
}

// ---------------------------------------------------------------------------------------------------------------
// A provider that answers the reads of one block and refuses everything else, logs included.
// ---------------------------------------------------------------------------------------------------------------

interface Observed {
  readonly updateNonce: number;
  readonly commitment: Hex;
  readonly pqRoot: Hex;
  readonly modePq?: boolean;
  readonly anchored?: boolean;
  readonly code?: Hex;
  readonly implementationCode?: Hex;
  readonly blockNumber?: bigint;
  readonly core?: { readonly epoch: number; readonly target: Hex; readonly codeHash: Hex };
  readonly coreCode?: Hex;
  readonly policy?: { readonly epoch: number; readonly target: Hex; readonly codeHash: Hex; readonly initPolicyHash: Hex };
  /** The number of block reads after which the block has another hash. */
  readonly reorgAfter?: number;
}

const BLOCK_NUMBER = 42n;
const BLOCK_HASH = word(0xb1);

function chainOf(
  account: Hex, observed: Observed, { implementation } = deployment,
): Eip1193Provider & { readonly calls: string[] } {
  const calls: string[] = [];
  const { core, policy } = observed;
  const routing = core ?? policy;
  const selector = { blockHash: BLOCK_HASH, requireCanonical: true };
  const blockQuantity = `0x${(observed.blockNumber ?? BLOCK_NUMBER).toString(16)}`;
  const state = observed.anchored === false ? 0n :
    ((BigInt(observed.commitment) >> 64n) << 64n) | ANCHORED | (BigInt(observed.updateNonce) << UPDATE_NONCE_SHIFT) | 7n |
    (observed.commitment === ZERO_WORD ? 0n : ROTATED) | (observed.modePq ? MODE_PQ : 0n) | (core ? UPGRADED : 0n);
  let blockReads = 0;
  return {
    calls,
    async request({ method, params }) {
      calls.push(method);
      const list = (params ?? []) as readonly unknown[];
      switch (method) {
        case "eth_chainId":
          return "0x1";
        case "eth_getBlockByNumber":
          assert.ok(["finalized", "safe", "latest", blockQuantity].includes(String(list[0])));
          assert.equal(list[1], false);
          return {
            number: blockQuantity, timestamp: "0x64",
            hash: ++blockReads > (observed.reorgAfter ?? Infinity) ? word(0xb2) : BLOCK_HASH,
          };
        case "eth_getCode":
          assert.deepEqual(list[1], selector);
          if (list[0] === account) return observed.code ?? bytesToHex(cloneRuntime(implementation));
          if (list[0] === implementation) return observed.implementationCode ?? IMPLEMENTATION_CODE;
          assert.equal(list[0], core?.target);
          return observed.coreCode ?? MODULE_CODE;
        case "eth_getStorageAt":
          assert.equal(list[0], account);
          assert.deepEqual(list[2], selector);
          if (list[1] === STATE_SLOT) return bytesToHex(uintToBytes(state, 32));
          if (list[1] === PQ_ROOT_SLOT) return observed.pqRoot;
          if (list[1] === MODULE_SLOT) {
            return bytesToHex(uintToBytes((BigInt(routing?.epoch ?? 0) << 160n) | BigInt(routing?.target ?? ZERO_ADDRESS), 32));
          }
          if (list[1] === MODULE_HASH_SLOT) return routing?.codeHash ?? ZERO_WORD;
          if (list[1] === INIT_POLICY_SLOT && core === undefined) return policy?.initPolicyHash ?? ZERO_WORD;
          assert.fail(`unexpected storage slot ${String(list[1])}`);
        default:
          throw new Error(`unexpected request ${method}`);
      }
    },
  };
}

/** What a chain holds once it has applied the lineage of `capsule` up to `index`, its end when omitted. */
function appliedTo(capsule: RecoveryCapsule, index = capsule.lineage.length - 1): Observed {
  const entry = capsule.lineage[index]!;
  return { updateNonce: entry.update_nonce, commitment: entry.commitment, pqRoot: entry.pq_root };
}

type LiveExtras = Partial<Omit<VerifyCapsuleLiveOptions, "provider">>;

async function verifyLive(entry: { readonly capsule: RecoveryCapsule; readonly frame: Uint8Array }, observed: Observed, extras: LiveExtras = {}) {
  const { capsule, frame } = entry;
  return verifyRecoveryCapsuleLive(frame, {
    expectedGenesisCommitment: capsule.genesis_commitment, ...trust, provider: chainOf(capsule.account, observed), ...extras,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Codec and framing.
// ---------------------------------------------------------------------------------------------------------------

test("a frame round trips byte for byte and decodes to a frozen capsule", async () => {
  const { born, two, full, migrated, native } = await fixture;
  for (const { capsule, frame } of [born, two, full, migrated, native]) {
    const decoded = decodeRecoveryCapsule(frame);
    assert.deepEqual(decoded, capsule);
    assert.deepEqual(encodeRecoveryCapsule(decoded), frame);
    assert.equal(textOf(frame), referenceJson(capsule));
    assert.equal(Buffer.from(frame.subarray(0, 4)).toString("latin1"), "GLXC");
    assert.equal(Buffer.from(frame).readUInt32BE(4), frame.length - 8);
    assert.ok(Object.isFrozen(decoded) && Object.isFrozen(decoded.lineage) && Object.isFrozen(decoded.descriptor.birth));
  }
});

test("the framing refuses another magic, a short header, a wrong length and a trailing byte", async () => {
  const { frame } = (await fixture).two;
  for (const magic of ["PAL1", "BAD!"]) {
    assert.throws(() => decodeRecoveryCapsule(concatBytes(utf8ToBytes(magic), frame.subarray(4))), CodecError);
  }
  for (const length of [0, 4, 7]) {
    assert.throws(() => decodeRecoveryCapsule(frame.subarray(0, length)), CodecError);
  }
  for (const declared of [0, frame.length - 9, frame.length - 7, 0xffff_ffff]) {
    assert.throws(
      () => decodeRecoveryCapsule(concatBytes(CAPSULE_MAGIC, uintToBytes(declared, 4), frame.subarray(8))), CodecError);
  }
  assert.throws(() => decodeRecoveryCapsule(concatBytes(frame, Uint8Array.of(0))), CodecError);
  assert.throws(() => decodeRecoveryCapsule(frame.subarray(0, -1)), CodecError);
});

test("frames use the bytes of a view regardless of its overridden properties", async () => {
  const { capsule, frame } = (await fixture).two;
  const backing = new Uint8Array(frame.length + 9);
  backing.set(frame, 5);
  const view = backing.subarray(5, 5 + frame.length);
  Object.defineProperties(view, {
    length: { value: 0 },
    subarray: { value: () => assert.fail("a supplied frame method must not run") },
  });
  const decoded = decodeRecoveryCapsule(view);
  assert.deepEqual(decoded, capsule);
  backing.fill(0);
  assert.deepEqual(encodeRecoveryCapsule(decoded), frame);
});

test("capsule builders reject descriptor accessors and sparse or inherited records", async () => {
  const { capsule } = (await fixture).two;
  const { descriptor } = capsule;
  const birth = { ...descriptor.birth };
  let getterCalls = 0;
  Object.defineProperty(birth, "segment_bytes", { get() {
    getterCalls++;
    return descriptor.birth.segment_bytes;
  } });
  const updates = new Array(descriptor.updates.length);
  Object.setPrototypeOf(updates, descriptor.updates);
  for (const invalid of [
    { ...descriptor, birth },
    { ...descriptor, updates },
    { ...descriptor, deployment: Object.assign(Object.create({ extra: true }), descriptor.deployment) },
  ]) {
    assert.throws(() => buildRecoveryCapsule(invalid, trust), CodecError);
    assert.throws(() => encodeRecoveryCapsule({ ...capsule, descriptor: invalid }), CodecError);
  }
  assert.equal(getterCalls, 0);
});

test("the exported magic cannot change the wire format", async () => {
  const { capsule, frame } = (await fixture).two;
  const first = CAPSULE_MAGIC[0]!;
  try {
    CAPSULE_MAGIC[0] = 0;
    assert.deepEqual(encodeRecoveryCapsule(capsule), frame);
    assert.deepEqual(decodeRecoveryCapsule(frame), capsule);
  } finally {
    CAPSULE_MAGIC[0] = first;
  }
});

test("a frame of more than 2 MiB is refused before its body is read", async () => {
  const { capsule } = (await fixture).born;
  const body = new Uint8Array(MAX_CAPSULE_FRAME_BYTES - 7);
  const oversized = concatBytes(CAPSULE_MAGIC, uintToBytes(body.length, 4), body);
  assert.throws(() => decodeRecoveryCapsule(oversized), { name: "CodecError", message: /at most 2097152 bytes/ });
  const text = textOf(encodeRecoveryCapsule(capsule));
  assert.throws(() => decodeRecoveryCapsule(frameOf(text.padEnd(MAX_CAPSULE_FRAME_BYTES - 8, " "))),
    { name: "CodecError", message: /not canonical/ });
  const descriptor = { ...capsule.descriptor, protocol_version: "x".repeat(MAX_CAPSULE_FRAME_BYTES) };
  assert.throws(() => encodeRecoveryCapsule({ ...capsule, descriptor }), CodecError);
});

test("a history of more than 256 transitions is refused before its replay", async () => {
  const { capsule } = (await fixture).two;
  const bound = { name: "CodecError", message: /256|257/ };
  const lineage = Array(MAX_CAPSULE_LINEAGE_STEPS + 2).fill(capsule.lineage[1]!);
  assert.throws(() => encodeRecoveryCapsule({ ...capsule, lineage }), bound);
  assert.throws(() => decodeRecoveryCapsule(frameOf(referenceJson(sealed({ ...capsule, lineage })))), bound);
  const updates = Array(MAX_CAPSULE_LINEAGE_STEPS + 1).fill(capsule.descriptor.updates[0]!);
  const descriptor = { ...capsule.descriptor, updates };
  assert.throws(() => buildRecoveryCapsule(descriptor), bound);
  assert.throws(() => decodeRecoveryCapsule(encodeRecoveryCapsule(sealed({ ...capsule, descriptor }))), bound);
});

function requireRefusedTexts(original: string, texts: readonly string[]): void {
  for (const text of texts) {
    assert.notEqual(text, original, "the mutation must change the text");
    assert.throws(() => decodeRecoveryCapsule(frameOf(text)), CodecError, text.slice(0, 80));
  }
}

test("only one spelling of the body is accepted: key order, whitespace and hex case", async () => {
  const { capsule, frame } = (await fixture).two;
  const text = textOf(frame);
  const last = `,"schema":"${CAPSULE_SCHEMA}"}`;
  assert.ok(text.endsWith(last));
  const genesis = capsule.genesis_commitment;
  requireRefusedTexts(text, [
    `{"schema":"${CAPSULE_SCHEMA}",${text.slice(1, -last.length)}}`,
    ` ${text}`, `${text}\n`, `{ ${text.slice(1)}`, text.replace('"account":', '"account": '),
    text.replace(`"genesis_commitment":"${genesis}"`, `"genesis_commitment":"0x${genesis.slice(2).toUpperCase()}"`),
    text.replace('"account"', '"\\u0061ccount"'),
  ]);
});

test("a key written twice is refused at the root and in a nested object", async () => {
  const { capsule, frame } = (await fixture).two;
  const text = textOf(frame);
  assert.ok(text.startsWith("{"));
  requireRefusedTexts(text, [
    `{"account":"${capsule.account}",${text.slice(1)}`,
    `{"\\u0061ccount":"${capsule.account}",${text.slice(1)}`,
    text.replace('"lineage":[{', `"lineage":[{"commitment":"${capsule.lineage[0]!.commitment}",`),
    text.replace('"descriptor":{', `"descriptor":{"account":"${capsule.account}",`),
  ]);
});

test("an integer is written with digits only", async () => {
  const text = textOf((await fixture).two.frame);
  requireRefusedTexts(text, ["-0", "0.0", "1e2", "NaN", "Infinity", "-1", "00", '"0"', "null", "true", "4294967296"].map(
    (value) => text.replace('"module_epoch":0', `"module_epoch":${value}`)));
});

test("an unknown or a missing field is refused at every level", async () => {
  const text = textOf((await fixture).two.frame);
  assert.ok(text.startsWith("{"));
  requireRefusedTexts(text, [
    `{"aaa":1,${text.slice(1)}`,
    `{"__proto__":{},${text.slice(1)}`,
    text.replace('"lineage":[{', '"lineage":[{"constructor":{},'),
    text.replace('"descriptor":{', '"descriptor":{"__proto__":{},'),
    text.replace('"lineage":[{', '"lineage":[{"aaa":1,'),
    text.replace('"descriptor":{', '"descriptor":{"aaa":1,'),
    text.replace('"module_epoch":0,', ""),
    text.replace(`,"schema":"${CAPSULE_SCHEMA}"}`, "}"),
    text.replace(CAPSULE_SCHEMA, "glaux.recovery-capsule.v2"),
  ]);
});

test("a tampered derived field is refused, also when the capsule digest was computed again", async () => {
  const { capsule } = (await fixture).two;
  const [first, second, ...rest] = capsule.lineage;
  const forged = word(0xee);
  const tampered: RecoveryCapsule[] = [
    { ...capsule, genesis_commitment: forged },
    { ...capsule, head_digest: forged },
    { ...capsule, lineage: [first!, { ...second!, checkpoint_digest: forged }, ...rest] },
    { ...capsule, lineage: [first!, { ...second!, prev_digest: forged }, ...rest] },
    { ...capsule, lineage: [first!, { ...second!, commitment: forged }, ...rest] },
    { ...capsule, lineage: [first!, { ...second!, kind: "pq_change" }, ...rest] },
    { ...capsule, lineage: capsule.lineage.slice(0, -1) },
  ];
  for (const bad of tampered) {
    assert.throws(() => decodeRecoveryCapsule(encodeRecoveryCapsule(bad)), CodecError);
    assert.throws(() => decodeRecoveryCapsule(encodeRecoveryCapsule(sealed(bad))), CodecError);
  }
  assert.throws(() => decodeRecoveryCapsule(encodeRecoveryCapsule({ ...capsule, capsule_digest: forged })), CodecError);
});

test("no single flipped bit is accepted in 100 seeded positions", async () => {
  const { frame } = (await fixture).full;
  let seed = 0x9e3779b9;
  const next = (bound: number): number => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return (seed >>> 0) % bound;
  };
  let accepted = 0;
  for (let round = 0; round < 100; round++) {
    const flipped = Uint8Array.from(frame);
    const position = next(flipped.length);
    flipped[position] = flipped[position]! ^ (1 << next(8));
    try {
      decodeRecoveryCapsule(flipped);
      accepted++;
    } catch (error) {
      assert.ok(error instanceof GlauxError, `position ${position}`);
    }
  }
  assert.equal(accepted, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// Lineage and parity.
// ---------------------------------------------------------------------------------------------------------------

test("a birth without updates has one entry that starts the chain", async () => {
  const { born, account, genesis } = await fixture;
  const [entry, ...others] = born.capsule.lineage;
  assert.deepEqual(others, []);
  assert.deepEqual({ ...entry, checkpoint_digest: null }, {
    sequence: 0, kind: "birth", update_nonce: 0, pq_epoch: 0, commitment: genesis, pq_root: ZERO_WORD,
    module_epoch: 0, prev_digest: ZERO_WORD, checkpoint_digest: null,
  });
  assert.equal(born.capsule.account, account);
  assert.equal(born.capsule.genesis_commitment, genesis);
});

test("every operation and the certificates between them become entries in order", async () => {
  const { full, two, history, offline } = await fixture;
  const { lineage } = full.capsule;
  assert.deepEqual(full.capsule.descriptor.updates.map((record) => record.op),
    ["REPLACE", "ADD", "REMOVE", "INIT_RESERVE", "SET_MODULE"]);
  assert.deepEqual(lineage.map((entry) => [entry.sequence, entry.kind, entry.update_nonce, entry.pq_epoch, entry.module_epoch]), [
    [0, "birth", 0, 0, 0], [1, "update", 1, 0, 0], [2, "update", 2, 0, 0], [3, "update", 3, 0, 0],
    [4, "update", 4, 1, 0], [5, "pq_change", 4, 2, 0], [6, "pq_change", 4, 3, 0], [7, "update", 5, 3, 1],
  ]);
  // A longer history keeps the digests of the shorter one.
  assert.deepEqual(lineage.slice(0, 3), two.capsule.lineage);
  const { derivedState, lineageDigests } = verifyRecoveryCapsuleOffline(full.frame, offline);
  assert.equal(derivedState.salt, history.full.salt);
  assert.equal(derivedState.commitment, lineage[7]!.commitment);
  assert.equal(derivedState.pqRoot, lineage[7]!.pq_root);
  assert.deepEqual(lineageDigests, lineage.map((entry) => entry.checkpoint_digest));
});

test("the digests match a second implementation of the format", async () => {
  const { full, migrated, native, forkThree } = await fixture;
  for (const { capsule } of [full, migrated, native, forkThree]) {
    let previous = ZERO_WORD;
    for (const [sequence, entry] of capsule.lineage.entries()) {
      assert.equal(entry.prev_digest, previous);
      const update = entry.kind === "update" ? capsule.descriptor.updates[entry.update_nonce - 1] : undefined;
      const block = update?.op === "SET_MODULE" ? decodeUpdateBlock(update.block_bytes) : undefined;
      previous = referenceDigest("checkpoint", {
        account: capsule.account, init_hash: capsule.descriptor.deployment.init_hash, kind: entry.kind,
        module_epoch: entry.module_epoch, pq_epoch: entry.pq_epoch, pq_root: entry.pq_root, prev_digest: previous,
        sequence, state_commitment: entry.commitment, update_nonce: entry.update_nonce,
        ...(block?.op === OP_SET_MODULE ? {
          module: block.module, module_code_hash: block.moduleCodeHash, init_policy_hash: block.initPolicyHash,
        } : {}),
      });
      assert.equal(entry.checkpoint_digest, previous);
    }
    assert.equal(capsule.head_digest, previous);
    assert.deepEqual(sealed(capsule), capsule);
  }
});

test("a native PQ birth and a migrated history verify", async () => {
  const { native, migrated, twiceCertified, offline } = await fixture;
  const { capsule } = verifyRecoveryCapsuleOffline(native.frame, {
    ...offline, expectedGenesisCommitment: native.capsule.genesis_commitment,
  });
  assert.equal(capsule.lineage.length, 1);
  assert.equal(capsule.lineage[0]!.pq_epoch, 1);
  assert.equal(capsule.lineage[0]!.commitment, capsule.genesis_commitment);
  assert.equal((await verifyLive(native, { ...appliedTo(capsule), commitment: ZERO_WORD, modePq: true })).freshness.fresh, true);

  // MIGRA moves neither counter: the lineage is the same and the capsule is not.
  assert.deepEqual(verifyRecoveryCapsuleOffline(migrated.frame, offline).capsule.lineage, twiceCertified.capsule.lineage);
  assert.notEqual(migrated.capsule.capsule_digest, twiceCertified.capsule.capsule_digest);
});

test("offline capsule verification freezes the classical update nonce after MIGRA", async () => {
  const { updatedAfterReserve: { capsule }, offline } = await fixture;
  const [, first, second] = capsule.lineage;
  const snapshot = (entry: RecoveryCapsule["lineage"][number], block: number) => ({
    chain_id: 1n, block_number: BigInt(block), block_hash: word(block), mode_pq: true,
    update_nonce: entry.update_nonce, pq_epoch: entry.pq_epoch, pq_root: entry.pq_root, commitment: entry.commitment,
  });
  const verify = (later: typeof first) => {
    const descriptor = { ...capsule.descriptor, snapshots: [snapshot(first!, 100), snapshot(later!, 200)] };
    const frame = encodeRecoveryCapsule(sealed({ ...capsule, descriptor }));
    return verifyRecoveryCapsuleOffline(frame, offline);
  };
  assert.equal(verify(first).capsule.descriptor.snapshots[1]!.update_nonce, 1);
  assert.throws(() => verify(second), { name: "CommitmentError", message: /update_nonce changed after MIGRA/ });
});

test("the genesis and the manifest are pinned, and a test deployment needs the opt-in", async () => {
  const { two, offline } = await fixture;
  const verify = (options: object) => () => verifyRecoveryCapsuleOffline(two.frame, { ...offline, ...options });
  assert.throws(verify({ expectedGenesisCommitment: word(0x01) }), CommitmentError);
  assert.throws(verify({ trustedManifest: TESTNET_CANDIDATE_MANIFESTS["0.5.0"] }), CommitmentError);
  assert.throws(verify({ allowNonCanonical: false }), NonCanonicalManifestError);
  assert.throws(verify({ expectedGenesisCommitment: undefined }), CodecError);
  assert.throws(verify({ verifySignature: true }), CodecError);
  assert.throws(() => verifyRecoveryCapsuleOffline(two.frame, {
    expectedGenesisCommitment: offline.expectedGenesisCommitment, trustedManifest: manifest,
  }), NonCanonicalManifestError);
  assert.throws(() => buildRecoveryCapsule(two.capsule.descriptor, { trustedManifest: manifest }), NonCanonicalManifestError);
});

test("a curve vote or a certificate signature that does not verify is refused", async () => {
  const { two, full, offline } = await fixture;
  const { descriptor } = full.capsule;
  const [first, second] = descriptor.pq_changes;
  const { pair } = decodePqCertificate(second!.certificate!);
  const certificate = bytesToHex(encodePqCertificate({ ...decodePqCertificate(first!.certificate!), pair }));
  const badCertificate = encodeRecoveryCapsule(sealed({
    ...full.capsule, descriptor: { ...descriptor, pq_changes: [{ ...first!, certificate }, second!] },
  }));
  for (const [frame, message] of [
    [withForeignVote(two.capsule, 1, 0), /vote of slot 0/],
    [badCertificate, /certificate signature of PQ key 0/],
  ] as const) {
    // The structure holds, so decoding alone does not notice: a decoded capsule is not authenticated.
    const decoded = decodeRecoveryCapsule(frame);
    assert.throws(() => verifyRecoveryCapsuleOffline(frame, offline), { name: "CommitmentError", message });
    assert.throws(() => buildRecoveryCapsule(decoded.descriptor), CommitmentError);
    assert.equal(verifyRecoveryCapsuleOffline(frame, { ...offline, verifySignatures: false }).freshness.fresh, false);
  }
});

test("WebAuthn possession proofs are verified during capsule replay", async () => {
  const { history, offline } = await fixture;
  const passkey = new WebAuthnP256Signer(new Uint8Array(32).fill(0x35));
  const next = await seatKey(history.one, OP_REPLACE, passkey, word(0x36));
  const { capsule, frame } = packed(next.descriptor);
  assert.equal(verifyRecoveryCapsuleOffline(frame, offline).derivedState.slotHashes[2], passkey.slotHash);

  const block = decodeUpdateBlock(next.descriptor.updates[1]!.block_bytes);
  assert.ok(block.op === OP_REPLACE && block.newSig.kind === passkey.kind);
  const newSig = await passkey.signDigest(word(0x37));
  const updates = [...next.descriptor.updates];
  updates[1] = { ...updates[1]!, block_bytes: bytesToHex(encodeUpdateBlock({ ...block, newSig })) };
  const rejected = encodeRecoveryCapsule(sealed({ ...capsule, descriptor: { ...next.descriptor, updates } }));
  assert.deepEqual(decodeRecoveryCapsule(rejected).lineage, capsule.lineage);
  assert.throws(() => verifyRecoveryCapsuleOffline(rejected, offline),
    { name: "CommitmentError", message: /possession proof of the incoming key/ });
});

test("the descriptor of a decoded capsule serves completeness, fan-out and encrypted backups", async () => {
  const { full, account } = await fixture;
  const { descriptor } = decodeRecoveryCapsule(full.frame);
  const completeness = verifyEip4444Completeness(descriptor);
  assert.equal(completeness.complete, true);
  assert.equal(completeness.headUpdateNonce, 5);
  assert.equal(completeness.headPqEpoch, 3);
  const plan = planMultichainFanout(descriptor, [
    { chainId: 1n, anchored: false, updateNonce: 0, pqEpoch: 0, modePq: false },
  ], trust);
  assert.equal(plan.account, account);
  assert.equal(plan.targets[0]!.status, "catch_up");
  assert.equal(plan.targets[0]!.actions[0]!.kind, "initialize");
  const secret = new Uint8Array(32).fill(0x55);
  assert.deepEqual(await decryptRecoveryBackup(await encryptRecoveryBackup(descriptor, secret), secret), descriptor);
});

// ---------------------------------------------------------------------------------------------------------------
// Freshness against a live chain.
// ---------------------------------------------------------------------------------------------------------------

test("an offline verification never claims freshness", async () => {
  const { born, full, migrated, offline } = await fixture;
  for (const { frame } of [born, full, migrated]) {
    for (const verified of [
      verifyRecoveryCapsuleOffline(frame, offline), await new RecoveryCapsuleGuard().acceptOffline(frame, offline),
    ]) {
      assert.deepEqual(verified.freshness, {
        status: "offline_unverified_freshness", fresh: false, reason: "no_live_state_read",
      });
    }
  }
});

test("a new guard accepts the current capsule using pinned storage reads and no logs", async () => {
  const { two, account, offline } = await fixture;
  const provider = chainOf(account, appliedTo(two.capsule));
  const { freshness } = await new RecoveryCapsuleGuard().acceptLive(two.frame, { ...offline, provider });
  assert.ok(freshness.status === "live_fresh");
  assert.equal(freshness.fresh, true);
  assert.equal(freshness.anchor.chainId, 1n);
  assert.equal(freshness.anchor.blockNumber, BLOCK_NUMBER);
  assert.equal(freshness.anchor.blockHash, BLOCK_HASH);
  assert.equal(freshness.anchor.cloneVerified, true);
  assert.equal(freshness.anchor.stateWord.updateNonce, 2);
  const count = (method: string): number => provider.calls.filter((call) => call === method).length;
  assert.equal(count("eth_getLogs"), 0);
  assert.equal(count("eth_call"), 0);
  assert.equal(count("eth_getCode"), 2);
  assert.equal(count("eth_getStorageAt"), 5);
  assert.equal(count("eth_getBlockByNumber"), 2);
  assert.ok(Object.isFrozen(freshness) && Object.isFrozen(freshness.anchor.stateWord));
});

test("live verification requires an authenticated capsule before reading the provider", async () => {
  const { two, account, offline } = await fixture;
  const provider = chainOf(account, appliedTo(two.capsule));
  const otherVote = withForeignVote(two.capsule, 1, 0);
  await assert.rejects(verifyRecoveryCapsuleLive(otherVote, { ...offline, provider, verifySignatures: false }), CodecError);
  await assert.rejects(verifyRecoveryCapsuleLive(otherVote, { ...offline, provider }), CommitmentError);
  assert.deepEqual(provider.calls, []);
});

test("block pins require canonical quantities and own data fields", async () => {
  const { two, account, offline } = await fixture;
  const chain = chainOf(account, appliedTo(two.capsule));
  let getterCalls = 0;
  const block = { number: "0x2a", timestamp: "0x64", hash: BLOCK_HASH };
  const accessor = { ...block, get hash() { getterCalls++; return BLOCK_HASH; } };
  for (const [method, answer] of [
    ["eth_chainId", "0x01"],
    ["eth_getBlockByNumber", { ...block, number: "0x02a" }],
    ["eth_getBlockByNumber", { ...block, timestamp: "0x064" }],
    ["eth_getBlockByNumber", Object.create(block)],
    ["eth_getBlockByNumber", accessor],
  ] as const) {
    const provider: Eip1193Provider = { async request(request) {
      return request.method === method ? answer : chain.request(request);
    } };
    await assert.rejects(verifyRecoveryCapsuleLive(two.frame, { ...offline, provider }), CodecError);
  }
  assert.equal(getterCalls, 0);
});

test("live verification rejects an implementation that does not match the trusted manifest", async () => {
  const { two, account } = await fixture;
  const head = appliedTo(two.capsule);
  const eip7702 = bytesToHex(concatBytes(Uint8Array.of(0xef, 0x01, 0x00), new Uint8Array(20).fill(0x22)));
  for (const [implementationCode, message] of [
    [MODULE_CODE, /the implementation code hash does not match the trusted manifest/],
    ["0x", /the implementation has no contract code at this block/],
    ["0xef01", /the implementation code has a delegation prefix \(0xef01\)/],
    [eip7702, /the implementation code has a delegation prefix \(0xef01\)/],
  ] as const) {
    await assert.rejects(verifyLive(two, { ...head, implementationCode }), { name: "CommitmentError", message });
  }
  // Even without trustedManifest, empty or 0xef01-delegated implementation code must fail closed.
  const withoutManifest = { expectedGenesisCommitment: two.capsule.genesis_commitment };
  for (const [implementationCode, message] of [
    ["0x", /the implementation has no contract code at this block/],
    ["0xef01", /the implementation code has a delegation prefix \(0xef01\)/],
    [eip7702, /the implementation code has a delegation prefix \(0xef01\)/],
  ] as const) {
    await assert.rejects(
      verifyRecoveryCapsuleLive(two.frame, {
        ...withoutManifest,
        provider: chainOf(account, { ...head, implementationCode }),
      }),
      { name: "CommitmentError", message },
    );
  }
  const unpinned = await verifyRecoveryCapsuleLive(two.frame, {
    ...withoutManifest,
    provider: chainOf(account, { ...head, implementationCode: MODULE_CODE }),
  });
  assert.equal(unpinned.freshness.status, "live_fresh");
});

test("the earlier deployment family uses its own pinned clone and implementation", async () => {
  const protocol = "0.6.0";
  const manifest = TESTNET_CANDIDATE_MANIFESTS[protocol];
  const earlierDeployment = deploymentOf(manifest);
  const birth = await classicalBirth(earlierDeployment.init_hash);
  const trust = trustOf(manifest);
  const capsule = buildRecoveryCapsule({
    schema: DESCRIPTOR_SCHEMA, protocol_version: protocol, account: birth.account, deployment: earlierDeployment,
    birth: { commitment: birth.commitment, segment_bytes: birth.birthSegment, anchor: null },
    updates: [], pq_changes: [], snapshots: [],
  }, trust);
  const frame = encodeRecoveryCapsule(capsule);
  const options = { ...trust, expectedGenesisCommitment: birth.commitment };
  const head = appliedTo(capsule);
  const provider = chainOf(capsule.account, head, earlierDeployment);
  assert.equal((await verifyRecoveryCapsuleLive(frame, { ...options, provider })).freshness.status, "live_fresh");
  assert.equal(provider.calls.includes("eth_getLogs"), false);
  for (const observed of [
    { ...head, code: bytesToHex(cloneRuntime(deployment.implementation)) },
    { ...head, implementationCode: MODULE_CODE },
  ]) {
    await assert.rejects(verifyRecoveryCapsuleLive(frame, {
      ...options, provider: chainOf(capsule.account, observed, earlierDeployment),
    }), CommitmentError);
  }
});

test("a capsule behind the chain is stale, and a guard does not store it", async () => {
  const { one, two, account, offline } = await fixture;
  const ahead = appliedTo(two.capsule);
  await assert.rejects(verifyLive(one, ahead), StaleCapsuleError);
  const { freshness } = await verifyLive(one, ahead, { failOnStaleOrDiverged: false });
  assert.ok(freshness.status === "stale_against_chain");
  assert.equal(freshness.reason, "on-chain updateNonce is ahead of capsule head");

  const store = new InMemoryCapsuleStore();
  const options = { ...offline, provider: chainOf(account, ahead), failOnStaleOrDiverged: false };
  const verified = await new RecoveryCapsuleGuard(store).acceptLive(one.frame, options);
  assert.equal(verified.freshness.status, "stale_against_chain");
  assert.equal(store.get(account), undefined);
});

test("a newer certificate at the same nonce is not fresh", async () => {
  const { certified, twiceCertified } = await fixture;
  const newer = appliedTo(twiceCertified.capsule);
  assert.equal(newer.updateNonce, appliedTo(certified.capsule).updateNonce);
  await assert.rejects(verifyLive(certified, newer), StaleCapsuleError);
  const { freshness } = await verifyLive(certified, newer, { failOnStaleOrDiverged: false });
  assert.equal(freshness.status, "diverged_from_chain");
  assert.equal(freshness.fresh, false);
});

test("a capsule from before the migration is stale on a migrated chain", async () => {
  const { twiceCertified, migrated } = await fixture;
  const observed = { ...appliedTo(twiceCertified.capsule), modePq: true };
  await assert.rejects(verifyLive(twiceCertified, observed), StaleCapsuleError);
  assert.equal((await verifyLive(migrated, observed)).freshness.status, "live_fresh");
});

test("a migrated copy must retain a reachable commitment while certificates advance its root", async () => {
  const { migrated, migratedWithCertificate, certified } = await fixture;
  const head = { ...appliedTo(migrated.capsule), modePq: true };
  const frozen = { ...head, commitment: appliedTo(certified.capsule).commitment };
  assert.equal((await verifyLive(migratedWithCertificate, frozen)).freshness.status, "live_fresh");
  await assert.rejects(verifyLive(migrated, { ...head, commitment: word(0xc5) }), EquivocationError);
  const { freshness } = await verifyLive(migrated, { ...head, commitment: word(0xc5) }, { failOnStaleOrDiverged: false });
  assert.equal(freshness.status, "diverged_from_chain");
});

test("the commitment freezes by the reserve epoch of an older migrated snapshot", async () => {
  const { certified, twiceCertified } = await fixture;
  const prior = certified.capsule.lineage.at(-1)!;
  const capsule = packed({
    ...twiceCertified.capsule.descriptor,
    snapshots: [{
      chain_id: 1n, block_number: BLOCK_NUMBER - 1n, block_hash: word(0xb2), update_nonce: prior.update_nonce,
      pq_epoch: prior.pq_epoch, commitment: prior.commitment, pq_root: prior.pq_root, mode_pq: true,
    }],
  });
  const observed = { ...appliedTo(capsule.capsule), modePq: true };
  await assert.rejects(verifyLive(capsule, observed), EquivocationError);
  assert.equal((await verifyLive(capsule, { ...observed, commitment: prior.commitment })).freshness.status, "live_fresh");
});

/** The state of one lineage entry on the test chain, one block before the block the provider serves. */
const olderSnapshot = (entry: RecoveryCapsule["lineage"][number], mode_pq: boolean) => ({
  chain_id: 1n, block_number: BLOCK_NUMBER - 1n, block_hash: word(0xb2), update_nonce: entry.update_nonce,
  pq_epoch: entry.pq_epoch, commitment: entry.commitment, pq_root: entry.pq_root, mode_pq,
});

test("the commitment cannot freeze below the reserve epoch of an older classical snapshot", async () => {
  const { migratedWithCertificate, certified, twiceCertified } = await fixture;
  const before = certified.capsule.lineage.at(-1)!;
  const after = twiceCertified.capsule.lineage.at(-1)!;
  const withSnapshot = (entry: typeof before) =>
    packed({ ...migratedWithCertificate.capsule.descriptor, snapshots: [olderSnapshot(entry, false)] });
  const observed = { ...appliedTo(twiceCertified.capsule), modePq: true };
  const frozenBefore = { ...observed, commitment: before.commitment };
  await assert.rejects(verifyLive(withSnapshot(after), frozenBefore), EquivocationError);
  assert.equal((await verifyLive(withSnapshot(after), observed)).freshness.status, "live_fresh");
  assert.equal((await verifyLive(withSnapshot(before), frozenBefore)).freshness.status, "live_fresh");
});

test("a classical update after an older migrated snapshot is an equivocation", async () => {
  const { full, twiceCertified } = await fixture;
  const migratedAt = (entry: RecoveryCapsule["lineage"][number]) =>
    packed({ ...full.capsule.descriptor, snapshots: [olderSnapshot(entry, true)] });
  const observed = { ...appliedTo(full.capsule), modePq: true };
  await assert.rejects(verifyLive(migratedAt(twiceCertified.capsule.lineage.at(-1)!), observed), EquivocationError);
  assert.equal((await verifyLive(migratedAt(full.capsule.lineage.at(-1)!), observed)).freshness.status, "live_fresh");
});

test("a migrated copy cannot catch up its classical counter", async () => {
  const { migrated, full, account, offline } = await fixture;
  assert.ok(migrated.capsule.descriptor.migra);
  const later = packed({ ...full.capsule.descriptor, migra: migrated.capsule.descriptor.migra });
  const observed = { ...appliedTo(migrated.capsule), modePq: true };
  await assert.rejects(verifyLive(later, observed), EquivocationError);
  const store = new InMemoryCapsuleStore();
  const { freshness } = await new RecoveryCapsuleGuard(store).acceptLive(later.frame, {
    ...offline, provider: chainOf(account, observed), failOnStaleOrDiverged: false,
  });
  assert.equal(freshness.status, "diverged_from_chain");
  assert.equal(store.get(account), undefined);
});

test("a native PQ copy cannot carry a classical commitment", async () => {
  const { native } = await fixture;
  await assert.rejects(verifyLive(native, { ...appliedTo(native.capsule), modePq: true }), CommitmentError);
});

test("a chain that has to catch up is reported with its distance and does not throw", async () => {
  const { two, full, history } = await fixture;
  const lagging = async (entry: typeof two, observed: Observed) => {
    const { freshness } = await verifyLive(entry, observed);
    assert.ok(freshness.status === "chain_lagging");
    return [freshness.matchedLineageIndex, freshness.aheadByUpdates, freshness.aheadByPqEpochs];
  };
  assert.deepEqual(await lagging(two, appliedTo(two.capsule, 1)), [1, 1, 0]);
  assert.deepEqual(await lagging(two, appliedTo(two.capsule, 0)), [0, 2, 0]);
  assert.deepEqual(await lagging(full, appliedTo(full.capsule, 5)), [5, 1, 1]);

  // The last update can reach a chain before the last certificate.
  const { seats, salt } = history.full;
  const root = rootOf(history.certified);
  const commuted = {
    updateNonce: 5, pqRoot: root, commitment: commitC(3, seats.map((seat) => seat.slotHash), commitX(root, salt)),
    policy: { epoch: 1, target: deployment.entry, codeHash: moduleCodeHash, initPolicyHash: ZERO_WORD },
  };
  assert.deepEqual(await lagging(full, commuted), [5, 0, 1]);
});

test("same-chain snapshots constrain anchors at older and newer blocks", async () => {
  const { two } = await fixture;
  const head = two.capsule.lineage[2]!;
  const prev = two.capsule.lineage[1]!;
  const snapshot = {
    chain_id: 1n, block_number: 1000n, block_hash: word(0xa0), update_nonce: 2, pq_epoch: 0,
    commitment: head.commitment, pq_root: head.pq_root, mode_pq: false,
  };
  const withSnapshot = (changes?: Partial<typeof snapshot>) =>
    packed({ ...two.capsule.descriptor, snapshots: [{ ...snapshot, ...changes }] });
  const verified = withSnapshot();
  const current = appliedTo(two.capsule);
  const earlier = appliedTo(two.capsule, 1);
  const cases = [
    ["lost anchor", verified, { ...current, anchored: false, blockNumber: 1001n }, "diverged_from_chain"],
    ["cleared MODE_PQ", withSnapshot({ mode_pq: true }), { ...current, blockNumber: 1001n }, "diverged_from_chain"],
    ["regressed nonce", verified, { ...earlier, blockNumber: 1001n }, "diverged_from_chain"],
    ["ahead of newer snapshot", withSnapshot({ update_nonce: 1, commitment: prev.commitment }),
      { ...current, blockNumber: 999n }, "diverged_from_chain"],
    ["older and behind", verified, { ...earlier, blockNumber: 999n }, "chain_lagging"],
    ["newer and current", verified, { ...current, blockNumber: 1001n }, "live_fresh"],
  ] as const;
  for (const [label, capsule, observed, expected] of cases) {
    const { freshness } = await verifyLive(capsule, observed, { failOnStaleOrDiverged: false });
    assert.equal(freshness.status, expected, label);
  }
});

test("module settings are bound to the lineage and checked against live storage", async () => {
  const { full, history, offline } = await fixture;
  const otherPolicy = word(0xc6);
  const different = packed((await setModule(history.twiceCertified, history.full.salt, otherPolicy)).descriptor);
  const noModule = packed((await seatKey(
    history.twiceCertified, OP_REPLACE, history.twiceCertified.seats[2]!, history.full.salt,
  )).descriptor);
  assert.equal(appliedTo(full.capsule).commitment, appliedTo(different.capsule).commitment);
  assert.equal(appliedTo(noModule.capsule).commitment, appliedTo(different.capsule).commitment);
  assert.notEqual(full.capsule.head_digest, different.capsule.head_digest);
  const guard = new RecoveryCapsuleGuard();
  await guard.acceptOffline(full.frame, offline);
  await assert.rejects(guard.acceptOffline(different.frame, offline), EquivocationError);

  const observed = {
    ...appliedTo(full.capsule),
    policy: { epoch: 1, target: deployment.entry, codeHash: moduleCodeHash, initPolicyHash: otherPolicy },
  };
  await assert.rejects(verifyLive(full, observed), EquivocationError);
  await assert.rejects(verifyLive(noModule, observed), EquivocationError);
  assert.equal((await verifyLive(different, observed)).freshness.status, "live_fresh");
});

test("an anchored classical policy must match all three storage slots even at nonce zero", async () => {
  const { born, two } = await fixture;
  for (const [entry, policy] of [
    [born, { epoch: 1, target: deployment.entry, codeHash: moduleCodeHash, initPolicyHash: ZERO_WORD }],
    [two, { epoch: 0, target: ZERO_ADDRESS, codeHash: moduleCodeHash, initPolicyHash: ZERO_WORD }],
    [two, { epoch: 0, target: ZERO_ADDRESS, codeHash: ZERO_WORD, initPolicyHash: word(0xc0) }],
  ] as const) {
    await assert.rejects(verifyLive(entry, { ...appliedTo(entry.capsule), policy }), EquivocationError);
  }
});

test("a chain on another branch is an equivocation at the head and behind it", async () => {
  const { two, forkOne, forkTwo } = await fixture;
  for (const observed of [appliedTo(forkTwo.capsule), appliedTo(forkOne.capsule)]) {
    await assert.rejects(verifyLive(two, observed), EquivocationError);
    const { freshness } = await verifyLive(two, observed, { failOnStaleOrDiverged: false });
    assert.equal(freshness.status, "diverged_from_chain");
    assert.equal(freshness.fresh, false);
  }
});

test("a block that changes during the read is an equivocation", async () => {
  const { two, account, offline } = await fixture;
  for (const extras of [{}, { failOnStaleOrDiverged: false }]) {
    await assert.rejects(verifyLive(two, { ...appliedTo(two.capsule), reorgAfter: 1 }, extras), EquivocationError);
  }
  await assert.rejects(verifyLive(two, { ...appliedTo(two.capsule), code: "0x", reorgAfter: 1 }), EquivocationError);
  for (const field of [{ number: "0x2b" }, { timestamp: "0x65" }]) {
    const chain = chainOf(account, appliedTo(two.capsule));
    const provider: Eip1193Provider = { async request(request) {
      const result = await chain.request(request);
      if (request.method === "eth_getBlockByNumber" && (request.params as readonly unknown[])[0] === "0x2a") {
        return { ...(result as object), ...field };
      }
      return result;
    } };
    await assert.rejects(verifyRecoveryCapsuleLive(two.frame, { ...offline, provider }), EquivocationError);
  }
});

test("the account code must be the clone runtime, and an empty account is not anchored", async () => {
  const { two } = await fixture;
  const head = appliedTo(two.capsule);
  const delegated = bytesToHex(concatBytes(Uint8Array.of(0xef, 0x01, 0x00), new Uint8Array(20).fill(0x11)));
  for (const code of [delegated, MODULE_CODE, bytesToHex(cloneRuntime(deployment.entry))]) {
    await assert.rejects(verifyLive(two, { ...head, code }), CommitmentError);
  }
  await assert.rejects(verifyLive(two, { ...head, code: "0x" }), CommitmentError);
  const empty = { updateNonce: 0, commitment: ZERO_WORD, pqRoot: ZERO_WORD, anchored: false };
  for (const [observed, cloneVerified] of [[{ ...empty, code: "0x" as const }, false], [empty, true]] as const) {
    const { freshness } = await verifyLive(two, observed);
    assert.ok(freshness.status === "unanchored_counterfactual");
    assert.equal(freshness.anchor.cloneVerified, cloneVerified);
  }
});

test("pins from another source defeat a provider that serves an old state", async () => {
  const { one, two, account, offline } = await fixture;
  const old = appliedTo(one.capsule);
  // The provider alone cannot be caught: it serves a consistent old block.
  assert.equal((await verifyLive(one, old)).freshness.status, "live_fresh");
  await assert.rejects(verifyLive(one, old, { expectedBlockHash: word(0xb9) }), EquivocationError);

  const provider = chainOf(account, old);
  const head = two.capsule.lineage[2]!;
  await assert.rejects(
    verifyRecoveryCapsuleLive(one.frame, { ...offline, provider, expectedHeadCommitment: head.commitment }), CommitmentError);
  await assert.rejects(
    verifyRecoveryCapsuleLive(one.frame, { ...offline, provider, expectedHeadPqRoot: word(0x09) }), CommitmentError);
  assert.deepEqual(provider.calls, []);

  const { freshness } = await verifyLive(two, appliedTo(two.capsule), {
    toBlock: BLOCK_NUMBER, expectedBlockHash: BLOCK_HASH, expectedHeadCommitment: head.commitment,
    expectedHeadPqRoot: head.pq_root,
  });
  assert.ok(freshness.status === "live_fresh");
  assert.equal(freshness.anchor.l1BlockHash, BLOCK_HASH);
  await assert.rejects(verifyLive(two, appliedTo(two.capsule), { toBlock: BLOCK_NUMBER, blockTag: "latest" }), CodecError);
});

test("a core upgrade must be the one the capsule records", async () => {
  const { four } = await fixture;
  const target: Hex = `0x${"11".repeat(20)}`;
  const core = { epoch: 1, target, codeHash: moduleCodeHash };
  const upgraded = { ...appliedTo(four.capsule), core };
  await assert.rejects(verifyLive(four, upgraded), StaleCapsuleError);

  const head = four.capsule.lineage[4]!;
  const recording = (code_hash: Hex) => packed({
    ...four.capsule.descriptor,
    snapshots: [{
      chain_id: 1n, block_number: 10n, block_hash: word(0xa0), update_nonce: 4, pq_epoch: 1,
      commitment: head.commitment, pq_root: head.pq_root, mode_pq: false,
      upgrade: {
        epoch: 1, target, code_hash, scheme: ZERO_ADDRESS, scheme_epoch: 0, scheme_code_hash: ZERO_WORD,
        publication_key: ZERO_WORD,
      },
    }],
  });
  const { freshness } = await verifyLive(recording(moduleCodeHash), upgraded);
  assert.ok(freshness.status === "live_fresh");
  assert.equal(freshness.anchor.moduleEpoch, 1);
  assert.equal(freshness.anchor.moduleAddress, target);
  assert.equal(freshness.anchor.moduleCodeHash, moduleCodeHash);
  for (const coreCode of ["0x", "0x6001"] as const) {
    await assert.rejects(verifyLive(recording(moduleCodeHash), { ...upgraded, coreCode }), CommitmentError);
  }
  await assert.rejects(verifyLive(recording(word(0xc0)), upgraded), EquivocationError);
  const base = appliedTo(four.capsule);
  await assert.rejects(verifyLive(recording(moduleCodeHash), base), EquivocationError);
  assert.equal((await verifyLive(recording(moduleCodeHash), { ...base, blockNumber: 9n })).freshness.status, "chain_lagging");
  const snap1 = {
    chain_id: 1n, block_number: 10n, block_hash: word(0xa0), update_nonce: 4, pq_epoch: 1,
    commitment: head.commitment, pq_root: head.pq_root, mode_pq: false,
    upgrade: {
      epoch: 1, target, code_hash: moduleCodeHash, scheme: ZERO_ADDRESS, scheme_epoch: 0, scheme_code_hash: ZERO_WORD,
      publication_key: ZERO_WORD,
    },
  };
  const snap2 = { ...snap1, block_number: BLOCK_NUMBER, block_hash: BLOCK_HASH, upgrade: { ...snap1.upgrade, epoch: 2 } };
  const upgradedTwice = packed({ ...four.capsule.descriptor, snapshots: [snap1, snap2] });
  await assert.rejects(verifyLive(upgradedTwice, upgraded), EquivocationError);
  await assert.rejects(
    verifyLive(recording(moduleCodeHash), { ...upgraded, blockNumber: 10n, core: { ...core, epoch: 2 } }),
    EquivocationError,
  );
  const { upgrade: _omitted, ...legacyNewer } = { ...snap1, block_number: BLOCK_NUMBER + 10n, block_hash: word(0xa2) };
  const withLegacy = packed({ ...four.capsule.descriptor, snapshots: [snap1, legacyNewer] });
  assert.equal((await verifyLive(withLegacy, upgraded)).freshness.status, "live_fresh");
  const withExplicitBase = packed({
    ...four.capsule.descriptor,
    snapshots: [{ ...snap1, chain_id: 84532n }, { ...legacyNewer, upgrade: null }],
  });
  await assert.rejects(verifyLive(withExplicitBase, upgraded), EquivocationError);
});

// ---------------------------------------------------------------------------------------------------------------
// Accepted heads.
// ---------------------------------------------------------------------------------------------------------------

test("a replayed or an older capsule is stale offline and the stored head stays", async () => {
  const { one, two, three, account, offline } = await fixture;
  const store = new InMemoryCapsuleStore();
  const guard = new RecoveryCapsuleGuard(store);
  await guard.acceptOffline(two.frame, offline);
  const stored = store.get(account);
  assert.equal(stored?.headUpdateNonce, 2);
  for (const { frame } of [two, one]) {
    await assert.rejects(guard.acceptOffline(frame, offline), (error: unknown) => {
      assert.ok(error instanceof StaleCapsuleError);
      assert.equal(error.code, "STALE_CAPSULE");
      return true;
    });
    assert.deepEqual(store.get(account), stored);
  }
  await guard.acceptOffline(three.frame, offline);
  assert.equal(store.get(account)?.headUpdateNonce, 3);
  await assert.rejects(guard.acceptOffline(three.frame, { ...offline, verifySignatures: false }), CodecError);
});

test("a signed branch of any length is an equivocation and the stored head stays", async () => {
  const { two, forkOne, forkTwo, forkThree, account, offline } = await fixture;
  const store = new InMemoryCapsuleStore();
  const guard = new RecoveryCapsuleGuard(store);
  await guard.acceptOffline(two.frame, offline);
  const stored = store.get(account);
  for (const { frame } of [forkOne, forkTwo, forkThree]) {
    await assert.rejects(guard.acceptOffline(frame, offline), EquivocationError);
    assert.deepEqual(store.get(account), stored);
  }
});

test("a branch without valid signatures is a commitment error and never an equivocation", async () => {
  const { two, forkTwo, account, offline } = await fixture;
  const store = new InMemoryCapsuleStore();
  const guard = new RecoveryCapsuleGuard(store);
  const forged = withForeignVote(forkTwo.capsule, 1, 0);
  await assert.rejects(guard.acceptOffline(forged, offline), CommitmentError);
  assert.equal(store.get(account), undefined);
  await guard.acceptOffline(two.frame, offline);
  await assert.rejects(guard.acceptOffline(forged, offline), CommitmentError);
});

/** A store that yields between its reads and its writes, so that unordered changes would overlap. */
class YieldingStore implements CapsuleLineageStore {
  readonly heads = new InMemoryCapsuleStore();

  async get(account: Hex): Promise<StoredCapsuleHead | undefined> {
    const head = this.heads.get(account);
    await nextTurn();
    return head;
  }

  async put(head: StoredCapsuleHead): Promise<void> {
    await nextTurn();
    this.heads.put(head);
  }
}

/** Offer one branch to each guard at once: one is installed and the other is an equivocation. */
async function requireOneWinner(guards: readonly [RecoveryCapsuleGuard, RecoveryCapsuleGuard]): Promise<void> {
  const { one, forkOne, offline } = await fixture;
  const results = await Promise.allSettled([
    guards[0].acceptOffline(one.frame, offline), guards[1].acceptOffline(forkOne.frame, offline),
  ]);
  const refused = results.flatMap((result) => (result.status === "rejected" ? [result.reason as unknown] : []));
  assert.equal(refused.length, 1);
  assert.ok(refused[0] instanceof EquivocationError);
}

test("two branches accepted at once install exactly one", async () => {
  const guard = new RecoveryCapsuleGuard(new YieldingStore());
  await requireOneWinner([guard, guard]);
  const shared = new YieldingStore();
  await requireOneWinner([new RecoveryCapsuleGuard(shared), new RecoveryCapsuleGuard(shared)]);
});

function storePath(context: TestContext): string {
  const directory = mkdtempSync(join(tmpdir(), "glaux-capsule-store-"));
  context.after(() => rmSync(directory, { recursive: true, force: true }));
  return join(directory, "heads.json");
}

test("a file store refuses an older capsule after a restart", async (context) => {
  const { one, two, three, native, account, offline } = await fixture;
  const path = storePath(context);
  const provider = chainOf(account, appliedTo(two.capsule));
  const { freshness } = await new RecoveryCapsuleGuard(new FileCapsuleStore(path)).acceptLive(two.frame, { ...offline, provider });
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(join(path, "..")), ["heads.json"]);

  const reopened = new FileCapsuleStore(path, { requireExisting: true });
  const stored = reopened.get(account);
  assert.ok(freshness.status === "live_fresh");
  assert.deepEqual(stored, {
    account, genesisCommitment: two.capsule.genesis_commitment,
    lineageDigests: two.capsule.lineage.map((entry) => entry.checkpoint_digest),
    headUpdateNonce: 2, headPqEpoch: 0, headCommitment: two.capsule.lineage[2]!.commitment, headPqRoot: ZERO_WORD,
    lastAnchor: freshness.anchor,
  });
  const guard = new RecoveryCapsuleGuard(reopened);
  await assert.rejects(guard.acceptOffline(one.frame, offline), StaleCapsuleError);
  assert.deepEqual(reopened.get(account), stored);

  // Accounts are independent, and each write keeps the others.
  await guard.acceptOffline(native.frame, { ...offline, expectedGenesisCommitment: native.capsule.genesis_commitment });
  await guard.acceptOffline(three.frame, offline);
  const again = new FileCapsuleStore(path);
  assert.equal(again.get(account)?.headUpdateNonce, 3);
  assert.equal(again.get(native.capsule.account)?.headPqEpoch, 1);
});

test("separate file stores on one path cannot install two branches", async (context) => {
  const path = storePath(context);
  await requireOneWinner([
    new RecoveryCapsuleGuard(new FileCapsuleStore(path)), new RecoveryCapsuleGuard(new FileCapsuleStore(path)),
  ]);
  assert.equal(existsSync(`${path}.lock`), false);
});

test("separate file stores cannot both accept the same head concurrently", async (context) => {
  const { two, offline } = await fixture;
  const path = storePath(context);
  const results = await Promise.allSettled([new FileCapsuleStore(path), new FileCapsuleStore(path)].map((store) =>
    new RecoveryCapsuleGuard(store).acceptOffline(two.frame, offline)));
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
  const failure = results.find((result) => result.status === "rejected");
  assert.ok(failure?.reason instanceof StaleCapsuleError);
});

test("a file store compares the history again when it writes", async (context) => {
  const { one, two, forkOne, account, offline } = await fixture;
  const heads = new InMemoryCapsuleStore();
  const headOf = async (frame: Uint8Array): Promise<StoredCapsuleHead> => {
    const store = new InMemoryCapsuleStore();
    await new RecoveryCapsuleGuard(store).acceptOffline(frame, offline);
    return store.get(account)!;
  };
  heads.put(await headOf(two.frame));
  const store = new FileCapsuleStore(storePath(context));
  store.put(await headOf(two.frame));
  const older = await headOf(one.frame);
  const branch = await headOf(forkOne.frame);
  assert.throws(() => store.put(older), StaleCapsuleError);
  assert.throws(() => store.put(branch), EquivocationError);
  assert.throws(() => store.put(heads.get(account)!), StaleCapsuleError);
  assert.deepEqual(store.get(account), heads.get(account));
});

test("a file store refuses a damaged, a missing and a locked file and leaves it as it is", async (context) => {
  const { two, three, account, offline } = await fixture;
  const path = storePath(context);
  assert.throws(() => new FileCapsuleStore(path, { requireExisting: true }).get(account), GlauxError);
  assert.throws(() => new FileCapsuleStore(""), CodecError);
  assert.equal(new FileCapsuleStore(path).get(account), undefined);

  const store = new FileCapsuleStore(path);
  const guard = new RecoveryCapsuleGuard(store);
  await guard.acceptOffline(two.frame, offline);
  const good = readFileSync(path, "utf8");
  const { schema, heads } = JSON.parse(good) as { schema: string; heads: unknown[] };
  const duplicate = { schema, heads: [...heads, ...heads] };
  const checksum = createHash("sha256").update(JSON.stringify(duplicate)).digest("hex");
  for (const bad of [
    "", "{}", good.slice(0, -2), `${good} `, good.replace('"headUpdateNonce":2', '"headUpdateNonce":1'),
    good.replace('"headUpdateNonce":2', '"headUpdateNonce":2.0'), `{"extra":1,${good.slice(1)}`,
    good.replace('"headUpdateNonce":2', '"headUpdateNonce":2,"headUpdateNonce":2'),
    `${JSON.stringify({ ...duplicate, checksum })}\n`,
  ]) {
    assert.notEqual(bad, good);
    writeFileSync(path, bad);
    assert.throws(() => store.get(account), GlauxError);
    await assert.rejects(guard.acceptOffline(three.frame, offline), GlauxError);
    assert.equal(readFileSync(path, "utf8"), bad);
  }
  writeFileSync(path, good);

  writeFileSync(`${path}.lock`, "1\n");
  await assert.rejects(guard.acceptOffline(three.frame, offline), { name: "GlauxError", message: /lock/ });
  assert.equal(readFileSync(path, "utf8"), good);
  assert.ok(existsSync(`${path}.lock`));
  unlinkSync(`${path}.lock`);
  await guard.acceptOffline(three.frame, offline);

  unlinkSync(path);
  assert.throws(() => store.get(account), { name: "GlauxError", message: /not found/ });
});

test("a file store refuses linked data and lock files", async (context) => {
  const { two, three, account, offline } = await fixture;
  const path = storePath(context);
  const original = join(path, "..", "original.json");
  const guard = new RecoveryCapsuleGuard(new FileCapsuleStore(original));
  await guard.acceptOffline(two.frame, offline);
  const good = readFileSync(original, "utf8");

  for (const makeLink of [symlinkSync, linkSync]) {
    makeLink(original, path);
    const store = new FileCapsuleStore(path);
    assert.throws(() => store.get(account), GlauxError);
    await assert.rejects(new RecoveryCapsuleGuard(store).acceptOffline(three.frame, offline), GlauxError);
    assert.equal(readFileSync(original, "utf8"), good);
    assert.equal(existsSync(`${path}.lock`), false);
    unlinkSync(path);
  }

  symlinkSync(original, `${path}.lock`);
  const candidate = new FileCapsuleStore(path);
  await assert.rejects(new RecoveryCapsuleGuard(candidate).acceptOffline(two.frame, offline),
    { name: "GlauxError", message: /lock/ });
  assert.equal(readFileSync(original, "utf8"), good);
  assert.equal(existsSync(path), false);
});

test("a file store writes readable private files under a restrictive umask", async (context) => {
  const { one, two, account, offline } = await fixture;
  const path = storePath(context);
  const store = new FileCapsuleStore(path);
  const heads = new InMemoryCapsuleStore();
  const guard = new RecoveryCapsuleGuard(heads);
  for (const entry of [one, two]) {
    await guard.acceptOffline(entry.frame, offline);
    const previous = umask(0o777);
    try {
      store.put(heads.get(account)!);
    } finally {
      umask(previous);
    }
    assert.equal(statSync(path).mode & 0o777, 0o600);
    assert.deepEqual(store.get(account), heads.get(account));
  }
});

test("a file store refuses directories and FIFOs without replacing them", async (context) => {
  const { one, account, offline } = await fixture;
  const path = storePath(context);
  const heads = new InMemoryCapsuleStore();
  await new RecoveryCapsuleGuard(heads).acceptOffline(one.frame, offline);
  const head = heads.get(account)!;
  mkdirSync(path);
  const directoryStore = new FileCapsuleStore(path);
  assert.throws(() => directoryStore.get(account), GlauxError);
  assert.throws(() => directoryStore.put(head), GlauxError);
  assert.deepEqual(readdirSync(path), []);
  rmSync(path, { recursive: true });
  execFileSync("mkfifo", [path]);
  const fifoStore = new FileCapsuleStore(path);
  assert.throws(() => fifoStore.get(account), GlauxError);
  assert.throws(() => fifoStore.put(head), GlauxError);
  assert.ok(statSync(path).isFIFO());
  assert.equal(existsSync(`${path}.lock`), false);
});

test("a file store retries an atomic replacement but refuses a disappeared path", async (context) => {
  const { one, two, account, offline } = await fixture;
  const path = storePath(context);
  const replacement = `${path}.replacement`;
  const reader = new FileCapsuleStore(path);
  const heads = new InMemoryCapsuleStore();
  const guard = new RecoveryCapsuleGuard(heads);
  await guard.acceptOffline(one.frame, offline);
  new FileCapsuleStore(path).put(heads.get(account)!);
  await guard.acceptOffline(two.frame, offline);
  const updated = heads.get(account)!;
  new FileCapsuleStore(replacement).put(updated);

  const open = fs.openSync;
  const duringOpen = (change: () => void) => {
    const stub = context.mock.method(fs, "openSync", (...args: Parameters<typeof open>) => {
      const fd = open(...args);
      if (args[0] === path) {
        stub.mock.restore();
        syncBuiltinESMExports();
        change();
      }
      return fd;
    });
    syncBuiltinESMExports();
  };
  duringOpen(() => renameSync(replacement, path));
  assert.deepEqual(reader.get(account), updated);
  duringOpen(() => unlinkSync(path));
  assert.throws(() => reader.get(account), GlauxError);
  assert.throws(() => reader.put(updated), GlauxError);
  assert.deepEqual(readdirSync(join(path, "..")), []);
});

test("a failed temporary file sync leaves the durable head intact and releases the lock", async (context) => {
  const { one, two, account, offline } = await fixture;
  const path = storePath(context);
  const store = new FileCapsuleStore(path);
  const guard = new RecoveryCapsuleGuard(store);
  await guard.acceptOffline(one.frame, offline);
  const original = readFileSync(path);
  const failure = new Error("temporary file sync failed");
  const stub = context.mock.method(fs, "fsyncSync", () => { throw failure; });
  syncBuiltinESMExports();
  try {
    await assert.rejects(guard.acceptOffline(two.frame, offline), failure);
  } finally {
    stub.mock.restore();
    syncBuiltinESMExports();
  }
  assert.deepEqual(readFileSync(path), original);
  assert.deepEqual(readdirSync(join(path, "..")), ["heads.json"]);
  const sync = fs.fsyncSync;
  const lockDuringDirectorySync: boolean[] = [];
  const tracker = context.mock.method(fs, "fsyncSync", (fd: number) => {
    if (fs.fstatSync(fd).isDirectory()) lockDuringDirectorySync.push(existsSync(`${path}.lock`));
    sync(fd);
  });
  syncBuiltinESMExports();
  try {
    await guard.acceptOffline(two.frame, offline);
  } finally {
    tracker.mock.restore();
    syncBuiltinESMExports();
  }
  assert.deepEqual(lockDuringDirectorySync, [true, false]);
  assert.equal(store.get(account)?.headUpdateNonce, 2);
});
