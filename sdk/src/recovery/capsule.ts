// SPDX-License-Identifier: MIT

/**
 * Recovery capsule, schema `glaux.recovery-capsule.v1`: a Recovery Descriptor in one self-verifying binary frame,
 * with a hash chain over every state of its history, checked against the storage of a live account without logs.
 *
 *     frame               = "GLXC" || uint32 big-endian body length || canonical ASCII JSON body
 *     H(domain, x)        = sha256("glaux.recovery-capsule.v1/" || domain || 0x00 || canonicalJson(x))
 *     checkpoint_digest   = H("checkpoint", the state after one transition and the digest of the one before it)
 *                           Module-setting updates also include the signed module, code hash and policy hash.
 *     capsule_digest      = H("capsule", every other field of the capsule)
 *
 * A capsule proves which transitions the account signed. It cannot prove that no later one exists: an offline check
 * therefore never reports a capsule as fresh. `verifyRecoveryCapsuleLive` compares the end of its history with the
 * state and PQ root slots of the account at one pinned block, and `RecoveryCapsuleGuard` remembers the longest history
 * accepted before, so that an older or a conflicting capsule is refused even without a network.
 *
 * Errors:
 *
 *     CodecError           a malformed or non-canonical frame, a derived field that its descriptor does not give,
 *                          malformed options
 *     CommitmentError      a history the account rules reject, a pin that does not match, a contradictory chain state
 *     EquivocationError    two different histories of one account, or a block that changed during the read
 *     StaleCapsuleError    a capsule behind the chain or behind the one accepted before
 */

import { sha256 } from "@noble/hashes/sha2";
import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type Hex32,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  assertHex,
  bytesEqual,
  bytesToHex,
  bytesToUint,
  concatBytes,
  hexToBytes,
  toUint,
  uintToBytes,
  utf8ToBytes,
} from "../bytes.js";
import { decodeBirthSegment, decodeUpdateBlock } from "../codec/operations.js";
import {
  type StateWord,
  cloneRuntime,
  commitC,
  commitX,
  decodeStateWord,
  hasDelegationPrefix,
  pqRoot,
  slotHash,
} from "../commitment.js";
import {
  COMMITMENT_SHIFT,
  INIT_POLICY_SLOT,
  MODULE_HASH_SLOT,
  MODULE_SLOT,
  OP_ADD,
  OP_INIT_RESERVE,
  OP_REMOVE,
  OP_REPLACE,
  OP_SET_MODULE,
  PQ_ROOT_SLOT,
  STATE_SLOT,
  ZERO_ADDRESS,
  ZERO_WORD,
} from "../constants.js";
import { type DeploymentManifest, loadDeploymentManifest } from "../deployments.js";
import { CodecError, CommitmentError, EquivocationError, GlauxError, StaleCapsuleError } from "../errors.js";
import type { Eip1193Provider } from "../signers/types.js";
import { readPlainArray, readPlainObject, requireBytes } from "../strict.js";
import {
  type Fields,
  requireChainId,
  requireProvider,
  requireRecord,
  rpcData,
  rpcRead,
  toQuantity,
} from "../support.js";
import {
  type DerivedHistoryState,
  type RecoveryDescriptor,
  JsonScanner,
  deepFreeze,
  readRecoveryDescriptor,
  validateRecoveryDescriptor,
  validatedRecoveryTimeline,
} from "./descriptor.js";
import type { PinnedBlock } from "./events.js";

// ---------------------------------------------------------------------------------------------------------------
// Schema.
// ---------------------------------------------------------------------------------------------------------------

/** The only capsule schema this module reads and writes. It also prefixes every digest of a capsule. */
export const CAPSULE_SCHEMA = "glaux.recovery-capsule.v1";
const FRAME_MAGIC = Uint8Array.of(0x47, 0x4c, 0x58, 0x43);
/** The first four bytes of a frame, `GLXC` in ASCII. */
export const CAPSULE_MAGIC = FRAME_MAGIC.slice();
/** Most bytes of a frame, its 8-byte header included. */
export const MAX_CAPSULE_FRAME_BYTES = 2 * 1024 * 1024;
/** Most transitions after the birth: a lineage has at most one entry more. */
export const MAX_CAPSULE_LINEAGE_STEPS = 256;

/** What produced a state: the birth, a signed update or a reserve certificate. */
export type CapsuleTransitionKind = "birth" | "update" | "pq_change";

/** One state of the history. Its digest covers the digest before it, and so every earlier state. */
export interface CapsuleLineageEntry {
  /** Position in the lineage, from 0 without a gap. */
  readonly sequence: number;
  readonly kind: CapsuleTransitionKind;
  /** A `uint16`. */
  readonly update_nonce: number;
  /** A `uint32`. */
  readonly pq_epoch: number;
  readonly commitment: Hex32;
  readonly pq_root: Hex32;
  /** A `uint32`, 0 when the account never had a module. */
  readonly module_epoch: number;
  /** The `checkpoint_digest` of the entry before, the zero word at sequence 0. */
  readonly prev_digest: Hex32;
  readonly checkpoint_digest: Hex32;
}

/** A complete v1 recovery capsule. Every field but `descriptor` is derived from `descriptor`. */
export interface RecoveryCapsule {
  readonly schema: typeof CAPSULE_SCHEMA;
  readonly account: Address;
  /** The birth commitment, which is also the CREATE2 salt of the account. */
  readonly genesis_commitment: Hex32;
  /** The `checkpoint_digest` of the last entry. */
  readonly head_digest: Hex32;
  readonly lineage: readonly CapsuleLineageEntry[];
  readonly descriptor: RecoveryDescriptor;
  readonly capsule_digest: Hex32;
}

/** What the chain holds for the account at one pinned block. */
export interface LiveStateAnchor {
  readonly chainId: bigint;
  readonly blockNumber: bigint;
  readonly blockHash: Hex32;
  readonly timestamp: bigint;
  /** The account has the clone runtime of the deployment. `false` only for an address without code. */
  readonly cloneVerified: boolean;
  readonly stateWord: StateWord;
  readonly pqRoot: Hex32;
  /** The active core record. The three fields are present only when the account activated a core upgrade. */
  readonly moduleEpoch?: number;
  readonly moduleAddress?: Address;
  readonly moduleCodeHash?: Hex32;
  /** The external block hash the caller pinned with `expectedBlockHash`, when given. */
  readonly l1BlockHash?: Hex32;
}

/**
 * What is known about the freshness of a capsule. Only `live_fresh` has `fresh: true`, and only a read of the chain
 * produces it.
 *
 * `live_fresh` covers the configuration, the active classical policy, the PQ root and the core upgrade.
 * In PQ mode an account can also replace its policy module without moving either counter: read `module()` to learn
 * the installed one.
 */
export type CapsuleFreshnessVerdict =
  | {
      readonly status: "offline_unverified_freshness";
      readonly fresh: false;
      readonly reason: "no_live_state_read";
    }
  | {
      readonly status: "live_fresh";
      readonly fresh: true;
      readonly anchor: LiveStateAnchor;
    }
  | {
      /** The chain holds an earlier state of the capsule: `planMultichainFanout` can catch it up. */
      readonly status: "chain_lagging";
      readonly fresh: false;
      readonly anchor: LiveStateAnchor;
      /** The last entry whose whole prefix the chain already applied. */
      readonly matchedLineageIndex: number;
      readonly aheadByUpdates: number;
      readonly aheadByPqEpochs: number;
    }
  | {
      /** The account is not initialized on this chain. */
      readonly status: "unanchored_counterfactual";
      readonly fresh: false;
      readonly anchor: LiveStateAnchor;
    }
  | {
      readonly status: "stale_against_chain";
      readonly fresh: false;
      readonly anchor: LiveStateAnchor;
      readonly reason: string;
    }
  | {
      readonly status: "diverged_from_chain";
      readonly fresh: false;
      readonly anchor: LiveStateAnchor;
      readonly reason: string;
    };

export interface VerifiedRecoveryCapsule {
  readonly capsule: RecoveryCapsule;
  /** The state the history of the capsule ends in. */
  readonly derivedState: DerivedHistoryState;
  /** The `checkpoint_digest` of every lineage entry, in order. */
  readonly lineageDigests: readonly Hex32[];
  readonly freshness: CapsuleFreshnessVerdict;
}

/** Options of `verifyRecoveryCapsuleOffline`. An unknown key is refused. */
export interface VerifyCapsuleOfflineOptions {
  /** The birth commitment the capsule must have, so that the capsule of another account is refused. */
  readonly expectedGenesisCommitment: Hex32;
  /** A manifest the caller trusts. Without it the deployment is only checked against itself: supply it. */
  readonly trustedManifest?: DeploymentManifest;
  /** Accept a `trustedManifest` that is not marked canonical. */
  readonly allowNonCanonical?: boolean;
  /** Verify every signature of the history. `true` when omitted. Only offline inspection may skip signatures. */
  readonly verifySignatures?: boolean;
}

/** Options of `verifyRecoveryCapsuleLive`. An unknown key is refused. */
export interface VerifyCapsuleLiveOptions extends VerifyCapsuleOfflineOptions {
  readonly provider: Eip1193Provider;
  /** The block to read. Exclusive with `blockTag`. */
  readonly toBlock?: bigint;
  /** The tag to resolve once and read at, `finalized` when both are omitted. */
  readonly blockTag?: "finalized" | "safe" | "latest";
  /** The hash the block must have, from a source other than `provider`: one provider alone can serve an old block. */
  readonly expectedBlockHash?: Hex32;
  /** The commitment the capsule must end in, from a source other than the capsule. */
  readonly expectedHeadCommitment?: Hex32;
  /** The PQ root the capsule must end in, from a source other than the capsule. */
  readonly expectedHeadPqRoot?: Hex32;
  /** Throw for a stale or diverged capsule instead of returning that verdict. `true` when omitted. */
  readonly failOnStaleOrDiverged?: boolean;
}

/** The longest history accepted for one account. */
export interface StoredCapsuleHead {
  readonly account: Address;
  readonly genesisCommitment: Hex32;
  readonly lineageDigests: readonly Hex32[];
  readonly headUpdateNonce: number;
  readonly headPqEpoch: number;
  readonly headCommitment: Hex32;
  readonly headPqRoot: Hex32;
  /** The chain state the capsule was compared with, when it was accepted live. */
  readonly lastAnchor?: LiveStateAnchor;
}

/**
 * Where `RecoveryCapsuleGuard` keeps the accepted heads. `put` must make the head durable before it returns: a head
 * that is lost takes the protection against older capsules with it.
 */
export interface CapsuleLineageStore {
  get(account: Address): StoredCapsuleHead | undefined | Promise<StoredCapsuleHead | undefined>;
  put(head: StoredCapsuleHead): void | Promise<void>;
}

// ---------------------------------------------------------------------------------------------------------------
// Canonical JSON, digests and frames.
// ---------------------------------------------------------------------------------------------------------------

const FRAME_HEADER_LENGTH = 8;
const TEXT_CHUNK_LENGTH = 8192;
const OUTSIDE_PRINTABLE_ASCII = /[\u007f-\uffff]/g;
const typedArrayLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "length")!.get!;

/** ASCII JSON without whitespace: keys in code unit order, integers in decimal digits at any size. */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean") {
    return String(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value).replace(
      OUTSIDE_PRINTABLE_ASCII,
      (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
    );
  }
  if (typeof value === "bigint" || typeof value === "number") {
    return toUint(value, 256, "capsule integer").toString(10);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item: unknown) => canonicalJson(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Fields;
    const members = Object.keys(record)
      .sort()
      .map((key) => `${canonicalJson(key)}:${canonicalJson(record[key])}`);
    return `{${members.join(",")}}`;
  }
  throw new CodecError(`a capsule cannot hold a value of type ${typeof value}`);
}

/** The domain-separated digest of a value. The zero byte ends the domain, which never contains one. */
function digestOf(domain: "checkpoint" | "capsule", value: unknown): Hex32 {
  return bytesToHex(
    sha256(concatBytes(utf8ToBytes(`${CAPSULE_SCHEMA}/${domain}`), Uint8Array.of(0), utf8ToBytes(canonicalJson(value)))),
  );
}

/** Copy only a bounded frame, using the intrinsic length of the supplied view. */
function snapshotFrame(frame: Uint8Array): Uint8Array {
  let length: number;
  try {
    length = typedArrayLength.call(frame) as number;
  } catch {
    throw new CodecError("frame must be a Uint8Array");
  }
  if (length < FRAME_HEADER_LENGTH) {
    throw new CodecError(`a capsule frame has at least ${FRAME_HEADER_LENGTH} bytes, got ${length}`);
  }
  if (length > MAX_CAPSULE_FRAME_BYTES) {
    throw new CodecError(`a capsule frame has at most ${MAX_CAPSULE_FRAME_BYTES} bytes, got ${length}`);
  }
  return requireBytes(frame, "frame", length);
}

/** The JSON text of a frame, once its magic, its length and its character set hold. */
function readFrame(bytes: Uint8Array): string {
  if (!bytesEqual(bytes.subarray(0, FRAME_MAGIC.length), FRAME_MAGIC)) {
    throw new CodecError("the frame does not start with the capsule magic");
  }
  const declared = Number(bytesToUint(bytes.subarray(FRAME_MAGIC.length, FRAME_HEADER_LENGTH)));
  if (declared !== bytes.length - FRAME_HEADER_LENGTH) {
    throw new CodecError(
      `the frame declares a body of ${declared} bytes and holds ${bytes.length - FRAME_HEADER_LENGTH}`,
    );
  }
  let text = "";
  for (let start = FRAME_HEADER_LENGTH; start < bytes.length; start += TEXT_CHUNK_LENGTH) {
    const chunk = bytes.subarray(start, start + TEXT_CHUNK_LENGTH);
    if (chunk.some((byte) => byte > 0x7f)) {
      throw new CodecError("the capsule body must be ASCII");
    }
    text += String.fromCharCode(...chunk);
  }
  return text;
}

// ---------------------------------------------------------------------------------------------------------------
// Strict shape. One reader serves the scanned text and a capsule given as a value.
// ---------------------------------------------------------------------------------------------------------------

const CAPSULE_KEYS = [
  "schema",
  "account",
  "genesis_commitment",
  "head_digest",
  "lineage",
  "descriptor",
  "capsule_digest",
] as const;
const LINEAGE_KEYS = [
  "sequence",
  "kind",
  "update_nonce",
  "pq_epoch",
  "commitment",
  "pq_root",
  "module_epoch",
  "prev_digest",
  "checkpoint_digest",
] as const;
const TRANSITION_KINDS: readonly unknown[] = ["birth", "update", "pq_change"] satisfies readonly CapsuleTransitionKind[];

/** Snapshot descriptor input before its schema reader examines the fields. */
function snapshotDescriptor(value: unknown, name: string, depth = 1): unknown {
  if (value === null || typeof value !== "object") return value;
  if (depth > 8) throw new CodecError(`${name} is nested too deeply`);
  if (Array.isArray(value)) {
    return readPlainArray(value, name).map((item, index) => snapshotDescriptor(item, `${name}[${index}]`, depth + 1));
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  if ((prototype !== null && prototype !== Object.prototype) || ArrayBuffer.isView(value)) {
    throw new CodecError(`${name} must be a plain object`);
  }
  const record = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") throw new CodecError(`${name} must not have a symbol key`);
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (field === undefined || !Object.hasOwn(field, "value")) {
      throw new CodecError(`${name}.${key} must be a data property`);
    }
    record[key] = snapshotDescriptor(field.value, `${name}.${key}`, depth + 1);
  }
  return record;
}

function readLineageEntry(value: unknown, name: string): CapsuleLineageEntry {
  const source = readPlainObject(value, LINEAGE_KEYS, name, "a lineage entry");
  const uint = (field: string, bits: number): number => Number(toUint(source[field], bits, `${name}.${field}`));
  const word = (field: string): Hex32 => assertHex(source[field], `${name}.${field}`, WORD_LENGTH);
  if (!TRANSITION_KINDS.includes(source.kind)) {
    throw new CodecError(`${name}.kind must be birth, update or pq_change`);
  }
  return {
    sequence: uint("sequence", 16),
    kind: source.kind as CapsuleTransitionKind,
    update_nonce: uint("update_nonce", 16),
    pq_epoch: uint("pq_epoch", 32),
    commitment: word("commitment"),
    pq_root: word("pq_root"),
    module_epoch: uint("module_epoch", 32),
    prev_digest: word("prev_digest"),
    checkpoint_digest: word("checkpoint_digest"),
  };
}

/** The strict, frozen form of a capsule. Its derived fields are read here and not recomputed. */
function readCapsule(value: unknown): RecoveryCapsule {
  const source = readPlainObject(value, CAPSULE_KEYS, "capsule", "a recovery capsule");
  if (source.schema !== CAPSULE_SCHEMA) {
    throw new CodecError(`capsule.schema must be "${CAPSULE_SCHEMA}"`);
  }
  const lineage = readPlainArray(source.lineage, "capsule.lineage", MAX_CAPSULE_LINEAGE_STEPS + 1);
  if (lineage.length === 0) {
    throw new CodecError("capsule.lineage must contain a birth entry");
  }
  return deepFreeze<RecoveryCapsule>({
    schema: CAPSULE_SCHEMA,
    account: assertHex(source.account, "capsule.account", ADDRESS_LENGTH),
    genesis_commitment: assertHex(source.genesis_commitment, "capsule.genesis_commitment", WORD_LENGTH),
    head_digest: assertHex(source.head_digest, "capsule.head_digest", WORD_LENGTH),
    lineage: lineage.map((entry: unknown, index) => readLineageEntry(entry, `capsule.lineage[${index}]`)),
    descriptor: readRecoveryDescriptor(snapshotDescriptor(source.descriptor, "capsule.descriptor"), "capsule.descriptor"),
    capsule_digest: assertHex(source.capsule_digest, "capsule.capsule_digest", WORD_LENGTH),
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Lineage.
// ---------------------------------------------------------------------------------------------------------------

/** The part of a history state that a lineage commits, with what is needed to commit its slots to another reserve. */
interface LineageState
  extends Pick<
    DerivedHistoryState,
    "n" | "slotHashes" | "salt" | "updateNonce" | "pqEpoch" | "pqRoot" | "keyIds" | "commitment" |
    "module" | "moduleCodeHash" | "initPolicyHash"
  > {
  readonly kind: CapsuleTransitionKind;
  readonly moduleEpoch: number;
}

/** Bound the work of a replay before it starts. */
function requireStepBound(descriptor: RecoveryDescriptor): void {
  const steps = descriptor.updates.length + descriptor.pq_changes.length;
  if (steps > MAX_CAPSULE_LINEAGE_STEPS) {
    throw new CodecError(`a capsule holds at most ${MAX_CAPSULE_LINEAGE_STEPS} transitions, got ${steps}`);
  }
}

/** The states of a history from the replay that verifies every signature. */
function signedStates(timeline: ReturnType<typeof validatedRecoveryTimeline>["timeline"]): LineageState[] {
  return timeline.map(({ state, record }) => ({
    ...state,
    kind: record === null ? "birth" : "block_bytes" in record ? "update" : "pq_change",
    moduleEpoch: state.moduleEpoch ?? 0,
  }));
}

/**
 * The states of a history whose structure `validateRecoveryDescriptor` already accepted, read without signatures.
 * No rule is checked again here: each transition is only applied to the state before it.
 */
function structuralStates(descriptor: RecoveryDescriptor): LineageState[] {
  const { opening } = decodeBirthSegment(descriptor.birth.segment_bytes);
  let state: LineageState = {
    kind: "birth",
    n: opening.n,
    slotHashes: opening.slotHashes,
    salt: opening.salt,
    updateNonce: 0,
    pqEpoch: opening.pqEpoch,
    pqRoot: pqRoot(opening.pqEpoch, opening.keyIds),
    keyIds: opening.keyIds,
    commitment: descriptor.birth.commitment,
    moduleEpoch: "initialModule" in opening && opening.initialModule !== ZERO_ADDRESS ? 1 : 0,
  };
  const states = [state];
  const advance = (change: Partial<LineageState>): void => {
    const next = { ...state, ...change };
    // A native PQ account keeps its birth commitment: it has no classical slots to commit again.
    const commitment =
      next.n === 0 ? next.commitment : commitC(next.n, next.slotHashes, commitX(next.pqRoot, next.salt));
    state = { ...next, commitment };
    states.push(state);
  };
  const applyChangesAfter = (updateNonce: number): void => {
    for (const change of descriptor.pq_changes) {
      if (change.after_update_nonce === updateNonce) {
        advance({
          kind: "pq_change", pqEpoch: change.pq_epoch, pqRoot: pqRoot(change.pq_epoch, change.key_ids),
          keyIds: change.key_ids,
        });
      }
    }
  };
  applyChangesAfter(0);
  for (const record of descriptor.updates) {
    const block = decodeUpdateBlock(record.block_bytes);
    const slotHashes = [...state.slotHashes];
    let { pqEpoch, pqRoot: root, keyIds } = state;
    let moduleChange: Partial<LineageState> = {};
    if (block.op === OP_REPLACE || block.op === OP_ADD) {
      slotHashes[block.index] = slotHash(block.newKey.kind, block.newKey.key);
    } else if (block.op === OP_REMOVE) {
      slotHashes.pop();
    } else if (block.op === OP_SET_MODULE) {
      moduleChange = {
        moduleEpoch: state.moduleEpoch + 1,
        module: block.module, moduleCodeHash: block.moduleCodeHash, initPolicyHash: block.initPolicyHash,
      };
    } else if (block.op === OP_INIT_RESERVE) {
      pqEpoch += 1;
      keyIds = block.newKeyIds;
      root = pqRoot(pqEpoch, keyIds);
    }
    advance({
      kind: "update",
      n: slotHashes.length,
      slotHashes,
      salt: block.newSalt,
      updateNonce: record.update_nonce,
      pqEpoch,
      pqRoot: root,
      keyIds,
      ...moduleChange,
    });
    applyChangesAfter(record.update_nonce);
  }
  return states;
}

function buildLineage(descriptor: RecoveryDescriptor, states: readonly LineageState[]): CapsuleLineageEntry[] {
  const lineage: CapsuleLineageEntry[] = [];
  let previous: Hex32 = ZERO_WORD;
  for (const [sequence, state] of states.entries()) {
    const digest = digestOf("checkpoint", {
      account: descriptor.account,
      init_hash: descriptor.deployment.init_hash,
      kind: state.kind,
      module_epoch: state.moduleEpoch,
      // The classical commitment omits these signed settings. The birth already binds its own module.
      ...(sequence > 0 && state.moduleEpoch !== states[sequence - 1]!.moduleEpoch ? {
        module: state.module, module_code_hash: state.moduleCodeHash, init_policy_hash: state.initPolicyHash,
      } : {}),
      pq_epoch: state.pqEpoch,
      pq_root: state.pqRoot,
      prev_digest: previous,
      sequence,
      state_commitment: state.commitment,
      update_nonce: state.updateNonce,
    });
    lineage.push({
      sequence,
      kind: state.kind,
      update_nonce: state.updateNonce,
      pq_epoch: state.pqEpoch,
      commitment: state.commitment,
      pq_root: state.pqRoot,
      module_epoch: state.moduleEpoch,
      prev_digest: previous,
      checkpoint_digest: digest,
    });
    previous = digest;
  }
  return lineage;
}

/** The capsule of a descriptor whose states are given: every other field follows from them. */
function assembleCapsule(descriptor: RecoveryDescriptor, states: readonly LineageState[]): RecoveryCapsule {
  const lineage = buildLineage(descriptor, states);
  const content = {
    schema: CAPSULE_SCHEMA,
    account: descriptor.account,
    genesis_commitment: descriptor.birth.commitment,
    head_digest: lineage[lineage.length - 1]!.checkpoint_digest,
    lineage,
    descriptor,
  } as const;
  return deepFreeze<RecoveryCapsule>({ ...content, capsule_digest: digestOf("capsule", content) });
}

// ---------------------------------------------------------------------------------------------------------------
// Build, encode and decode.
// ---------------------------------------------------------------------------------------------------------------

/** A manifest option, loaded with the same rule as every other manifest: a test deployment needs the opt-in. */
function readManifest(fields: Fields): DeploymentManifest | undefined {
  const allowNonCanonical = readFlag(fields.allowNonCanonical, "options.allowNonCanonical", false);
  return fields.trustedManifest === undefined
    ? undefined
    : loadDeploymentManifest(fields.trustedManifest, { allowNonCanonical });
}

function readFlag(value: unknown, name: string, fallback: boolean): boolean {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== "boolean") {
    throw new CodecError(`${name} must be a boolean`);
  }
  return value;
}

/**
 * Build the capsule of a descriptor. The whole history is replayed first with every signature verified, as
 * `validateRecoveryDescriptor` does, and a history of more than `MAX_CAPSULE_LINEAGE_STEPS` transitions is refused.
 */
export function buildRecoveryCapsule(
  descriptor: RecoveryDescriptor,
  options?: Pick<VerifyCapsuleOfflineOptions, "trustedManifest" | "allowNonCanonical">,
): RecoveryCapsule {
  const manifest = readManifest(
    readPlainObject(options === undefined ? {} : options, ["trustedManifest", "allowNonCanonical"], "options",
      "capsule build options"),
  );
  const source = readRecoveryDescriptor(snapshotDescriptor(descriptor, "descriptor"), "descriptor");
  requireStepBound(source);
  const { timeline } = validatedRecoveryTimeline(source, manifest);
  return assembleCapsule(source, signedStates(timeline));
}

/**
 * The one frame of a capsule. The shape is checked and nothing is recomputed: `decodeRecoveryCapsule` refuses the
 * frame of a capsule whose derived fields are wrong.
 */
export function encodeRecoveryCapsule(capsule: RecoveryCapsule): Uint8Array {
  return encodeFrame(readCapsule(capsule));
}

function encodeFrame(capsule: RecoveryCapsule): Uint8Array {
  const body = utf8ToBytes(canonicalJson(capsule));
  if (body.length > MAX_CAPSULE_FRAME_BYTES - FRAME_HEADER_LENGTH) {
    throw new CodecError(`the capsule does not fit a frame of ${MAX_CAPSULE_FRAME_BYTES} bytes`);
  }
  return concatBytes(FRAME_MAGIC, uintToBytes(body.length, FRAME_HEADER_LENGTH - FRAME_MAGIC.length), body);
}

const DERIVED_FIELDS = ["account", "genesis_commitment", "lineage", "head_digest", "capsule_digest"] as const;

/** Decode a frame and recompute everything it derives. The cheap checks come before the replay of the history. */
function openCapsule(frame: Uint8Array): { capsule: RecoveryCapsule; states: readonly LineageState[] } {
  const bytes = snapshotFrame(frame);
  const claimed = readCapsule(new JsonScanner(readFrame(bytes)).document());
  if (!bytesEqual(encodeFrame(claimed), bytes)) {
    throw new CodecError("the capsule body is not canonical JSON");
  }
  const { capsule_digest: claimedDigest, ...content } = claimed;
  if (digestOf("capsule", content) !== claimedDigest) {
    throw new CodecError("capsule.capsule_digest is not the digest of the capsule");
  }
  const { descriptor } = claimed;
  requireStepBound(descriptor);
  validateRecoveryDescriptor(descriptor, { verifySignatures: false });
  const states = structuralStates(descriptor);
  const capsule = assembleCapsule(descriptor, states);
  for (const field of DERIVED_FIELDS) {
    if (canonicalJson(claimed[field]) !== canonicalJson(capsule[field])) {
      throw new CodecError(`capsule.${field} is not the value its descriptor gives`);
    }
  }
  return { capsule, states };
}

/**
 * Decode a frame into its frozen capsule.
 *
 * The frame must be the exact bytes `encodeRecoveryCapsule` writes: whitespace, another key order, a key written
 * twice, a trailing byte or another spelling of an integer is refused. The history is replayed without its signatures
 * and every derived field must be the one it gives. A decoded capsule is not authenticated: use
 * `verifyRecoveryCapsuleOffline` or `verifyRecoveryCapsuleLive`.
 */
export function decodeRecoveryCapsule(frame: Uint8Array): RecoveryCapsule {
  return openCapsule(frame).capsule;
}

// ---------------------------------------------------------------------------------------------------------------
// Offline verification.
// ---------------------------------------------------------------------------------------------------------------

const OFFLINE_KEYS = ["expectedGenesisCommitment", "trustedManifest", "allowNonCanonical", "verifySignatures"] as const;
const LIVE_KEYS = [
  ...OFFLINE_KEYS,
  "provider",
  "toBlock",
  "blockTag",
  "expectedBlockHash",
  "expectedHeadCommitment",
  "expectedHeadPqRoot",
  "failOnStaleOrDiverged",
] as const;

const NO_LIVE_READ = deepFreeze<CapsuleFreshnessVerdict>({
  status: "offline_unverified_freshness",
  fresh: false,
  reason: "no_live_state_read",
});

interface OfflineProof {
  readonly verified: VerifiedRecoveryCapsule;
  readonly states: readonly LineageState[];
  readonly manifest: DeploymentManifest | undefined;
}

/** Everything a capsule proves by itself, with the options shared by the offline and the live verification. */
function proveOffline(frame: Uint8Array, options: Fields): OfflineProof {
  const genesis = assertHex(options.expectedGenesisCommitment, "options.expectedGenesisCommitment", WORD_LENGTH);
  const verifySignatures = readFlag(options.verifySignatures, "options.verifySignatures", true);
  const manifest = readManifest(options);

  const { capsule, states } = openCapsule(frame);
  if (capsule.genesis_commitment !== genesis) {
    throw new CommitmentError("the capsule belongs to another account: its birth commitment is not the expected one");
  }
  const { descriptor } = capsule;
  let derivedState: DerivedHistoryState;
  if (verifySignatures) {
    const { timeline } = validatedRecoveryTimeline(descriptor, manifest);
    // The lineage must also be the one of the replay that checked the signatures.
    if (canonicalJson(buildLineage(descriptor, signedStates(timeline))) !== canonicalJson(capsule.lineage)) {
      throw new CommitmentError("the capsule lineage is not the one of its signed history");
    }
    derivedState = timeline[timeline.length - 1]!.state;
  } else {
    derivedState = validateRecoveryDescriptor(descriptor, {
      verifySignatures: false,
      ...(manifest === undefined ? {} : { trustedManifest: manifest }),
    });
  }
  const lineageDigests = Object.freeze(capsule.lineage.map((entry) => entry.checkpoint_digest));
  return { verified: Object.freeze({ capsule, derivedState, lineageDigests, freshness: NO_LIVE_READ }), states, manifest };
}

/**
 * Verify a capsule without a network: its frame, its birth commitment, its deployment and every signature of its
 * history. The verdict is always `offline_unverified_freshness`, since a later update cannot be excluded.
 */
export function verifyRecoveryCapsuleOffline(
  frame: Uint8Array,
  options: VerifyCapsuleOfflineOptions,
): VerifiedRecoveryCapsule {
  const fields = readPlainObject(options, OFFLINE_KEYS, "options", "VerifyCapsuleOfflineOptions");
  return proveOffline(frame, fields).verified;
}

// ---------------------------------------------------------------------------------------------------------------
// Live state.
// ---------------------------------------------------------------------------------------------------------------

const BLOCK_TAGS: readonly unknown[] = ["finalized", "safe", "latest"];
const QUANTITY_PATTERN = /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/;

interface LiveRequest {
  readonly provider: Eip1193Provider;
  readonly toBlock: bigint | undefined;
  readonly blockTag: string;
  readonly expectedBlockHash: Hex32 | undefined;
  readonly expectedHeadCommitment: Hex32 | undefined;
  readonly expectedHeadPqRoot: Hex32 | undefined;
  readonly failOnStaleOrDiverged: boolean;
}

function readLiveRequest(fields: Fields): LiveRequest {
  const word = (field: string): Hex32 | undefined =>
    fields[field] === undefined ? undefined : assertHex(fields[field], `options.${field}`, WORD_LENGTH);
  const { toBlock, blockTag } = fields;
  if (toBlock !== undefined && blockTag !== undefined) {
    throw new CodecError("options.toBlock and options.blockTag are exclusive");
  }
  if (blockTag !== undefined && !BLOCK_TAGS.includes(blockTag)) {
    throw new CodecError("options.blockTag must be finalized, safe or latest");
  }
  return {
    provider: requireProvider(fields.provider),
    toBlock: toBlock === undefined ? undefined : toUint(toBlock, 64, "options.toBlock"),
    blockTag: (blockTag as string | undefined) ?? "finalized",
    expectedBlockHash: word("expectedBlockHash"),
    expectedHeadCommitment: word("expectedHeadCommitment"),
    expectedHeadPqRoot: word("expectedHeadPqRoot"),
    failOnStaleOrDiverged: readFlag(fields.failOnStaleOrDiverged, "options.failOnStaleOrDiverged", true),
  };
}

interface ModuleRecord {
  readonly moduleEpoch: number;
  readonly moduleAddress: Address;
  readonly moduleCodeHash: Hex32;
}

interface LiveRead {
  readonly anchor: LiveStateAnchor;
  readonly policy?: ModuleRecord & { readonly initPolicyHash: Hex32 };
}

function readQuantity(value: unknown, name: string): bigint {
  if (typeof value !== "string" || !QUANTITY_PATTERN.test(value)) {
    throw new CodecError(`${name} is not a canonical RPC quantity`);
  }
  return BigInt(value);
}

async function readBlock(provider: Eip1193Provider, tag: string): Promise<PinnedBlock | undefined> {
  const [chain, value] = await Promise.all([
    rpcRead(provider, "eth_chainId", []),
    rpcRead(provider, "eth_getBlockByNumber", [tag, false]),
  ]);
  if (value === null || value === undefined) return undefined;
  const block = requireRecord(value, "block");
  const own = (key: string): unknown => {
    const field = Object.getOwnPropertyDescriptor(block, key);
    return field !== undefined && Object.hasOwn(field, "value") ? field.value : undefined;
  };
  return {
    chainId: requireChainId(readQuantity(chain, "chainId"), "chainId"),
    blockNumber: toUint(readQuantity(own("number"), "block.number"), 64, "block.number"),
    blockHash: assertHex(rpcData(own("hash"), "block.hash"), "block.hash", WORD_LENGTH),
    timestamp: readQuantity(own("timestamp"), "block.timestamp"),
  };
}

function verifyImplementationCode(code: Uint8Array, manifest?: DeploymentManifest): void {
  if (code.length === 0) {
    throw new CommitmentError("the implementation has no contract code at this block");
  }
  if (hasDelegationPrefix(code)) {
    throw new CommitmentError("the implementation code has a delegation prefix (0xef01)");
  }
  if (manifest !== undefined) {
    const implementation = manifest.nick_dag.nodes.find((node) => node.role === "I");
    if (bytesToHex(keccak_256(code)) !== implementation?.runtime_codehash.toLowerCase()) {
      throw new CommitmentError("the implementation code hash does not match the trusted manifest");
    }
  }
}

/** Read code and storage by block hash so that even a temporary reorg cannot mix states from two forks. */
async function readAnchor(
  descriptor: RecoveryDescriptor, states: readonly LineageState[], request: LiveRequest, manifest?: DeploymentManifest,
): Promise<LiveRead> {
  const { provider, expectedBlockHash } = request;
  const { account, deployment } = descriptor;
  const target = request.toBlock === undefined ? request.blockTag : toQuantity(request.toBlock);
  const pinned = await readBlock(provider, target);
  if (pinned === undefined) throw new GlauxError(`block ${target} is missing or pruned`);
  if (request.toBlock !== undefined && pinned.blockNumber !== request.toBlock) {
    throw new EquivocationError(`asked for block ${request.toBlock}, the provider answered with block ${pinned.blockNumber}`);
  }
  if (expectedBlockHash !== undefined && expectedBlockHash !== pinned.blockHash) {
    throw new EquivocationError(`block ${pinned.blockNumber} has hash ${pinned.blockHash}, expected ${expectedBlockHash}`);
  }
  const selector = Object.freeze({ blockHash: pinned.blockHash, requireCanonical: true });
  const readCode = async (address: Address) =>
    rpcData(await rpcRead(provider, "eth_getCode", [address, selector]), "eth_getCode");
  const readSlot = async (slot: Hex32, name: string): Promise<Hex32> =>
    assertHex(
      rpcData(await rpcRead(provider, "eth_getStorageAt", [account, slot, selector]), name),
      name,
      WORD_LENGTH,
    );

  try {
    const [code, state, root] = await Promise.all([
      readCode(account),
      readSlot(STATE_SLOT, "the state slot"),
      readSlot(PQ_ROOT_SLOT, "the PQ root slot"),
    ]);

    const cloneVerified = code !== "0x";
    if (!cloneVerified) {
      if (state !== ZERO_WORD || root !== ZERO_WORD) {
        throw new CommitmentError("the account has no code, yet its storage is not empty");
      }
    } else if (hasDelegationPrefix(hexToBytes(code))) {
      throw new CommitmentError("clone verification refuses the 0xef01 delegation prefix");
    } else if (code !== bytesToHex(cloneRuntime(deployment.implementation))) {
      throw new CommitmentError("the account code is not the clone runtime of the implementation");
    }
    if (cloneVerified) {
      verifyImplementationCode(hexToBytes(await readCode(deployment.implementation)), manifest);
    }

    const stateWord = decodeStateWord(state);
    const readPolicy = stateWord.anchored && !stateWord.upgraded && !stateWord.modePq &&
      stateWord.updateNonce <= states[states.length - 1]!.updateNonce;
    let core: ModuleRecord | undefined;
    let policy: LiveRead["policy"];
    if (stateWord.upgraded || readPolicy) {
      const [word, moduleCodeHash, initPolicyHash] = await Promise.all([
        readSlot(MODULE_SLOT, "the module slot"),
        readSlot(MODULE_HASH_SLOT, "the module code hash slot"),
        readPolicy ? readSlot(INIT_POLICY_SLOT, "the module policy slot") : ZERO_WORD,
      ]);
      const routing = {
        moduleAddress: assertHex(`0x${word.slice(-40)}`, "module address", ADDRESS_LENGTH),
        moduleEpoch: Number(toUint(BigInt(word) >> 160n, 32, "module epoch")),
        moduleCodeHash,
      };
      if (stateWord.upgraded) {
        if (routing.moduleAddress === ZERO_ADDRESS || routing.moduleEpoch === 0) {
          throw new CommitmentError("invalid active core record");
        }
        const runtime = hexToBytes(await readCode(routing.moduleAddress));
        if (runtime.length === 0 || hasDelegationPrefix(runtime) || bytesToHex(keccak_256(runtime)) !== moduleCodeHash) {
          throw new CommitmentError("the active core runtime does not match its stored code hash");
        }
        core = routing;
      } else {
        policy = { ...routing, initPolicyHash };
      }
    }

    return {
      anchor: deepFreeze<LiveStateAnchor>({
        ...pinned,
        cloneVerified,
        stateWord,
        pqRoot: root,
        ...core,
        ...(expectedBlockHash === undefined ? {} : { l1BlockHash: expectedBlockHash }),
      }),
      ...(policy === undefined ? {} : { policy }),
    };
  } finally {
    const again = await readBlock(provider, toQuantity(pinned.blockNumber));
    if (again === undefined || again.chainId !== pinned.chainId || again.blockNumber !== pinned.blockNumber ||
        again.blockHash !== pinned.blockHash || again.timestamp !== pinned.timestamp) {
      throw new EquivocationError(`block ${pinned.blockNumber} changed during the read: retry the verification`);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Comparison of a capsule with the chain.
// ---------------------------------------------------------------------------------------------------------------

/** A verdict, with the error that stands for it when the caller wants a stale or diverged capsule to fail. */
interface Judgement {
  readonly freshness: CapsuleFreshnessVerdict;
  readonly refusal?: GlauxError;
}

/** True when the state word holds the slots of `state` committed under the PQ root `root`. */
function holdsCommitment(word: StateWord, state: LineageState, root: Hex32): boolean {
  if (state.n === 0) {
    return word.commitmentHigh === 0n;
  }
  const commitment = commitC(state.n, state.slotHashes, commitX(root, state.salt));
  return BigInt(commitment) >> COMMITMENT_SHIFT === word.commitmentHigh;
}

/**
 * Find the live state among the states the signed transitions of the capsule can reach.
 *
 * Updates and certificates commute: a copy may have applied them in another order than the lineage, so the
 * configuration is looked up by its nonce independently of the reserve. Only INIT_RESERVE moves both at once.
 */
function reachesLiveState(
  states: readonly LineageState[], word: StateWord, reserve: LineageState,
  earliestMigrationEpoch: number, latestMigrationEpoch: number,
): boolean {
  const configuration = states.find((state) => state.updateNonce === word.updateNonce);
  if (configuration === undefined) {
    return false;
  }
  for (let index = 1; index < states.length; index++) {
    const before = states[index - 1]!;
    const after = states[index]!;
    const movesBoth = after.updateNonce !== before.updateNonce && after.pqEpoch !== before.pqEpoch;
    if (movesBoth && (word.updateNonce >= after.updateNonce) !== (reserve.pqEpoch >= after.pqEpoch)) {
      return false;
    }
  }
  if (!word.modePq || configuration.n === 0) {
    return holdsCommitment(word, configuration, reserve.pqRoot);
  }
  // MIGRA freezes the commitment at the root before any bundled certificates. An earlier PQ-mode snapshot bounds
  // that epoch from above, since later certificates advance only the root. An earlier classical snapshot bounds it
  // from below, since every certificate before MIGRA commits again.
  const maxFrozenEpoch = Math.min(reserve.pqEpoch, latestMigrationEpoch);
  return states.some(
    (state) =>
      state.pqEpoch > 0 && state.pqEpoch >= earliestMigrationEpoch && state.pqEpoch <= maxFrozenEpoch &&
      state.keyIds.filter((id) => id !== ZERO_WORD).length >= 2 &&
      holdsCommitment(word, configuration, state.pqRoot),
  );
}

function judge(descriptor: RecoveryDescriptor, states: readonly LineageState[], { anchor, policy }: LiveRead): Judgement {
  const { stateWord: live } = anchor;
  const { snapshots } = descriptor;
  const head = states[states.length - 1]!;
  const { blockNumber } = anchor;
  const chainSnapshots = snapshots.filter((snapshot) => snapshot.chain_id === anchor.chainId);
  const stale = (reason: string): Judgement => ({
    freshness: { status: "stale_against_chain", fresh: false, anchor, reason },
    refusal: new StaleCapsuleError(reason),
  });
  const diverged = (reason: string, ErrorClass: new (message: string) => GlauxError = EquivocationError): Judgement => ({
    freshness: { status: "diverged_from_chain", fresh: false, anchor, reason },
    refusal: new ErrorClass(reason),
  });

  if (live.lock || live.reserved !== 0 || (!live.anchored && live.nonce !== 0n)) {
    throw new CommitmentError("the account has an invalid state word at the pinned block");
  }
  if (!live.anchored) {
    if (
      live.updateNonce !== 0 ||
      anchor.pqRoot !== ZERO_WORD ||
      live.rotated ||
      live.modePq ||
      live.upgraded ||
      live.commitmentHigh !== 0n
    ) {
      throw new CommitmentError("the account is not anchored, yet its state shows a history");
    }
    if (chainSnapshots.some((snapshot) => snapshot.block_number <= blockNumber)) {
      return diverged("the live account is unanchored after the capsule records it anchored on this chain");
    }
    return { freshness: { status: "unanchored_counterfactual", fresh: false, anchor } };
  }
  const reserve = states.find((state) => state.pqRoot === anchor.pqRoot);
  const coreEpoch = anchor.moduleEpoch ?? 0;
  let earliestMigrationEpoch = 0;
  let latestMigrationEpoch = head.pqEpoch;
  for (const snapshot of chainSnapshots) {
    const snapshotBlock = snapshot.block_number;
    if (snapshotBlock <= blockNumber) {
      if (snapshot.mode_pq) {
        latestMigrationEpoch = Math.min(latestMigrationEpoch, snapshot.pq_epoch);
      } else {
        earliestMigrationEpoch = Math.max(earliestMigrationEpoch, snapshot.pq_epoch);
      }
    }
    if (snapshotBlock === blockNumber) {
      if (snapshot.block_hash !== anchor.blockHash) {
        return diverged("the capsule and provider disagree on the pinned block hash");
      }
      if (snapshot.mode_pq !== live.modePq || snapshot.update_nonce !== live.updateNonce ||
          snapshot.pq_root !== anchor.pqRoot ||
          (snapshot.upgrade !== undefined &&
            (Boolean(snapshot.upgrade) !== live.upgraded || (snapshot.upgrade?.epoch ?? 0) !== coreEpoch))) {
        return diverged("the capsule and provider disagree on the state at the pinned block");
      }
    } else if (snapshotBlock < blockNumber) {
      if (live.updateNonce < snapshot.update_nonce || (reserve && reserve.pqEpoch < snapshot.pq_epoch) ||
          (snapshot.mode_pq && !live.modePq) || (snapshot.upgrade && !live.upgraded) ||
          coreEpoch < (snapshot.upgrade?.epoch ?? 0)) {
        return diverged("the live state regresses from an older snapshot on this chain");
      }
      // PQ mode closes the classical updates, so the update nonce of a migrated copy never moves again.
      if (snapshot.mode_pq && live.updateNonce !== snapshot.update_nonce) {
        return diverged("the live state holds a classical update after an older snapshot records the migration");
      }
    } else if (live.updateNonce > snapshot.update_nonce || (reserve && reserve.pqEpoch > snapshot.pq_epoch) ||
        (live.modePq && !snapshot.mode_pq) ||
        (snapshot.upgrade !== undefined &&
          ((live.upgraded && !snapshot.upgrade) || coreEpoch > (snapshot.upgrade?.epoch ?? 0)))) {
      return diverged("the live state is ahead of a newer snapshot on this chain");
    }
  }
  if (live.updateNonce > head.updateNonce) {
    return stale("on-chain updateNonce is ahead of capsule head");
  }

  const recordsMigration =
    descriptor.migra !== undefined ||
    snapshots.some((snapshot) => snapshot.mode_pq || snapshot.migra !== undefined);
  if (head.n === 0 && (!live.modePq || live.rotated || live.commitmentHigh !== 0n)) {
    return diverged("the live state word is incompatible with a native PQ birth", CommitmentError);
  }
  if (head.n !== 0 && !live.rotated) {
    return diverged("the live state word is missing the classical commitment flag", CommitmentError);
  }

  if (policy !== undefined) {
    const configuration = states.find((state) => state.updateNonce === live.updateNonce)!;
    if (policy.moduleEpoch !== configuration.moduleEpoch || policy.moduleAddress !== (configuration.module ?? ZERO_ADDRESS) ||
        policy.moduleCodeHash !== (configuration.moduleCodeHash ?? ZERO_WORD) ||
        policy.initPolicyHash !== (configuration.initPolicyHash ?? ZERO_WORD)) {
      return diverged("the on-chain policy module differs from the signed configuration");
    }
  }

  // A copy that a snapshot of the same chain already shows further on is behind the capsule, not equal to it.
  const copyIsBehind = chainSnapshots.some((snapshot) => snapshot.block_number > blockNumber &&
    ((snapshot.mode_pq && !live.modePq) || (snapshot.upgrade?.epoch ?? 0) > coreEpoch));
  let coreIsRecorded = true;
  if (live.upgraded) {
    const upgrades = snapshots.flatMap((snapshot) => (snapshot.upgrade ? [snapshot.upgrade] : []));
    if (upgrades.every((upgrade) => coreEpoch > upgrade.epoch)) {
      return stale("the on-chain core upgrade is ahead of every upgrade the capsule records");
    }
    const recorded = upgrades.filter((upgrade) => upgrade.epoch === coreEpoch);
    if (
      recorded.some(
        (upgrade) => upgrade.target !== anchor.moduleAddress || upgrade.code_hash !== anchor.moduleCodeHash,
      )
    ) {
      return diverged("the on-chain core differs from the one the capsule records at the same upgrade epoch");
    }
    coreIsRecorded = recorded.length > 0;
  }

  const atHeadNonce = live.updateNonce === head.updateNonce;
  if (reserve === undefined || !reachesLiveState(states, live, reserve, earliestMigrationEpoch, latestMigrationEpoch)) {
    // When the classical configuration still matches, an unknown root could be from a later or conflicting certificate.
    const unknownRoot = anchor.pqRoot !== ZERO_WORD && reserve === undefined;
    return atHeadNonce && unknownRoot && (live.modePq || holdsCommitment(live, head, anchor.pqRoot))
      ? diverged("the chain holds a PQ root that the capsule does not know at its head updateNonce", StaleCapsuleError)
      : diverged("the chain holds a state that the signed history of the capsule does not reach");
  }
  if (live.modePq && !atHeadNonce) {
    return diverged("the account migrated before the classical updates at the capsule head");
  }
  if (live.modePq && head.n !== 0 && !recordsMigration) {
    return stale("the account migrated to PQ mode on-chain and the capsule records no migration");
  }
  if (atHeadNonce && anchor.pqRoot === head.pqRoot && !copyIsBehind && coreIsRecorded) {
    return { freshness: { status: "live_fresh", fresh: true, anchor } };
  }
  // Neither counter ever decreases, so the entries within both live counters are a prefix of the lineage.
  const applied = states.filter(
    (state) => state.updateNonce <= live.updateNonce && state.pqEpoch <= reserve.pqEpoch,
  ).length;
  return {
    freshness: {
      status: "chain_lagging",
      fresh: false,
      anchor,
      matchedLineageIndex: applied - 1,
      aheadByUpdates: head.updateNonce - live.updateNonce,
      aheadByPqEpochs: head.pqEpoch - reserve.pqEpoch,
    },
  };
}

/**
 * Verify a capsule offline, then compare the end of its history with the storage of the account at one block.
 *
 * The capsule is proven before the first request. The comparison reads code and storage using EIP-1898 block hashes,
 * including the module slots when needed, and checks the implementation runtime of a deployed clone (including its
 * code hash against any trusted manifest). A chain ahead of the capsule is `stale_against_chain`, a chain on another
 * history is `diverged_from_chain`, and both throw unless `failOnStaleOrDiverged` is `false`. A chain that only has to
 * catch up is `chain_lagging` and never throws.
 *
 * The answer is as good as the provider: one that serves an old block makes an old capsule look fresh. Pin the block
 * with `expectedBlockHash` or the head with `expectedHeadCommitment` and `expectedHeadPqRoot` from another source, or
 * keep a durable `CapsuleLineageStore`.
 */
export async function verifyRecoveryCapsuleLive(
  frame: Uint8Array,
  options: VerifyCapsuleLiveOptions,
): Promise<VerifiedRecoveryCapsule> {
  const fields = readPlainObject(options, LIVE_KEYS, "options", "VerifyCapsuleLiveOptions");
  requireSignatures(fields);
  const request = readLiveRequest(fields);
  const { verified, states, manifest } = proveOffline(frame, fields);
  const { capsule, derivedState } = verified;
  if (request.expectedHeadCommitment !== undefined && request.expectedHeadCommitment !== derivedState.commitment) {
    throw new CommitmentError("the capsule does not end in the expected head commitment");
  }
  if (request.expectedHeadPqRoot !== undefined && request.expectedHeadPqRoot !== derivedState.pqRoot) {
    throw new CommitmentError("the capsule does not end in the expected head PQ root");
  }
  const observed = await readAnchor(capsule.descriptor, states, request, manifest);
  const { freshness, refusal } = judge(capsule.descriptor, states, observed);
  if (refusal !== undefined && request.failOnStaleOrDiverged) {
    throw refusal;
  }
  return Object.freeze({ ...verified, freshness: deepFreeze(freshness) });
}

// ---------------------------------------------------------------------------------------------------------------
// Accepted heads.
// ---------------------------------------------------------------------------------------------------------------

/** A store that lives in memory. Its heads are lost with the process: use a durable store to survive a restart. */
export class InMemoryCapsuleStore implements CapsuleLineageStore {
  readonly #heads = new Map<Address, StoredCapsuleHead>();

  get(account: Address): StoredCapsuleHead | undefined {
    return this.#heads.get(account);
  }

  put(head: StoredCapsuleHead): void {
    const lineageDigests = Object.freeze([...head.lineageDigests]);
    this.#heads.set(head.account, Object.freeze({ ...head, lineageDigests }));
  }
}

/** The last pending change of each account of each store. Guards that share a store share its queue. */
const pendingChanges = new WeakMap<CapsuleLineageStore, Map<Address, Promise<void>>>();

/** Run `change` once every earlier change of the same account in the same store has settled. */
async function inTurn(store: CapsuleLineageStore, account: Address, change: () => Promise<void>): Promise<void> {
  let accounts = pendingChanges.get(store);
  if (accounts === undefined) {
    accounts = new Map();
    pendingChanges.set(store, accounts);
  }
  const run = (accounts.get(account) ?? Promise.resolve()).then(change);
  const settled = run.catch(() => undefined);
  accounts.set(account, settled);
  try {
    await run;
  } finally {
    if (accounts.get(account) === settled) {
      accounts.delete(account);
    }
  }
}

/**
 * Accepts capsules of an account only in the order of its history.
 *
 * A capsule is verified first, so that a forged one is a `CommitmentError` and never reads as an equivocation. It is
 * then compared with the stored head: one that leaves the stored history is an `EquivocationError`, one that does not
 * extend it is a `StaleCapsuleError`, and the stored head stays as it was in both cases.
 *
 * The lineage commits the order of its transitions. Two descriptors that place one certificate at different points
 * between the updates have different lineages, and the second one is refused as an equivocation.
 */
export class RecoveryCapsuleGuard {
  readonly #store: CapsuleLineageStore;

  constructor(store: CapsuleLineageStore = new InMemoryCapsuleStore()) {
    if (typeof store !== "object" || store === null || typeof store.get !== "function" || typeof store.put !== "function") {
      throw new CodecError("store must have the functions get and put");
    }
    this.#store = store;
  }

  /** `verifyRecoveryCapsuleOffline`, then the stored head. The verdict still does not claim freshness. */
  async acceptOffline(frame: Uint8Array, options: VerifyCapsuleOfflineOptions): Promise<VerifiedRecoveryCapsule> {
    const fields = readPlainObject(options, OFFLINE_KEYS, "options", "VerifyCapsuleOfflineOptions");
    requireSignatures(fields);
    const { verified } = proveOffline(frame, fields);
    await this.#install(verified);
    return verified;
  }

  /**
   * `verifyRecoveryCapsuleLive`, then the stored head. With `failOnStaleOrDiverged: false` a stale or diverged capsule
   * is returned with its verdict and is not stored.
   */
  async acceptLive(frame: Uint8Array, options: VerifyCapsuleLiveOptions): Promise<VerifiedRecoveryCapsule> {
    const verified = await verifyRecoveryCapsuleLive(frame, options);
    const { status } = verified.freshness;
    if (status !== "stale_against_chain" && status !== "diverged_from_chain") {
      await this.#install(verified);
    }
    return verified;
  }

  async #install({ capsule, derivedState, lineageDigests, freshness }: VerifiedRecoveryCapsule): Promise<void> {
    const { account } = capsule;
    const head: StoredCapsuleHead = {
      account,
      genesisCommitment: capsule.genesis_commitment,
      lineageDigests,
      headUpdateNonce: derivedState.updateNonce,
      headPqEpoch: derivedState.pqEpoch,
      headCommitment: derivedState.commitment,
      headPqRoot: derivedState.pqRoot,
      ...("anchor" in freshness ? { lastAnchor: freshness.anchor } : {}),
    };
    await inTurn(this.#store, account, async () => {
      const stored = await this.#store.get(account);
      if (stored !== undefined) {
        if (stored.account !== account) {
          throw new GlauxError("the capsule store answered with the head of another account");
        }
        const shared = Math.min(stored.lineageDigests.length, lineageDigests.length);
        for (let index = 0; index < shared; index++) {
          if (stored.lineageDigests[index] !== lineageDigests[index]) {
            throw new EquivocationError(`the capsule leaves the accepted history at lineage entry ${index}`);
          }
        }
        if (lineageDigests.length <= stored.lineageDigests.length) {
          throw new StaleCapsuleError("the capsule does not extend the accepted history");
        }
      }
      await this.#store.put(head);
    });
  }
}

/** An unverified history must not become the reference that later capsules are refused against. */
function requireSignatures(options: Fields): void {
  if (options.verifySignatures === false) {
    throw new CodecError("capsule acceptance and live verification require signature verification");
  }
}
