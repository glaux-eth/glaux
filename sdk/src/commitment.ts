// SPDX-License-Identifier: MIT

/**
 * Configuration commitment, clone code, CREATE2 address and the fields of the state word.
 *
 *     slotHash(kind, key) = keccak256(uint8 kind || key)
 *     keyId(pk)           = keccak256(pk)
 *     pqRoot              = 0 when the four fingerprints are 0, else keccak256(0x12 || uint32 pqEpoch || four fingerprints)
 *     X                   = keccak256(0x11 || pqRoot || salt)
 *     c                   = keccak256(0x10 || uint8 n || slotHash[0] .. slotHash[n-1] || X)
 *     account             = keccak256(0xff || deployer || c || initHash)[12:]
 *
 * Every function returns exactly what the contracts compute for the same input.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BytesLike,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  assertHex,
  bytesToHex,
  bytesToUint,
  concatBytes,
  hexToBytes,
  isBytes,
  toBytes,
  toUint,
  uintToBytes,
} from "./bytes.js";
import {
  ANCHORED,
  COMMITMENT_SHIFT,
  KIND_P256_RAW,
  KIND_P256_WEBAUTHN,
  KIND_SECP256K1_EIP712,
  KIND_SECP256K1_RAW,
  LOCK,
  MODE_PQ,
  NICK,
  NONCE_MAX,
  P256_POINT_LENGTH,
  PQ_SLOTS,
  RESERVED_BITS,
  RESERVED_SHIFT,
  ROTATED,
  SLH_PK_LEN,
  TAG_C,
  TAG_PQ,
  TAG_X,
  UPDATE_NONCE_MAX,
  UPDATE_NONCE_SHIFT,
  UPGRADED,
  EMPTY_CODE_HASH,
  ZERO_ADDRESS,
  ZERO_WORD,
} from "./constants.js";
import { CodecError, CommitmentError } from "./errors.js";

const CLONE_CREATION = hexToBytes("0x3d603480600a3d3981f3");
const CLONE_RUNTIME_HEAD = hexToBytes("0x3615603257363d3d373d3d3d363d73");
const CLONE_RUNTIME_TAIL = hexToBytes("0x5af43d82803e903d91603057fd5bf35b00");
const CREATE2_PREFIX = Uint8Array.of(0xff);

/** Length in bytes of the clone runtime. */
export const CLONE_RUNTIME_LENGTH = 52;
/** Length in bytes of the clone creation code. */
export const CLONE_INIT_CODE_LENGTH = 62;

function hashHex(...parts: readonly Uint8Array[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(...parts)));
}

function isZero(bytes: Uint8Array): boolean {
  let any = 0;
  for (const byte of bytes) {
    any |= byte;
  }
  return any === 0;
}

function wordList(values: readonly BytesLike[], name: string, count: number): Uint8Array[] {
  if (!Array.isArray(values)) {
    throw new CommitmentError(`${name} must be an array of 32-byte words`);
  }
  if (values.length !== count) {
    throw new CommitmentError(`${name} must have ${count} entries, got ${values.length}`);
  }
  return values.map((value, index) => toBytes(value, `${name}[${index}]`, WORD_LENGTH));
}

/** Length of the material of a slot of `kind`: a 64-byte P-256 point for kinds 1 and 2, an address for kinds 3 and 4. */
export function slotMaterialLength(kind: number): number {
  if (kind === KIND_P256_RAW || kind === KIND_P256_WEBAUTHN) {
    return P256_POINT_LENGTH;
  }
  if (kind === KIND_SECP256K1_RAW || kind === KIND_SECP256K1_EIP712) {
    return ADDRESS_LENGTH;
  }
  throw new CommitmentError(`kind must be 1, 2, 3 or 4, got ${String(kind)}`);
}

/** `keccak256(uint8 kind || key)`: the hash that commits one curve slot. */
export function slotHash(kind: number, key: BytesLike): Hex32 {
  const material = toBytes(key, "key", slotMaterialLength(kind));
  return hashHex(Uint8Array.of(kind), material);
}

/** `keccak256(pk)`: the fingerprint of a 32-byte SLH-DSA public value. */
export function keyId(pk: BytesLike): Hex32 {
  return hashHex(toBytes(pk, "pk", SLH_PK_LEN));
}

/**
 * The PQ root: the zero word when the four fingerprints are zero, whatever the epoch, else the tagged hash.
 *
 * This is the contract function and nothing more. The rule that ties a zero vector to a zero epoch belongs to the
 * operation grammar: see `checkPqVector`.
 */
export function pqRoot(pqEpoch: UintLike, keyIds: readonly BytesLike[]): Hex32 {
  const epoch = uintToBytes(pqEpoch, 4, "pqEpoch");
  const ids = wordList(keyIds, "keyIds", PQ_SLOTS);
  if (ids.every(isZero)) {
    return ZERO_WORD;
  }
  return hashHex(Uint8Array.of(TAG_PQ), epoch, ...ids);
}

/**
 * The epoch rule of a PQ vector: the four fingerprints are all zero exactly when the epoch is zero.
 *
 * The account refuses every operation whose opening breaks this rule. Call it before building an opening or a
 * signing request from caller-supplied values.
 */
export function checkPqVector(pqEpoch: UintLike, keyIds: readonly BytesLike[]): void {
  const epoch = toUint(pqEpoch, 32, "pqEpoch");
  const empty = wordList(keyIds, "keyIds", PQ_SLOTS).every(isZero);
  if (empty && epoch !== 0n) {
    throw new CommitmentError(`pqEpoch ${epoch} requires at least one nonzero fingerprint`);
  }
  if (!empty && epoch === 0n) {
    throw new CommitmentError("pqEpoch 0 requires four zero fingerprints");
  }
}

/** `X = keccak256(0x11 || pqRoot || salt)`. */
export function commitX(root: BytesLike, salt: BytesLike): Hex32 {
  return hashHex(Uint8Array.of(TAG_X), toBytes(root, "pqRoot", WORD_LENGTH), toBytes(salt, "salt", WORD_LENGTH));
}

/** `c = keccak256(0x10 || uint8 n || slotHash[0] .. slotHash[n-1] || X)` for `n` equal to 3 or 4. */
export function commitC(n: number, slotHashes: readonly BytesLike[], x: BytesLike): Hex32 {
  if (n !== 3 && n !== 4) {
    throw new CommitmentError(`n must be 3 or 4, got ${String(n)}`);
  }
  const hashes = wordList(slotHashes, "slotHashes", n);
  return hashHex(Uint8Array.of(TAG_C, n), ...hashes, toBytes(x, "x", WORD_LENGTH));
}

export interface ModuleTriple {
  readonly module: BytesLike;
  readonly moduleCodeHash: BytesLike;
  readonly initPolicyHash: BytesLike;
}

export function assertModuleTriple({ module, moduleCodeHash, initPolicyHash }: ModuleTriple): void {
  const address = bytesToHex(toBytes(module, "module", ADDRESS_LENGTH));
  const code = bytesToHex(toBytes(moduleCodeHash, "moduleCodeHash", WORD_LENGTH));
  const policy = bytesToHex(toBytes(initPolicyHash, "initPolicyHash", WORD_LENGTH));
  const invalid = address === ZERO_ADDRESS
    ? code !== ZERO_WORD || policy !== ZERO_WORD
    : code === ZERO_WORD || code === EMPTY_CODE_HASH;
  if (invalid) {
    throw new CommitmentError("invalid module, runtime code hash or initial policy hash");
  }
}

export function moduleConfigSubject(triple: ModuleTriple): Hex32 {
  assertModuleTriple(triple);
  return hashHex(
    toBytes(triple.module, "module"), toBytes(triple.moduleCodeHash, "moduleCodeHash"),
    toBytes(triple.initPolicyHash, "initPolicyHash"),
  );
}

export interface PqBirthConfig {
  readonly keyIds: readonly BytesLike[];
  readonly initialModule: BytesLike;
  readonly initialModuleCodeHash: BytesLike;
  readonly initPolicyHash: BytesLike;
}

export function assertPqBirthKeyIds(keyIds: readonly BytesLike[]): void {
  const ids = wordList(keyIds, "keyIds", PQ_SLOTS).map(bytes => bytesToHex(bytes));
  const populated = ids.filter(id => id !== ZERO_WORD);
  if (populated.length < 2 || new Set(populated).size !== populated.length) {
    throw new CommitmentError("PQ birth requires at least two distinct nonzero fingerprints and no duplicates");
  }
}

/** Commitment of an epoch-one, zero-salt PQ account. The tagged preimage is 118 bytes. */
export function computePqBirthCommitment(config: PqBirthConfig): Hex32 {
  assertPqBirthKeyIds(config.keyIds);
  assertModuleTriple({
    module: config.initialModule, moduleCodeHash: config.initialModuleCodeHash, initPolicyHash: config.initPolicyHash,
  });
  const x = commitX(pqRoot(1, config.keyIds), ZERO_WORD);
  return hashHex(
    Uint8Array.of(TAG_C, 0), toBytes(config.initialModule, "initialModule"),
    toBytes(config.initialModuleCodeHash, "initialModuleCodeHash"), toBytes(config.initPolicyHash, "initPolicyHash"),
    toBytes(x, "x"),
  );
}

export function predictPqBirthAddress(config: PqBirthConfig, initCodeHash: BytesLike): Address {
  return create2Address(computePqBirthCommitment(config), initCodeHash, NICK);
}

/** Runtime code of a clone of `impl` (52 bytes): it returns at once on empty calldata and delegates otherwise. */
export function cloneRuntime(impl: BytesLike): Uint8Array {
  return concatBytes(CLONE_RUNTIME_HEAD, toBytes(impl, "impl", ADDRESS_LENGTH), CLONE_RUNTIME_TAIL);
}

/** Creation code of a clone of `impl` (62 bytes): the 10-byte constructor, then the runtime. */
export function cloneInitCode(impl: BytesLike): Uint8Array {
  return concatBytes(CLONE_CREATION, cloneRuntime(impl));
}

/** `keccak256(cloneInitCode(impl))`: the creation hash of every clone of `impl`. */
export function initHash(impl: BytesLike): Hex32 {
  return hashHex(cloneInitCode(impl));
}

/**
 * `keccak256(0xff || deployer || salt || initCodeHash)[12:]`.
 *
 * The address of an account is `create2Address(c, initHash(impl))`: its salt is its birth commitment and its
 * deployer is the deterministic deployment proxy unless another one is given.
 */
export function create2Address(salt: BytesLike, initCodeHash: BytesLike, deployer: BytesLike = NICK): Address {
  const digest = keccak_256(
    concatBytes(
      CREATE2_PREFIX,
      toBytes(deployer, "deployer", ADDRESS_LENGTH),
      toBytes(salt, "salt", WORD_LENGTH),
      toBytes(initCodeHash, "initCodeHash", WORD_LENGTH),
    ),
  );
  return bytesToHex(digest.subarray(WORD_LENGTH - ADDRESS_LENGTH));
}

/** The fields of the word stored at `STATE_SLOT`. */
export interface StateWord {
  /** Spend nonce, bits 0 to 39. */
  readonly nonce: bigint;
  /** Configuration nonce, bits 40 to 55. */
  readonly updateNonce: number;
  /** Bit 56: MIGRA has been applied. */
  readonly modePq: boolean;
  /** Bit 57: a spend is running its calls. */
  readonly lock: boolean;
  /** Bit 58: the commitment lives in the high bits of this word. */
  readonly rotated: boolean;
  /** Bit 59: a code upgrade has been applied. */
  readonly upgraded: boolean;
  /** Bit 60: the public initialization has been completed. */
  readonly anchored: boolean;
  /** The three reserved bits 61 to 63, as an integer from 0 to 7. */
  readonly reserved: number;
  /** The high 192 bits of the commitment, bits 64 to 255. */
  readonly commitmentHigh: bigint;
}

/**
 * Decode every field of a state word without asserting that the state is reachable.
 *
 * The word is an unsigned integer, or the 32-byte word returned by `state()` or by a storage read, as hex text or
 * as bytes. A byte form of another length is refused with `CodecError`.
 */
export function decodeStateWord(word: BytesLike | UintLike): StateWord {
  const st =
    typeof word === "string" || isBytes(word)
      ? bytesToUint(toBytes(word, "word", WORD_LENGTH))
      : toUint(word, 256, "word");
  return {
    nonce: st & NONCE_MAX,
    updateNonce: Number((st >> UPDATE_NONCE_SHIFT) & UPDATE_NONCE_MAX),
    modePq: (st & MODE_PQ) !== 0n,
    lock: (st & LOCK) !== 0n,
    rotated: (st & ROTATED) !== 0n,
    upgraded: (st & UPGRADED) !== 0n,
    anchored: (st & ANCHORED) !== 0n,
    reserved: Number((st & RESERVED_BITS) >> RESERVED_SHIFT),
    commitmentHigh: st >> COMMITMENT_SHIFT,
  };
}

/** Runtime-code pins must refuse the entire 0xef01 prefix, including truncated and unknown designators. */
export function hasDelegationPrefix(code: Uint8Array): boolean {
  return code[0] === 0xef && code[1] === 0x01;
}

export interface CheckModuleCodeOptions {
  /** Permit only a nearby PUSH20 of an explicitly listed address. Off by default. */
  readonly allowPinnedDelegatecall?: boolean;
  readonly pinnedDelegatecallTargets?: readonly Address[];
  /** Supply both blocks to enforce the EIP-6780 deployment guard. */
  readonly deployedAtBlock?: bigint;
  readonly currentBlock?: bigint;
}

/**
 * Never route a call in the transaction that deploys its module. EIP-6780 still allows code deletion
 * in that transaction. Wait for a later block before checking the runtime and calling the module.
 */
export function assertModuleCodeStable(deployedAtBlock: bigint, currentBlock: bigint): void {
  if (typeof deployedAtBlock !== "bigint" || typeof currentBlock !== "bigint" ||
      deployedAtBlock < 0n || currentBlock < 0n) {
    throw new CodecError("deployedAtBlock and currentBlock must both be nonnegative bigints");
  }
  if (currentBlock <= deployedAtBlock) {
    throw new CommitmentError("module cannot be called in its deployment block (EIP-6780)");
  }
}

const MODULE_OPTIONS = new Set<PropertyKey>([
  "deployedAtBlock", "currentBlock", "allowPinnedDelegatecall", "pinnedDelegatecallTargets",
]);

function moduleOptions(options: CheckModuleCodeOptions = {}) {
  if (typeof options !== "object" || options === null || Array.isArray(options)) {
    throw new CodecError("options must be a plain object");
  }
  const prototype = Object.getPrototypeOf(options);
  if (prototype !== Object.prototype && prototype !== null) throw new CodecError("options must be a plain object");
  for (const key of Reflect.ownKeys(options)) {
    if (!MODULE_OPTIONS.has(key)) throw new CodecError(`Unknown module option ${String(key)}`);
  }
  const own = <K extends keyof CheckModuleCodeOptions>(key: K) => Object.hasOwn(options, key) ? options[key] : undefined;
  return {
    deployedAtBlock: own("deployedAtBlock"), currentBlock: own("currentBlock"),
    allowPinnedDelegatecall: own("allowPinnedDelegatecall"), pinnedDelegatecallTargets: own("pinnedDelegatecallTargets"),
  };
}

/** Locate a candidate length-delimited CBOR map. Its bytes may still be executable. */
function moduleScanEnd(runtime: Uint8Array): number {
  const end = runtime.length;
  if (end < 4) return end;
  const length = runtime[end - 2]! * 256 + runtime[end - 1]!;
  const start = end - 2 - length;
  return start > 0 && length > 0 && (runtime[start]! & 0xe0) === 0xa0 ? start : end;
}

const TERMINATORS = new Set([0x00, 0x56, 0xf3, 0xfd, 0xfe]);

// Bit zero represents the stack top. Each set bit tracks a copy of the allowlisted PUSH20 literal.
// Only stack preparation can preserve a pin. Loads and control flow always invalidate it.
function movePin(positions: number, op: number): number {
  if (op === 0x5a || (op >= 0x5f && op <= 0x7f)) return positions << 1; // GAS, PUSH0..32
  if (op === 0x50) return positions >>> 1; // POP
  if (op >= 0x80 && op <= 0x8f) { // DUP1..16
    const duplicate = (positions >>> (op - 0x80)) & 1;
    return (positions << 1) | duplicate;
  }
  if (op >= 0x90 && op <= 0x9f) { // SWAP1..16
    const depth = op - 0x8f;
    const different = (positions ^ (positions >>> depth)) & 1;
    return different ? positions ^ (1 | (1 << depth)) : positions;
  }
  return 0;
}

/** Scan executable opcodes and hash the full runtime, including any Solidity metadata. */
export function checkModuleCode(code: BytesLike, options?: CheckModuleCodeOptions): Hex32 {
  const runtime = toBytes(code, "code");
  if (runtime.length === 0) {
    throw new CommitmentError("module code is empty");
  }
  if (hasDelegationPrefix(runtime)) {
    throw new CommitmentError("module code has a delegation prefix (0xef01)");
  }
  if (runtime[0] === 0xef && runtime[1] === 0x00) {
    throw new CommitmentError("module code has EOF magic (0xef00)");
  }
  const { deployedAtBlock, currentBlock, allowPinnedDelegatecall, pinnedDelegatecallTargets = [] } = moduleOptions(options);
  if (deployedAtBlock !== undefined || currentBlock !== undefined) {
    if (deployedAtBlock === undefined || currentBlock === undefined) {
      throw new CodecError("deployedAtBlock and currentBlock must be supplied together");
    }
    assertModuleCodeStable(deployedAtBlock, currentBlock);
  }
  if (allowPinnedDelegatecall !== undefined && typeof allowPinnedDelegatecall !== "boolean") {
    throw new CodecError("allowPinnedDelegatecall must be a boolean");
  }
  if (!Array.isArray(pinnedDelegatecallTargets)) throw new CodecError("pinnedDelegatecallTargets must be an array");
  const pins = new Set(pinnedDelegatecallTargets.map(address => assertHex(address, "pinnedDelegatecallTargets", 20)));
  const trailer = moduleScanEnd(runtime);
  let prevOp = -1;
  let entered = false;
  let dead = false;
  let positions = 0;
  let prep = 0;
  for (let pc = 0; pc < runtime.length;) {
    const at = pc;
    const op = runtime[pc++]!;
    if (at >= trailer && !entered) {
      entered = true;
      dead = at === trailer && TERMINATORS.has(prevOp);
    }
    // The EVM recognizes JUMPDEST throughout the runtime, including within metadata.
    if (dead && op === 0x5b) dead = false;
    if (!dead) {
      if (op === 0xff) throw new CommitmentError("module bytecode contains SELFDESTRUCT (0xff)");
      if (op === 0xf2) throw new CommitmentError("module bytecode contains CALLCODE (0xf2)");
      // DELEGATECALL pops gas first. Its target must be pinned in the second stack slot.
      if (op === 0xf4 && (!allowPinnedDelegatecall || !(positions & 2))) {
        throw new CommitmentError("module bytecode contains unpinned DELEGATECALL (0xf4)");
      }
      if (op === 0x73) {
        positions = allowPinnedDelegatecall && pins.has(bytesToHex(runtime.subarray(pc, pc + ADDRESS_LENGTH))) ? 1 : 0;
        prep = 0;
      } else if (positions) {
        positions = ++prep <= 8 ? movePin(positions, op) : 0;
      }
    }
    prevOp = op;
    if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
  }
  return hashHex(runtime);
}
