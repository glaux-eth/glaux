// SPDX-License-Identifier: MIT

/**
 * The L1 -> L2 trustless keystore: the commitments of the L1 anchor `GlauxKeystoreAnchor`, the calldata of the anchor
 * and of its L2 mirror `GlauxL2KeystoreAdapter`, a strict canonical RLP codec and an off-chain replay of the
 * adapter's Keccak-256 Merkle Patricia proof walk.
 *
 * Every hash is Keccak-256 of a canonical `abi.encode` that starts with a distinct tag, exactly as
 * `GlauxKeystoreHash` computes it:
 *
 *     D       = H(DOMAIN, uint32 1, uint256 l1ChainId, anchor, account, profileHash, c, INIT_HASH)
 *     history = H(BIRTH, D, S0)
 *     C0      = H(ENROLL, D, uint64 0, history, S0)
 *     Ci      = H(STEP, D, uint64 i, Cprev, Sprev, uint8 action, Snext, policyHash)
 *               action 2 and policyHash = H(POLICY, address 0, bytes32 0, bytes32 0) when the mode changes,
 *               action 1 and a zero policyHash otherwise
 *     consent = H(CONSENT, D, C0)                      step vote = H(AUTHORIZE, D, Ci)
 *     incoming(j) = H(POSSESSION, D, Ci, uint8 j, newKeyIds[j])
 *     W       = H(HEAD, D, Ci, uint64 writtenAt)       stored at checkpointSlot(account) = H(account, uint256 0)
 *
 * where S = (bool modePq, uint32 pqEpoch, bytes32 pqRoot) is three ABI words.
 *
 * The proof verifier follows `GlauxL2KeystoreAdapter._mptValue` step for step and reports the adapter's own error
 * names: every node is used exactly once, at most `MPT_MAX_PROOF_NODES` nodes of at most `MPT_MAX_NODE_BYTES` bytes,
 * every node below the root at least 32 bytes long, short nodes embedded in their parent, canonical RLP only, a
 * branch with at least two children and no value, never below the full key, an extension always followed by a
 * branch, and a leaf that consumes the key exactly. The offline verifier `scripts/tools/verify_l1_l2_proof.py`
 * accepts the same inclusion proofs.
 *
 * Malformed arguments (bad hex, wrong widths, unknown or inherited fields) are `CodecError`. Well-formed values that
 * the contracts would refuse whatever their state are `CommitmentError`. A proof that fails verification is
 * reported as a result, `{ ok: false, error }`, and never thrown.
 *
 * Returned records and arrays are frozen, including nested values. Caller inputs are left untouched.
 * Nothing here signs, sends or reads the chain.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesEqual,
  bytesToHex,
  bytesToUint,
  concatBytes,
  hexToBytes,
  toUint,
} from "./bytes.js";
import { commitC, commitX, create2Address, keyId, pqRoot } from "./commitment.js";
import { EMPTY_CODE_HASH, TAG_C, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { CodecError, CommitmentError } from "./errors.js";
export { applyL1ToL2Alias, undoL1ToL2Alias } from "./preflightGuards.js";
import {
  AbiReader,
  addressWord,
  bytes32Word,
  bytesTail,
  calldataBody,
  hashText,
  paddedLength,
  readPlainArray,
  readPlainObject,
  requireAddress,
  requireBytes,
  requireSmallUint,
  requireWord,
  selectorOf,
  uintWord,
} from "./strict.js";

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------

/** `GlauxKeystoreHash.VERSION`: the `uint32` version bound into every domain. */
export const KEYSTORE_VERSION = 1;
/** `GlauxKeystoreHash.ACTION_RESERVE_CERT`: a reserve rotation. */
export const KEYSTORE_ACTION_RESERVE_CERT = 1;
/** `GlauxKeystoreHash.ACTION_MIGRA`: the migration to PQ mode. */
export const KEYSTORE_ACTION_MIGRA = 2;
/** The storage slot of `mapping(address => AnchorRecord) anchors` in the anchor. */
export const KEYSTORE_ANCHOR_MAPPING_SLOT = 0;
/** Length of an SLH-DSA-SHA2-128s public key. */
export const KEYSTORE_SLH_PK_LENGTH = 32;
/** Length of an SLH-DSA-SHA2-128s signature (`SLH_SIG_LEN`). */
export const KEYSTORE_SLH_SIG_LENGTH = 7856;
/** The number of reserve seats. */
export const KEYSTORE_RESERVE_SEATS = 4;

/** `GlauxL2KeystoreAdapter.MAX_NODE_BYTES`: the largest accepted proof node. */
export const MPT_MAX_NODE_BYTES = 1024;
/** `GlauxL2KeystoreAdapter.MAX_PROOF_NODES`: one node per nibble of a 32-byte key and one terminal leaf. */
export const MPT_MAX_PROOF_NODES = 65;
/** The largest input of `decodeRlpCanonical`, as in the offline verifier. */
export const RLP_MAX_BYTES = 65_536;
/** The deepest list nesting of `encodeRlp` and `decodeRlpCanonical`, as in the offline verifier. */
export const RLP_MAX_DEPTH = 16;
/** `keccak256(0x80)`: the root of the empty trie. It proves nothing to the adapter. */
export const EMPTY_TRIE_ROOT: Hex32 = bytesToHex(keccak_256(Uint8Array.of(0x80)));

/** The names of the type tags of `GlauxKeystoreHash`. */
export type KeystoreTagName =
  | "DOMAIN"
  | "BIRTH"
  | "ENROLL"
  | "CONSENT"
  | "STEP"
  | "AUTHORIZE"
  | "POSSESSION"
  | "HEAD"
  | "POLICY";

/** The type tags of `GlauxKeystoreHash`: `keccak256("glaux.l1-anchor.v1.<NAME>")`. */
export const KEYSTORE_TAGS: Readonly<Record<KeystoreTagName, Hex32>> = Object.freeze({
  DOMAIN: hashText("glaux.l1-anchor.v1.DOMAIN"),
  BIRTH: hashText("glaux.l1-anchor.v1.BIRTH"),
  ENROLL: hashText("glaux.l1-anchor.v1.ENROLL"),
  CONSENT: hashText("glaux.l1-anchor.v1.CONSENT"),
  STEP: hashText("glaux.l1-anchor.v1.STEP"),
  AUTHORIZE: hashText("glaux.l1-anchor.v1.AUTHORIZE"),
  POSSESSION: hashText("glaux.l1-anchor.v1.POSSESSION"),
  HEAD: hashText("glaux.l1-anchor.v1.HEAD"),
  POLICY: hashText("glaux.l1-anchor.v1.POLICY"),
});

/** `H(POLICY, address(0), bytes32(0), bytes32(0))`: the policy hash of every migration step. */
export const KEYSTORE_MIGRA_POLICY_HASH: Hex32 = bytesToHex(
  keccak_256(
    concatBytes(bytes32Word(KEYSTORE_TAGS.POLICY), addressWord(ZERO_ADDRESS), bytes32Word(ZERO_WORD), bytes32Word(ZERO_WORD)),
  ),
);

/** The ABI tuple of `KeystoreBirth`. */
export const KEYSTORE_BIRTH_ABI = "(uint8,bytes32[4],address,bytes32,bytes32,bytes32[4])";
/** The ABI tuple of `PqVote`. */
export const KEYSTORE_PQ_VOTE_ABI = "(uint8,bytes32,bytes)";
/** The ABI tuple of `CheckpointUpdate`. */
export const KEYSTORE_CHECKPOINT_UPDATE_ABI = "(bytes32,uint64,bytes32[4],bool,uint32,bytes32[4])";
/** The ABI tuple of `CheckpointOpening`. */
export const KEYSTORE_CHECKPOINT_OPENING_ABI = "(bytes32,uint64,bytes32,bool,uint32,bytes32,bool,uint32,bytes32,uint64)";

/** `GlauxKeystoreAnchor.enroll(address,KeystoreBirth,PqVote[2])`. */
export const KEYSTORE_ENROLL_SELECTOR: Hex = selectorOf(
  `enroll(address,${KEYSTORE_BIRTH_ABI},${KEYSTORE_PQ_VOTE_ABI}[2])`,
);
/** `GlauxKeystoreAnchor.publishCheckpoint(address,CheckpointUpdate,PqVote[2],PqVote[])`. */
export const KEYSTORE_PUBLISH_CHECKPOINT_SELECTOR: Hex = selectorOf(
  `publishCheckpoint(address,${KEYSTORE_CHECKPOINT_UPDATE_ABI},${KEYSTORE_PQ_VOTE_ABI}[2],${KEYSTORE_PQ_VOTE_ABI}[])`,
);
/** `checkpointSlot(address)`, on both the anchor and the adapter. */
export const KEYSTORE_CHECKPOINT_SLOT_SELECTOR: Hex = selectorOf("checkpointSlot(address)");
/** `GlauxKeystoreAnchor.checkpointOf(address)`. */
export const KEYSTORE_CHECKPOINT_OF_SELECTOR: Hex = selectorOf("checkpointOf(address)");
/** `GlauxKeystoreAnchor.domainSeparator(address,bytes32)`. */
export const KEYSTORE_DOMAIN_SEPARATOR_SELECTOR: Hex = selectorOf("domainSeparator(address,bytes32)");
/** `GlauxKeystoreAnchor.anchors(address)`: the public getter of the record. */
export const KEYSTORE_ANCHORS_SELECTOR: Hex = selectorOf("anchors(address)");
/** `GlauxL2KeystoreAdapter.applyL1CheckpointProof(address,uint64,CheckpointOpening,bytes[],bytes[])`. */
export const KEYSTORE_APPLY_L1_CHECKPOINT_PROOF_SELECTOR: Hex = selectorOf(
  `applyL1CheckpointProof(address,uint64,${KEYSTORE_CHECKPOINT_OPENING_ABI},bytes[],bytes[])`,
);
/** `GlauxL2KeystoreAdapter.effectiveState(address)`. */
export const KEYSTORE_EFFECTIVE_STATE_SELECTOR: Hex = selectorOf("effectiveState(address)");
export const KEYSTORE_EFFECTIVE_STATE_WITH_BLOCK_SELECTOR: Hex = selectorOf("effectiveStateWithBlock(address)");
/** `GlauxL2KeystoreAdapter.isRevokedOrMigrated(address,uint64)`. */
export const KEYSTORE_IS_REVOKED_OR_MIGRATED_SELECTOR: Hex = selectorOf("isRevokedOrMigrated(address,uint64)");
/** `GlauxL2KeystoreAdapter.mirrors(address)`: the public getter of the mirror. */
export const KEYSTORE_MIRRORS_SELECTOR: Hex = selectorOf("mirrors(address)");
/** `IL1StateRootOracle.l1StateRoot(uint256)`. */
export const KEYSTORE_L1_STATE_ROOT_SELECTOR: Hex = selectorOf("l1StateRoot(uint256)");
/** `ISlhVerifier.verifyPure(bytes,bytes,bytes,bytes)`: the anchor's verifier call. */
export const KEYSTORE_SLH_VERIFY_PURE_SELECTOR: Hex = selectorOf("verifyPure(bytes,bytes,bytes,bytes)");

/** topic0 of `Enrolled(address indexed,bytes32 indexed,bytes32,bytes32,bool,bytes32[4],uint64)`. */
export const KEYSTORE_ENROLLED_TOPIC: Hex32 = hashText("Enrolled(address,bytes32,bytes32,bytes32,bool,bytes32[4],uint64)");
/** topic0 of `CheckpointPublished(address indexed,uint64 indexed,bytes32 indexed,bytes32,bytes32,bool,uint32,bytes32[4],uint64)`. */
export const KEYSTORE_CHECKPOINT_PUBLISHED_TOPIC: Hex32 = hashText(
  "CheckpointPublished(address,uint64,bytes32,bytes32,bytes32,bool,uint32,bytes32[4],uint64)",
);
/** topic0 of `L1CheckpointApplied(address indexed,uint64 indexed,bytes32 indexed,bytes32,bool,uint64)`. */
export const KEYSTORE_L1_CHECKPOINT_APPLIED_TOPIC: Hex32 = hashText(
  "L1CheckpointApplied(address,uint64,bytes32,bytes32,bool,uint64)",
);

const ANCHOR_ERROR_NAMES = [
  "InadmissibleVerifier",
  "InvalidProfile",
  "AlreadyEnrolled",
  "NotEnrolled",
  "InvalidBirth",
  "AccountMismatch",
  "AccountStateMismatch",
  "InvalidReserve",
  "StaleCheckpoint",
  "NonSequentialEpoch",
  "InvalidOpening",
  "ModeDowngrade",
  "InvalidStep",
  "InvalidQuorum",
  "InvalidKey",
  "InvalidPossession",
  "InvalidSignature",
  "VerifierFailed",
] as const;

const ADAPTER_ERROR_NAMES = [
  "InvalidConfig",
  "OracleFailed",
  "UnknownL1StateRoot",
  "StaleCheckpoint",
  "StaleL1Block",
  "ModeDowngrade",
  "InvalidRlp",
  "InvalidNode",
  "InvalidBranch",
  "InvalidPath",
  "PathMismatch",
  "NodeHashMismatch",
  "IncompleteProof",
  "InvalidAccount",
  "AnchorCodeHashMismatch",
  "InvalidStorageValue",
  "CheckpointMismatch",
] as const;

/** The custom errors of `GlauxKeystoreAnchor`. */
export type KeystoreAnchorErrorName = (typeof ANCHOR_ERROR_NAMES)[number];
/** The custom errors of `GlauxL2KeystoreAdapter`. */
export type KeystoreAdapterErrorName = (typeof ADAPTER_ERROR_NAMES)[number];
/** The errors that `verifyL1KeystoreProof` can report: every adapter error but the deployment and oracle ones. */
export type KeystoreProofError = Exclude<KeystoreAdapterErrorName, "InvalidConfig" | "OracleFailed">;

function signatureTable<N extends string>(names: readonly N[]): Readonly<Record<N, string>> {
  return Object.freeze(Object.fromEntries(names.map((name) => [name, `${name}()`])) as Record<N, string>);
}

function selectorTable<N extends string>(names: readonly N[]): Readonly<Record<N, Hex>> {
  return Object.freeze(Object.fromEntries(names.map((name) => [name, selectorOf(`${name}()`)])) as Record<N, Hex>);
}

/** The signature of each custom error of `GlauxKeystoreAnchor`, in declaration order. */
export const KEYSTORE_ANCHOR_ERROR_SIGNATURES = signatureTable(ANCHOR_ERROR_NAMES);
/** The selector of each custom error of `GlauxKeystoreAnchor`. */
export const KEYSTORE_ANCHOR_ERROR_SELECTORS = selectorTable(ANCHOR_ERROR_NAMES);
/** The signature of each custom error of `GlauxL2KeystoreAdapter`, in declaration order. */
export const KEYSTORE_ADAPTER_ERROR_SIGNATURES = signatureTable(ADAPTER_ERROR_NAMES);
/** The selector of each custom error of `GlauxL2KeystoreAdapter`. */
export const KEYSTORE_ADAPTER_ERROR_SELECTORS = selectorTable(ADAPTER_ERROR_NAMES);

const L1_ORACLE_ERROR_NAMES = [
  "InvalidHeader",
  "L1BlockFailed",
  "HeaderHashMismatch",
  "HeaderMismatch",
  "RootConflict",
  "InvalidConfig",
  "NotArbitrum",
  "UnauthorizedSender",
  "InvalidBlockHash",
  "HashConflict",
  "UnknownL1BlockHash",
  "UnavailableBlockHash",
] as const;

export type L1OracleErrorName = (typeof L1_ORACLE_ERROR_NAMES)[number];
export const L1_ORACLE_ERROR_SIGNATURES = signatureTable(L1_ORACLE_ERROR_NAMES);
export const L1_ORACLE_ERROR_SELECTORS = selectorTable(L1_ORACLE_ERROR_NAMES);
export const L1_ORACLE_SELECTORS = Object.freeze({
  cacheL1Origin: selectorOf("cacheL1Origin(bytes)"),
  cacheL1Header: selectorOf("cacheL1Header(bytes)"),
  receiveL1BlockHash: selectorOf("receiveL1BlockHash(uint256,bytes32)"),
  pushL1BlockHash: selectorOf("pushL1BlockHash(address,address,uint256,uint256,uint256,uint256)"),
});
export const L1_ORACLE_TOPICS = Object.freeze({
  l1StateRootCached: hashText("L1StateRootCached(uint64,bytes32,bytes32,uint64)"),
  l1BlockHashReceived: hashText("L1BlockHashReceived(uint256,bytes32)"),
  l1BlockHashPushed: hashText("L1BlockHashPushed(address,uint256,bytes32,uint256)"),
});

export const L1_HEADER_MAX_BYTES = 1024;

const UINT32_BITS = 32;
const UINT64_BITS = 64;
/** The longest array read before its length is judged: a bound on work, not a rule of the contracts. */
const READ_BOUND = 64;
/** The longest proof read before its length is judged against `MPT_MAX_PROOF_NODES`. */
const PROOF_READ_BOUND = 1024;

// ---------------------------------------------------------------------------------------------------------------
// Small strict helpers.
// ---------------------------------------------------------------------------------------------------------------

function hashWords(...parts: readonly Uint8Array[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(...parts)));
}

function boolWord(value: boolean): Uint8Array {
  return uintWord(value ? 1 : 0);
}

function requireBool(value: unknown, name: string): boolean {
  if (typeof value !== "boolean") {
    throw new CodecError(`${name} must be a boolean`);
  }
  return value;
}

function requireChainId(value: unknown, name: string): bigint {
  const chainId = toUint(value, 256, name);
  if (chainId === 0n) {
    throw new CommitmentError(`${name} must be at least 1`);
  }
  return chainId;
}

/** Exactly four 32-byte words. */
function readWordVector(value: unknown, name: string): readonly Hex32[] {
  const items = readPlainArray(value, name, KEYSTORE_RESERVE_SEATS);
  if (items.length !== KEYSTORE_RESERVE_SEATS) {
    throw new CodecError(`${name} must have exactly ${KEYSTORE_RESERVE_SEATS} entries, got ${items.length}`);
  }
  return Object.freeze(items.map((item, index) => requireWord(item, `${name}[${index}]`)));
}

function addressBytes(address: Address): Uint8Array {
  return hexToBytes(address, "address", ADDRESS_LENGTH);
}

// ---------------------------------------------------------------------------------------------------------------
// The committed state, the slot and the domain.
// ---------------------------------------------------------------------------------------------------------------

/** The committed tuple `S = (modePq, pqEpoch, pqRoot)`, as given by a caller. */
export interface KeystoreStateParams {
  readonly modePq: boolean;
  /** A `uint32`. */
  readonly pqEpoch: UintLike;
  readonly pqRoot: BytesLike;
}

/** The canonical form of `S`. */
export interface KeystoreState {
  readonly modePq: boolean;
  readonly pqEpoch: number;
  readonly pqRoot: Hex32;
}

const STATE_FIELDS: readonly string[] = ["modePq", "pqEpoch", "pqRoot"];

function readState(value: unknown, name: string): KeystoreState {
  const record = readPlainObject(value, STATE_FIELDS, name, "a keystore state");
  return {
    modePq: requireBool(record["modePq"], `${name}.modePq`),
    pqEpoch: requireSmallUint(record["pqEpoch"], UINT32_BITS, `${name}.pqEpoch`),
    pqRoot: requireWord(record["pqRoot"], `${name}.pqRoot`),
  };
}

function stateWords(state: KeystoreState): Uint8Array[] {
  return [boolWord(state.modePq), uintWord(state.pqEpoch), bytes32Word(state.pqRoot)];
}

function slotOf(account: Address): Hex32 {
  return hashWords(addressWord(account), uintWord(KEYSTORE_ANCHOR_MAPPING_SLOT));
}

/** `checkpointSlot(account) = keccak256(abi.encode(account, uint256(0)))`: the anchor slot of the head word `W`. */
export function keystoreCheckpointSlot(account: string): Hex32 {
  return slotOf(requireAddress(account, "account"));
}

/** `keccak256(checkpointSlot(account))`: the secure storage trie path of the head word. */
export function keystoreStorageKey(account: string): Hex32 {
  return hashWords(bytes32Word(slotOf(requireAddress(account, "account"))));
}

/** `keccak256(abi.encodePacked(anchor))`: the secure state trie path of the anchor account. */
export function keystoreAccountKey(anchor: string): Hex32 {
  return hashWords(addressBytes(requireAddress(anchor, "anchor")));
}

/** The inputs of `keystoreDomain`. */
export interface KeystoreDomainParams {
  /** The chain of the anchor (`block.chainid`): at least 1. */
  readonly l1ChainId: UintLike;
  /** The anchor (`address(this)`). */
  readonly anchor: string;
  readonly account: string;
  /** `PROFILE_HASH` of the anchor. */
  readonly profileHash: BytesLike;
  /** The birth commitment `c` of the account. */
  readonly birthCommitment: BytesLike;
  /** `INIT_HASH` of the anchor: the clone creation hash of the pinned implementation. */
  readonly initHash: BytesLike;
}

const DOMAIN_FIELDS: readonly string[] = ["l1ChainId", "anchor", "account", "profileHash", "birthCommitment", "initHash"];

function domainOf(
  chainId: bigint,
  anchor: Address,
  account: Address,
  profileHash: Hex32,
  birthCommitment: Hex32,
  initHash: Hex32,
): Hex32 {
  return hashWords(
    bytes32Word(KEYSTORE_TAGS.DOMAIN),
    uintWord(KEYSTORE_VERSION),
    uintWord(chainId),
    addressWord(anchor),
    addressWord(account),
    bytes32Word(profileHash),
    bytes32Word(birthCommitment),
    bytes32Word(initHash),
  );
}

/** `D = H(DOMAIN, uint32 1, l1ChainId, anchor, account, profileHash, c, INIT_HASH)`, as `domainSeparator` answers. */
export function keystoreDomain(params: KeystoreDomainParams): Hex32 {
  const record = readPlainObject(params, DOMAIN_FIELDS, "params", "a keystore domain");
  return domainOf(
    requireChainId(record["l1ChainId"], "params.l1ChainId"),
    requireAddress(record["anchor"], "params.anchor"),
    requireAddress(record["account"], "params.account"),
    requireWord(record["profileHash"], "params.profileHash"),
    requireWord(record["birthCommitment"], "params.birthCommitment"),
    requireWord(record["initHash"], "params.initHash"),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Commitments and digests.
// ---------------------------------------------------------------------------------------------------------------

function enrollCommitmentOf(domain: Hex32, state: KeystoreState): Hex32 {
  const history = hashWords(bytes32Word(KEYSTORE_TAGS.BIRTH), bytes32Word(domain), ...stateWords(state));
  return hashWords(
    bytes32Word(KEYSTORE_TAGS.ENROLL),
    bytes32Word(domain),
    uintWord(0),
    bytes32Word(history),
    ...stateWords(state),
  );
}

function stepCommitmentOf(
  domain: Hex32,
  sequence: bigint,
  prevCommitment: Hex32,
  prev: KeystoreState,
  next: KeystoreState,
): Hex32 {
  const migra = prev.modePq !== next.modePq;
  return hashWords(
    bytes32Word(KEYSTORE_TAGS.STEP),
    bytes32Word(domain),
    uintWord(sequence),
    bytes32Word(prevCommitment),
    ...stateWords(prev),
    uintWord(migra ? KEYSTORE_ACTION_MIGRA : KEYSTORE_ACTION_RESERVE_CERT),
    ...stateWords(next),
    bytes32Word(migra ? KEYSTORE_MIGRA_POLICY_HASH : ZERO_WORD),
  );
}

function headWordOf(domain: Hex32, commitment: Hex32, writtenAt: bigint): Hex32 {
  return hashWords(bytes32Word(KEYSTORE_TAGS.HEAD), bytes32Word(domain), bytes32Word(commitment), uintWord(writtenAt));
}

function taggedPair(tag: Hex32, domain: BytesLike, commitment: BytesLike): Hex32 {
  return hashWords(
    bytes32Word(tag),
    bytes32Word(requireWord(domain, "domain")),
    bytes32Word(requireWord(commitment, "commitment")),
  );
}

/** `C0 = H(ENROLL, D, uint64 0, H(BIRTH, D, S0), S0)`: the enrollment commitment at the birth state. */
export function keystoreEnrollCommitment(domain: BytesLike, state: KeystoreStateParams): Hex32 {
  return enrollCommitmentOf(requireWord(domain, "domain"), readState(state, "state"));
}

/** The inputs of `keystoreStepCommitment`. */
export interface KeystoreStepCommitmentParams {
  readonly domain: BytesLike;
  /** The revocation epoch of the step: a `uint64`, at least 1. */
  readonly sequence: UintLike;
  /** The checkpoint hash of the predecessor. */
  readonly prevCommitment: BytesLike;
  readonly prev: KeystoreStateParams;
  readonly next: KeystoreStateParams;
}

/**
 * `Ci = H(STEP, D, uint64 i, Cprev, Sprev, uint8 action, Snext, policyHash)`.
 *
 * A mode change is the migration (action 2, the policy hash of the all-zero module triple); any other step is a
 * reserve certificate (action 1, a zero policy hash). The formula is the contract's for every input, including a
 * mode change the anchor would refuse.
 */
export function keystoreStepCommitment(params: KeystoreStepCommitmentParams): Hex32 {
  const record = readPlainObject(params, ["domain", "sequence", "prevCommitment", "prev", "next"], "params", "a step commitment");
  const sequence = toUint(record["sequence"], UINT64_BITS, "params.sequence");
  if (sequence === 0n) {
    throw new CommitmentError("params.sequence must be at least 1: sequence 0 is the enrollment");
  }
  return stepCommitmentOf(
    requireWord(record["domain"], "params.domain"),
    sequence,
    requireWord(record["prevCommitment"], "params.prevCommitment"),
    readState(record["prev"], "params.prev"),
    readState(record["next"], "params.next"),
  );
}

/** `H(CONSENT, D, C0)`: the digest that two birth seats sign to enroll. */
export function keystoreConsentDigest(domain: BytesLike, commitment: BytesLike): Hex32 {
  return taggedPair(KEYSTORE_TAGS.CONSENT, domain, commitment);
}

/** `H(AUTHORIZE, D, Ci)`: the step vote that two seats of the stored reserve sign. */
export function keystoreStepDigest(domain: BytesLike, commitment: BytesLike): Hex32 {
  return taggedPair(KEYSTORE_TAGS.AUTHORIZE, domain, commitment);
}

/** `H(POSSESSION, D, Ci, uint8 j, newKeyIds[j])`: the proof of possession of an incoming key at seat `j < 4`. */
export function keystorePossessionDigest(domain: BytesLike, commitment: BytesLike, index: UintLike, newKeyId: BytesLike): Hex32 {
  const seat = requireSmallUint(index, 8, "index");
  if (seat >= KEYSTORE_RESERVE_SEATS) {
    throw new CommitmentError(`index must be a reserve seat 0 to 3, got ${seat}`);
  }
  return hashWords(
    bytes32Word(KEYSTORE_TAGS.POSSESSION),
    bytes32Word(requireWord(domain, "domain")),
    bytes32Word(requireWord(commitment, "commitment")),
    uintWord(seat),
    bytes32Word(requireWord(newKeyId, "newKeyId")),
  );
}

/** `W = H(HEAD, D, Ci, uint64 writtenAt)`: the word stored at `checkpointSlot(account)`. */
export function keystoreHeadWord(domain: BytesLike, commitment: BytesLike, writtenAt: UintLike): Hex32 {
  return headWordOf(
    requireWord(domain, "domain"),
    requireWord(commitment, "commitment"),
    toUint(writtenAt, UINT64_BITS, "writtenAt"),
  );
}

/** The ascending seats of `newKeyIds` that need a possession proof: nonzero and absent from all four old seats. */
export function keystoreIncomingSeats(prevKeyIds: readonly BytesLike[], newKeyIds: readonly BytesLike[]): readonly number[] {
  return Object.freeze(incomingSeatsOf(readWordVector(prevKeyIds, "prevKeyIds"), readWordVector(newKeyIds, "newKeyIds")));
}

function incomingSeatsOf(prev: readonly Hex32[], next: readonly Hex32[]): number[] {
  const seats: number[] = [];
  next.forEach((id, seat) => {
    if (id !== ZERO_WORD && !prev.includes(id)) {
      seats.push(seat);
    }
  });
  return seats;
}

// ---------------------------------------------------------------------------------------------------------------
// The checkpoint opening and its head.
// ---------------------------------------------------------------------------------------------------------------

/** The preimage of a head word, `CheckpointOpening`, as given by a caller. */
export interface KeystoreCheckpointOpeningParams {
  readonly birthCommitment: BytesLike;
  /** A `uint64`. Zero opens the enrollment head, whose predecessor fields are ignored. */
  readonly revocationEpoch: UintLike;
  readonly prevCheckpointHash: BytesLike;
  readonly prevModePq: boolean;
  /** A `uint32`. */
  readonly prevPqEpoch: UintLike;
  readonly prevPqRoot: BytesLike;
  readonly modePq: boolean;
  /** A `uint32`. */
  readonly pqEpoch: UintLike;
  readonly pqRoot: BytesLike;
  /** The anchor's write time: a `uint64`. */
  readonly updatedAt: UintLike;
}

/** The canonical form of a `CheckpointOpening`. */
export interface KeystoreCheckpointOpening {
  readonly birthCommitment: Hex32;
  readonly revocationEpoch: bigint;
  readonly prevCheckpointHash: Hex32;
  readonly prevModePq: boolean;
  readonly prevPqEpoch: number;
  readonly prevPqRoot: Hex32;
  readonly modePq: boolean;
  readonly pqEpoch: number;
  readonly pqRoot: Hex32;
  readonly updatedAt: bigint;
}

const OPENING_FIELDS: readonly string[] = [
  "birthCommitment",
  "revocationEpoch",
  "prevCheckpointHash",
  "prevModePq",
  "prevPqEpoch",
  "prevPqRoot",
  "modePq",
  "pqEpoch",
  "pqRoot",
  "updatedAt",
];

function readOpening(value: unknown, name: string): KeystoreCheckpointOpening {
  const record = readPlainObject(value, OPENING_FIELDS, name, "a checkpoint opening");
  return {
    birthCommitment: requireWord(record["birthCommitment"], `${name}.birthCommitment`),
    revocationEpoch: toUint(record["revocationEpoch"], UINT64_BITS, `${name}.revocationEpoch`),
    prevCheckpointHash: requireWord(record["prevCheckpointHash"], `${name}.prevCheckpointHash`),
    prevModePq: requireBool(record["prevModePq"], `${name}.prevModePq`),
    prevPqEpoch: requireSmallUint(record["prevPqEpoch"], UINT32_BITS, `${name}.prevPqEpoch`),
    prevPqRoot: requireWord(record["prevPqRoot"], `${name}.prevPqRoot`),
    modePq: requireBool(record["modePq"], `${name}.modePq`),
    pqEpoch: requireSmallUint(record["pqEpoch"], UINT32_BITS, `${name}.pqEpoch`),
    pqRoot: requireWord(record["pqRoot"], `${name}.pqRoot`),
    updatedAt: toUint(record["updatedAt"], UINT64_BITS, `${name}.updatedAt`),
  };
}

function openingWords(opening: KeystoreCheckpointOpening): Uint8Array {
  return concatBytes(
    bytes32Word(opening.birthCommitment),
    uintWord(opening.revocationEpoch),
    bytes32Word(opening.prevCheckpointHash),
    boolWord(opening.prevModePq),
    uintWord(opening.prevPqEpoch),
    bytes32Word(opening.prevPqRoot),
    boolWord(opening.modePq),
    uintWord(opening.pqEpoch),
    bytes32Word(opening.pqRoot),
    uintWord(opening.updatedAt),
  );
}

interface AnchorProfile {
  readonly chainId: bigint;
  readonly anchor: Address;
  readonly profileHash: Hex32;
  readonly initHash: Hex32;
}

/** The inputs of `hashKeystoreCheckpointHead`: the anchor's deployment profile, the account and the opening. */
export interface KeystoreCheckpointHeadParams {
  /** The chain of the anchor: at least 1. */
  readonly l1ChainId: UintLike;
  readonly anchor: string;
  readonly profileHash: BytesLike;
  readonly initHash: BytesLike;
  readonly account: string;
  readonly opening: KeystoreCheckpointOpeningParams;
}

/** The domain, the checkpoint commitment and the head word that an opening commits to. */
export interface KeystoreCheckpointHead {
  readonly domain: Hex32;
  readonly commitment: Hex32;
  readonly head: Hex32;
}

function openHead(profile: AnchorProfile, account: Address, opening: KeystoreCheckpointOpening): KeystoreCheckpointHead {
  const domain = domainOf(profile.chainId, profile.anchor, account, profile.profileHash, opening.birthCommitment, profile.initHash);
  const next: KeystoreState = { modePq: opening.modePq, pqEpoch: opening.pqEpoch, pqRoot: opening.pqRoot };
  const commitment =
    opening.revocationEpoch === 0n
      ? enrollCommitmentOf(domain, next)
      : stepCommitmentOf(
          domain,
          opening.revocationEpoch,
          opening.prevCheckpointHash,
          { modePq: opening.prevModePq, pqEpoch: opening.prevPqEpoch, pqRoot: opening.prevPqRoot },
          next,
        );
  return Object.freeze({ domain, commitment, head: headWordOf(domain, commitment, opening.updatedAt) });
}

/**
 * `GlauxL2KeystoreAdapter._open`: the domain of the account, the commitment `C0` (revocation epoch zero) or `Ci`,
 * and the head word `W = H(HEAD, D, C, uint64 updatedAt)` that the anchor stores for it.
 */
export function hashKeystoreCheckpointHead(params: KeystoreCheckpointHeadParams): KeystoreCheckpointHead {
  const record = readPlainObject(
    params,
    ["l1ChainId", "anchor", "profileHash", "initHash", "account", "opening"],
    "params",
    "a checkpoint head",
  );
  const profile: AnchorProfile = {
    chainId: requireChainId(record["l1ChainId"], "params.l1ChainId"),
    anchor: requireAddress(record["anchor"], "params.anchor"),
    profileHash: requireWord(record["profileHash"], "params.profileHash"),
    initHash: requireWord(record["initHash"], "params.initHash"),
  };
  return openHead(profile, requireAddress(record["account"], "params.account"), readOpening(record["opening"], "params.opening"));
}

// ---------------------------------------------------------------------------------------------------------------
// The birth opening.
// ---------------------------------------------------------------------------------------------------------------

/** The birth opening `KeystoreBirth`, as given by a caller. */
export interface KeystoreBirthParams {
  /** 3 or 4 for a hybrid birth, 0 for a native PQ birth. */
  readonly n: UintLike;
  /** Four words; a hybrid birth commits to the first `n`. */
  readonly slotHashes: readonly BytesLike[];
  /** The module triple of a native PQ birth; ignored by a hybrid birth. */
  readonly module: string;
  readonly moduleCodeHash: BytesLike;
  readonly initPolicyHash: BytesLike;
  /** The four reserve seats of epoch one. */
  readonly keyIds: readonly BytesLike[];
}

/** The canonical form of a `KeystoreBirth`. */
export interface KeystoreBirth {
  readonly n: number;
  readonly slotHashes: readonly Hex32[];
  readonly module: Address;
  readonly moduleCodeHash: Hex32;
  readonly initPolicyHash: Hex32;
  readonly keyIds: readonly Hex32[];
}

const BIRTH_FIELDS: readonly string[] = ["n", "slotHashes", "module", "moduleCodeHash", "initPolicyHash", "keyIds"];

function readBirth(value: unknown, name: string): KeystoreBirth {
  const record = readPlainObject(value, BIRTH_FIELDS, name, "a keystore birth");
  return {
    n: requireSmallUint(record["n"], 8, `${name}.n`),
    slotHashes: readWordVector(record["slotHashes"], `${name}.slotHashes`),
    module: requireAddress(record["module"], `${name}.module`),
    moduleCodeHash: requireWord(record["moduleCodeHash"], `${name}.moduleCodeHash`),
    initPolicyHash: requireWord(record["initPolicyHash"], `${name}.initPolicyHash`),
    keyIds: readWordVector(record["keyIds"], `${name}.keyIds`),
  };
}

function birthWords(birth: KeystoreBirth): Uint8Array {
  return concatBytes(
    uintWord(birth.n),
    ...birth.slotHashes.map(bytes32Word),
    addressWord(birth.module),
    bytes32Word(birth.moduleCodeHash),
    bytes32Word(birth.initPolicyHash),
    ...birth.keyIds.map(bytes32Word),
  );
}

/** `_requireReserve`: two to four distinct nonzero key ids among the four seats; vacancies are allowed. */
function checkReserve(ids: readonly Hex32[], name: string, error: KeystoreAnchorErrorName): void {
  const occupied = ids.filter((id) => id !== ZERO_WORD);
  if (new Set(occupied).size !== occupied.length) {
    throw new CommitmentError(`${name} repeats a nonzero key id (${error})`);
  }
  if (occupied.length < 2) {
    throw new CommitmentError(`${name} must hold at least two nonzero key ids (${error})`);
  }
}

/** `GlauxState.validModuleTriple`. */
function validModuleTriple(module: Address, codeHash: Hex32, initPolicyHash: Hex32): boolean {
  if (module === ZERO_ADDRESS) {
    return codeHash === ZERO_WORD && initPolicyHash === ZERO_WORD;
  }
  return codeHash !== ZERO_WORD && codeHash !== EMPTY_CODE_HASH;
}

/** `enroll`'s reserve check, then `_birthCommitment` over the epoch-one, zero-salt reserve. */
function birthCommitmentOf(birth: KeystoreBirth, name: string): Hex32 {
  checkReserve(birth.keyIds, `${name}.keyIds`, "InvalidReserve");
  const x = commitX(pqRoot(1, birth.keyIds), ZERO_WORD);
  if (birth.n === 0) {
    if (!validModuleTriple(birth.module, birth.moduleCodeHash, birth.initPolicyHash)) {
      throw new CommitmentError(`${name} has an invalid module, runtime code hash or initial policy hash (InvalidBirth)`);
    }
    return hashWords(
      Uint8Array.of(TAG_C, 0),
      addressBytes(birth.module),
      bytes32Word(birth.moduleCodeHash),
      bytes32Word(birth.initPolicyHash),
      bytes32Word(x),
    );
  }
  if (birth.n !== 3 && birth.n !== 4) {
    throw new CommitmentError(`${name}.n must be 0, 3 or 4, got ${birth.n} (BadEncoding)`);
  }
  const used = birth.slotHashes.slice(0, birth.n);
  const c = commitC(birth.n, used, x);
  used.forEach((slotHash, index) => {
    if (slotHash === ZERO_WORD || used.indexOf(slotHash) !== index) {
      throw new CommitmentError(`${name}.slotHashes[${index}] must be nonzero and distinct (InvalidBirth)`);
    }
  });
  return c;
}

/**
 * The birth commitment `c` that `enroll` derives from a birth opening: `commitC(n, slotHashes, X)` for a hybrid
 * birth and `keccak256(0x10 || 0x00 || module || codeHash || initPolicyHash || X)` for a native PQ birth, with
 * `X = commitX(pqRoot(1, keyIds), 0)`.
 *
 * Refuses, with `CommitmentError`, a reserve without two distinct nonzero key ids (`InvalidReserve`), an invalid
 * native module triple or a zero or repeated hybrid slot hash (`InvalidBirth`) and any other `n` (`BadEncoding`).
 */
export function keystoreBirthCommitment(birth: KeystoreBirthParams): Hex32 {
  return birthCommitmentOf(readBirth(birth, "birth"), "birth");
}

/** The account a birth opening derives: `create2Address(c, initHash)` through the deterministic deployment proxy. */
export function keystoreBirthAccount(birth: KeystoreBirthParams, initHash: BytesLike): Address {
  return create2Address(keystoreBirthCommitment(birth), requireWord(initHash, "initHash"));
}

// ---------------------------------------------------------------------------------------------------------------
// Votes and the checkpoint update.
// ---------------------------------------------------------------------------------------------------------------

/** One indexed SLH-DSA vote `PqVote`, as given by a caller. */
export interface KeystorePqVoteParams {
  /** The reserve seat: a `uint8`. */
  readonly index: UintLike;
  /** The 32-byte public key. */
  readonly pk: BytesLike;
  /** The 7,856-byte signature. */
  readonly sig: BytesLike;
}

/** The canonical form of a `PqVote`. */
export interface KeystorePqVote {
  readonly index: number;
  readonly pk: Hex32;
  readonly sig: Hex;
}

function readVote(value: unknown, name: string): KeystorePqVote {
  const record = readPlainObject(value, ["index", "pk", "sig"], name, "a PQ vote");
  return {
    index: requireSmallUint(record["index"], 8, `${name}.index`),
    pk: requireWord(record["pk"], `${name}.pk`),
    sig: bytesToHex(requireBytes(record["sig"], `${name}.sig`)),
  };
}

function readVotes(value: unknown, name: string, exact?: number): KeystorePqVote[] {
  const items = readPlainArray(value, name, exact ?? READ_BOUND);
  if (exact !== undefined && items.length !== exact) {
    throw new CodecError(`${name} must have exactly ${exact} entries, got ${items.length}`);
  }
  return items.map((item, index) => readVote(item, `${name}[${index}]`));
}

function sigLength(vote: KeystorePqVote): number {
  return (vote.sig.length - 2) / 2;
}

function checkSignatureLength(vote: KeystorePqVote, name: string): void {
  if (sigLength(vote) !== KEYSTORE_SLH_SIG_LENGTH) {
    throw new CommitmentError(`${name}.sig must be ${KEYSTORE_SLH_SIG_LENGTH} bytes, got ${sigLength(vote)} (InvalidSignature)`);
  }
}

/** `_requirePair` without the verifier call: seats `0 <= a < b <= 3`, both occupied, `keccak256(pk)` bound to them. */
function checkPair(ids: readonly Hex32[], votes: readonly KeystorePqVote[], name: string): void {
  const first = votes[0] as KeystorePqVote;
  const second = votes[1] as KeystorePqVote;
  if (first.index >= second.index || second.index > 3) {
    throw new CommitmentError(`${name} must use two ascending seats 0 <= a < b <= 3 (InvalidQuorum)`);
  }
  const idA = ids[first.index] as Hex32;
  const idB = ids[second.index] as Hex32;
  if (idA === ZERO_WORD || idB === ZERO_WORD || keyId(first.pk) !== idA || keyId(second.pk) !== idB) {
    throw new CommitmentError(`${name} must be signed by the keys of two occupied seats (InvalidKey)`);
  }
  checkSignatureLength(first, `${name}[0]`);
  checkSignatureLength(second, `${name}[1]`);
}

/** `_requirePossession` without the verifier call, in the contract's order. */
function checkPossession(prev: readonly Hex32[], next: readonly Hex32[], proofs: readonly KeystorePqVote[], name: string): void {
  let used = 0;
  for (const seat of incomingSeatsOf(prev, next)) {
    if (used === proofs.length) {
      throw new CommitmentError(`${name} lacks the proof of the incoming key at seat ${seat} (InvalidPossession)`);
    }
    const proof = proofs[used] as KeystorePqVote;
    const proofName = `${name}[${used}]`;
    used++;
    if (proof.index !== seat || keyId(proof.pk) !== next[seat]) {
      throw new CommitmentError(`${proofName} must prove the incoming key at seat ${seat} (InvalidPossession)`);
    }
    checkSignatureLength(proof, proofName);
  }
  if (used !== proofs.length) {
    throw new CommitmentError(`${name} has ${proofs.length - used} proof(s) for no incoming key (InvalidPossession)`);
  }
}

/** One checkpoint step `CheckpointUpdate`, as given by a caller. */
export interface KeystoreCheckpointUpdateParams {
  readonly prevCheckpointHash: BytesLike;
  /** The stored revocation epoch plus one: a `uint64`. */
  readonly newEpoch: UintLike;
  readonly prevKeyIds: readonly BytesLike[];
  readonly newModePq: boolean;
  /** A `uint32`. */
  readonly newPqEpoch: UintLike;
  readonly newKeyIds: readonly BytesLike[];
}

/** The canonical form of a `CheckpointUpdate`. */
export interface KeystoreCheckpointUpdate {
  readonly prevCheckpointHash: Hex32;
  readonly newEpoch: bigint;
  readonly prevKeyIds: readonly Hex32[];
  readonly newModePq: boolean;
  readonly newPqEpoch: number;
  readonly newKeyIds: readonly Hex32[];
}

const UPDATE_FIELDS: readonly string[] = ["prevCheckpointHash", "newEpoch", "prevKeyIds", "newModePq", "newPqEpoch", "newKeyIds"];

function readUpdate(value: unknown, name: string): KeystoreCheckpointUpdate {
  const record = readPlainObject(value, UPDATE_FIELDS, name, "a checkpoint update");
  return {
    prevCheckpointHash: requireWord(record["prevCheckpointHash"], `${name}.prevCheckpointHash`),
    newEpoch: toUint(record["newEpoch"], UINT64_BITS, `${name}.newEpoch`),
    prevKeyIds: readWordVector(record["prevKeyIds"], `${name}.prevKeyIds`),
    newModePq: requireBool(record["newModePq"], `${name}.newModePq`),
    newPqEpoch: requireSmallUint(record["newPqEpoch"], UINT32_BITS, `${name}.newPqEpoch`),
    newKeyIds: readWordVector(record["newKeyIds"], `${name}.newKeyIds`),
  };
}

function updateWords(update: KeystoreCheckpointUpdate): Uint8Array {
  return concatBytes(
    bytes32Word(update.prevCheckpointHash),
    uintWord(update.newEpoch),
    ...update.prevKeyIds.map(bytes32Word),
    boolWord(update.newModePq),
    uintWord(update.newPqEpoch),
    ...update.newKeyIds.map(bytes32Word),
  );
}

/**
 * The rules of `publishCheckpoint` that hold whatever the stored record: a nonzero predecessor, a nonzero epoch, a
 * valid predecessor and successor reserves, and epochs reachable from enrollment.
 */
function checkUpdate(update: KeystoreCheckpointUpdate, name: string): void {
  if (update.prevCheckpointHash === ZERO_WORD) {
    throw new CommitmentError(`${name}.prevCheckpointHash must not be zero: no enrolled record has it (StaleCheckpoint)`);
  }
  if (update.newEpoch === 0n) {
    throw new CommitmentError(`${name}.newEpoch must be at least 1 (NonSequentialEpoch)`);
  }
  checkReserve(update.prevKeyIds, `${name}.prevKeyIds`, "InvalidOpening");
  checkReserve(update.newKeyIds, `${name}.newKeyIds`, "InvalidReserve");

  // Enrollment starts at (revocationEpoch, pqEpoch) = (0, 1). Each rotation increments
  // both epochs. Only a single migration can increment the first without the second.
  const pqEpoch = BigInt(update.newPqEpoch);
  if (pqEpoch === update.newEpoch && update.newModePq) {
    // At step one the migration must be this very step, so the vector cannot change.
    if (update.newEpoch === 1n && update.newKeyIds.some((id, i) => id !== update.prevKeyIds[i])) {
      throw new CommitmentError(`${name} must preserve the reserve on migration (InvalidStep)`);
    }
  } else if (pqEpoch !== update.newEpoch + 1n) {
    throw new CommitmentError(`${name}.newPqEpoch is inconsistent with the checkpoint epoch and mode (InvalidStep)`);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// ABI framing.
// ---------------------------------------------------------------------------------------------------------------

/** The encoding of a tuple of dynamic elements: one offset word per element, then the elements in order. */
function dynamicTuple(parts: readonly Uint8Array[]): Uint8Array {
  const heads: Uint8Array[] = [];
  let offset = WORD_LENGTH * parts.length;
  for (const part of parts) {
    heads.push(uintWord(offset));
    offset += part.length;
  }
  return concatBytes(...heads, ...parts);
}

function dynamicArray(parts: readonly Uint8Array[]): Uint8Array {
  return concatBytes(uintWord(parts.length), dynamicTuple(parts));
}

function voteBytes(vote: KeystorePqVote): Uint8Array {
  return concatBytes(uintWord(vote.index), bytes32Word(vote.pk), uintWord(3 * WORD_LENGTH), bytesTail(hexToBytes(vote.sig)));
}

type ElementReader<T> = (body: Uint8Array, at: number, name: string) => { readonly value: T; readonly end: number };

/** A tuple of `count` dynamic elements at `base`, whose offsets must be exactly those of the canonical encoding. */
function readDynamicTuple<T>(
  body: Uint8Array,
  base: number,
  count: number,
  name: string,
  read: ElementReader<T>,
): { readonly values: readonly T[]; readonly end: number } {
  const reader = new AbiReader(body, name);
  const values: T[] = [];
  let next = base + WORD_LENGTH * count;
  for (let index = 0; index < count; index++) {
    if (reader.big(base + WORD_LENGTH * index) !== BigInt(next - base)) {
      throw new CodecError(`${name}[${index}] has a non-canonical offset`);
    }
    const element = read(body, next, `${name}[${index}]`);
    values.push(element.value);
    next = element.end;
  }
  return { values: Object.freeze(values), end: next };
}

function readBytesAt(body: Uint8Array, at: number, name: string): { readonly value: Uint8Array; readonly end: number } {
  const reader = new AbiReader(body, name);
  const length = reader.big(at);
  const start = at + WORD_LENGTH;
  if (length > BigInt(body.length - start)) {
    throw new CodecError(`${name} is longer than the data`);
  }
  const size = Number(length);
  const end = start + paddedLength(size);
  if (end > body.length) {
    throw new CodecError(`${name} is missing its padding`);
  }
  for (let index = start + size; index < end; index++) {
    if (body[index] !== 0) {
      throw new CodecError(`${name} has non-zero padding`);
    }
  }
  return { value: body.slice(start, start + size), end };
}

function readVoteAt(body: Uint8Array, at: number, name: string): { readonly value: KeystorePqVote; readonly end: number } {
  const reader = new AbiReader(body, name);
  const index = Number(reader.uint(at, 8, "index"));
  const pk = reader.bytes32(at + WORD_LENGTH);
  if (reader.big(at + 2 * WORD_LENGTH) !== BigInt(3 * WORD_LENGTH)) {
    throw new CodecError(`${name}.sig has a non-canonical offset`);
  }
  const sig = readBytesAt(body, at + 3 * WORD_LENGTH, `${name}.sig`);
  return { value: Object.freeze({ index, pk, sig: bytesToHex(sig.value) }), end: sig.end };
}

function readHexBytesAt(body: Uint8Array, at: number, name: string): { readonly value: Hex; readonly end: number } {
  const element = readBytesAt(body, at, name);
  return { value: bytesToHex(element.value), end: element.end };
}

function expectOffset(reader: AbiReader, head: number, expected: number, field: string): void {
  if (reader.big(head) !== BigInt(expected)) {
    throw new CodecError(`${reader.name}: ${field} has a non-canonical offset`);
  }
}

function expectEnd(body: Uint8Array, end: number, name: string): void {
  if (end !== body.length) {
    throw new CodecError(`${name} has ${body.length - end} trailing byte(s)`);
  }
}

function readWordsAt(reader: AbiReader, at: number, count: number): readonly Hex32[] {
  return Object.freeze(Array.from({ length: count }, (_, index) => reader.bytes32(at + WORD_LENGTH * index)));
}

function readBoolAt(reader: AbiReader, at: number, field: string): boolean {
  return reader.uint(at, 1, field) === 1n;
}

// ---------------------------------------------------------------------------------------------------------------
// enroll.
// ---------------------------------------------------------------------------------------------------------------

/** The arguments of `enroll`, as given by a caller. */
export interface KeystoreEnrollCallParams {
  readonly account: string;
  readonly birth: KeystoreBirthParams;
  /** Two birth seats over `keystoreConsentDigest(D, C0)`, in ascending seat order. */
  readonly consent: readonly KeystorePqVoteParams[];
}

/** The canonical arguments of `enroll`, with the birth commitment they derive. */
export interface KeystoreEnrollCall {
  readonly account: Address;
  readonly birth: KeystoreBirth;
  readonly consent: readonly KeystorePqVote[];
  readonly birthCommitment: Hex32;
}

/** The static head of `enroll`: account, the twelve words of the birth, the offset of the consent. */
const ENROLL_HEAD_LENGTH = 14 * WORD_LENGTH;

function checkEnroll(account: Address, birth: KeystoreBirth, consent: readonly KeystorePqVote[]): KeystoreEnrollCall {
  const birthCommitment = birthCommitmentOf(birth, "birth");
  checkPair(birth.keyIds, consent, "consent");
  return { account, birth, consent, birthCommitment };
}

/**
 * The calldata of `enroll(account, birth, consent)`.
 *
 * Refuses, with `CommitmentError`, every rule of `enroll` that holds whatever the chain state: the reserve and birth
 * rules of `keystoreBirthCommitment`, two ascending seats (`InvalidQuorum`) whose key ids are occupied and equal to
 * `keccak256(pk)` (`InvalidKey`), and 7,856-byte signatures (`InvalidSignature`). Neither the account address nor
 * the signatures themselves are checked: see `keystoreBirthAccount`.
 */
export function encodeKeystoreEnrollCalldata(params: KeystoreEnrollCallParams): Hex {
  const record = readPlainObject(params, ["account", "birth", "consent"], "params", "enroll");
  const call = checkEnroll(
    requireAddress(record["account"], "params.account"),
    readBirth(record["birth"], "params.birth"),
    readVotes(record["consent"], "params.consent", 2),
  );
  return bytesToHex(
    concatBytes(
      hexToBytes(KEYSTORE_ENROLL_SELECTOR),
      addressWord(call.account),
      birthWords(call.birth),
      uintWord(ENROLL_HEAD_LENGTH),
      dynamicTuple(call.consent.map(voteBytes)),
    ),
  );
}

/** Decode the canonical calldata of `enroll`, then hold it to every rule of `encodeKeystoreEnrollCalldata`. */
export function decodeKeystoreEnrollCalldata(data: BytesLike): KeystoreEnrollCall {
  const body = calldataBody(data, KEYSTORE_ENROLL_SELECTOR, "calldata");
  const reader = new AbiReader(body, "calldata");
  const account = reader.address(0, "account");
  const at = (index: number): number => WORD_LENGTH * (1 + index);
  const birth: KeystoreBirth = {
    n: Number(reader.uint(at(0), 8, "birth.n")),
    slotHashes: readWordsAt(reader, at(1), 4),
    module: reader.address(at(5), "birth.module"),
    moduleCodeHash: reader.bytes32(at(6)),
    initPolicyHash: reader.bytes32(at(7)),
    keyIds: readWordsAt(reader, at(8), 4),
  };
  expectOffset(reader, at(12), ENROLL_HEAD_LENGTH, "consent");
  const consent = readDynamicTuple(body, ENROLL_HEAD_LENGTH, 2, "consent", readVoteAt);
  expectEnd(body, consent.end, "calldata");
  return Object.freeze(checkEnroll(account, Object.freeze(birth), consent.values));
}

// ---------------------------------------------------------------------------------------------------------------
// publishCheckpoint.
// ---------------------------------------------------------------------------------------------------------------

/** The arguments of `publishCheckpoint`, as given by a caller. */
export interface KeystorePublishCheckpointCallParams {
  readonly account: string;
  readonly update: KeystoreCheckpointUpdateParams;
  /** Two seats of the stored reserve over `keystoreStepDigest(D, Ci)`, in ascending seat order. */
  readonly quorum: readonly KeystorePqVoteParams[];
  /** One proof per `keystoreIncomingSeats(prevKeyIds, newKeyIds)`, in that order. */
  readonly possession: readonly KeystorePqVoteParams[];
}

/** The canonical arguments of `publishCheckpoint`. */
export interface KeystorePublishCheckpointCall {
  readonly account: Address;
  readonly update: KeystoreCheckpointUpdate;
  readonly quorum: readonly KeystorePqVote[];
  readonly possession: readonly KeystorePqVote[];
}

/** The static head of `publishCheckpoint`: account, twelve update words, two offsets. */
const PUBLISH_HEAD_LENGTH = 15 * WORD_LENGTH;

function checkPublish(
  account: Address,
  update: KeystoreCheckpointUpdate,
  quorum: readonly KeystorePqVote[],
  possession: readonly KeystorePqVote[],
): KeystorePublishCheckpointCall {
  checkUpdate(update, "update");
  checkPair(update.prevKeyIds, quorum, "quorum");
  checkPossession(update.prevKeyIds, update.newKeyIds, possession, "possession");
  return { account, update, quorum, possession };
}

/**
 * The calldata of `publishCheckpoint(account, update, quorum, possession)`.
 *
 * Refuses, with `CommitmentError`, a zero predecessor hash or epoch, a predecessor or successor vector that is not a
 * reserve, epoch and mode combinations unreachable from enrollment, a quorum that breaks `_requirePair`,
 * possession proofs that are missing, extra, out of order or bound to another key (`InvalidPossession`), and
 * signatures that are not 7,856 bytes. The anchor checks the actual predecessor, mode and epoch against its record.
 */
export function encodeKeystorePublishCheckpointCalldata(params: KeystorePublishCheckpointCallParams): Hex {
  const record = readPlainObject(params, ["account", "update", "quorum", "possession"], "params", "publishCheckpoint");
  const call = checkPublish(
    requireAddress(record["account"], "params.account"),
    readUpdate(record["update"], "params.update"),
    readVotes(record["quorum"], "params.quorum", 2),
    readVotes(record["possession"], "params.possession"),
  );
  const quorum = dynamicTuple(call.quorum.map(voteBytes));
  return bytesToHex(
    concatBytes(
      hexToBytes(KEYSTORE_PUBLISH_CHECKPOINT_SELECTOR),
      addressWord(call.account),
      updateWords(call.update),
      uintWord(PUBLISH_HEAD_LENGTH),
      uintWord(PUBLISH_HEAD_LENGTH + quorum.length),
      quorum,
      dynamicArray(call.possession.map(voteBytes)),
    ),
  );
}

/** Decode the canonical calldata of `publishCheckpoint`, then hold it to every rule of its encoder. */
export function decodeKeystorePublishCheckpointCalldata(data: BytesLike): KeystorePublishCheckpointCall {
  const body = calldataBody(data, KEYSTORE_PUBLISH_CHECKPOINT_SELECTOR, "calldata");
  const reader = new AbiReader(body, "calldata");
  const account = reader.address(0, "account");
  const at = (index: number): number => WORD_LENGTH * (1 + index);
  const update: KeystoreCheckpointUpdate = {
    prevCheckpointHash: reader.bytes32(at(0)),
    newEpoch: reader.uint(at(1), UINT64_BITS, "update.newEpoch"),
    prevKeyIds: readWordsAt(reader, at(2), 4),
    newModePq: readBoolAt(reader, at(6), "update.newModePq"),
    newPqEpoch: Number(reader.uint(at(7), UINT32_BITS, "update.newPqEpoch")),
    newKeyIds: readWordsAt(reader, at(8), 4),
  };
  expectOffset(reader, at(12), PUBLISH_HEAD_LENGTH, "quorum");
  const quorum = readDynamicTuple(body, PUBLISH_HEAD_LENGTH, 2, "quorum", readVoteAt);
  expectOffset(reader, at(13), quorum.end, "possession");
  const count = reader.big(quorum.end);
  if (count > BigInt(READ_BOUND)) {
    throw new CodecError(`calldata: possession has ${count} entries, more than ${READ_BOUND}`);
  }
  const possession = readDynamicTuple(body, quorum.end + WORD_LENGTH, Number(count), "possession", readVoteAt);
  expectEnd(body, possession.end, "calldata");
  return Object.freeze(checkPublish(account, Object.freeze(update), quorum.values, possession.values));
}

// ---------------------------------------------------------------------------------------------------------------
// applyL1CheckpointProof.
// ---------------------------------------------------------------------------------------------------------------

/** The arguments of `applyL1CheckpointProof`, as given by a caller. */
export interface KeystoreApplyL1CheckpointProofCallParams {
  readonly account: string;
  /** The authenticated L1 block whose state root authenticates both proofs, as a `uint64`. */
  readonly l1BlockNumber: UintLike;
  readonly opening: KeystoreCheckpointOpeningParams;
  /** The state trie nodes from the root to the anchor account (`eth_getProof` `accountProof`). */
  readonly accountProof: readonly BytesLike[];
  /** The storage trie nodes from the root to the head word (`eth_getProof` `storageProof[0].proof`). */
  readonly storageProof: readonly BytesLike[];
}

/** The canonical arguments of `applyL1CheckpointProof`. */
export interface KeystoreApplyL1CheckpointProofCall {
  readonly account: Address;
  readonly l1BlockNumber: bigint;
  readonly opening: KeystoreCheckpointOpening;
  readonly accountProof: readonly Hex[];
  readonly storageProof: readonly Hex[];
}

/** The static head of `applyL1CheckpointProof`: account, block number, ten opening words, two offsets. */
const APPLY_HEAD_LENGTH = 14 * WORD_LENGTH;

/** The size rules of `_mptValue` that need no hashing: 1 to 65 nodes, at most 1,024 bytes, 32 or more below the root. */
function checkProofShape(nodes: readonly Hex[], name: string): void {
  if (nodes.length === 0) {
    throw new CommitmentError(`${name} must not be empty (IncompleteProof)`);
  }
  if (nodes.length > MPT_MAX_PROOF_NODES) {
    throw new CommitmentError(`${name} must have at most ${MPT_MAX_PROOF_NODES} nodes, got ${nodes.length} (InvalidNode)`);
  }
  nodes.forEach((node, index) => {
    const size = (node.length - 2) / 2;
    if (size > MPT_MAX_NODE_BYTES || (index !== 0 && size < WORD_LENGTH)) {
      const bounds = index === 0 ? `at most ${MPT_MAX_NODE_BYTES}` : `${WORD_LENGTH} to ${MPT_MAX_NODE_BYTES}`;
      throw new CommitmentError(`${name}[${index}] must be ${bounds} bytes, got ${size} (InvalidNode)`);
    }
  });
}

function readHexNodes(value: unknown, name: string): Hex[] {
  return readPlainArray(value, name, PROOF_READ_BOUND).map((item, index) => bytesToHex(requireBytes(item, `${name}[${index}]`)));
}

function checkApply(
  account: Address,
  l1BlockNumber: bigint,
  opening: KeystoreCheckpointOpening,
  accountProof: readonly Hex[],
  storageProof: readonly Hex[],
): KeystoreApplyL1CheckpointProofCall {
  checkProofShape(accountProof, "accountProof");
  checkProofShape(storageProof, "storageProof");
  return { account, l1BlockNumber, opening, accountProof, storageProof };
}

/**
 * The calldata of `applyL1CheckpointProof(account, l1BlockNumber, opening, accountProof, storageProof)`.
 *
 * Refuses, with `CommitmentError`, an empty proof (`IncompleteProof`), a proof of more than 65 nodes, a node above
 * 1,024 bytes and a node below the root under 32 bytes (`InvalidNode`). Run `verifyL1KeystoreProof` first to replay
 * the whole walk.
 */
export function encodeKeystoreApplyL1CheckpointProofCalldata(params: KeystoreApplyL1CheckpointProofCallParams): Hex {
  const record = readPlainObject(
    params,
    ["account", "l1BlockNumber", "opening", "accountProof", "storageProof"],
    "params",
    "applyL1CheckpointProof",
  );
  const call = checkApply(
    requireAddress(record["account"], "params.account"),
    toUint(record["l1BlockNumber"], UINT64_BITS, "params.l1BlockNumber"),
    readOpening(record["opening"], "params.opening"),
    readHexNodes(record["accountProof"], "params.accountProof"),
    readHexNodes(record["storageProof"], "params.storageProof"),
  );
  const accountNodes = dynamicArray(call.accountProof.map((node) => bytesTail(hexToBytes(node))));
  return bytesToHex(
    concatBytes(
      hexToBytes(KEYSTORE_APPLY_L1_CHECKPOINT_PROOF_SELECTOR),
      addressWord(call.account),
      uintWord(call.l1BlockNumber),
      openingWords(call.opening),
      uintWord(APPLY_HEAD_LENGTH),
      uintWord(APPLY_HEAD_LENGTH + accountNodes.length),
      accountNodes,
      dynamicArray(call.storageProof.map((node) => bytesTail(hexToBytes(node)))),
    ),
  );
}

function readNodeArray(body: Uint8Array, at: number, name: string): { readonly values: readonly Hex[]; readonly end: number } {
  const count = new AbiReader(body, name).big(at);
  if (count > BigInt(MPT_MAX_PROOF_NODES)) {
    throw new CommitmentError(`${name} must have at most ${MPT_MAX_PROOF_NODES} nodes, got ${count} (InvalidNode)`);
  }
  return readDynamicTuple(body, at + WORD_LENGTH, Number(count), name, readHexBytesAt);
}

/** Decode the canonical calldata of `applyL1CheckpointProof`, then hold it to the size rules of its encoder. */
export function decodeKeystoreApplyL1CheckpointProofCalldata(data: BytesLike): KeystoreApplyL1CheckpointProofCall {
  const body = calldataBody(data, KEYSTORE_APPLY_L1_CHECKPOINT_PROOF_SELECTOR, "calldata");
  const reader = new AbiReader(body, "calldata");
  const at = (index: number): number => WORD_LENGTH * index;
  const account = reader.address(at(0), "account");
  const l1BlockNumber = reader.uint(at(1), UINT64_BITS, "l1BlockNumber");
  const o = (index: number): number => at(2 + index);
  const opening: KeystoreCheckpointOpening = {
    birthCommitment: reader.bytes32(o(0)),
    revocationEpoch: reader.uint(o(1), UINT64_BITS, "opening.revocationEpoch"),
    prevCheckpointHash: reader.bytes32(o(2)),
    prevModePq: readBoolAt(reader, o(3), "opening.prevModePq"),
    prevPqEpoch: Number(reader.uint(o(4), UINT32_BITS, "opening.prevPqEpoch")),
    prevPqRoot: reader.bytes32(o(5)),
    modePq: readBoolAt(reader, o(6), "opening.modePq"),
    pqEpoch: Number(reader.uint(o(7), UINT32_BITS, "opening.pqEpoch")),
    pqRoot: reader.bytes32(o(8)),
    updatedAt: reader.uint(o(9), UINT64_BITS, "opening.updatedAt"),
  };
  expectOffset(reader, at(12), APPLY_HEAD_LENGTH, "accountProof");
  const accountProof = readNodeArray(body, APPLY_HEAD_LENGTH, "accountProof");
  expectOffset(reader, at(13), accountProof.end, "storageProof");
  const storageProof = readNodeArray(body, accountProof.end, "storageProof");
  expectEnd(body, storageProof.end, "calldata");
  return Object.freeze(checkApply(account, l1BlockNumber, Object.freeze(opening), accountProof.values, storageProof.values));
}

// ---------------------------------------------------------------------------------------------------------------
// Views.
// ---------------------------------------------------------------------------------------------------------------

/** The answer of `checkpointOf(account)` on the anchor and of `effectiveState(account)` on the adapter. */
export interface KeystoreCheckpointView {
  readonly pqRoot: Hex32;
  readonly revocationEpoch: bigint;
  readonly modePq: boolean;
  readonly checkpointHash: Hex32;
  readonly updatedAt: bigint;
}

/** The adapter's `Mirror` of an account, as `mirrors(account)` answers it. */
export interface KeystoreMirror {
  readonly pqRoot: Hex32;
  readonly checkpointHash: Hex32;
  readonly revocationEpoch: bigint;
  readonly updatedAt: bigint;
  readonly l1BlockNumber: bigint;
  readonly pqEpoch: number;
  readonly modePq: boolean;
}

/** The anchor's `AnchorRecord` of an account, as `anchors(account)` answers it. */
export interface KeystoreAnchorRecord {
  readonly head: Hex32;
  readonly checkpointHash: Hex32;
  readonly pqRoot: Hex32;
  readonly birthCommitment: Hex32;
  readonly revocationEpoch: bigint;
  readonly updatedAt: bigint;
  readonly pqEpoch: number;
  readonly modePq: boolean;
}

function accountCall(selector: Hex, account: string): Hex {
  return bytesToHex(concatBytes(hexToBytes(selector), addressWord(requireAddress(account, "account"))));
}

function resultReader(data: BytesLike, words: number): AbiReader {
  return new AbiReader(requireBytes(data, "result", words * WORD_LENGTH), "result");
}

function decodeCheckpointView(reader: AbiReader): KeystoreCheckpointView {
  return Object.freeze({
    pqRoot: reader.bytes32(0),
    revocationEpoch: reader.uint(32, UINT64_BITS, "revocationEpoch"),
    modePq: readBoolAt(reader, 64, "modePq"),
    checkpointHash: reader.bytes32(96),
    updatedAt: reader.uint(128, UINT64_BITS, "updatedAt"),
  });
}

/** The calldata of the anchor view `checkpointOf(account)`. */
export function encodeKeystoreCheckpointOfCalldata(account: string): Hex {
  return accountCall(KEYSTORE_CHECKPOINT_OF_SELECTOR, account);
}

/** Decode the 160-byte answer of `checkpointOf`, refusing dirty high bits. */
export function decodeKeystoreCheckpointOfResult(data: BytesLike): KeystoreCheckpointView {
  return decodeCheckpointView(resultReader(data, 5));
}

/** The calldata of the adapter view `effectiveState(account)`. */
export function encodeKeystoreEffectiveStateCalldata(account: string): Hex {
  return accountCall(KEYSTORE_EFFECTIVE_STATE_SELECTOR, account);
}

/** Decode the 160-byte answer of `effectiveState`, refusing dirty high bits. */
export function decodeKeystoreEffectiveStateResult(data: BytesLike): KeystoreCheckpointView {
  return decodeCheckpointView(resultReader(data, 5));
}

export interface KeystoreCheckpointViewWithBlock extends KeystoreCheckpointView {
  readonly l1BlockNumber: bigint;
}

/** The calldata of the adapter view `effectiveStateWithBlock(account)`. */
export function encodeKeystoreEffectiveStateWithBlockCalldata(account: string): Hex {
  return accountCall(KEYSTORE_EFFECTIVE_STATE_WITH_BLOCK_SELECTOR, account);
}

/** Decode the checkpoint and its proof's L1 block number. */
export function decodeKeystoreEffectiveStateWithBlockResult(data: BytesLike): KeystoreCheckpointViewWithBlock {
  const reader = resultReader(data, 6);
  return Object.freeze({ ...decodeCheckpointView(reader), l1BlockNumber: reader.uint(160, UINT64_BITS, "l1BlockNumber") });
}

function encodeHeaderCall(selector: Hex, header: BytesLike): Hex {
  return bytesToHex(concatBytes(hexToBytes(selector), uintWord(32n), bytesTail(requireBytes(header, "header"))));
}

/** Encode the OP Stack oracle's current-origin cache call. */
export function encodeCacheL1OriginCalldata(header: BytesLike): Hex {
  return encodeHeaderCall(L1_ORACLE_SELECTORS.cacheL1Origin, header);
}

/** Encode the Arbitrum oracle's header cache call. */
export function encodeCacheL1HeaderCalldata(header: BytesLike): Hex {
  return encodeHeaderCall(L1_ORACLE_SELECTORS.cacheL1Header, header);
}

/** Encode the retryable payload expected by the Arbitrum oracle. */
export function encodeReceiveL1BlockHashCalldata(l1BlockNumber: UintLike, blockHash: BytesLike): Hex {
  return bytesToHex(concatBytes(
    hexToBytes(L1_ORACLE_SELECTORS.receiveL1BlockHash),
    uintWord(toUint(l1BlockNumber, 256, "l1BlockNumber")),
    bytes32Word(requireWord(blockHash, "blockHash")),
  ));
}

/** Encode the pusher call. Set the retryable payment as the L1 transaction value. */
export function encodePushL1BlockHashCalldata(
  l2Oracle: string,
  refundTo: string,
  l1BlockNumber: UintLike,
  maxSubmissionCost: UintLike,
  gasLimit: UintLike,
  maxFeePerGas: UintLike,
): Hex {
  return bytesToHex(concatBytes(
    hexToBytes(L1_ORACLE_SELECTORS.pushL1BlockHash),
    addressWord(requireAddress(l2Oracle, "l2Oracle")),
    addressWord(requireAddress(refundTo, "refundTo")),
    uintWord(toUint(l1BlockNumber, 256, "l1BlockNumber")),
    uintWord(toUint(maxSubmissionCost, 256, "maxSubmissionCost")),
    uintWord(toUint(gasLimit, 256, "gasLimit")),
    uintWord(toUint(maxFeePerGas, 256, "maxFeePerGas")),
  ));
}

/** The calldata of the adapter view `isRevokedOrMigrated(account, localEpoch)`. */
export function encodeKeystoreIsRevokedOrMigratedCalldata(account: string, localEpoch: UintLike): Hex {
  return bytesToHex(
    concatBytes(
      hexToBytes(KEYSTORE_IS_REVOKED_OR_MIGRATED_SELECTOR),
      addressWord(requireAddress(account, "account")),
      uintWord(toUint(localEpoch, UINT64_BITS, "localEpoch")),
    ),
  );
}

/** Decode the one-word boolean answer of `isRevokedOrMigrated`. */
export function decodeKeystoreIsRevokedOrMigratedResult(data: BytesLike): boolean {
  return readBoolAt(resultReader(data, 1), 0, "isRevokedOrMigrated");
}

/** The calldata of the adapter getter `mirrors(account)`. */
export function encodeKeystoreMirrorsCalldata(account: string): Hex {
  return accountCall(KEYSTORE_MIRRORS_SELECTOR, account);
}

/** Decode the 224-byte answer of `mirrors`, refusing dirty high bits. */
export function decodeKeystoreMirrorsResult(data: BytesLike): KeystoreMirror {
  const reader = resultReader(data, 7);
  return Object.freeze({
    pqRoot: reader.bytes32(0),
    checkpointHash: reader.bytes32(32),
    revocationEpoch: reader.uint(64, UINT64_BITS, "revocationEpoch"),
    updatedAt: reader.uint(96, UINT64_BITS, "updatedAt"),
    l1BlockNumber: reader.uint(128, UINT64_BITS, "l1BlockNumber"),
    pqEpoch: Number(reader.uint(160, UINT32_BITS, "pqEpoch")),
    modePq: readBoolAt(reader, 192, "modePq"),
  });
}

/** The calldata of the anchor getter `anchors(account)`. */
export function encodeKeystoreAnchorsCalldata(account: string): Hex {
  return accountCall(KEYSTORE_ANCHORS_SELECTOR, account);
}

/** Decode the 256-byte answer of `anchors`, refusing dirty high bits. */
export function decodeKeystoreAnchorRecordResult(data: BytesLike): KeystoreAnchorRecord {
  const reader = resultReader(data, 8);
  return Object.freeze({
    head: reader.bytes32(0),
    checkpointHash: reader.bytes32(32),
    pqRoot: reader.bytes32(64),
    birthCommitment: reader.bytes32(96),
    revocationEpoch: reader.uint(128, UINT64_BITS, "revocationEpoch"),
    updatedAt: reader.uint(160, UINT64_BITS, "updatedAt"),
    pqEpoch: Number(reader.uint(192, UINT32_BITS, "pqEpoch")),
    modePq: readBoolAt(reader, 224, "modePq"),
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Strict canonical RLP.
// ---------------------------------------------------------------------------------------------------------------

/** An RLP item to encode: a byte string, or a list of items. */
export type RlpInput = BytesLike | readonly RlpInput[];
/** A decoded RLP item: a byte string as canonical hex, or a list of items. */
export type RlpValue = Hex | readonly RlpValue[];

/** A failure of the proof walk, named after the adapter error. Internal: it never leaves this module. */
class ProofFailure extends Error {
  readonly reason: KeystoreProofError;

  constructor(reason: KeystoreProofError, detail: string) {
    super(`${detail} (${reason})`);
    this.reason = reason;
  }
}

/** A located RLP item: payload offset and length. A byte below 0x80 is its own one-byte payload. */
interface RlpItem {
  readonly start: number;
  readonly len: number;
  readonly isList: boolean;
}

const LIST_SHAPE = 2 ** 32;
const ZERO_ITEM: RlpItem = { start: 0, len: 0, isList: false };

/** `item >> 32` of the adapter: the payload length, plus `LIST_SHAPE` for a list. */
function shapeOf(item: RlpItem): number {
  return (item.isList ? LIST_SHAPE : 0) + item.len;
}

/**
 * `_rlpItem`: the payload of the canonical RLP item at `pos`, which must end at or before `end`. A byte below 0x80
 * encodes as itself, a length uses the short form below 56 bytes and a long length has no leading zero byte.
 */
function rlpItem(data: Uint8Array, pos: number, end: number): RlpItem {
  if (pos >= end) {
    throw new ProofFailure("InvalidRlp", `no RLP item at byte ${pos}`);
  }
  const prefix = data[pos] as number;
  if (prefix < 0x80) {
    return { start: pos, len: 1, isList: false };
  }
  const isList = prefix >= 0xc0;
  let len = prefix - (isList ? 0xc0 : 0x80);
  let start = pos + 1;
  if (len > 55) {
    start += len - 55;
    if (start > end) {
      throw new ProofFailure("InvalidRlp", `the length bytes at byte ${pos} run past the end`);
    }
    if (data[pos + 1] === 0) {
      throw new ProofFailure("InvalidRlp", `the length at byte ${pos} has a leading zero byte`);
    }
    len = 0;
    for (let index = pos + 1; index < start; index++) {
      len = len * 256 + (data[index] as number);
    }
    if (len < 56) {
      throw new ProofFailure("InvalidRlp", `the item at byte ${pos} uses the long form for ${len} bytes`);
    }
  }
  if (start + len > end) {
    throw new ProofFailure("InvalidRlp", `the payload at byte ${pos} runs past the end`);
  }
  if (len === 1 && !isList && (data[start] as number) < 0x80) {
    throw new ProofFailure("InvalidRlp", `the byte at ${start} is below 0x80 and must encode as itself`);
  }
  return { start, len, isList };
}

function isListValue(value: unknown, name: string): boolean {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  try {
    return Array.isArray(value);
  } catch (cause) {
    throw new CodecError(`${name} could not be inspected`, { cause });
  }
}

function minimalBytes(value: bigint | number): Uint8Array {
  const out: number[] = [];
  for (let rest = BigInt(value); rest > 0n; rest >>= 8n) {
    out.unshift(Number(rest & 0xffn));
  }
  return Uint8Array.from(out);
}

function rlpHeader(length: number, base: number): Uint8Array {
  if (length < 56) {
    return Uint8Array.of(base + length);
  }
  const lengthBytes = minimalBytes(length);
  return concatBytes(Uint8Array.of(base + 55 + lengthBytes.length), lengthBytes);
}

function encodeString(bytes: Uint8Array): Uint8Array {
  if (bytes.length === 1 && (bytes[0] as number) < 0x80) {
    return bytes;
  }
  return concatBytes(rlpHeader(bytes.length, 0x80), bytes);
}

function encodeItem(item: unknown, name: string, depth: number): Uint8Array {
  if (isListValue(item, name)) {
    if (depth >= RLP_MAX_DEPTH) {
      throw new CodecError(`${name} nests lists deeper than ${RLP_MAX_DEPTH}`);
    }
    const children = readPlainArray(item, name).map((child, index) => encodeItem(child, `${name}[${index}]`, depth + 1));
    const payload = concatBytes(...children);
    return concatBytes(rlpHeader(payload.length, 0xc0), payload);
  }
  return encodeString(requireBytes(item, name));
}

/**
 * The canonical RLP of a byte string (hex text or a `Uint8Array`) or of a list of items, nested at most
 * `RLP_MAX_DEPTH` deep. A single byte below 0x80 encodes as itself.
 */
export function encodeRlp(item: RlpInput): Hex {
  return bytesToHex(encodeItem(item, "item", 0));
}

/** The canonical RLP integer: the big-endian bytes of a `uint256` without leading zeros (`0x80` for zero). */
export function encodeRlpUint(value: UintLike): Hex {
  return bytesToHex(encodeString(minimalBytes(toUint(value, 256, "value"))));
}

function decodeAt(data: Uint8Array, pos: number, end: number, depth: number): { readonly value: RlpValue; readonly next: number } {
  const item = rlpItem(data, pos, end);
  const stop = item.start + item.len;
  if (!item.isList) {
    return { value: bytesToHex(data.slice(item.start, stop)), next: stop };
  }
  if (depth >= RLP_MAX_DEPTH) {
    throw new ProofFailure("InvalidRlp", `lists nested deeper than ${RLP_MAX_DEPTH}`);
  }
  const children: RlpValue[] = [];
  let cursor = item.start;
  while (cursor < stop) {
    const child = decodeAt(data, cursor, stop, depth + 1);
    children.push(child.value);
    cursor = child.next;
  }
  return { value: Object.freeze(children), next: stop };
}

/**
 * Decode exactly one canonical RLP item, every nested item included, with no trailing byte.
 *
 * Refuses with `CodecError` an input above `RLP_MAX_BYTES`, a list nested deeper than `RLP_MAX_DEPTH`, a byte below
 * 0x80 wrapped in a one-byte string (`0x81 0x05`), the long form for a payload under 56 bytes, a long length with a
 * leading zero byte, a payload or length that runs past its enclosing item, and trailing bytes.
 */
export function decodeRlpCanonical(data: BytesLike): RlpValue {
  const bytes = requireBytes(data, "data");
  if (bytes.length > RLP_MAX_BYTES) {
    throw new CodecError(`data must be at most ${RLP_MAX_BYTES} bytes, got ${bytes.length}`);
  }
  try {
    const { value, next } = decodeAt(bytes, 0, bytes.length, 0);
    if (next !== bytes.length) {
      throw new ProofFailure("InvalidRlp", `${bytes.length - next} trailing byte(s)`);
    }
    return value;
  } catch (error) {
    if (error instanceof ProofFailure) {
      throw new CodecError(`data is not canonical RLP: ${error.message}`);
    }
    throw error;
  }
}

export interface L1ExecutionHeader {
  readonly blockHash: Hex32;
  readonly stateRoot: Hex32;
  readonly number: bigint;
  readonly timestamp: bigint;
  readonly fieldCount: number;
}

function headerUint64(bytes: Hex): bigint {
  const value = hexToBytes(bytes);
  if (value.length > 8 || value[0] === 0) {
    throw new CodecError("InvalidHeader: noncanonical uint64");
  }
  return bytesToUint(value);
}

/** Read the Ethereum execution header under the same canonical RLP rules as the on-chain oracles. */
export function decodeL1ExecutionHeader(rlp: BytesLike): L1ExecutionHeader {
  const bytes = requireBytes(rlp, "header");
  if (bytes.length < 259 || bytes.length > L1_HEADER_MAX_BYTES || bytes[0] !== 0xf9) {
    throw new CodecError("InvalidHeader: header bounds or list prefix");
  }
  let fields: RlpValue;
  try {
    fields = decodeRlpCanonical(bytes);
  } catch (cause) {
    throw new CodecError("InvalidHeader: noncanonical RLP", { cause });
  }
  if (typeof fields === "string" || fields.length < 15 || !fields.every((field) => typeof field === "string")) {
    throw new CodecError("InvalidHeader: expected at least 15 byte strings");
  }
  const stateRoot = fields[3]!;
  if (stateRoot.length !== 66 || stateRoot === ZERO_WORD) {
    throw new CodecError("InvalidHeader: invalid state root");
  }
  return Object.freeze({
    blockHash: bytesToHex(keccak_256(bytes)),
    stateRoot,
    number: headerUint64(fields[8]!),
    timestamp: headerUint64(fields[11]!),
    fieldCount: fields.length,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// The Merkle Patricia walk of `GlauxL2KeystoreAdapter`.
// ---------------------------------------------------------------------------------------------------------------

interface Walk {
  readonly key: Uint8Array;
  pos: number;
  afterExtension: boolean;
}

interface ShortPath {
  readonly offset: number;
  readonly nibbles: number;
  readonly odd: number;
  readonly leaf: boolean;
}

const NO_PATH: ShortPath = { offset: 0, nibbles: 0, odd: 0, leaf: false };

function itemAt(items: readonly RlpItem[], index: number): RlpItem {
  return items[index] ?? ZERO_ITEM;
}

/** `_decodeItems`: at most 17 canonical items between `pos` and `end`. Nested lists are located, not decoded. */
function decodeItems(data: Uint8Array, pos: number, end: number): RlpItem[] {
  const items: RlpItem[] = [];
  let cursor = pos;
  while (cursor < end) {
    if (items.length === 17) {
      throw new ProofFailure("InvalidRlp", "a node has more than 17 items");
    }
    const item = rlpItem(data, cursor, end);
    items.push(item);
    cursor = item.start + item.len;
  }
  return items;
}

/** `_decodeList`: exactly one list with no trailing bytes. */
function decodeList(data: Uint8Array): RlpItem[] {
  const top = rlpItem(data, 0, data.length);
  const end = top.start + top.len;
  if (!top.isList || end !== data.length) {
    throw new ProofFailure("InvalidRlp", "expected exactly one RLP list");
  }
  return decodeItems(data, top.start, end);
}

function decodeEmbedded(data: Uint8Array, item: RlpItem): RlpItem[] {
  return decodeItems(data, item.start, item.start + item.len);
}

function keyNibble(key: Uint8Array, index: number): number {
  const byte = key[index >> 1] as number;
  return (index & 1) === 0 ? byte >> 4 : byte & 0x0f;
}

function nibbleAt(data: Uint8Array, offset: number, index: number): number {
  const byte = data[offset + (index >> 1)] as number;
  return (index & 1) === 0 ? byte >> 4 : byte & 0x0f;
}

/** An embedded child has a one-byte list prefix and 1 to 30 payload bytes. */
function isEmbedded(shape: number): boolean {
  return shape > LIST_SHAPE && shape <= LIST_SHAPE + 30;
}

function shortPath(node: Uint8Array, item: RlpItem, remaining: number): ShortPath {
  const pathLen = shapeOf(item);
  if (pathLen === 0 || pathLen >= LIST_SHAPE) {
    throw new ProofFailure("InvalidPath", "a short node needs a nonempty string path");
  }
  const offset = item.start;
  const first = node[offset] as number;
  // Hex-prefix flags: 0 and 1 for an extension, 2 and 3 for a leaf. An even path has a zero pad nibble.
  if (first > 0x3f || ((first & 0x10) === 0 && (first & 0x0f) !== 0)) {
    throw new ProofFailure("InvalidPath", `hex-prefix byte 0x${first.toString(16).padStart(2, "0")} is not a valid flag`);
  }
  const odd = (first >> 4) & 1;
  const leaf = first > 0x1f;
  const nibbles = 2 * (pathLen - 1) + odd;
  if (leaf ? nibbles !== remaining : nibbles === 0 || nibbles >= remaining) {
    throw new ProofFailure("InvalidPath", `a ${leaf ? "leaf" : "extension"} path of ${nibbles} nibble(s) with ${remaining} left`);
  }
  return { offset, nibbles, odd, leaf };
}

function checkEmbedded(node: Uint8Array, item: RlpItem, remaining: number, afterExtension: boolean): void {
  checkNode(node, decodeEmbedded(node, item), remaining, afterExtension);
}

function checkBranch(node: Uint8Array, items: readonly RlpItem[], remaining: number): void {
  if (remaining === 0) {
    throw new ProofFailure("InvalidBranch", "a branch below the full key length");
  }
  let occupied = 0;
  for (let child = 0; child < 16; child++) {
    const item = itemAt(items, child);
    const shape = shapeOf(item);
    if (shape !== 0) {
      if (shape !== 32) {
        if (!isEmbedded(shape)) {
          throw new ProofFailure("InvalidBranch", `child ${child} is neither a hash nor an embedded node`);
        }
        checkEmbedded(node, item, remaining - 1, false);
      }
      occupied++;
    }
  }
  if (occupied < 2 || shapeOf(itemAt(items, 16)) !== 0) {
    throw new ProofFailure("InvalidBranch", "a branch needs two children and no value");
  }
}

/** `_checkNode`: the structure of a node and of its embedded descendants. */
function checkNode(node: Uint8Array, items: readonly RlpItem[], remaining: number, afterExtension: boolean): ShortPath {
  if (items.length === 17) {
    checkBranch(node, items, remaining);
    return NO_PATH;
  }
  if (items.length !== 2 || afterExtension) {
    throw new ProofFailure("InvalidNode", afterExtension ? "an extension must lead to a branch" : `a node of ${items.length} items`);
  }
  const path = shortPath(node, itemAt(items, 0), remaining);
  const value = itemAt(items, 1);
  const shape = shapeOf(value);
  if (path.leaf) {
    if (shape === 0 || shape >= LIST_SHAPE) {
      throw new ProofFailure("InvalidNode", "a leaf value must be a nonempty string");
    }
  } else if (shape !== 32) {
    if (!isEmbedded(shape)) {
      throw new ProofFailure("InvalidNode", "an extension child is neither a hash nor an embedded node");
    }
    checkEmbedded(node, value, remaining - path.nibbles, true);
  }
  return path;
}

/** `_walkNode`: follow embedded children within the authenticated node. Only a hash consumes the next proof entry. */
function walkNode(walk: Walk, node: Uint8Array): { readonly item: RlpItem; readonly leaf: boolean } {
  let items = decodeList(node);
  for (;;) {
    const path = checkNode(node, items, 64 - walk.pos, walk.afterExtension);
    let item: RlpItem;
    if (items.length === 17) {
      item = itemAt(items, keyNibble(walk.key, walk.pos));
      if (shapeOf(item) === 0) {
        throw new ProofFailure("PathMismatch", `the branch has no child at nibble ${walk.pos} of the key`);
      }
      walk.pos += 1;
      walk.afterExtension = false;
    } else {
      for (let k = 0; k < path.nibbles; k++) {
        if (nibbleAt(node, path.offset, k + 2 - path.odd) !== keyNibble(walk.key, walk.pos + k)) {
          throw new ProofFailure("PathMismatch", `the path differs from the key at nibble ${walk.pos + k}`);
        }
      }
      item = itemAt(items, 1);
      if (path.leaf) {
        return { item, leaf: true };
      }
      walk.pos += path.nibbles;
      walk.afterExtension = true;
    }
    if (shapeOf(item) === 32) {
      return { item, leaf: false };
    }
    items = decodeEmbedded(node, item);
  }
}

/** `_mptValue`: the value under `key` in the secure trie with this root. Every proof node is used exactly once. */
function mptValue(root: Uint8Array, key: Uint8Array, proof: readonly Uint8Array[]): Uint8Array {
  const walk: Walk = { key, pos: 0, afterExtension: false };
  let expected = root;
  const n = proof.length;
  if (n > MPT_MAX_PROOF_NODES) {
    throw new ProofFailure("InvalidNode", `${n} proof nodes, more than ${MPT_MAX_PROOF_NODES}`);
  }
  for (let index = 0; index < n; index++) {
    const raw = proof[index] as Uint8Array;
    if (raw.length > MPT_MAX_NODE_BYTES || (index !== 0 && raw.length < WORD_LENGTH)) {
      throw new ProofFailure("InvalidNode", `proof node ${index} has ${raw.length} bytes`);
    }
    if (!bytesEqual(keccak_256(raw), expected)) {
      throw new ProofFailure("NodeHashMismatch", `proof node ${index} does not match its reference`);
    }
    const { item, leaf } = walkNode(walk, raw);
    if (leaf) {
      if (index + 1 !== n) {
        throw new ProofFailure("IncompleteProof", `${n - index - 1} proof node(s) after the leaf`);
      }
      return raw.slice(item.start, item.start + item.len);
    }
    expected = raw.slice(item.start, item.start + WORD_LENGTH);
  }
  throw new ProofFailure("IncompleteProof", "the proof ends before a leaf");
}

/** `_storageWord`: one canonical RLP integer of 1 to 32 bytes without a leading zero byte. */
function storageWord(value: Uint8Array): Hex32 {
  const item = rlpItem(value, 0, value.length);
  if (
    item.isList ||
    item.start + item.len !== value.length ||
    item.len === 0 ||
    item.len > WORD_LENGTH ||
    value[item.start] === 0
  ) {
    throw new ProofFailure("InvalidStorageValue", "a storage value is one nonzero canonical RLP integer of at most 32 bytes");
  }
  const word = new Uint8Array(WORD_LENGTH);
  word.set(value.subarray(item.start, item.start + item.len), WORD_LENGTH - item.len);
  return bytesToHex(word);
}

interface AccountFields {
  readonly nonce: bigint;
  readonly balance: bigint;
  readonly storageRoot: Hex32;
  readonly codeHash: Hex32;
}

/** `_anchorStorageRoot` after the walk: the four account fields with canonical integers and 32-byte roots. */
function accountFields(account: Uint8Array, expectedCodeHash: Hex32 | undefined): AccountFields {
  const items = decodeList(account);
  const isUint = (item: RlpItem, maxLen: number): boolean =>
    shapeOf(item) <= maxLen && (shapeOf(item) === 0 || account[item.start] !== 0);
  const nonce = itemAt(items, 0);
  const balance = itemAt(items, 1);
  const root = itemAt(items, 2);
  const code = itemAt(items, 3);
  if (items.length !== 4 || !isUint(nonce, 8) || !isUint(balance, 32) || shapeOf(root) !== 32 || shapeOf(code) !== 32) {
    throw new ProofFailure("InvalidAccount", "an account is [nonce, balance, storageRoot, codeHash] with canonical fields");
  }
  const word = (item: RlpItem): Hex32 => bytesToHex(account.slice(item.start, item.start + WORD_LENGTH));
  const codeHash = word(code);
  if (expectedCodeHash !== undefined && codeHash !== expectedCodeHash) {
    throw new ProofFailure("AnchorCodeHashMismatch", "the account code differs from the pinned code hash");
  }
  return {
    nonce: bytesToUint(account.subarray(nonce.start, nonce.start + nonce.len)),
    balance: bytesToUint(account.subarray(balance.start, balance.start + balance.len)),
    storageRoot: word(root),
    codeHash,
  };
}

function readProofNodes(value: unknown, name: string): Uint8Array[] {
  return readPlainArray(value, name, PROOF_READ_BOUND).map((item, index) => requireBytes(item, `${name}[${index}]`));
}

/** The failure of a proof, named after the adapter error. */
export interface KeystoreProofFailure {
  readonly ok: false;
  readonly error: KeystoreProofError;
  /** A human-readable description of the failure. */
  readonly detail: string;
}

function runProof<T extends object>(body: () => T): Readonly<T> | KeystoreProofFailure {
  try {
    return Object.freeze(body());
  } catch (error) {
    if (error instanceof ProofFailure) {
      return Object.freeze({ ok: false, error: error.reason, detail: error.message });
    }
    throw error;
  }
}

function failure(error: KeystoreProofError, detail: string): KeystoreProofFailure {
  return Object.freeze({ ok: false, error, detail: `${detail} (${error})` });
}

/** The inputs of `verifyMptProof`. */
export interface MptProofParams {
  /** The trie root. */
  readonly root: BytesLike;
  /** The 32-byte secure trie path: `keccak256` of the address or of the storage slot. */
  readonly key: BytesLike;
  /** The nodes from the root to the leaf, in order, as `eth_getProof` returns them. */
  readonly proof: readonly BytesLike[];
}

/** The outcome of `verifyMptProof`: the raw leaf value, or the adapter error. */
export type MptProofResult = { readonly ok: true; readonly value: Hex } | KeystoreProofFailure;

/**
 * Replay `GlauxL2KeystoreAdapter._mptValue`: the value stored under `key` in the Keccak-256 secure trie with this
 * root. Only inclusion is proven; an absent key fails. The failure reports the adapter's own error name.
 */
export function verifyMptProof(params: MptProofParams): MptProofResult {
  const record = readPlainObject(params, ["root", "key", "proof"], "params", "an MPT proof");
  const root = requireBytes(record["root"], "params.root", WORD_LENGTH);
  const key = requireBytes(record["key"], "params.key", WORD_LENGTH);
  const proof = readProofNodes(record["proof"], "params.proof");
  return runProof(() => ({ ok: true as const, value: bytesToHex(mptValue(root, key, proof)) }));
}

/** The inputs of `verifyAccountProof`. */
export interface AccountProofParams {
  readonly stateRoot: BytesLike;
  readonly address: string;
  readonly proof: readonly BytesLike[];
  /** When given, the account's code hash must equal it (`AnchorCodeHashMismatch`). */
  readonly expectedCodeHash?: BytesLike;
}

/** The outcome of `verifyAccountProof`. */
export type AccountProofResult =
  | {
      readonly ok: true;
      readonly nonce: bigint;
      readonly balance: bigint;
      readonly storageRoot: Hex32;
      readonly codeHash: Hex32;
    }
  | KeystoreProofFailure;

/**
 * Prove an account under a state root, as `_anchorStorageRoot` does: the leaf is the list `[nonce, balance,
 * storageRoot, codeHash]` with a canonical nonce of at most 8 bytes, a canonical balance of at most 32 bytes and two
 * 32-byte words (`InvalidAccount`).
 */
export function verifyAccountProof(params: AccountProofParams): AccountProofResult {
  const record = readPlainObject(params, ["stateRoot", "address", "proof", "expectedCodeHash"], "params", "an account proof");
  const stateRoot = requireBytes(record["stateRoot"], "params.stateRoot", WORD_LENGTH);
  const key = hexToBytes(keystoreAccountKey(requireAddress(record["address"], "params.address")));
  const proof = readProofNodes(record["proof"], "params.proof");
  const expected = record["expectedCodeHash"] === undefined ? undefined : requireWord(record["expectedCodeHash"], "params.expectedCodeHash");
  return runProof(() => ({ ok: true as const, ...accountFields(mptValue(stateRoot, key, proof), expected) }));
}

/** The inputs of `verifyStorageProof`. */
export interface StorageProofParams {
  readonly storageRoot: BytesLike;
  /** The storage slot, not yet hashed: for the head word, `keystoreCheckpointSlot(account)`. */
  readonly slot: BytesLike;
  readonly proof: readonly BytesLike[];
}

/** The outcome of `verifyStorageProof`: the proven nonzero storage word. */
export type StorageProofResult = { readonly ok: true; readonly value: Hex32 } | KeystoreProofFailure;

/**
 * Prove a storage word under a storage root, as `applyL1CheckpointProof` does: the leaf value is one canonical RLP
 * integer of 1 to 32 bytes with no leading zero (`InvalidStorageValue`); a zero word is absence and fails.
 */
export function verifyStorageProof(params: StorageProofParams): StorageProofResult {
  const record = readPlainObject(params, ["storageRoot", "slot", "proof"], "params", "a storage proof");
  const storageRoot = requireBytes(record["storageRoot"], "params.storageRoot", WORD_LENGTH);
  const key = keccak_256(requireBytes(record["slot"], "params.slot", WORD_LENGTH));
  const proof = readProofNodes(record["proof"], "params.proof");
  return runProof(() => ({ ok: true as const, value: storageWord(mptValue(storageRoot, key, proof)) }));
}

/** A mirrored state to replay `_requireForward` against, as `mirrors(account)` answers it. */
export interface KeystoreMirrorParams {
  readonly pqRoot: BytesLike;
  readonly checkpointHash: BytesLike;
  readonly revocationEpoch: UintLike;
  readonly updatedAt: UintLike;
  readonly l1BlockNumber: UintLike;
  readonly pqEpoch: UintLike;
  readonly modePq: boolean;
}

const MIRROR_FIELDS: readonly string[] = ["pqRoot", "checkpointHash", "revocationEpoch", "updatedAt", "l1BlockNumber", "pqEpoch", "modePq"];

function readMirror(value: unknown, name: string): KeystoreMirror {
  const record = readPlainObject(value, MIRROR_FIELDS, name, "a keystore mirror");
  return {
    pqRoot: requireWord(record["pqRoot"], `${name}.pqRoot`),
    checkpointHash: requireWord(record["checkpointHash"], `${name}.checkpointHash`),
    revocationEpoch: toUint(record["revocationEpoch"], UINT64_BITS, `${name}.revocationEpoch`),
    updatedAt: toUint(record["updatedAt"], UINT64_BITS, `${name}.updatedAt`),
    l1BlockNumber: toUint(record["l1BlockNumber"], UINT64_BITS, `${name}.l1BlockNumber`),
    pqEpoch: requireSmallUint(record["pqEpoch"], UINT32_BITS, `${name}.pqEpoch`),
    modePq: requireBool(record["modePq"], `${name}.modePq`),
  };
}

/** The inputs of `verifyL1KeystoreProof`: the adapter's immutables, the call's arguments and the oracle's answer. */
export interface VerifyL1KeystoreProofParams {
  /** `L1_CHAIN_ID`: at least 1. */
  readonly l1ChainId: UintLike;
  /** `L1_KEYSTORE_ANCHOR`: not zero. */
  readonly anchor: string;
  /** `L1_ANCHOR_CODE_HASH`: neither zero nor the hash of empty code. */
  readonly anchorCodeHash: BytesLike;
  /** `PROFILE_HASH`: not zero. */
  readonly profileHash: BytesLike;
  /** `INIT_HASH`: not zero. */
  readonly initHash: BytesLike;
  /** The authenticated L1 state root of `l1BlockNumber`; zero is an unknown root. */
  readonly stateRoot: BytesLike;
  readonly l1BlockNumber: UintLike;
  readonly account: string;
  readonly opening: KeystoreCheckpointOpeningParams;
  readonly accountProof: readonly BytesLike[];
  readonly storageProof: readonly BytesLike[];
  /** The current mirror of the account; when omitted or unset, nothing was proven yet. */
  readonly mirror?: KeystoreMirrorParams;
}

/** The outcome of `verifyL1KeystoreProof`. */
export type L1KeystoreProofResult =
  | {
      readonly ok: true;
      readonly domain: Hex32;
      readonly commitment: Hex32;
      readonly head: Hex32;
      readonly storageRoot: Hex32;
      readonly nonce: bigint;
      readonly balance: bigint;
      /** The mirror that `applyL1CheckpointProof` would store. */
      readonly mirror: KeystoreMirror;
    }
  | KeystoreProofFailure;

const VERIFY_FIELDS: readonly string[] = [
  "l1ChainId",
  "anchor",
  "anchorCodeHash",
  "profileHash",
  "initHash",
  "stateRoot",
  "l1BlockNumber",
  "account",
  "opening",
  "accountProof",
  "storageProof",
  "mirror",
];

export interface VerifyL1KeystoreProofWithHeaderParams extends Omit<VerifyL1KeystoreProofParams, "stateRoot" | "l1BlockNumber"> {
  readonly header: BytesLike;
  /** A block hash authenticated independently under the consumer's finality policy. */
  readonly trustedBlockHash: BytesLike;
}

const VERIFY_HEADER_FIELDS = [
  ...VERIFY_FIELDS.filter((field) => field !== "stateRoot" && field !== "l1BlockNumber"),
  "header",
  "trustedBlockHash",
];

/** Authenticate the execution header against a trusted hash and use the header's block number and state root. */
export function verifyL1KeystoreProofWithHeader(params: VerifyL1KeystoreProofWithHeaderParams): L1KeystoreProofResult {
  const { header, trustedBlockHash, ...proof } = readPlainObject(
    params, VERIFY_HEADER_FIELDS, "params", "verifyL1KeystoreProofWithHeader",
  );
  const decoded = decodeL1ExecutionHeader(requireBytes(header, "params.header"));
  if (decoded.blockHash !== requireWord(trustedBlockHash, "params.trustedBlockHash")) {
    throw new CodecError("HeaderHashMismatch: header does not match the trusted block hash");
  }
  return verifyL1KeystoreProof({ ...proof, stateRoot: decoded.stateRoot, l1BlockNumber: decoded.number } as VerifyL1KeystoreProofParams);
}

/**
 * Replay `GlauxL2KeystoreAdapter.applyL1CheckpointProof` off chain, in its exact order: the head word of the
 * opening, `_requireForward` against the given mirror (`StaleCheckpoint`, `StaleL1Block`, `ModeDowngrade`), a nonzero
 * state root (`UnknownL1StateRoot`), the account proof of the pinned anchor, the storage proof of
 * `checkpointSlot(account)`, and the proven word against the head (`CheckpointMismatch`).
 *
 * A deployment the adapter constructor refuses is a `CommitmentError` (`InvalidConfig`). Malformed arguments are a
 * `CodecError`. Every other failure is returned as `{ ok: false, error }`.
 */
export function verifyL1KeystoreProof(params: VerifyL1KeystoreProofParams): L1KeystoreProofResult {
  const record = readPlainObject(params, VERIFY_FIELDS, "params", "verifyL1KeystoreProof");
  const profile: AnchorProfile = {
    chainId: toUint(record["l1ChainId"], 256, "params.l1ChainId"),
    anchor: requireAddress(record["anchor"], "params.anchor"),
    profileHash: requireWord(record["profileHash"], "params.profileHash"),
    initHash: requireWord(record["initHash"], "params.initHash"),
  };
  const anchorCodeHash = requireWord(record["anchorCodeHash"], "params.anchorCodeHash");
  if (
    profile.chainId === 0n ||
    profile.anchor === ZERO_ADDRESS ||
    anchorCodeHash === ZERO_WORD ||
    anchorCodeHash === EMPTY_CODE_HASH ||
    profile.profileHash === ZERO_WORD ||
    profile.initHash === ZERO_WORD
  ) {
    throw new CommitmentError("params is not a deployable adapter configuration (InvalidConfig)");
  }
  const stateRoot = requireWord(record["stateRoot"], "params.stateRoot");
  const l1BlockNumber = toUint(record["l1BlockNumber"], UINT64_BITS, "params.l1BlockNumber");
  const account = requireAddress(record["account"], "params.account");
  const opening = readOpening(record["opening"], "params.opening");
  const accountProof = readProofNodes(record["accountProof"], "params.accountProof");
  const storageProof = readProofNodes(record["storageProof"], "params.storageProof");
  const opened = openHead(profile, account, opening);
  const mirror = record["mirror"] === undefined ? undefined : readMirror(record["mirror"], "params.mirror");

  let isRefresh = false;
  if (mirror !== undefined && mirror.checkpointHash !== ZERO_WORD) {
    if (opening.revocationEpoch < mirror.revocationEpoch) {
      return failure("StaleCheckpoint", `revocation epoch ${opening.revocationEpoch} is below ${mirror.revocationEpoch}`);
    }
    if (opening.revocationEpoch === mirror.revocationEpoch) {
      if (opened.commitment !== mirror.checkpointHash || l1BlockNumber <= mirror.l1BlockNumber) {
        return failure("StaleCheckpoint", "the same epoch requires the mirrored checkpoint at a later L1 block");
      }
      isRefresh = true;
    } else {
      if (l1BlockNumber <= mirror.l1BlockNumber) {
        return failure("StaleL1Block", `L1 block ${l1BlockNumber} is not above ${mirror.l1BlockNumber}`);
      }
      if (mirror.modePq && !opening.modePq) {
        return failure("ModeDowngrade", "the mirror has latched PQ mode");
      }
    }
  }
  if (stateRoot === ZERO_WORD) {
    return failure("UnknownL1StateRoot", "the oracle has no state root for this block");
  }
  return runProof(() => {
    const fields = accountFields(
      mptValue(hexToBytes(stateRoot), hexToBytes(keystoreAccountKey(profile.anchor)), accountProof),
      anchorCodeHash,
    );
    const word = storageWord(mptValue(hexToBytes(fields.storageRoot), hexToBytes(keystoreStorageKey(account)), storageProof));
    if (word !== opened.head) {
      throw new ProofFailure("CheckpointMismatch", "the proven word is not the head word of the opening");
    }
    return {
      ok: true as const,
      domain: opened.domain,
      commitment: opened.commitment,
      head: opened.head,
      storageRoot: fields.storageRoot,
      nonce: fields.nonce,
      balance: fields.balance,
      mirror: isRefresh && mirror !== undefined
        ? Object.freeze({ ...mirror, l1BlockNumber })
        : Object.freeze({
          pqRoot: opening.pqRoot,
          checkpointHash: opened.commitment,
          revocationEpoch: opening.revocationEpoch,
          updatedAt: opening.updatedAt,
          l1BlockNumber,
          pqEpoch: opening.pqEpoch,
          modePq: opening.modePq,
        }),
    };
  });
}
