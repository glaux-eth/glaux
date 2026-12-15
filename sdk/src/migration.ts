// SPDX-License-Identifier: MIT

/**
 * Assisted migration of an externally owned account to an account clone.
 *
 * The migration is a sweep: the externally owned account sends its assets to the clone in ordinary transactions.
 * `planEoaSweep` writes those transactions and sends nothing. It writes them only once the clone is known to be
 * the account of a birth that the account accepts, so that no asset leaves for an address nobody can anchor:
 *
 *     targetClone = create2Address(birthCommitment(birth), initHash)
 *
 * The planner allows an existing EIP-7702 delegation only on the swept account. It rejects delegation designators
 * on the clone, its module and all token contracts. The sweep grants the delegate no authority over the clone.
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
  bytesToHex,
  concatBytes,
  hexToBytes,
  toBytes,
  toHex,
  toUint,
  utf8ToBytes,
} from "./bytes.js";
import { birthCommitment, type BirthSegment, decodeBirthSegment, encodeBirthSegment } from "./codec/operations.js";
import { type Encodable } from "./codec/primitives.js";
import {
  checkModuleCode,
  create2Address,
  decodeStateWord,
  hasDelegationPrefix,
} from "./commitment.js";
import { ABI_MODULE, ABI_STATE, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { requireBirthProtocol } from "./deployments.js";
import { birthpqDigest } from "./digests.js";
import { CodecError, CommitmentError, GlauxError } from "./errors.js";
import {
  DELEGATION_DESIGNATOR_LENGTH,
  EIP7702_DELEGATION_PREFIX,
  EIP7851_DELEGATION_PREFIX,
  parseDelegationDesignator,
} from "./preflightGuards.js";
import { verifyPqSig } from "./signers/index.js";
import type { Eip1193Provider } from "./signers/types.js";
import {
  type Fields,
  type Mutable,
  abiAddressWord,
  abiBytesTail,
  abiUintWord,
  birthRejection,
  matchesClone,
  pinBlockTag,
  readCode,
  requireBlockTag,
  requireKnownFields,
  requireProvider,
  requireRecord,
  resolveInitHash,
  tryEthCall,
} from "./support.js";

// ---------------------------------------------------------------------------------------------------------------
// EIP-7702 delegations.
// ---------------------------------------------------------------------------------------------------------------

export { EIP7702_DELEGATION_PREFIX } from "./preflightGuards.js";
/** Length in bytes of an EIP-7702 delegation designator: the prefix, then the address. */
export const EIP7702_DELEGATION_CODE_LENGTH = DELEGATION_DESIGNATOR_LENGTH;

const DELEGATION_PREFIX_BYTES = hexToBytes(EIP7702_DELEGATION_PREFIX);
const DELEGATION_REFUSED = "EIP-7702 delegation target refused";

/**
 * True when runtime code is an EIP-7702 delegation designator, as the account recognizes one.
 *
 * The account copies the three leading code bytes, zero-padded for shorter code, and compares them with `0xef0100`.
 * This function does the same: it answers `true` for the 23-byte designator, for any longer code with that prefix
 * and for the two-byte code `0xef01`, and `false` for empty code. Runtime-code pins use the broader `0xef01` guard.
 */
export function isEip7702DelegationCode(code: BytesLike): boolean {
  const runtime = toBytes(code, "code");
  for (let index = 0; index < DELEGATION_PREFIX_BYTES.length; index++) {
    if ((runtime[index] ?? 0) !== DELEGATION_PREFIX_BYTES[index]) {
      return false;
    }
  }
  return true;
}

/** The code of `address`, refused when it is a delegation designator. `subject` names the address in the refusal. */
async function codeWithoutDelegation(
  provider: Eip1193Provider,
  address: Address,
  blockTag: string,
  subject?: string,
): Promise<Hex> {
  const code = await readCode(provider, address, blockTag);
  if (hasDelegationPrefix(hexToBytes(code))) {
    const reason = code.startsWith(EIP7851_DELEGATION_PREFIX) ? "EIP-7851 delegation target refused (0xef0101)" : DELEGATION_REFUSED;
    throw new CommitmentError(
      subject === undefined ? reason : `${reason}: ${subject} (${address})`,
    );
  }
  return code;
}

/** Refuse any `0xef01` delegation prefix in raw code, including draft EIP-7851. Defaults to `latest`. */
export async function assertNotEip7702Delegated(
  provider: Eip1193Provider,
  address: BytesLike,
  blockTag?: string,
): Promise<void> {
  const rpc = requireProvider(provider);
  const target = toHex(address, "address", ADDRESS_LENGTH);
  await codeWithoutDelegation(rpc, target, requireBlockTag(blockTag, "blockTag"));
}

// ---------------------------------------------------------------------------------------------------------------
// ABI calls of the token standards.
// ---------------------------------------------------------------------------------------------------------------

/** The first four bytes of keccak256 of a function signature, refused unless they are the selector expected. */
function abiSelector(signature: string, expected: Hex): Hex {
  const selector = bytesToHex(keccak_256(utf8ToBytes(signature)).subarray(0, 4));
  if (selector !== expected) {
    throw new GlauxError(`the selector of ${signature} is ${selector}, expected ${expected}`);
  }
  return selector;
}

/** Selector of the ERC-20 `transfer(address,uint256)`. */
export const ERC20_TRANSFER_SELECTOR: Hex = abiSelector("transfer(address,uint256)", "0xa9059cbb");
/** Selector of the ERC-721 `safeTransferFrom(address,address,uint256)`. */
export const ERC721_SAFE_TRANSFER_FROM_SELECTOR: Hex = abiSelector(
  "safeTransferFrom(address,address,uint256)",
  "0x42842e0e",
);
/** Selector of the ERC-1155 `safeTransferFrom(address,address,uint256,uint256,bytes)`. */
export const ERC1155_SAFE_TRANSFER_FROM_SELECTOR: Hex = abiSelector(
  "safeTransferFrom(address,address,uint256,uint256,bytes)",
  "0xf242432a",
);

const ERC20_TRANSFER = hexToBytes(ERC20_TRANSFER_SELECTOR);
const ERC721_SAFE_TRANSFER_FROM = hexToBytes(ERC721_SAFE_TRANSFER_FROM_SELECTOR);
const ERC1155_SAFE_TRANSFER_FROM = hexToBytes(ERC1155_SAFE_TRANSFER_FROM_SELECTOR);
/** Offset of the `bytes` argument of the ERC-1155 transfer: the five head words. */
const ERC1155_DATA_OFFSET = 5 * WORD_LENGTH;

export function erc20TransferData(to: Address, amount: bigint): Hex {
  return bytesToHex(concatBytes(ERC20_TRANSFER, abiAddressWord(to, "to"), abiUintWord(amount, "amount")));
}

function erc721TransferData(from: Address, to: Address, tokenId: bigint): Hex {
  return bytesToHex(
    concatBytes(
      ERC721_SAFE_TRANSFER_FROM,
      abiAddressWord(from, "from"),
      abiAddressWord(to, "to"),
      abiUintWord(tokenId, "tokenId"),
    ),
  );
}

function erc1155TransferData(from: Address, to: Address, id: bigint, amount: bigint, data: Uint8Array): Hex {
  return bytesToHex(
    concatBytes(
      ERC1155_SAFE_TRANSFER_FROM,
      abiAddressWord(from, "from"),
      abiAddressWord(to, "to"),
      abiUintWord(id, "id"),
      abiUintWord(amount, "amount"),
      abiUintWord(ERC1155_DATA_OFFSET, "data.offset"),
      abiBytesTail(data, "data"),
    ),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// The sweep plan.
// ---------------------------------------------------------------------------------------------------------------

/** An ERC-20 balance to move: `amount` units of `token`, more than zero. */
export interface Erc20SweepTransfer {
  readonly token: BytesLike;
  readonly amount: UintLike;
}

/** An ERC-721 token to move. */
export interface Erc721SweepTransfer {
  readonly token: BytesLike;
  readonly tokenId: UintLike;
}

/** An ERC-1155 balance to move: `amount` units of the token `id`, more than zero. `data` defaults to no bytes. */
export interface Erc1155SweepTransfer {
  readonly token: BytesLike;
  readonly id: UintLike;
  readonly amount: UintLike;
  readonly data?: BytesLike;
}

/** What `planEoaSweep` plans. */
export interface PlanEoaSweepParams {
  /** The externally owned account that is swept: the sender of every transaction of the plan. */
  readonly eoa: BytesLike;
  /** The clone that receives the assets. It must be the account of `birth`. */
  readonly targetClone: BytesLike;
  /** The birth of the clone, with every proof of possession. */
  readonly birth: Encodable<BirthSegment>;
  /** The creation hash of the clones of the account implementation. One of `initHash` and `impl` is required. */
  readonly initHash?: BytesLike;
  /** The account implementation, from which the creation hash is computed. */
  readonly impl?: BytesLike;
  /**
   * The statement of the caller that `birth` is stored durably, in a backup or a descriptor it can read again. It
   * must be exactly `true`: nothing on a chain proves it, and without the birth nobody can anchor the clone.
   */
  readonly birthConfirmedPersisted?: boolean;
  /** Wei to send to the clone, zero or more. It defaults to zero, and zero plans no native transfer. */
  readonly nativeValueWei?: UintLike;
  readonly erc20Transfers?: readonly Erc20SweepTransfer[];
  readonly erc721Transfers?: readonly Erc721SweepTransfer[];
  readonly erc1155Transfers?: readonly Erc1155SweepTransfer[];
  /** A provider of the network the sweep is for. When given, the plan is checked against the chain. */
  readonly provider?: Eip1193Provider;
  /** The block that is read through `provider`. It defaults to `latest`. */
  readonly blockTag?: string;
}

/** One transaction of a sweep, to be signed and sent by the swept account. */
export interface EoaSweepTransaction {
  readonly from: Address;
  readonly to: Address;
  /** Wei sent with the transaction. */
  readonly value: bigint;
  readonly data: Hex;
}

/**
 * What a provider found at the address of the clone.
 *
 *   - `undeployed`: no code. The address is the one the birth gives, and the birth can create the account there.
 *   - `deployed_unanchored`: the clone runtime with a zero state word. The birth can initialize it.
 *   - `anchored`: the clone runtime of an initialized account.
 */
export type EoaSweepCloneStatus = "undeployed" | "deployed_unanchored" | "anchored";

/** An active delegation can authorize other asset movements until revoked. */
export type SweepSourceWarning = "DELEGATED_SOURCE";

/** Source code observed at the pinned block, or `unchecked` when no provider was supplied. */
export type SweepSource =
  | { readonly kind: "unchecked"; readonly warnings: readonly [] }
  | { readonly kind: "eoa"; readonly warnings: readonly [] }
  | { readonly kind: "eip7702"; readonly delegate: Address; readonly warnings: readonly [SweepSourceWarning] };

export type SweepSourceKind = SweepSource["kind"];

/** The transactions of a sweep and what was verified to write them. */
export interface EoaSweepPlan {
  readonly eoa: Address;
  /** The sweep leaves any EIP-7702 delegation active. Surface its warning before signing. */
  readonly source: SweepSource;
  readonly targetClone: Address;
  /** The commitment of the birth: the CREATE2 salt of the clone. */
  readonly commitment: Hex32;
  /** The creation hash that ties the commitment to `targetClone`. */
  readonly initHash: Hex32;
  /** Number of post-quantum fingerprints of the birth, 0 to 4. Fewer than two give no post-quantum authority. */
  readonly pqFingerprints: number;
  /** True when a provider was given and the chain was read. */
  readonly onchainChecked: boolean;
  /** What was found at `targetClone`, when a provider was given. */
  readonly cloneStatus?: EoaSweepCloneStatus;
  /** ERC-20 transfers, then ERC-721, then ERC-1155, each in the order given, then the native transfer. */
  readonly transactions: readonly EoaSweepTransaction[];
}

const PLAN_FIELDS = [
  "eoa",
  "targetClone",
  "birth",
  "initHash",
  "impl",
  "birthConfirmedPersisted",
  "nativeValueWei",
  "erc20Transfers",
  "erc721Transfers",
  "erc1155Transfers",
  "provider",
  "blockTag",
] as const;
const ERC20_FIELDS = ["token", "amount"] as const;
const ERC721_FIELDS = ["token", "tokenId"] as const;
const ERC1155_FIELDS = ["token", "id", "amount", "data"] as const;

/** Length of the hex text of one word. */
const WORD_HEX_LENGTH = 2 + 2 * WORD_LENGTH;
/** Length of the hex text of the answer of `module()`: an address word, an epoch word and a hash word. */
const MODULE_ANSWER_HEX_LENGTH = 2 + 2 * 3 * WORD_LENGTH;

interface Erc20Item {
  readonly name: string;
  readonly token: Address;
  readonly amount: bigint;
}

interface Erc721Item {
  readonly name: string;
  readonly token: Address;
  readonly tokenId: bigint;
}

interface Erc1155Item {
  readonly name: string;
  readonly token: Address;
  readonly id: bigint;
  readonly amount: bigint;
  readonly data: Uint8Array;
}

interface TransferEntry {
  readonly name: string;
  readonly fields: Fields;
}

function transferEntries(value: unknown, name: string, allowed: readonly string[], owner: string): TransferEntry[] {
  if (value === undefined) {
    return [];
  }
  if (!Array.isArray(value)) {
    throw new CodecError(`${name} must be an array`);
  }
  return value.map((entry: unknown, index) => {
    const entryName = `${name}[${index}]`;
    const fields = requireRecord(entry, entryName);
    requireKnownFields(fields, allowed, entryName, owner);
    return { name: entryName, fields };
  });
}

function positiveUint(value: unknown, name: string): bigint {
  const amount = toUint(value, 256, name);
  if (amount === 0n) {
    throw new CodecError(`${name} must be greater than zero`);
  }
  return amount;
}

function tokenAddress(value: unknown, name: string, eoa: Address, clone: Address): Address {
  const token = toHex(value, name, ADDRESS_LENGTH);
  if (token === ZERO_ADDRESS) {
    throw new CodecError(`${name} must not be the zero address`);
  }
  if (token === eoa || token === clone) {
    throw new CommitmentError(`${name} must be a token contract: it is the swept account or its target`);
  }
  return token;
}

/**
 * Check a canonical birth as the account at `account` checks it at its initialization, and return the number of its
 * post-quantum fingerprints.
 *
 * A zero salt, the first PQ epoch exactly when there is a fingerprint, no fingerprint at two positions, one proof
 * per slot, each key seated at its own slot, no zero address, no key material at two slots, every curve proof of
 * possession and every post-quantum proof of possession. Any failure is a `CommitmentError`.
 */
function requireAcceptedBirth(account: Address, birth: BirthSegment, commitment: Hex32): number {
  const opening = birth.opening;
  const fingerprints = opening.keyIds.filter((id) => id !== ZERO_WORD);
  if (opening.pqEpoch !== (fingerprints.length === 0 ? 0 : 1)) {
    throw new CommitmentError("params.birth.opening.pqEpoch must be 1 with a fingerprint and 0 without");
  }
  if (new Set(fingerprints).size !== fingerprints.length) {
    throw new CommitmentError("params.birth.opening.keyIds holds one fingerprint at two positions");
  }
  const refused = birthRejection(account, birth);
  if (refused !== undefined) {
    throw new CommitmentError(`the account ${account} refuses params.birth: ${refused}`);
  }
  if (birth.pqProofs.length !== fingerprints.length) {
    throw new CommitmentError("params.birth.pqProofs must hold one proof per fingerprint");
  }
  for (const proof of birth.pqProofs) {
    const id = opening.keyIds[proof.index];
    if (
      id === undefined ||
      id === ZERO_WORD ||
      !verifyPqSig(birthpqDigest(account, commitment, proof.index, id), id, proof)
    ) {
      throw new CommitmentError(`the account ${account} refuses params.birth: BIRTH_BAD_PQ_PROOF`);
    }
  }
  return fingerprints.length;
}

/** The source requires an exact designator. The stricter target guard rejects even a delegation prefix. */
function classifySweepSource(code: Hex): SweepSource {
  if (code === "0x") {
    return { kind: "eoa", warnings: Object.freeze([] as const) };
  }
  const designator = parseDelegationDesignator(code);
  if (designator.kind === "eip7851") {
    throw new CommitmentError("params.eoa has retired ECDSA authority (0xef0101): the retired key cannot sign a legacy EOA sweep");
  }
  if (code.startsWith(EIP7851_DELEGATION_PREFIX)) {
    throw new CommitmentError("params.eoa has a malformed EIP-7851 delegation designator (0xef0101)");
  }
  if (code === `${EIP7702_DELEGATION_PREFIX}${ZERO_ADDRESS.slice(2)}`) {
    throw new CommitmentError("Invalid delegation target");
  }
  if (designator.kind !== "eip7702") {
    throw new CommitmentError("params.eoa has code: it is not an externally owned account");
  }
  return { kind: "eip7702", delegate: designator.delegate, warnings: Object.freeze(["DELEGATED_SOURCE"] as const) };
}

async function inspectModule(provider: Eip1193Provider, address: Address, hash: Hex32, blockTag: string): Promise<void> {
  if (address === ZERO_ADDRESS) {
    if (hash !== ZERO_WORD) throw new CommitmentError("An absent module must have a zero code hash");
    return;
  }
  const code = await codeWithoutDelegation(provider, address, blockTag, "the module of params.targetClone");
  if (checkModuleCode(code) !== hash) throw new CommitmentError("Module runtime code hash mismatch");
}

/** Read what stands at the address of the clone and refuse anything that is not the clone or the place for it. */
async function inspectClone(
  provider: Eip1193Provider,
  clone: Address,
  initHashValue: Hex32,
  opening: BirthSegment["opening"],
  blockTag: string,
): Promise<EoaSweepCloneStatus> {
  async function pending(status: "undeployed" | "deployed_unanchored") {
    if ("initialModule" in opening) {
      await inspectModule(provider, opening.initialModule, opening.initialModuleCodeHash, blockTag);
    }
    return status;
  }
  const code = await codeWithoutDelegation(provider, clone, blockTag, "params.targetClone");
  if (code === "0x") {
    return pending("undeployed");
  }
  if (!matchesClone(code, initHashValue)) {
    throw new CommitmentError("the code at params.targetClone is not the clone of the account implementation");
  }

  const stateAnswer = await tryEthCall(provider, { to: clone, data: ABI_STATE }, blockTag);
  if (!stateAnswer.ok || stateAnswer.data.length !== WORD_HEX_LENGTH) {
    throw new GlauxError("params.targetClone did not answer state() with one word");
  }
  if (stateAnswer.data === ZERO_WORD) {
    return pending("deployed_unanchored");
  }
  const state = decodeStateWord(stateAnswer.data);
  // A locked account, an upgraded one and one with a reserved bit set are not accounts that spend normally.
  if (!state.anchored || state.lock || state.upgraded || state.reserved !== 0) {
    throw new CommitmentError("the state of params.targetClone is not that of an initialized account");
  }

  const moduleAnswer = await tryEthCall(provider, { to: clone, data: ABI_MODULE }, blockTag);
  if (!moduleAnswer.ok || moduleAnswer.data.length !== MODULE_ANSWER_HEX_LENGTH) {
    throw new GlauxError("params.targetClone did not answer module() with three words");
  }
  const moduleData = hexToBytes(moduleAnswer.data, "module");
  const moduleWord = moduleData.subarray(0, WORD_LENGTH);
  const padding = moduleWord.subarray(0, WORD_LENGTH - ADDRESS_LENGTH);
  if (padding.some((byte) => byte !== 0)) {
    throw new GlauxError("params.targetClone did not answer module() with an address");
  }
  const moduleAddress = bytesToHex(moduleWord.subarray(WORD_LENGTH - ADDRESS_LENGTH));
  const moduleHash = bytesToHex(moduleData.subarray(2 * WORD_LENGTH));
  await inspectModule(provider, moduleAddress, moduleHash, blockTag);
  return "anchored";
}

/** Structural checks shared by planning and confirmation at one pinned block. */
export async function inspectSweep(
  provider: Eip1193Provider, blockTag: string, opening: BirthSegment["opening"],
  { eoa, targetClone, initHash, transactions }: Pick<EoaSweepPlan, "eoa" | "targetClone" | "initHash" | "transactions">,
) {
  const source = classifySweepSource(await readCode(provider, eoa, blockTag));
  const cloneStatus = await inspectClone(provider, targetClone, initHash, opening, blockTag);
  const checked = new Set<Address>();
  for (const { to } of transactions) {
    if (to === targetClone || checked.has(to)) continue;
    checked.add(to);
    const code = await codeWithoutDelegation(provider, to, blockTag, "token");
    if (code === "0x") throw new CommitmentError(`Token ${to} has no code: a transfer would succeed and move nothing`);
  }
  return { source, cloneStatus };
}

/**
 * Plan the transactions by which an externally owned account moves its assets to its account clone.
 *
 * Nothing is sent and nothing is signed: the result lists transactions `{ from, to, value, data }` for the swept
 * account to sign, in this order: every ERC-20 `transfer(address,uint256)`, every ERC-721
 * `safeTransferFrom(address,address,uint256)`, every ERC-1155
 * `safeTransferFrom(address,address,uint256,uint256,bytes)`, then the native transfer when `nativeValueWei` is not
 * zero. The native transfer is last because the earlier transactions spend the same balance on gas. The plan does
 * not price gas: `nativeValueWei` must leave what the swept account still has to pay.
 *
 * No plan is written unless all of this holds:
 *
 *   - `params` is an object with no unknown field, and so is every transfer (`CodecError`);
 *   - `birthConfirmedPersisted` is exactly `true` (`CommitmentError`, or `CodecError` when it is not a boolean);
 *   - one of `initHash` and `impl` is given, and they agree when both are;
 *   - `targetClone` is `create2Address(birthCommitment(birth), initHash)` (`CommitmentError`);
 *   - `birth` is one the clone accepts: the grammar of a birth segment, a zero salt, the first PQ epoch exactly when
 *     it has a fingerprint, distinct fingerprints, distinct keys seated at their slots, and every curve and
 *     post-quantum proof of possession valid for `targetClone` (`CommitmentError`, or `CodecError` for the grammar).
 *
 * A birth may hold any number of fingerprints from 0 to 4, as the account allows. `pqFingerprints` reports it: an
 * account with fewer than two has no post-quantum authority.
 *
 * With `provider`, the chain is read at `blockTag` and the plan is refused when:
 *
 *   - the code of `targetClone`, a token contract or the clone's module has the `0xef01` delegation prefix;
 *   - `eoa` has nonempty code other than an exact EIP-7702 designator with a nonzero delegate;
 *   - `targetClone` has code that is not the clone of the implementation, or a state that is neither untouched nor
 *     that of an initialized account that is not locked and not upgraded;
 *   - the active module or a pending native PQ birth module has empty code or a different runtime hash;
 *   - a token contract has no code: a call to it would succeed and move nothing.
 *
 * A delegated source carries the `DELEGATED_SOURCE` warning. The delegation remains active and can authorize
 * other asset movements until revoked. The plan adds no delegate calls, authorization lists or revocations.
 *
 * Without `provider`, `source.kind` is `unchecked`, `onchainChecked` is `false` and the caller answers for chain state.
 * The provider must serve the network the sweep is for: its chain id is not checked here.
 */
export async function planEoaSweep(params: PlanEoaSweepParams): Promise<EoaSweepPlan> {
  const fields = requireRecord(params, "params");
  requireKnownFields(fields, PLAN_FIELDS, "params", "the parameters of planEoaSweep");

  const eoa = toHex(fields["eoa"], "params.eoa", ADDRESS_LENGTH);
  const targetClone = toHex(fields["targetClone"], "params.targetClone", ADDRESS_LENGTH);
  if (eoa === ZERO_ADDRESS) {
    throw new CodecError("params.eoa must not be the zero address");
  }
  if (targetClone === ZERO_ADDRESS) {
    throw new CodecError("params.targetClone must not be the zero address");
  }
  if (eoa === targetClone) {
    throw new CommitmentError("params.targetClone must not be the swept account");
  }
  const initHashValue = resolveInitHash(fields["initHash"], fields["impl"], "params");
  if (initHashValue === undefined) {
    throw new CodecError("params.initHash or params.impl is required: it ties the birth to params.targetClone");
  }
  const nativeValueWei =
    fields["nativeValueWei"] === undefined ? 0n : toUint(fields["nativeValueWei"], 256, "params.nativeValueWei");
  const requestedTag = requireBlockTag(fields["blockTag"], "params.blockTag");
  const provider = fields["provider"] === undefined ? undefined : requireProvider(fields["provider"]);

  const erc20: Erc20Item[] = transferEntries(
    fields["erc20Transfers"],
    "params.erc20Transfers",
    ERC20_FIELDS,
    "an ERC-20 transfer",
  ).map((entry) => ({
    name: entry.name,
    token: tokenAddress(entry.fields["token"], `${entry.name}.token`, eoa, targetClone),
    amount: positiveUint(entry.fields["amount"], `${entry.name}.amount`),
  }));
  const erc721: Erc721Item[] = transferEntries(
    fields["erc721Transfers"],
    "params.erc721Transfers",
    ERC721_FIELDS,
    "an ERC-721 transfer",
  ).map((entry) => ({
    name: entry.name,
    token: tokenAddress(entry.fields["token"], `${entry.name}.token`, eoa, targetClone),
    tokenId: toUint(entry.fields["tokenId"], 256, `${entry.name}.tokenId`),
  }));
  const erc1155: Erc1155Item[] = transferEntries(
    fields["erc1155Transfers"],
    "params.erc1155Transfers",
    ERC1155_FIELDS,
    "an ERC-1155 transfer",
  ).map((entry) => ({
    name: entry.name,
    token: tokenAddress(entry.fields["token"], `${entry.name}.token`, eoa, targetClone),
    id: toUint(entry.fields["id"], 256, `${entry.name}.id`),
    amount: positiveUint(entry.fields["amount"], `${entry.name}.amount`),
    // The bytes of the caller are copied: the plan must not change with a buffer the caller still holds.
    data:
      entry.fields["data"] === undefined
        ? new Uint8Array(0)
        : new Uint8Array(toBytes(entry.fields["data"], `${entry.name}.data`)),
  }));
  const seenTokens = new Set<string>();
  for (const item of erc721) {
    const key = `${item.token}:${item.tokenId}`;
    if (seenTokens.has(key)) {
      throw new CodecError(`${item.name} repeats an ERC-721 token of the plan: its second transfer would revert`);
    }
    seenTokens.add(key);
  }

  const persisted = fields["birthConfirmedPersisted"];
  if (persisted !== undefined && typeof persisted !== "boolean") {
    throw new CodecError("params.birthConfirmedPersisted must be a boolean");
  }
  if (persisted !== true) {
    throw new CommitmentError(
      "params.birthConfirmedPersisted must be true: store the birth of the clone durably before any asset is sent to it",
    );
  }

  // The birth is held in its canonical form from here on: hex text that no buffer of the caller can change.
  const birth = decodeBirthSegment(
    encodeBirthSegment(requireRecord(fields["birth"], "params.birth") as unknown as Encodable<BirthSegment>),
  );
  requireBirthProtocol(initHashValue, birth.opening.n === 0);
  const commitment = birthCommitment(birth);
  if (create2Address(commitment, initHashValue) !== targetClone) {
    throw new CommitmentError("params.targetClone is not the address that the commitment of params.birth gives");
  }
  const pqFingerprints = requireAcceptedBirth(targetClone, birth, commitment);

  const transactions: EoaSweepTransaction[] = [];
  for (const item of erc20) {
    transactions.push({ from: eoa, to: item.token, value: 0n, data: erc20TransferData(targetClone, item.amount) });
  }
  for (const item of erc721) {
    transactions.push({
      from: eoa,
      to: item.token,
      value: 0n,
      data: erc721TransferData(eoa, targetClone, item.tokenId),
    });
  }
  for (const item of erc1155) {
    transactions.push({
      from: eoa,
      to: item.token,
      value: 0n,
      data: erc1155TransferData(eoa, targetClone, item.id, item.amount, item.data),
    });
  }
  if (nativeValueWei !== 0n) {
    transactions.push({ from: eoa, to: targetClone, value: nativeValueWei, data: "0x" });
  }

  let source: SweepSource = { kind: "unchecked", warnings: Object.freeze([] as const) };
  let cloneStatus: EoaSweepCloneStatus | undefined;
  if (provider !== undefined) {
    const blockTag = await pinBlockTag(provider, requestedTag);
    ({ source, cloneStatus } = await inspectSweep(provider, blockTag, birth.opening, {
      eoa, targetClone, initHash: initHashValue, transactions,
    }));
  }

  const plan: Mutable<EoaSweepPlan> = {
    eoa,
    source: Object.freeze(source),
    targetClone,
    commitment,
    initHash: initHashValue,
    pqFingerprints,
    onchainChecked: provider !== undefined,
    transactions: Object.freeze(transactions.map((transaction) => Object.freeze(transaction))),
  };
  if (cloneStatus !== undefined) {
    plan.cloneStatus = cloneStatus;
  }
  return Object.freeze(plan);
}
