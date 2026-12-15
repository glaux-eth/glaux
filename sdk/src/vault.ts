// SPDX-License-Identifier: MIT

import { keccak_256 } from "@noble/hashes/sha3";
import { type Address, type Hex32, type UintLike, assertHex, bytesToHex, toUint, utf8ToBytes } from "./bytes.js";
import {
  type BirthCurveProof, type PqBirthOpening, type PqSig, decodeBirthSegment, decodeUpdateBlock, encodeBirthSegment,
  hashOpeningCommitment,
} from "./codec/index.js";
import {
  assertPqBirthKeyIds, computePqBirthCommitment, create2Address, keyId, moduleConfigSubject,
  predictPqBirthAddress, slotHash,
} from "./commitment.js";
import { KIND_SECP256K1_EIP712, OP_INIT_RESERVE, OP_SET_MODULE, PQ_SLOTS, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { type DeploymentManifest, deploymentInitHash, loadDeploymentManifest, requireBirthProtocol } from "./deployments.js";
import { birthStructHash, birthpqDigest, configDigest, pqcertDigest } from "./digests.js";
import { CodecError, CommitmentError, GlauxError } from "./errors.js";
import { assertNoCorrelatedRpIds } from "./guards/rpId.js";
import { type JournalStore, InMemoryJournalStore, guardBeforeSign } from "./journal.js";
import {
  type EoaSweepPlan, type EoaSweepTransaction, type PlanEoaSweepParams, inspectSweep, planEoaSweep,
} from "./migration.js";
import {
  type BirthRecord, type RecoveryDescriptor, DESCRIPTOR_SCHEMA,
  parseRecoveryDescriptor, serializeRecoveryDescriptor, validateRecoveryDescriptor, validatedRecoveryTimeline,
} from "./recovery/descriptor.js";
import { type MultichainCopyStatus, type MultichainFanoutPlan, planMultichainFanout } from "./recovery/fanout.js";
import { type CurveSigner, type Eip1193Provider, type SlhSigner, Eip1193TypedDataSigner } from "./signers/index.js";
import {
  matchesClone, pinBlockTag, readCode, requireChainId, requireKnownFields, requireProvider, requireRecord,
  rpcData, rpcQuantity, rpcRead, toQuantity,
} from "./support.js";

/** Resolve save only after durable commit. Load must independently read the stored descriptor. */
export interface VaultPersistence {
  save(address: Address, descriptor: string): Promise<void> | void;
  load(address: Address): Promise<string | null | undefined> | string | null | undefined;
}

export type VaultConnectOptions = {
  readonly chainId: UintLike;
  readonly manifest: DeploymentManifest;
  readonly allowNonCanonical?: boolean;
  readonly persistence?: VaultPersistence;
  readonly journal?: JournalStore;
} & (
  | { readonly provider: Eip1193Provider; readonly account?: Address; readonly rpc?: never; readonly signer?: never }
  | { readonly rpc: Eip1193Provider; readonly account: Address; readonly signer: CurveSigner; readonly provider?: never }
);

export type VaultPolicy = {
  /** Classical birth may omit the reserve only when this flag is absent or false. */
  readonly requirePqAuthority?: boolean;
} & (
  | { readonly mode: "classical"; readonly seats: readonly CurveSigner[]; readonly pqSigners?: readonly SlhSigner[] }
  /** A native PQ account has no classical seats. Explicitly identify the wallet funding it. */
  | { readonly mode: "pq"; readonly sourceAccount: Address; readonly pqSigners: readonly SlhSigner[] }
);

export interface PreparedVault {
  readonly address: Address;
  readonly commitment: Hex32;
  readonly birthRecord: BirthRecord;
  readonly descriptor: RecoveryDescriptor;
  readonly pqStatus: "pq-active" | "pq-reserve" | "classical-only";
}

export interface VaultSweepParams extends Pick<PlanEoaSweepParams, "erc20Transfers" | "erc721Transfers" | "erc1155Transfers"> {
  /** Sweep the remaining balance last, reserving gas for every transaction at this fee cap. */
  readonly native?: {
    readonly maxFeePerGasWei: UintLike;
    /** Total additional reserve across the remaining transactions, including rollup L1 data fees. */
    readonly extraReserveWei?: UintLike;
  };
  /** After reconnecting, exclude successful steps before estimating the remaining gas. */
  readonly completed?: readonly Hex32[];
}

export interface VaultSweepPlan extends EoaSweepPlan {
  readonly kind: "sweep";
  readonly chainId: bigint;
  readonly sourceFingerprint: Hex32;
  readonly gasReserveWei: bigint;
  /** Fixed buffer included once in the gas reserve while the native transfer is pending. */
  readonly extraReserveWei: bigint;
  /** Fee cap behind the reserve. Sign every transaction with `maxFeePerGas` at or below it. */
  readonly maxFeePerGasWei: bigint;
  /** Gas limit for each transaction, parallel to `transactions`. Empty when no native remainder is swept. */
  readonly gasLimits: readonly bigint[];
  readonly stepIds: readonly Hex32[];
}

export interface VaultFanoutParams {
  readonly targets: readonly MultichainCopyStatus[];
  /** A later signed history with the same deployment and exact birth. */
  readonly descriptor?: RecoveryDescriptor;
}

export interface VaultFanoutPlan extends MultichainFanoutPlan {
  readonly kind: "fanout";
  readonly commitment: Hex32;
  /** One receipt per target, recorded only once all its actions have succeeded. */
  readonly stepIds: readonly Hex32[];
}

type Plan = VaultSweepPlan | VaultFanoutPlan;
export interface VaultSavedState<T extends Plan = Plan> {
  /** Use the original plan or rebuild it from the same intent after reconnecting. */
  readonly plan: T;
  /**
   * Record a fanout step only after checking every action. For unanchored copies confirm non-empty
   * GlauxEntry code before initialization. Verify Configured, KeyChanged or PqChanged logs as applicable
   * or read state() and pqRoot() after execution. Receipt status 1 alone is insufficient.
   */
  readonly completed: readonly Hex32[];
}

function fingerprint(...fields: readonly unknown[]): Hex32 {
  return bytesToHex(keccak_256(utf8ToBytes(JSON.stringify(fields, (_k, v) => (typeof v === "bigint" ? `${v}n` : v)))));
}

function pendingSteps(ids: readonly Hex32[], completed: readonly Hex32[]) {
  const known = new Set(ids);
  if (!Array.isArray(completed) || completed.some(id => !known.has(id))) {
    throw new CommitmentError("Receipt does not match the plan");
  }
  const done = new Set(completed);
  return (_: unknown, i: number) => !done.has(ids[i]!);
}

function addressOf(value: unknown): Address {
  const account = assertHex(rpcData(value, "account"), "account", 20);
  if (account === ZERO_ADDRESS) throw new CommitmentError("The wallet account cannot be zero");
  return account;
}

async function checkChain(provider: Eip1193Provider, expected: bigint): Promise<void> {
  if (rpcQuantity(await rpcRead(provider, "eth_chainId", []), "eth_chainId") !== expected) {
    throw new GlauxError("Unexpected provider chainId");
  }
}

async function activeAccount(provider: Eip1193Provider, request = false): Promise<Address> {
  let accounts = await rpcRead(provider, "eth_accounts", []);
  if (request && Array.isArray(accounts) && accounts.length === 0) {
    accounts = await rpcRead(provider, "eth_requestAccounts", []);
  }
  if (!Array.isArray(accounts) || accounts.length === 0) throw new GlauxError("No active wallet account");
  return addressOf(accounts[0]);
}

// Only freeze SDK-owned records and arrays of canonical primitives.
function freeze<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function checkSeats(keys: readonly { kind: number; key: Address }[], account: Address): void {
  if (keys.length !== 3 && keys.length !== 4) throw new CommitmentError("Expected three or four classical seats");
  if (!keys.some(k => k.kind === KIND_SECP256K1_EIP712 && k.key === account)) {
    throw new CommitmentError("Missing connected EIP-712 wallet seat");
  }
  if (keys.some(k => k.key === ZERO_ADDRESS) || new Set(keys.map(k => k.key)).size !== keys.length) {
    throw new CommitmentError("Duplicate or zero classical key material");
  }
}

async function nativeBudget(
  provider: Eip1193Provider, transactions: readonly EoaSweepTransaction[], cap: bigint, extraReserveWei: bigint, block: string,
) {
  const price = rpcQuantity(await rpcRead(provider, "eth_gasPrice", []), "eth_gasPrice");
  if (cap === 0n || cap < price) throw new GlauxError("Gas fee cap below current gas price or zero");
  const balance = rpcQuantity(await rpcRead(provider, "eth_getBalance", [transactions[0]!.from, block]), "eth_getBalance");
  let reserve = extraReserveWei;
  const gas: bigint[] = [];
  for (const tx of transactions) {
    const call = { ...tx, value: toQuantity(tx.value) };
    const estimate = rpcQuantity(await rpcRead(provider, "eth_estimateGas", [call, block]), "eth_estimateGas");
    if (estimate === 0n) throw new GlauxError("Invalid zero gas estimate");
    gas.push(estimate);
    reserve += estimate * cap;
  }
  if (balance <= reserve) throw new GlauxError("Insufficient balance after gas reserve");
  return { reserve, balance, available: balance - reserve, gas };
}

/** Bind signed history to journal positions independently of transport encoding. */
async function bindHistory(journal: JournalStore, descriptor: RecoveryDescriptor): Promise<void> {
  if (!descriptor.updates.length && !descriptor.pq_changes.length) return;
  const { timeline } = validatedRecoveryTimeline(descriptor);
  const account = descriptor.account;
  for (const [i, { record, state }] of timeline.entries()) {
    if (!record) continue;
    if ("block_bytes" in record) {
      const block = decodeUpdateBlock(record.block_bytes);
      const subject = "newKey" in block ? slotHash(block.newKey.kind, block.newKey.key)
        : block.op === OP_INIT_RESERVE ? state.pqRoot
        : block.op === OP_SET_MODULE ? moduleConfigSubject(block) : ZERO_WORD;
      const updateNonce = record.update_nonce;
      const payloadHash = configDigest(account, updateNonce, block.op, block.index, subject, block.newSalt);
      await guardBeforeSign(journal, { kind: "update", account, updateNonce, payloadHash }, () => {});
    } else {
      const oldPqRoot = timeline[i - 1]!.state.pqRoot;
      const payloadHash = pqcertDigest(account, oldPqRoot, state.pqRoot);
      await guardBeforeSign(journal, { kind: "pqCert", account, oldPqRoot, payloadHash }, () => {});
    }
  }
}

/**
 * One active birth per connection. Only prepare requests signatures. No method submits transactions.
 * On rollups such as OP Stack, pass an L1 data-fee buffer in native.extraReserveWei for the entire sweep,
 * for example the sum of GasPriceOracle.getL1Fee estimates with headroom.
 */
export class GlauxVault {
  readonly #provider: Eip1193Provider;
  readonly #wallet: boolean;
  readonly #manifest: DeploymentManifest;
  readonly #storage: VaultPersistence | undefined;
  readonly #journal: JournalStore;
  #prepared?: PreparedVault;
  #verified = false;
  #persisted = false;
  #plans = new WeakMap<Plan, bigint>();

  private constructor(
    options: VaultConnectOptions, readonly chainId: bigint, readonly walletAddress: Address, readonly signer: CurveSigner,
  ) {
    this.#provider = options.provider ?? options.rpc;
    this.#wallet = options.provider !== undefined;
    this.#manifest = loadDeploymentManifest(options.manifest, { allowNonCanonical: options.allowNonCanonical === true });
    this.#storage = options.persistence;
    this.#journal = options.journal ?? new InMemoryJournalStore();
    Object.freeze(this);
  }

  static async connect(options: VaultConnectOptions): Promise<GlauxVault> {
    const chainId = requireChainId(options.chainId, "chainId");
    const wallet = options.provider !== undefined;
    if (wallet === (options.rpc !== undefined)) throw new CodecError("Supply either provider or rpc");
    const provider = requireProvider(options.provider ?? options.rpc);
    await checkChain(provider, chainId);
    const account = wallet ? await activeAccount(provider, true) : addressOf(options.account);
    if (options.account !== undefined && addressOf(options.account) !== account) {
      throw new GlauxError("Unexpected active wallet account");
    }
    const signer = wallet ? new Eip1193TypedDataSigner(account, provider) : options.signer;
    if (signer?.kind !== KIND_SECP256K1_EIP712 || signer.key !== account) {
      throw new CommitmentError("Expected a kind 4 signer for the connected account");
    }
    const vault = new GlauxVault(options, chainId, account, signer);
    await vault.#checkConnection();
    return vault;
  }

  async #checkConnection(): Promise<void> {
    await checkChain(this.#provider, this.chainId);
    const account = this.#wallet ? await activeAccount(this.#provider) : this.signer.key;
    if (account !== this.walletAddress || this.signer.key !== account || this.signer.kind !== KIND_SECP256K1_EIP712) {
      throw new GlauxError("Connected wallet account changed");
    }
  }

  get birthPersisted(): boolean { return this.#persisted; }

  async prepare(policy: VaultPolicy): Promise<PreparedVault> {
    const fields = requireRecord(policy, "policy");
    const native = policy.mode === "pq";
    requireKnownFields(fields, ["mode", "pqSigners", "requirePqAuthority",
      native ? "sourceAccount" : "seats"], "policy", "a vault policy");
    if (!native && policy.mode !== "classical") throw new CodecError("Unknown birth mode");
    if (policy.requirePqAuthority !== undefined && typeof policy.requirePqAuthority !== "boolean") {
      throw new CodecError("requirePqAuthority must be boolean");
    }
    if (native && addressOf(policy.sourceAccount) !== this.walletAddress) {
      throw new CommitmentError("PQ funding account differs from connected wallet");
    }
    const init_hash = deploymentInitHash(this.#manifest);
    const protocol_version = requireBirthProtocol(init_hash, native);
    const seats = native ? [] : policy.seats;
    const pq = policy.pqSigners === undefined ? [] : policy.pqSigners;
    if (!Array.isArray(seats) || !Array.isArray(pq) || pq.length > PQ_SLOTS) throw new CodecError("Invalid signer list");
    const curves = Array.from(seats, (s: CurveSigner) => {
      const { kind, key } = s;
      const subject = slotHash(kind, key);
      if (s.slotHash !== subject) throw new CommitmentError("Incorrect seat hash");
      return { kind, key, subject, signer: key === this.walletAddress ? this.signer : s };
    });
    if (!native) checkSeats(curves, this.walletAddress);
    const keys = Array.from(pq, (signer: SlhSigner) => {
      const { pk, keyId: id } = signer;
      if (pk === ZERO_WORD || id === ZERO_WORD || keyId(pk) !== id) throw new CommitmentError("Invalid PQ fingerprint");
      return { signer, pk, id };
    });
    const keyIds = Array.from({ length: PQ_SLOTS }, (_, i) => keys[i]?.id ?? ZERO_WORD);
    if (native || keys.length || policy.requirePqAuthority) assertPqBirthKeyIds(keyIds);
    const base = { keyIds, salt: ZERO_WORD, pqEpoch: keys.length ? 1 : 0 };
    const { addresses, deployer } = this.#manifest;
    const pqOpening: PqBirthOpening = { ...base, n: 0, slotHashes: [], initialModule: ZERO_ADDRESS,
      initialModuleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD };
    const opening = native ? pqOpening : { ...base, n: curves.length, slotHashes: curves.map(s => s.subject) };
    const commitment = native ? computePqBirthCommitment(pqOpening) : hashOpeningCommitment(opening);
    const account = native ? predictPqBirthAddress(pqOpening, init_hash) : create2Address(commitment, init_hash);

    await this.#checkConnection();
    const curveProofs: BirthCurveProof[] = [];
    for (const [index, { signer, subject, kind, key }] of curves.entries()) {
      const sig = await signer.signProof(account, birthStructHash(commitment, index, subject), {
        primaryType: "GlauxBirth", message: { config: commitment, index, subject },
      });
      curveProofs.push({ key: { kind, key }, sig });
    }
    const pqProofs: PqSig[] = [];
    for (const [index, { signer, pk, id }] of keys.entries()) {
      pqProofs.push({ index, pk, sig: await signer.signDigest(birthpqDigest(account, commitment, index, id)) });
    }
    const segment_bytes = bytesToHex(encodeBirthSegment({ opening, curveProofs, pqProofs }));
    return this.#install({
      schema: DESCRIPTOR_SCHEMA, protocol_version, account,
      deployment: { deployer, init_hash, implementation: addresses.I, entry: addresses.Entry,
        p256_soft: addresses.F, slh_verifier: addresses.V, checks: addresses.C, cold: addresses.R },
      birth: { commitment, segment_bytes, anchor: null }, updates: [], pq_changes: [], snapshots: [],
    });
  }

  #install(descriptor: RecoveryDescriptor): PreparedVault {
    validateRecoveryDescriptor(descriptor, { trustedManifest: this.#manifest });
    const { opening, curveProofs, pqProofs } = decodeBirthSegment(descriptor.birth.segment_bytes);
    if (opening.n) checkSeats(curveProofs.map(p => p.key), this.walletAddress);
    if (opening.n === 0 || pqProofs.length) assertPqBirthKeyIds(opening.keyIds);
    assertNoCorrelatedRpIds(curveProofs.map(({ sig }, index) => ({ index, ...sig })));
    this.#reset();
    this.#prepared = freeze<PreparedVault>({
      address: descriptor.account, commitment: descriptor.birth.commitment, birthRecord: descriptor.birth, descriptor,
      pqStatus: opening.n === 0 ? "pq-active" : pqProofs.length ? "pq-reserve" : "classical-only",
    });
    return this.#prepared;
  }

  #reset(): void {
    this.#plans = new WeakMap();
    this.#verified = this.#persisted = false;
  }

  async verify(prepared: PreparedVault): Promise<void> {
    this.#reset();
    if (prepared !== this.#prepared || !prepared) throw new CommitmentError("Unexpected prepared vault");
    const generation = this.#plans;
    validateRecoveryDescriptor(prepared.descriptor, { trustedManifest: this.#manifest });
    const hash = deploymentInitHash(this.#manifest);
    if (prepared.address !== create2Address(prepared.commitment, hash) ||
        prepared.commitment !== prepared.birthRecord.commitment || prepared.address !== prepared.descriptor.account) {
      throw new CommitmentError("Divergent CREATE2 address or commitment");
    }
    await this.#checkConnection();
    const code = await readCode(this.#provider, prepared.address, "latest");
    if (code !== "0x" && !matchesClone(code, hash)) throw new CommitmentError("Unexpected clone runtime");
    if (generation !== this.#plans) throw new GlauxError("Vault changed during verification");
    this.#verified = true;
  }

  /** Reopen by independently retained address without prompting for new birth signatures. */
  async restore(address: Address): Promise<PreparedVault> {
    const text = await this.#storage?.load(address);
    if (!text) throw new GlauxError("Stored descriptor unavailable");
    const descriptor = parseRecoveryDescriptor(text);
    if (descriptor.account !== address) throw new CommitmentError("Stored account mismatch");
    const prepared = this.#install(descriptor);
    await this.verify(prepared);
    await this.persist(prepared);
    return prepared;
  }

  async persist(prepared: PreparedVault): Promise<void> {
    if (!this.#verified || prepared !== this.#prepared) throw new CommitmentError("Verify the prepared vault first");
    this.#persisted = false;
    const generation = this.#plans = new WeakMap<Plan, bigint>();
    if (!this.#storage) throw new GlauxError("A durable descriptor store is required");
    const text = serializeRecoveryDescriptor(prepared.descriptor);
    const existing = await this.#storage.load(prepared.address);
    // Treat both null and undefined as a miss so localStorage-style stores work.
    if (existing != null && existing !== text) throw new CommitmentError("Refusing to overwrite another descriptor");
    if (existing == null) await this.#storage.save(prepared.address, text);
    if (await this.#storage.load(prepared.address) !== text || generation !== this.#plans) {
      throw new GlauxError("Descriptor persistence could not be verified");
    }
    this.#persisted = true;
  }

  async #ready(): Promise<PreparedVault> {
    const prepared = this.#prepared;
    const generation = this.#plans;
    if (!prepared || !this.#verified || !this.#persisted) throw new CommitmentError("Verify and persist the birth first");
    await this.#checkConnection();
    if (await this.#storage?.load(prepared.address) !== serializeRecoveryDescriptor(prepared.descriptor)) {
      this.#reset();
      throw new CommitmentError("Stored descriptor changed");
    }
    if (generation !== this.#plans) throw new GlauxError("Vault changed during planning");
    return prepared;
  }

  /** Plan transactions signed by the connected EOA. A source with retired ECDSA authority is refused. */
  async planSweep(params: VaultSweepParams): Promise<VaultSweepPlan> {
    requireKnownFields(requireRecord(params, "params"), ["erc20Transfers", "erc721Transfers", "erc1155Transfers", "native", "completed"],
      "params", "a vault sweep");
    const { native, completed = [], ...transfers } = params;
    let cap = 0n;
    let extraReserveWei = 0n;
    if (native !== undefined) {
      const nativeObj = requireRecord(native, "params.native");
      requireKnownFields(nativeObj, ["maxFeePerGasWei", "extraReserveWei"], "params.native", "native sweep options");
      cap = toUint(nativeObj.maxFeePerGasWei, 256, "params.native.maxFeePerGasWei");
      const extra = nativeObj.extraReserveWei;
      if (extra !== undefined) extraReserveWei = toUint(extra, 256, "params.native.extraReserveWei");
    }
    const generation = this.#plans;
    const prepared = await this.#ready();
    const blockTag = await pinBlockTag(this.#provider, "latest");
    // A nonzero probe asks the planner for the native transaction in its canonical position.
    const sweep = await planEoaSweep({
      ...transfers, eoa: this.walletAddress, targetClone: prepared.address, provider: this.#provider, blockTag,
      birth: decodeBirthSegment(prepared.birthRecord.segment_bytes), initHash: prepared.descriptor.deployment.init_hash,
      birthConfirmedPersisted: true, nativeValueWei: native === undefined ? 0n : 1n,
    });
    const { source } = sweep;
    if (source.kind === "unchecked") throw new GlauxError("Unchecked sweep source");
    const sourceFingerprint = fingerprint(source.kind, source.kind === "eip7702" ? source.delegate : null,
      String(this.chainId), this.walletAddress, prepared.address);
    // A remaining-balance transfer keeps its identity as earlier steps spend gas.
    const ids = sweep.transactions.map((tx, i) => fingerprint("sweep", sourceFingerprint, i, tx.to, tx.data,
      tx.value === 0n ? "token" : "remaining"));
    const pending = pendingSteps(ids, completed);
    const transactions = sweep.transactions.filter(pending);
    const stepIds = ids.filter(pending);
    let gasReserveWei = 0n;
    let gasLimits: readonly bigint[] = [];
    if (transactions.at(-1)?.value === 1n) {
      const budget = await nativeBudget(this.#provider, transactions, cap, extraReserveWei, blockTag);
      gasReserveWei = budget.reserve;
      gasLimits = budget.gas;
      const last = transactions.length - 1;
      transactions[last] = { ...transactions[last]!, value: budget.available };
    }
    await this.#checkConnection();
    if (generation !== this.#plans) throw new GlauxError("Vault changed during planning");
    const plan = freeze<VaultSweepPlan>({ ...sweep, transactions, kind: "sweep", chainId: this.chainId,
      sourceFingerprint, gasReserveWei, extraReserveWei, maxFeePerGasWei: cap, gasLimits, stepIds });
    this.#plans.set(plan, cap);
    return plan;
  }

  /**
   * Recheck immediately before the wallet signs. Any failure permanently invalidates this plan.
   * Code, state, balances and fees can still change between the pinned confirmation block and inclusion.
   */
  async confirmSweep(plan: VaultSweepPlan): Promise<void> {
    const cap = this.#plans.get(plan);
    if (cap === undefined || plan.kind !== "sweep") throw new CommitmentError("Unknown or invalidated sweep plan");
    try {
      const prepared = await this.#ready();
      const blockTag = await pinBlockTag(this.#provider, "latest");
      const { opening } = decodeBirthSegment(prepared.birthRecord.segment_bytes);
      const { source } = await inspectSweep(this.#provider, blockTag, opening, plan);
      if (source.kind !== plan.source.kind || (source.kind === "eip7702" &&
          plan.source.kind === "eip7702" && source.delegate !== plan.source.delegate)) {
        throw new CommitmentError("Sweep source or delegate changed");
      }
      const last = plan.transactions.at(-1);
      if (last && last.value > 0n) {
        const { balance, gas } = await nativeBudget(this.#provider, plan.transactions, cap, plan.extraReserveWei, blockTag);
        // The wallet signs the planned limits, so a higher live estimate would make a transaction fail.
        if (gas.length !== plan.gasLimits.length || gas.some((g, i) => g > plan.gasLimits[i]!)) {
          throw new GlauxError("Gas estimate exceeds the planned limit");
        }
        if (last.value + plan.gasReserveWei > balance) throw new GlauxError("Insufficient balance after gas reserve");
      }
      await this.#checkConnection();
      if (!this.#plans.has(plan)) throw new CommitmentError("Sweep plan invalidated");
    } catch (error) {
      this.#plans.delete(plan);
      throw error;
    }
  }

  /**
   * Unanchored targets initialize through GlauxEntry. Check for non-empty GlauxEntry code on each network
   * first. Verify Configured, KeyChanged and PqChanged logs as applicable or the resulting state() and
   * pqRoot() before recording completion. A receipt with status 1 alone cannot establish success.
   */
  async planFanout({ targets, descriptor }: VaultFanoutParams): Promise<VaultFanoutPlan> {
    const generation = this.#plans;
    const prepared = await this.#ready();
    const history = descriptor === undefined ? prepared.descriptor :
      parseRecoveryDescriptor(serializeRecoveryDescriptor(descriptor));
    if (history.account !== prepared.address || history.birth.segment_bytes !== prepared.birthRecord.segment_bytes) {
      throw new CommitmentError("Fanout requires the same birth");
    }
    const result = planMultichainFanout(history, targets, {
      trustedManifest: this.#manifest, allowNonCanonical: !this.#manifest.canonical,
    });
    if (new Set(result.targets.map(t => t.chainId)).size !== result.targets.length) {
      throw new CommitmentError("Duplicate fanout chain");
    }
    await bindHistory(this.#journal, history);
    if (generation !== this.#plans) throw new GlauxError("Vault changed during planning");
    const stepIds = result.targets.map(t => fingerprint("fanout", result.account, String(t.chainId), t.status, t.actions));
    const plan = freeze<VaultFanoutPlan>({ ...result, kind: "fanout", commitment: prepared.commitment, stepIds });
    this.#plans.set(plan, 0n);
    return plan;
  }

  resume(state: VaultSavedState<VaultSweepPlan>): VaultSweepPlan;
  resume(state: VaultSavedState<VaultFanoutPlan>): VaultFanoutPlan;
  resume({ plan, completed }: VaultSavedState): Plan {
    const cap = this.#plans.get(plan);
    if (cap === undefined) throw new CommitmentError("Rebuild the plan before resuming");
    const pending = pendingSteps(plan.stepIds, completed);
    const stepIds = plan.stepIds.filter(pending);
    let remaining: Plan;
    if (plan.kind === "sweep") {
      const gasLimits = plan.gasLimits.length ? plan.gasLimits.filter(pending) : [];
      const transactions = plan.transactions.filter(pending);
      const buffer = transactions.at(-1)?.value ? plan.extraReserveWei : 0n;
      remaining = freeze<VaultSweepPlan>({ ...plan, stepIds, transactions, gasLimits,
        gasReserveWei: gasLimits.reduce((sum, gas) => sum + gas * cap, buffer) });
    } else {
      remaining = freeze<VaultFanoutPlan>({ ...plan, stepIds, targets: plan.targets.filter(pending) });
    }
    this.#plans.delete(plan);
    this.#plans.set(remaining, cap);
    return remaining;
  }
}
