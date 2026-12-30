// SPDX-License-Identifier: MIT

import { type Address, type Hex, type Hex32, assertHex, bytesToHex, toUint } from "../bytes.js";
import {
  CERTIFICATES_MAX, type Migra, type PqCertificate, type Upgrade, decodeBirthSegment, decodeUpdateBlock,
  decodeUpgradeCalldata, encodeConfigCalldata, encodeGlauxEntryCalldata, encodeMigraCalldata,
  encodePqCertCalldata, encodeUpgradeCalldata,
} from "../codec/operations.js";
import { rebuildUpdateBlockTransport } from "../codec/transport.js";
import { commitC, commitX } from "../commitment.js";
import { COMMITMENT_SHIFT, EMPTY_CODE_HASH, OP_INIT_RESERVE, ZERO_ADDRESS, ZERO_WORD } from "../constants.js";
import { type DeploymentManifest, loadDeploymentManifest } from "../deployments.js";
import { upgradeDigestFor } from "../digests.js";
import { CodecError, CommitmentError } from "../errors.js";
import { verifyPqPair } from "../signers/index.js";
import { readPlainArray, readPlainObject } from "../strict.js";
import { requireChainId } from "../support.js";
import {
  type DerivedHistoryState, type RecoveryDescriptor, decodeDescriptorMigration, deepFreeze,
  parseChangeCertificate, usesLegacyProtocol, validatedRecoveryTimeline,
} from "./descriptor.js";
import type { OnChainState } from "./events.js";

/** The copy's observed state before any planned call. */
export interface MultichainCopyStatus {
  readonly chainId: bigint;
  readonly anchored: boolean;
  readonly updateNonce: number;
  readonly pqEpoch: number;
  readonly modePq: boolean;
  /** True when the copy has activated a core replacement. */
  readonly upgraded?: boolean;
  /** Core epoch from module() after activation, zero or omitted otherwise. */
  readonly coreEpoch?: number;
  readonly coreTarget?: Address;
  readonly coreCodeHash?: Hex32;
  /** Supply all four observations after the first module transition, including a revocation. */
  readonly module?: Address;
  readonly moduleCodeHash?: Hex32;
  readonly moduleEpoch?: number;
  readonly initPolicyHash?: Hex32;
  /** Preserved PQ scheme from readModuleRouting after activation. */
  readonly schemeAddress?: Address;
  readonly schemeEpoch?: number;
  readonly schemeCodeHash?: Hex32;
  readonly currentRoot?: Hex32;
  /** The decoded high 192 bits, left-padded to 32 bytes, or the full configuration commitment if known. */
  readonly commitmentHigh?: Hex32;
}

export type MultichainFanoutActionKind = "initialize" | "config" | "pq_cert" | "migra" | "upgrade";

export interface MultichainFanoutAction {
  readonly kind: MultichainFanoutActionKind;
  readonly to: Address;
  readonly calldata: Hex;
}

export type MultichainCopyPlan =
  | { readonly chainId: bigint; readonly status: "synced" | "catch_up"; readonly actions: readonly MultichainFanoutAction[] }
  | { readonly chainId: bigint; readonly status: "diverged"; readonly reason: string; readonly actions: readonly [] };

export interface MultichainFanoutPlan {
  readonly account: Address;
  readonly targets: readonly MultichainCopyPlan[];
}

export interface MultichainFanoutOptions {
  readonly trustedManifest?: DeploymentManifest;
  readonly allowNonCanonical?: boolean;
  /**
   * Fan out the descriptor's signed migration to unmigrated copies as early as possible. Classical updates that the
   * migration does not need are left out, since PQ mode closes them.
   */
  readonly eagerMigra?: boolean;
  /** Explicit signed migration. Implies eagerMigra and takes precedence over descriptor.migra. */
  readonly migraCalldata?: Hex;
  /** Signed tag-0 core upgrade authorization. */
  readonly upgradeCalldata?: Hex;
  /** Optional Unix timestamp in seconds (uint40) for offline expiration checks. */
  readonly now?: bigint | number;
}

/** Map a pinned clone observation and its separately established PQ epoch without making any RPC calls. */
export function copyStatusFromOnChainState(
  chainId: bigint, state: OnChainState, pqEpoch: number, initPolicyHash?: Hex32,
): MultichainCopyStatus {
  const prefix = assertHex(state.commitmentPrefix192, "state.commitmentPrefix192", 24);
  return deepFreeze<MultichainCopyStatus>({
    chainId, anchored: state.anchored, updateNonce: state.updateNonce, pqEpoch, modePq: state.modePq,
    currentRoot: state.pqRoot, commitmentHigh: `0x${prefix.slice(2).padStart(64, "0")}`,
    upgraded: state.upgraded,
    ...(state.upgraded ? {
      coreEpoch: state.moduleEpoch, coreTarget: state.moduleAddress, coreCodeHash: state.moduleCodeHash,
      schemeAddress: state.schemeAddress, schemeEpoch: state.schemeEpoch, schemeCodeHash: state.schemeCodeHash,
    } : {
      module: state.moduleAddress, moduleEpoch: state.moduleEpoch, moduleCodeHash: state.moduleCodeHash,
      ...(initPolicyHash === undefined ? {} : { initPolicyHash }),
    }),
  });
}

type History = ReturnType<typeof validatedRecoveryTimeline>;

function readTarget(input: unknown, index: number): MultichainCopyStatus {
  const name = `targets[${index}]`;
  const target = readPlainObject(input, ["chainId", "anchored", "updateNonce", "pqEpoch", "modePq", "currentRoot", "commitmentHigh",
    "upgraded", "module", "moduleCodeHash", "moduleEpoch", "initPolicyHash",
    "coreEpoch", "coreTarget", "coreCodeHash", "schemeAddress", "schemeEpoch", "schemeCodeHash"],
    name, "a copy status");
  if (typeof target.chainId !== "bigint" || typeof target.updateNonce !== "number" || typeof target.pqEpoch !== "number") {
    throw new CodecError(`${name} requires a bigint chainId and numeric updateNonce and pqEpoch`);
  }
  if (typeof target.anchored !== "boolean" || typeof target.modePq !== "boolean") {
    throw new CodecError(`${name}.anchored and modePq must be booleans`);
  }
  const { upgraded, module, moduleCodeHash, moduleEpoch, initPolicyHash } = target;
  const { coreEpoch, coreTarget, coreCodeHash, schemeAddress, schemeEpoch, schemeCodeHash } = target;
  if (upgraded !== undefined && typeof upgraded !== "boolean") throw new CodecError(`${name}.upgraded must be a boolean`);
  function epoch(value: unknown, field: string): number {
    if (typeof value !== "number") throw new CodecError(`${name}.${field} must be a number`);
    return Number(toUint(value, 32, `${name}.${field}`));
  }
  return {
    ...(upgraded === undefined ? {} : { upgraded }),
    ...(coreEpoch === undefined ? {} : { coreEpoch: epoch(coreEpoch, "coreEpoch") }),
    ...(coreTarget === undefined ? {} : { coreTarget: assertHex(coreTarget, `${name}.coreTarget`, 20) }),
    ...(coreCodeHash === undefined ? {} : { coreCodeHash: assertHex(coreCodeHash, `${name}.coreCodeHash`, 32) }),
    ...(schemeAddress === undefined ? {} : { schemeAddress: assertHex(schemeAddress, `${name}.schemeAddress`, 20) }),
    ...(schemeEpoch === undefined ? {} : { schemeEpoch: epoch(schemeEpoch, "schemeEpoch") }),
    ...(schemeCodeHash === undefined ? {} : { schemeCodeHash: assertHex(schemeCodeHash, `${name}.schemeCodeHash`, 32) }),
    ...(module === undefined ? {} : { module: assertHex(module, `${name}.module`, 20) }),
    ...(moduleCodeHash === undefined ? {} : { moduleCodeHash: assertHex(moduleCodeHash, `${name}.moduleCodeHash`, 32) }),
    ...(moduleEpoch === undefined ? {} : { moduleEpoch: epoch(moduleEpoch, "moduleEpoch") }),
    ...(initPolicyHash === undefined ? {} : { initPolicyHash: assertHex(initPolicyHash, `${name}.initPolicyHash`, 32) }),
    chainId: requireChainId(target.chainId, `${name}.chainId`),
    updateNonce: Number(toUint(target.updateNonce, 16, `${name}.updateNonce`)),
    pqEpoch: Number(toUint(target.pqEpoch, 32, `${name}.pqEpoch`)),
    anchored: target.anchored,
    modePq: target.modePq,
    ...(target.currentRoot === undefined ? {} : { currentRoot: assertHex(target.currentRoot, `${name}.currentRoot`, 32) }),
    ...(target.commitmentHigh === undefined ? {} : {
      commitmentHigh: assertHex(target.commitmentHigh, `${name}.commitmentHigh`, 32),
    }),
  };
}

interface PendingCertificate {
  readonly certificate: PqCertificate;
  readonly before: DerivedHistoryState;
}

/** Only the opening changes between transport formats. The reserve pair and possession proofs are signed. */
function encodeCertificates(batch: readonly PendingCertificate[], modePq: boolean): Hex {
  if (modePq) {
    return bytesToHex(encodePqCertCalldata({ modePq, certificates: batch.map(item => item.certificate) }));
  }
  const certificates = batch.map(({ certificate, before }) => ({
    ...certificate,
    opening: { n: before.n, slotHashes: before.slotHashes, salt: before.salt, ...certificate.opening },
  }));
  return bytesToHex(encodePqCertCalldata({ modePq, certificates }));
}

function matchesCommitment(
  observed: Hex32, classical: DerivedHistoryState, reserve: DerivedHistoryState, modePq: boolean,
  timeline: History["timeline"], latestCommitmentEpoch: number,
): boolean {
  if (classical.n === 0) return observed === ZERO_WORD;
  // Ordinary updates and certificates commute. Reopen this nonce against the copy's own reserve.
  const matches = (root: Hex32): boolean => {
    const expected = root === classical.pqRoot ? classical.commitment :
      commitC(classical.n, classical.slotHashes, commitX(root, classical.salt));
    return observed === expected || BigInt(observed) === (BigInt(expected) >> COMMITMENT_SHIFT);
  };
  if (reserve.pqEpoch <= latestCommitmentEpoch && matches(reserve.pqRoot)) return true;
  // MIGRA freezes the prefix before any bundled certificates. Later PQ certificates leave it unchanged.
  // An earlier installed reserve can match only if the copy could still have been in classical mode then.
  return modePq && timeline.some(({ state }) =>
    state.pqEpoch > 0 && state.pqEpoch < reserve.pqEpoch && state.pqEpoch <= latestCommitmentEpoch && matches(state.pqRoot));
}

function matchesModule(target: MultichainCopyStatus, state?: DerivedHistoryState, migrated?: Migra): boolean {
  // MIGRA installs its own policy. Only an untouched empty module keeps epoch zero.
  const expected = migrated ?? state;
  const old = state?.moduleEpoch ?? 0;
  const epoch = migrated && (old !== 0 || migrated.module !== ZERO_ADDRESS) ? old + 1 : old;
  if (expected && epoch !== 0) {
    return target.module === expected.module && target.moduleCodeHash === expected.moduleCodeHash &&
      target.moduleEpoch === epoch && target.initPolicyHash === expected.initPolicyHash;
  }
  return (target.module ?? ZERO_ADDRESS) === ZERO_ADDRESS && (target.moduleCodeHash ?? ZERO_WORD) === ZERO_WORD &&
    (target.moduleEpoch ?? 0) === 0 && (target.initPolicyHash ?? ZERO_WORD) === ZERO_WORD;
}

interface MigrationPlan {
  readonly migra: Migra;
  readonly explicit: boolean;
  readonly startEpoch: number;
  /** Nonce of the last INIT_RESERVE needed to reach startEpoch, or zero. Later classical updates are left out. */
  readonly lastUpdateNonce: number;
  readonly state: DerivedHistoryState;
}

/** validatedRecoveryTimeline already verified the full bundle and final pair against these reserves. */
function prepareMigration({ descriptor, timeline }: History, explicit?: Hex): MigrationPlan {
  if (usesLegacyProtocol(descriptor)) {
    throw new CommitmentError("Cannot encode MIGRA for a legacy protocol without the initial policy word");
  }
  const payload = explicit ?? descriptor.migra;
  if (timeline[0]!.state.n === 0) throw new CommitmentError("a native PQ birth cannot migrate");
  if (payload === undefined) throw new CommitmentError("eagerMigra requires signed migration calldata");
  const migra = decodeDescriptorMigration(descriptor, payload);
  const epoch = migra.opening.pqEpoch;
  const state = timeline.find(item => item.state.pqEpoch === epoch)!.state;
  const startEpoch = epoch - migra.certificates.length;
  const lastUpdateNonce = timeline.reduce((last, item) =>
    item.record && "op" in item.record && item.record.op === "INIT_RESERVE" && item.state.pqEpoch <= startEpoch ?
      item.state.updateNonce : last, 0);
  return { migra, explicit: explicit !== undefined, startEpoch, lastUpdateNonce, state };
}

function validRuntimeHash(hash: Hex32 | undefined): boolean {
  return hash !== undefined && hash !== ZERO_WORD && hash !== EMPTY_CODE_HASH;
}

function verifyUpgrade({ descriptor, timeline }: History, payload: Hex, now?: bigint): Upgrade {
  const upgrade = decodeUpgradeCalldata(payload);
  if (upgrade.tag !== 0) throw new CodecError("upgradeCalldata requires a tag-0 activation");
  const { epoch, expiry, target, codeHash, opening, pair } = upgrade;
  if (epoch < 1 || expiry === 0n) throw new CommitmentError("Upgrade epoch and expiry must be positive");
  if (now !== undefined && now > expiry) throw new CommitmentError("Upgrade authorization has expired");
  const { account, deployment } = descriptor;
  if ([ZERO_ADDRESS, account, deployment.implementation, deployment.cold, deployment.checks].includes(target)) {
    throw new CommitmentError("Invalid core upgrade target");
  }
  if (!validRuntimeHash(codeHash)) throw new CommitmentError("Upgrade requires a runtime code hash");
  const reserve = timeline.find(({ state }) => state.pqEpoch === opening.pqEpoch)?.state;
  if (!reserve || reserve.keyIds.some((id, i) => opening.keyIds[i] !== id) ||
      reserve.keyIds.filter(id => id !== ZERO_WORD).length < 2) {
    throw new CommitmentError("Upgrade must open a signed reserve with at least two keys");
  }
  const digest = upgradeDigestFor(account, target, codeHash, epoch, expiry, reserve.pqRoot);
  if (pair.a.index >= pair.b.index || !verifyPqPair(digest, reserve.keyIds, pair)) {
    throw new CommitmentError("Invalid SLH-DSA upgrade signature pair");
  }
  return upgrade;
}

function planCopy(
  { descriptor, timeline }: History, target: MultichainCopyStatus, migration?: MigrationPlan, upgrade?: Upgrade,
): MultichainCopyPlan {
  const { chainId } = target;
  const diverged = (reason: string): MultichainCopyPlan => ({ chainId, status: "diverged", reason, actions: [] });
  if (target.upgraded ? !upgrade : descriptor.snapshots.some(s => s.chain_id === chainId && s.upgrade)) {
    return diverged("An upgraded core has separate routing outside the signed configuration history");
  }
  let coreEpoch = target.coreEpoch ?? 0;
  if (target.upgraded) {
    if (!target.anchored || coreEpoch < 1 || !target.coreTarget || target.coreTarget === ZERO_ADDRESS ||
        !validRuntimeHash(target.coreCodeHash)) {
      return diverged("Upgraded copy requires an anchored core, positive epoch and runtime code hash");
    }
    if (target.schemeAddress === undefined || target.schemeCodeHash === undefined ||
        (target.schemeAddress === ZERO_ADDRESS) !== (target.schemeCodeHash === ZERO_WORD) ||
        target.schemeCodeHash === EMPTY_CODE_HASH) {
      return diverged("Invalid preserved PQ scheme address or code hash");
    }
  } else if (coreEpoch !== 0) {
    return diverged("An unupgraded copy must have zero core epoch");
  }
  if (upgrade) {
    if (coreEpoch > upgrade.epoch) return diverged("Copy core epoch is ahead of the supplied upgrade authorization");
    if (coreEpoch === upgrade.epoch &&
        (target.coreTarget !== upgrade.target || target.coreCodeHash !== upgrade.codeHash)) {
      return diverged("Copy holds a conflicting core target or code hash at the upgrade epoch");
    }
    if (coreEpoch < upgrade.epoch && target.pqEpoch > upgrade.opening.pqEpoch) {
      return diverged("Copy PQ epoch is ahead of the reserve signed by the upgrade authorization");
    }
    if (target.upgraded && !target.modePq && target.pqEpoch < upgrade.opening.pqEpoch &&
        target.commitmentHigh === undefined) {
      return diverged("An upgraded classical copy requires a matching commitment before replaying certificates");
    }
  }
  const head = timeline[timeline.length - 1]!.state;
  if (target.updateNonce > head.updateNonce || target.pqEpoch > head.pqEpoch) {
    return diverged("Target update nonce or PQ epoch is ahead of the signed history");
  }
  const birth = decodeBirthSegment(descriptor.birth.segment_bytes);
  // A native PQ account never runs in classical mode. Its fresh copy initializes directly into PQ mode.
  const birthIsPq = "initialModule" in birth.opening || birth.opening.n === 0;
  if (target.anchored && birthIsPq && !target.modePq) {
    return diverged("A native PQ copy cannot be anchored in classical mode");
  }
  let effectiveModePq = target.anchored ? target.modePq : birthIsPq;
  const birthState = timeline[0]!.state;
  let classical = birthState;
  let reserve = birthState;
  if (target.anchored) {
    const pqSnapshots = target.modePq ? descriptor.snapshots.filter(s => s.chain_id === chainId && s.mode_pq) : [];
    if (pqSnapshots.some(s => s.update_nonce !== target.updateNonce)) {
      return diverged("The reported update nonce disagrees with a PQ snapshot of the same chain");
    }
    const configAtNonce = timeline.find(({ state }) => state.updateNonce === target.updateNonce);
    const reserveAtEpoch = timeline.find(({ state }) => state.pqEpoch === target.pqEpoch);
    if (!configAtNonce || !reserveAtEpoch) return diverged("Target counters are outside the signed history");
    classical = configAtNonce.state;
    reserve = reserveAtEpoch.state;
    let migrated: Migra | undefined;
    if (target.modePq && !birthIsPq) {
      if (migration?.explicit) {
        migrated = migration.migra;
      } else {
        const payload = descriptor.snapshots.find(s => s.chain_id === chainId && s.migra)?.migra ?? descriptor.migra;
        if (payload !== undefined) migrated = decodeDescriptorMigration(descriptor, payload);
      }
    }
    if (migrated && target.pqEpoch < migrated.opening.pqEpoch) {
      return diverged("Migrated copy PQ epoch is behind the signed migration reserve");
    }
    if (!target.upgraded && !matchesModule(target, classical, migrated)) {
      if (migrated) return diverged("Module observations disagree with the signed migration or its module epoch");
      return diverged("Module observations are missing or disagree with the signed history at the target update nonce");
    }
    if (target.currentRoot !== undefined && target.currentRoot !== reserve.pqRoot) {
      return diverged("The reported PQ root disagrees with the signed history at the target epoch");
    }
    if (target.commitmentHigh !== undefined) {
      const latestCommitmentEpoch = pqSnapshots.reduce((epoch, snapshot) => Math.min(epoch, snapshot.pq_epoch), reserve.pqEpoch);
      if (!matchesCommitment(target.commitmentHigh, classical, reserve, effectiveModePq, timeline, latestCommitmentEpoch)) {
        return diverged("The reported classical configuration commitment disagrees with the signed history at the target update nonce");
      }
    }
    if (target.modePq && reserve.keyIds.filter(id => id !== ZERO_WORD).length < 2) {
      return diverged("Migration requires two keys in the reserve");
    }
    // Ordinary updates commute with certificates. INIT_RESERVE advances both counters atomically.
    for (const { record, state } of timeline) {
      if (record && "op" in record && record.op === "INIT_RESERVE" &&
          (target.updateNonce >= state.updateNonce) !== (target.pqEpoch >= state.pqEpoch)) {
        return diverged("Target counters disagree about an INIT_RESERVE update");
      }
    }
  } else if (!matchesModule(target)) {
    return diverged("An unanchored copy must have an empty module and zero module epoch");
  } else if (target.updateNonce !== 0 || target.pqEpoch !== 0 || target.modePq ||
      (target.currentRoot !== undefined && target.currentRoot !== ZERO_WORD) ||
      (target.commitmentHigh !== undefined && target.commitmentHigh !== ZERO_WORD)) {
    return diverged("An unanchored copy must have zero counters, an empty reserve, a zero commitment and classical mode");
  }

  if (migration && !effectiveModePq) {
    if (coreEpoch !== 0) {
      return diverged("Cannot emit MIGRA on an upgraded classical copy");
    }
    if (upgrade && coreEpoch < upgrade.epoch && upgrade.opening.pqEpoch < migration.state.pqEpoch) {
      return diverged("Cannot emit MIGRA after a core upgrade targeting an earlier PQ epoch");
    }
    if (reserve.pqEpoch > migration.state.pqEpoch) {
      return diverged("Copy PQ epoch is ahead of the signed migration reserve");
    }
  }
  const actions: MultichainFanoutAction[] = [];
  const to = descriptor.account;
  if (!target.anchored) {
    actions.push({
      kind: "initialize", to: descriptor.deployment.entry,
      calldata: bytesToHex(encodeGlauxEntryCalldata({ c: descriptor.birth.commitment, birth, accountCallData: "0x" })),
    });
  }
  let batch: PendingCertificate[] = [];
  const flush = (): void => {
    if (batch.length > 0) {
      actions.push({ kind: "pq_cert", to, calldata: encodeCertificates(batch, effectiveModePq) });
      batch = [];
    }
  };
  const applyUpgrade = (): void => {
    if (upgrade && coreEpoch < upgrade.epoch && reserve.pqEpoch === upgrade.opening.pqEpoch) {
      flush();
      actions.push({ kind: "upgrade", to, calldata: bytesToHex(encodeUpgradeCalldata(upgrade)) });
      coreEpoch = upgrade.epoch;
    }
  };
  const advance = (): void => {
    // At a shared reserve, MIGRA must run before the upgrade sets UPGRADED.
    if (migration && coreEpoch === 0 && !effectiveModePq && reserve.pqEpoch >= migration.startEpoch) {
      flush();
      const { migra, startEpoch, state } = migration;
      const certificates = migra.certificates.slice(reserve.pqEpoch - startEpoch);
      actions.push({ kind: "migra", to, calldata: bytesToHex(encodeMigraCalldata({ ...migra, certificates })) });
      effectiveModePq = true;
      reserve = state;
    }
    applyUpgrade();
  };
  advance();
  for (const { record, state } of timeline) {
    if (record === null) continue;
    if ("block_bytes" in record) {
      if (effectiveModePq || record.update_nonce <= classical.updateNonce) continue;
      // Only INIT_RESERVE and the updates it builds on lead to MIGRA. Any other update would delay it and keep the
      // classical keys in charge for longer. `classical` stays at the copy's own configuration, so certificates
      // recorded after a skipped update still open the commitment the copy holds.
      if (migration && record.update_nonce > migration.lastUpdateNonce) continue;
      if (coreEpoch !== 0) {
        return diverged("Cannot emit classical config updates on an upgraded core");
      }
      flush();
      const signed = decodeUpdateBlock(record.block_bytes);
      // Rebuild only unsigned transport when the copy received certificates in a different order.
      const block = signed.pqRoot === reserve.pqRoot ? signed :
        rebuildUpdateBlockTransport(signed, { ...classical, pqRoot: reserve.pqRoot });
      actions.push({ kind: "config", to, calldata: bytesToHex(encodeConfigCalldata({ block })) });
      classical = state;
      if (signed.op === OP_INIT_RESERVE) {
        reserve = state;
        advance();
      }
    } else {
      if (record.pq_epoch <= reserve.pqEpoch) continue;
      batch.push({ before: classical, certificate: parseChangeCertificate(record) });
      reserve = state;
      if (batch.length === CERTIFICATES_MAX) flush();
      advance();
    }
  }
  flush();
  return { chainId, status: actions.length === 0 ? "synced" : "catch_up", actions };
}

/**
 * Plan calls from each reported state to the descriptor head, without RPC or signing.
 * Classical updates closed by PQ mode, or by a requested migration, are left out.
 * Unanchored copies initialize through GlauxEntry, which deploys the clone if needed. Confirm non-empty
 * GlauxEntry code on each target network first. Before advancing, verify Configured, KeyChanged or PqChanged
 * logs as applicable (or read state() and pqRoot()). A receipt with status 1 alone cannot prove execution.
 * A validated descriptor supplies the signed operations. A divergent copy gets a reason and an empty action list.
 * Never route a module call in its deployment transaction. Use assertModuleCodeStable before execution.
 */
export function planMultichainFanout(
  descriptor: RecoveryDescriptor,
  targets: readonly MultichainCopyStatus[],
  options?: MultichainFanoutOptions,
): MultichainFanoutPlan {
  const fields = readPlainObject(options === undefined ? {} : options, [
    "trustedManifest", "allowNonCanonical", "eagerMigra", "migraCalldata", "upgradeCalldata", "now",
  ], "options", "multichain fanout options");
  const allow = fields.allowNonCanonical;
  if (allow !== undefined && typeof allow !== "boolean") throw new CodecError("options.allowNonCanonical must be a boolean");
  const manifest = fields.trustedManifest === undefined ? undefined :
    loadDeploymentManifest(fields.trustedManifest, { allowNonCanonical: allow === true });
  const { eagerMigra, migraCalldata, upgradeCalldata, now } = fields;
  if (eagerMigra !== undefined && typeof eagerMigra !== "boolean") {
    throw new CodecError("options.eagerMigra must be a boolean");
  }
  const explicit = migraCalldata === undefined ? undefined : assertHex(migraCalldata, "options.migraCalldata");
  const timestamp = now === undefined ? undefined : toUint(now, 40, "options.now");
  const copies = readPlainArray(targets, "targets").map(readTarget);
  if (new Set(copies.map(copy => copy.chainId)).size !== copies.length) throw new CodecError("Duplicate chainId in targets");
  const history = validatedRecoveryTimeline(descriptor, manifest, explicit);
  const migration = eagerMigra || explicit !== undefined ?
    prepareMigration(history, explicit) : undefined;
  const upgrade = upgradeCalldata === undefined ? undefined :
    verifyUpgrade(history, assertHex(upgradeCalldata, "options.upgradeCalldata"), timestamp);
  const plannedTargets = copies.map(copy => planCopy(history, copy, migration, upgrade));
  return deepFreeze({ account: history.descriptor.account, targets: plannedTargets });
}
