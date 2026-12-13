// SPDX-License-Identifier: MIT

import { type Address, type Hex, type Hex32, assertHex, bytesToHex, toUint } from "../bytes.js";
import {
  CERTIFICATES_MAX, type PqCertificate, decodeBirthSegment, decodeUpdateBlock, encodeConfigCalldata,
  encodeGlauxEntryCalldata, encodePqCertCalldata,
} from "../codec/operations.js";
import { rebuildUpdateBlockTransport } from "../codec/transport.js";
import { commitC, commitX } from "../commitment.js";
import { COMMITMENT_SHIFT, OP_INIT_RESERVE, ZERO_ADDRESS, ZERO_WORD } from "../constants.js";
import { type DeploymentManifest, loadDeploymentManifest } from "../deployments.js";
import { CodecError } from "../errors.js";
import { optionalRecord, requireChainId, requireKnownFields, requireRecord } from "../support.js";
import {
  type DerivedHistoryState, type RecoveryDescriptor, decodeDescriptorMigration, parseChangeCertificate, validatedRecoveryTimeline,
} from "./descriptor.js";

/** The copy's observed state before any planned call. */
export interface MultichainCopyStatus {
  readonly chainId: bigint;
  readonly anchored: boolean;
  readonly updateNonce: number;
  readonly pqEpoch: number;
  readonly modePq: boolean;
  /** An upgraded core has separate routing and cannot be synchronized by this planner. */
  readonly upgraded?: boolean;
  /** Supply all four observations after the first module transition, including a revocation. */
  readonly module?: Address;
  readonly moduleCodeHash?: Hex32;
  readonly moduleEpoch?: number;
  readonly initPolicyHash?: Hex32;
  readonly currentRoot?: Hex32;
  /** The decoded high 192 bits, left-padded to 32 bytes, or the full configuration commitment if known. */
  readonly commitmentHigh?: Hex32;
}

export interface MultichainFanoutAction {
  readonly kind: "initialize" | "config" | "pq_cert";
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
}

type History = ReturnType<typeof validatedRecoveryTimeline>;

function readTarget(input: unknown, index: number): MultichainCopyStatus {
  const name = `targets[${index}]`;
  const target = requireRecord(input, name);
  requireKnownFields(target, ["chainId", "anchored", "updateNonce", "pqEpoch", "modePq", "currentRoot", "commitmentHigh",
    "upgraded", "module", "moduleCodeHash", "moduleEpoch", "initPolicyHash"],
    name, "a copy status");
  if (typeof target.chainId !== "bigint" || typeof target.updateNonce !== "number" || typeof target.pqEpoch !== "number") {
    throw new CodecError(`${name} requires a bigint chainId and numeric updateNonce and pqEpoch`);
  }
  if (typeof target.anchored !== "boolean" || typeof target.modePq !== "boolean") {
    throw new CodecError(`${name}.anchored and modePq must be booleans`);
  }
  const { upgraded, module, moduleCodeHash, moduleEpoch, initPolicyHash } = target;
  if (upgraded !== undefined && typeof upgraded !== "boolean") throw new CodecError(`${name}.upgraded must be a boolean`);
  if (moduleEpoch !== undefined && typeof moduleEpoch !== "number") throw new CodecError(`${name}.moduleEpoch must be a number`);
  return {
    ...(upgraded === undefined ? {} : { upgraded }),
    ...(module === undefined ? {} : { module: assertHex(module, `${name}.module`, 20) }),
    ...(moduleCodeHash === undefined ? {} : { moduleCodeHash: assertHex(moduleCodeHash, `${name}.moduleCodeHash`, 32) }),
    ...(moduleEpoch === undefined ? {} : { moduleEpoch: Number(toUint(moduleEpoch, 32, `${name}.moduleEpoch`)) }),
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
  timeline: History["timeline"],
): boolean {
  if (classical.n === 0) return observed === ZERO_WORD;
  // Ordinary updates and certificates commute. Reopen this nonce against the copy's own reserve.
  const matches = (root: Hex32): boolean => {
    const expected = root === classical.pqRoot ? classical.commitment :
      commitC(classical.n, classical.slotHashes, commitX(root, classical.salt));
    return observed === expected || BigInt(observed) === (BigInt(expected) >> COMMITMENT_SHIFT);
  };
  if (matches(reserve.pqRoot)) return true;
  // MIGRA freezes the prefix before any bundled certificates. Later PQ certificates leave it unchanged.
  // The migration epoch is unknown, so any earlier installed reserve is a possible match.
  return modePq && timeline.some(({ state }) =>
    state.pqEpoch > 0 && state.pqEpoch < reserve.pqEpoch && matches(state.pqRoot));
}

function matchesModule(target: MultichainCopyStatus, state?: DerivedHistoryState): boolean {
  // A revocation restores the zero triple but still advances the module epoch.
  if (state?.moduleEpoch !== undefined) {
    return target.module === state.module && target.moduleCodeHash === state.moduleCodeHash &&
      target.moduleEpoch === state.moduleEpoch && target.initPolicyHash === state.initPolicyHash;
  }
  return (target.module ?? ZERO_ADDRESS) === ZERO_ADDRESS && (target.moduleCodeHash ?? ZERO_WORD) === ZERO_WORD &&
    (target.moduleEpoch ?? 0) === 0 && (target.initPolicyHash ?? ZERO_WORD) === ZERO_WORD;
}

function planCopy({ descriptor, timeline }: History, target: MultichainCopyStatus): MultichainCopyPlan {
  const { chainId } = target;
  const diverged = (reason: string): MultichainCopyPlan => ({ chainId, status: "diverged", reason, actions: [] });
  if (target.upgraded || descriptor.snapshots.some(s => s.chain_id === chainId && s.upgrade)) {
    return diverged("An upgraded core has separate routing outside the signed configuration history");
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
  const effectiveModePq = target.anchored ? target.modePq : birthIsPq;
  const birthState = timeline[0]!.state;
  let classical = birthState;
  let reserve = birthState;
  if (target.anchored) {
    const configAtNonce = timeline.find(({ state }) => state.updateNonce === target.updateNonce);
    const reserveAtEpoch = timeline.find(({ state }) => state.pqEpoch === target.pqEpoch);
    if (!configAtNonce || !reserveAtEpoch) return diverged("Target counters are outside the signed history");
    classical = configAtNonce.state;
    reserve = reserveAtEpoch.state;
    // MIGRA signs its own module outside the update nonce sequence. A different scheme cannot be
    // synchronized by replaying the classical updates or the reserve certificates.
    if (target.modePq && !birthIsPq) {
      const payload = descriptor.snapshots.find(s => s.chain_id === chainId && s.migra)?.migra ?? descriptor.migra;
      if (payload !== undefined) {
        const migration = decodeDescriptorMigration(descriptor.protocol_version, payload);
        if (migration.module !== (classical.module ?? ZERO_ADDRESS) ||
            migration.moduleCodeHash !== (classical.moduleCodeHash ?? ZERO_WORD) ||
            migration.initPolicyHash !== (classical.initPolicyHash ?? ZERO_WORD)) {
          return diverged("Migration installed a module outside the signed update history");
        }
      }
    }
    if (!matchesModule(target, classical)) {
      return diverged("Module observations are missing or disagree with the signed history at the target update nonce");
    }
    if (target.currentRoot !== undefined && target.currentRoot !== reserve.pqRoot) {
      return diverged("The reported PQ root disagrees with the signed history at the target epoch");
    }
    if (target.commitmentHigh !== undefined &&
        !matchesCommitment(target.commitmentHigh, classical, reserve, effectiveModePq, timeline)) {
      return diverged("The reported classical configuration commitment disagrees with the signed history at the target update nonce");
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
  for (const { record, state } of timeline) {
    if (record === null) continue;
    if ("block_bytes" in record) {
      if (effectiveModePq || record.update_nonce <= classical.updateNonce) continue;
      flush();
      const signed = decodeUpdateBlock(record.block_bytes);
      // Rebuild only unsigned transport when the copy received certificates in a different order.
      const block = signed.pqRoot === reserve.pqRoot ? signed :
        rebuildUpdateBlockTransport(signed, { ...classical, pqRoot: reserve.pqRoot });
      actions.push({ kind: "config", to, calldata: bytesToHex(encodeConfigCalldata({ block })) });
      classical = state;
      if (signed.op === OP_INIT_RESERVE) reserve = state;
    } else {
      if (record.pq_epoch <= reserve.pqEpoch) continue;
      batch.push({ before: classical, certificate: parseChangeCertificate(record) });
      reserve = state;
      if (batch.length === CERTIFICATES_MAX) flush();
    }
  }
  flush();
  return { chainId, status: actions.length === 0 ? "synced" : "catch_up", actions };
}

/**
 * Plan calls from each reported state to the descriptor head, without RPC or signing.
 * Unanchored copies initialize through GlauxEntry, which deploys the clone if needed. Confirm non-empty
 * GlauxEntry code on each target network first. Before advancing, verify Configured, KeyChanged or PqChanged
 * logs as applicable (or read state() and pqRoot()). A receipt with status 1 alone cannot prove execution.
 * A validated descriptor supplies the signed operations. A divergent copy gets a reason and an empty action list.
 */
export function planMultichainFanout(
  descriptor: RecoveryDescriptor,
  targets: readonly MultichainCopyStatus[],
  options?: MultichainFanoutOptions,
): MultichainFanoutPlan {
  const fields = optionalRecord(options, "options", ["trustedManifest", "allowNonCanonical"]);
  const allow = fields.allowNonCanonical;
  if (allow !== undefined && typeof allow !== "boolean") throw new CodecError("options.allowNonCanonical must be a boolean");
  const manifest = fields.trustedManifest === undefined ? undefined :
    loadDeploymentManifest(fields.trustedManifest, { allowNonCanonical: allow === true });
  const history = validatedRecoveryTimeline(descriptor, manifest);
  if (!Array.isArray(targets)) throw new CodecError("targets must be an array of copy statuses");
  return {
    account: history.descriptor.account,
    targets: Array.from(targets, (target, index) => planCopy(history, readTarget(target, index))),
  };
}
