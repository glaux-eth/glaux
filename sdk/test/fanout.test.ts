// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type DeploymentManifest, type Hex, type MultichainCopyStatus, type MultichainFanoutActionKind, type OnChainState,
  type PqCertificate, type RecoveryDescriptor, type Upgrade,
  CodecError, CommitmentError, DEFAULT_PROTOCOL_VERSION, DESCRIPTOR_SCHEMA, EMPTY_CODE_HASH,
  InMemorySlhCounterStore, LocalSlhSigner, OP_INIT_RESERVE, OP_SET_MODULE, PQ_SCHEME_SLOT, SEL_MIGRA, TESTNET_CANDIDATE_MANIFESTS,
  ZERO_ADDRESS, ZERO_WORD, birthpqDigest, bytesToHex, checkModuleCode, commitC, commitX,
  computePqBirthCommitment, copyStatusFromOnChainState, create2Address, decodeGlauxEntryCalldata,
  decodeMigraCalldata, decodePqCertCalldata, deploymentInitHash, encodeMigraCalldata, encodePqBirthSegment,
  encodePqCertificate, encodePqOpening, encodePqPair, encodeUpdateBlock, encodeUpgradeCalldata, migraDigest,
  moduleConfigBallot, planMultichainFanout,
  pqRoot, pqcertDigest, pqreservekeyDigest, readModuleRouting, reserveConfigBallot, slhKeygen, upgradeDigestFor,
} from "../src/index.js";
import { PRE_V040_CANDIDATE_INIT_HASH } from "../src/deployments.js";
import { legacyMigraDigest } from "../src/digests.js";
import { classicalBirth } from "./fixtures/classical-birth.js";

const deploymentFor = (manifest: DeploymentManifest) => ({
  deployer: manifest.deployer, implementation: manifest.addresses.I, entry: manifest.addresses.Entry,
  p256_soft: manifest.addresses.F, slh_verifier: manifest.addresses.V, checks: manifest.addresses.C,
  cold: manifest.addresses.R, init_hash: deploymentInitHash(manifest),
});
const deployment = deploymentFor(TESTNET_CANDIDATE_MANIFESTS[DEFAULT_PROTOCOL_VERSION]);
const fresh: MultichainCopyStatus = { chainId: 1n, anchored: false, updateNonce: 0, pqEpoch: 0, modePq: false };
const target = "0x1111111111111111111111111111111111111111";
const codeHash = checkModuleCode("0x6000");
const upgradedCore = {
  upgraded: true, coreEpoch: 1, coreTarget: target, coreCodeHash: codeHash,
  schemeAddress: ZERO_ADDRESS, schemeEpoch: 0, schemeCodeHash: ZERO_WORD,
} as const;
const expiry = 123456n;
const wire = (upgrade: Upgrade) => bytesToHex(encodeUpgradeCalldata(upgrade));

async function signedReserve(deployment: RecoveryDescriptor["deployment"]) {
  const { account, commitment, birthSegment, signers, slotHashes, curveProofs } = await classicalBirth(deployment.init_hash);
  const keys = [0x45, 0x46].map(tag => new LocalSlhSigner(slhKeygen(new Uint8Array(48).fill(tag)).sk, {
    counterStore: new InMemorySlhCounterStore(), deterministic: true,
  }));
  const keyIds = [keys[0]!.keyId, keys[1]!.keyId, ZERO_WORD, ZERO_WORD];
  const root = (epoch: number) => pqRoot(epoch, keyIds);
  const pair = async (digest: Hex) => ({
    a: await keys[0]!.signPqLeg(0, digest), b: await keys[1]!.signPqLeg(1, digest),
  });
  const salt = checkModuleCode("0x6001");
  const ballot = reserveConfigBallot(account, 1, ZERO_WORD, 1, keyIds, salt);
  const block = encodeUpdateBlock({
    op: OP_INIT_RESERVE, index: 0, pqRoot: ZERO_WORD, oldSalt: ZERO_WORD, newSalt: salt,
    opening: { n: 3, slotHashes, i0: 0, i1: 1, x: commitX(ZERO_WORD, ZERO_WORD),
      key0: curveProofs[0]!.key, key1: curveProofs[1]!.key },
    sig0: await signers[0]!.signVote(ballot, 0, slotHashes[0]!),
    sig1: await signers[1]!.signVote(ballot, 1, slotHashes[1]!),
    oldPqOpening: { pqEpoch: 0, keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD] }, newKeyIds: keyIds,
    reserveProofs: await Promise.all(keys.map((key, i) =>
      key.signPqLeg(i, pqreservekeyDigest(account, ballot.digest, ZERO_WORD, root(1), i, key.keyId)))),
  });
  return { account, commitment, birthSegment, signers, slotHashes, curveProofs, keys, keyIds, root, pair, salt, block };
}

async function signedHistory() {
  const { account, commitment, birthSegment, signers, slotHashes, curveProofs, keys, keyIds, root, pair, salt, block } =
    await signedReserve(deployment);
  const certs: PqCertificate[] = [];
  for (let pqEpoch = 1; pqEpoch < 5; pqEpoch++) {
    certs.push({ opening: { pqEpoch, keyIds }, newKeyIds: keyIds, proofs: [],
      pair: await pair(pqcertDigest(account, root(pqEpoch), root(pqEpoch + 1))) });
  }
  const descriptor: RecoveryDescriptor = {
    schema: DESCRIPTOR_SCHEMA, protocol_version: DEFAULT_PROTOCOL_VERSION, deployment, account,
    birth: { commitment, segment_bytes: birthSegment, anchor: null }, snapshots: [],
    updates: [{ update_nonce: 1, op: "INIT_RESERVE", block_bytes: bytesToHex(block), published_on: [] }],
    pq_changes: certs.map((cert, i) => ({ after_update_nonce: 1, pq_epoch: i + 2, key_ids: keyIds,
      certificate: bytesToHex(encodePqCertificate(cert)) })),
  };
  const migration = {
    opening: { pqEpoch: 4, keyIds }, certificates: certs.slice(1, 3),
    module: ZERO_ADDRESS, moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD,
    pair: await pair(migraDigest(account, root(4), ZERO_ADDRESS, ZERO_WORD, ZERO_WORD)),
  };
  const migra = bytesToHex(encodeMigraCalldata(migration));
  const upgrade = async (epoch: number, pqEpoch: number): Promise<Upgrade> => ({
    tag: 0, epoch, expiry, target, codeHash, opening: { pqEpoch, keyIds },
    pair: await pair(upgradeDigestFor(account, target, codeHash, epoch, expiry, root(pqEpoch))),
  });
  const copy = (pqEpoch: number): MultichainCopyStatus => ({
    ...fresh, anchored: true, updateNonce: 1, pqEpoch, currentRoot: root(pqEpoch),
    commitmentHigh: commitC(3, slotHashes, commitX(root(pqEpoch), salt)),
  });
  const module = { module: deployment.entry, moduleCodeHash: codeHash, initPolicyHash: ZERO_WORD };
  const later = moduleConfigBallot(account, 2, module, slotHashes[0]!);
  const laterBlock = encodeUpdateBlock({
    op: OP_SET_MODULE, index: 0, ...module, pqRoot: root(4), oldSalt: salt, newSalt: slotHashes[0]!,
    opening: { n: 3, slotHashes, i0: 0, i1: 1, x: commitX(root(4), salt),
      key0: curveProofs[0]!.key, key1: curveProofs[1]!.key },
    sig0: await signers[0]!.signVote(later, 0, slotHashes[0]!),
    sig1: await signers[1]!.signVote(later, 1, slotHashes[1]!),
  });
  const withLaterConfig: RecoveryDescriptor = {
    ...descriptor, updates: [...descriptor.updates,
      { update_nonce: 2, op: "SET_MODULE", block_bytes: bytesToHex(laterBlock), published_on: [] }],
    pq_changes: descriptor.pq_changes.map(c => c.pq_epoch === 5 ? { ...c, after_update_nonce: 2 } : c),
  };
  return { descriptor, withLaterConfig, keys, keyIds, migration, migra, copy, pair, root, upgrade,
    first: await upgrade(1, 3), second: await upgrade(2, 5) };
}

// Reuse the same signed operations across independent copies and authorization failures.
const fixture = signedHistory();

test("default plans retain classical transport and freeze all targets, actions and arrays", async () => {
  const { descriptor, migra, copy } = await fixture;
  const plan = planMultichainFanout({ ...descriptor, migra }, [fresh, copy(5), copy(6)]);
  assert.deepEqual(plan.targets.map(t => t.status), ["catch_up", "synced", "diverged"]);
  assert.deepEqual(plan.targets[0]!.actions.map(a => a.kind), ["initialize", "config", "pq_cert"]);
  assert.ok(Object.isFrozen(plan) && Object.isFrozen(plan.targets));
  for (const t of plan.targets) {
    assert.ok(Object.isFrozen(t) && Object.isFrozen(t.actions) && t.actions.every(Object.isFrozen));
  }
  assert.ok(!Object.isFrozen(fresh));
});

test("eager migration slices signed certificates and switches subsequent openings to PQ mode", async () => {
  const { withLaterConfig: descriptor, migra, migration, copy } = await fixture;
  const { targets } = planMultichainFanout({ ...descriptor, migra }, [
    fresh, copy(3), copy(4), { ...copy(4), modePq: true }, copy(5),
  ], { eagerMigra: true });
  const actions = targets[0]!.actions;
  const expected: MultichainFanoutActionKind[] = ["initialize", "config", "pq_cert", "migra", "pq_cert"];
  assert.deepEqual(actions.map(a => a.kind), expected);
  assert.equal(actions[0]!.to, deployment.entry);
  assert.equal(decodeGlauxEntryCalldata(actions[0]!.calldata).accountCallData, "0x");
  assert.ok(actions.slice(1).every(a => a.to === descriptor.account));
  assert.equal(decodePqCertCalldata(actions[2]!.calldata, false).certificates[0]!.opening.pqEpoch, 1);
  assert.equal(actions[3]!.calldata, migra);
  assert.equal(decodePqCertCalldata(actions[4]!.calldata, true).certificates[0]!.opening.pqEpoch, 4);
  for (const i of [1, 2]) {
    const partial = targets[i]!.actions;
    assert.deepEqual(partial.map(a => a.kind), ["migra", "pq_cert"]);
    assert.equal(partial[0]!.calldata,
      bytesToHex(encodeMigraCalldata({ ...migration, certificates: migration.certificates.slice(i) })));
  }
  assert.deepEqual(targets[3]!.actions.map(a => a.kind), ["pq_cert"]);
  assert.equal(targets[4]!.status, "diverged");
  assert.deepEqual(targets[4]!.actions, []);
});

test("explicit migration checks the final pair, bundled signatures and reserve chain even without targets", async () => {
  const { descriptor, migration, first } = await fixture;
  const [a, b] = migration.certificates;
  for (const bad of [
    { ...migration, pair: first.pair },
    { ...migration, certificates: [{ ...a!, pair: first.pair }, b!] },
    { ...migration, certificates: [b!, a!] },
    { ...migration, opening: { ...migration.opening, pqEpoch: 6 } },
  ]) {
    const migraCalldata = bytesToHex(encodeMigraCalldata(bad));
    assert.throws(() => planMultichainFanout(descriptor, [], { migraCalldata }), CommitmentError);
  }
  assert.throws(() => planMultichainFanout(descriptor, [], { eagerMigra: true }), CommitmentError);
});

test("a native PQ birth refuses eager migration", async () => {
  const { descriptor, keyIds, keys, migra } = await fixture;
  const opening = { n: 0 as const, slotHashes: [] as Hex[], pqEpoch: 1, keyIds, salt: ZERO_WORD,
    initialModule: ZERO_ADDRESS, initialModuleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD };
  const commitment = computePqBirthCommitment(opening);
  const account = create2Address(commitment, deployment.init_hash);
  const pqProofs = await Promise.all(keys.map((key, i) =>
    key.signPqLeg(i, birthpqDigest(account, commitment, i, key.keyId))));
  const birth = { commitment, anchor: null,
    segment_bytes: bytesToHex(encodePqBirthSegment({ opening, pqProofs, curveProofs: [] })) };
  const native = { ...descriptor, account, birth, updates: [], pq_changes: [] };
  assert.throws(() => planMultichainFanout(native, [fresh], { migraCalldata: migra }), /native PQ/);
});

test("migrated copies use the signed migration module and increment the previous module epoch", async () => {
  const { descriptor, withLaterConfig, migration, migra, copy, pair, root } = await fixture;
  const triple = { module: target, moduleCodeHash: codeHash, initPolicyHash: checkModuleCode("0x6002") } as const;
  const installed = bytesToHex(encodeMigraCalldata({
    ...migration, ...triple,
    pair: await pair(migraDigest(descriptor.account, root(4), target, codeHash, triple.initPolicyHash)),
  }));
  const observed = { ...copy(4), modePq: true, ...triple, moduleEpoch: 1 };
  const { targets } = planMultichainFanout({ ...descriptor, migra: installed }, [
    observed, { ...observed, moduleEpoch: 0 }, { ...observed, module: deployment.entry },
    { ...observed, moduleCodeHash: ZERO_WORD }, { ...observed, initPolicyHash: ZERO_WORD },
  ]);
  assert.deepEqual(targets.map(t => t.status), ["catch_up", "diverged", "diverged", "diverged", "diverged"]);
  const actions = targets[0]!.actions;
  assert.deepEqual(actions.map(a => a.kind), ["pq_cert"]);
  assert.equal(decodePqCertCalldata(actions[0]!.calldata, true).certificates[0]!.opening.pqEpoch, 4);

  const { commitmentHigh, ...afterConfig } = { ...observed, updateNonce: 2, moduleEpoch: 2 };
  const snapshot = { chain_id: 1n, block_number: 1n, block_hash: codeHash, update_nonce: 2, pq_epoch: 4,
    commitment: ZERO_WORD, pq_root: root(4), mode_pq: true, migra: installed };
  const archived = { ...withLaterConfig, snapshots: [snapshot], migra };
  assert.equal(planMultichainFanout(archived, [afterConfig], { eagerMigra: true }).targets[0]!.status, "catch_up");
  const revoked = { ...afterConfig, module: ZERO_ADDRESS, moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD };
  const explicit = planMultichainFanout(archived, [revoked, afterConfig], { migraCalldata: migra });
  assert.deepEqual(explicit.targets.map(t => t.status), ["catch_up", "diverged"]);
});

test("migrated copies cannot be behind the signed migration reserve", async () => {
  const { descriptor, migra, copy, second } = await fixture;
  const behind = { ...copy(3), modePq: true };
  const { targets } = planMultichainFanout({ ...descriptor, migra }, [
    behind, { ...behind, ...upgradedCore }, { ...copy(4), modePq: true },
  ], { upgradeCalldata: wire(second) });
  for (const plan of targets.slice(0, 2)) {
    assert.deepEqual(plan, { chainId: 1n, status: "diverged", actions: [],
      reason: "Migrated copy PQ epoch is behind the signed migration reserve" });
  }
  assert.equal(targets[2]!.status, "catch_up");
});

async function signedLegacyMigration(deployment: RecoveryDescriptor["deployment"], protocol_version: string) {
  const { account, commitment, birthSegment, block, keyIds, root, pair } = await signedReserve(deployment);
  const opening = bytesToHex(encodePqOpening({ pqEpoch: 1, keyIds }));
  const proofs = bytesToHex(encodePqPair(await pair(legacyMigraDigest(account, root(1), ZERO_ADDRESS, ZERO_WORD))));
  // The legacy pair immediately follows the address and code hash.
  const migra: Hex = `${SEL_MIGRA}00${opening.slice(2)}${ZERO_ADDRESS.slice(2)}${ZERO_WORD.slice(2)}${proofs.slice(2)}`;
  return {
    schema: DESCRIPTOR_SCHEMA, protocol_version, deployment, account, migra,
    birth: { commitment, segment_bytes: birthSegment, anchor: null }, snapshots: [], pq_changes: [],
    updates: [{ update_nonce: 1, op: "INIT_RESERVE", block_bytes: bytesToHex(block), published_on: [] }],
  } satisfies RecoveryDescriptor;
}

test("legacy signed migrations remain readable but cannot be re-encoded for fan-out", async () => {
  const descriptor = await signedLegacyMigration(deploymentFor(TESTNET_CANDIDATE_MANIFESTS["0.5.0"]), "0.5.0");
  const { migra } = descriptor;
  assert.equal(planMultichainFanout(descriptor, [fresh]).targets[0]!.status, "catch_up");
  for (const options of [{ eagerMigra: true }, { migraCalldata: migra }]) {
    assert.throws(() => planMultichainFanout(descriptor, [fresh], options),
      { name: "CommitmentError", message: /legacy protocol/ });
  }
});

test("the pre-v0.4.0 candidate uses legacy MIGRA even with a modern protocol label", async () => {
  const descriptor = await signedLegacyMigration({
    ...deployment, implementation: "0x1a999ba7d65eb904f8ff6769dbab16c02bcb27b7",
    init_hash: PRE_V040_CANDIDATE_INIT_HASH,
  }, DEFAULT_PROTOCOL_VERSION);
  const migrated = { ...fresh, anchored: true, updateNonce: 1, pqEpoch: 1, modePq: true };
  assert.equal(planMultichainFanout(descriptor, [migrated]).targets[0]!.status, "synced");
  assert.throws(() => planMultichainFanout(descriptor, [fresh], { eagerMigra: true }),
    { name: "CommitmentError", message: /Cannot encode MIGRA for a legacy protocol/ });
});

test("upgrade flushes certificates at the signed reserve", async () => {
  const { descriptor, first, copy } = await fixture;
  const upgradeCalldata = wire(first);
  const { targets } = planMultichainFanout(descriptor, [fresh, copy(4)], { upgradeCalldata, now: expiry });
  const actions = targets[0]!.actions;
  assert.deepEqual(actions.map(a => a.kind), ["initialize", "config", "pq_cert", "upgrade", "pq_cert"]);
  assert.deepEqual(decodePqCertCalldata(actions[2]!.calldata, false).certificates.map(c => c.opening.pqEpoch), [1, 2]);
  assert.deepEqual(actions[3], { kind: "upgrade", to: descriptor.account, calldata: upgradeCalldata });
  assert.equal(targets[1]!.status, "diverged");
});

test("fan-out refuses MIGRA after upgrade and permits migration at or before the upgrade reserve", async () => {
  const { descriptor, first, second, upgrade, migra, copy } = await fixture;
  const refused = planMultichainFanout(descriptor, [fresh, copy(2)], { upgradeCalldata: wire(first), migraCalldata: migra });
  for (const plan of refused.targets) {
    assert.deepEqual(plan, { chainId: 1n, status: "diverged", actions: [],
      reason: "Cannot emit MIGRA after a core upgrade targeting an earlier PQ epoch" });
  }
  for (const auth of [await upgrade(1, 4), second]) {
    const plan = planMultichainFanout(descriptor, [copy(3)], { upgradeCalldata: wire(auth), migraCalldata: migra });
    const calls = plan.targets[0]!.actions;
    assert.deepEqual(calls.map(a => a.kind), auth.opening.pqEpoch === 4 ?
      ["migra", "upgrade", "pq_cert"] : ["migra", "pq_cert", "upgrade"]);
    assert.equal(decodeMigraCalldata(calls[0]!.calldata).certificates.length, 1);
  }
});

test("an already upgraded classical copy refuses a requested MIGRA", async () => {
  const { descriptor, copy, first, migra } = await fixture;
  const upgraded = { ...copy(3), ...upgradedCore };
  const { targets } = planMultichainFanout(descriptor, [upgraded], {
    upgradeCalldata: wire(first), migraCalldata: migra,
  });
  assert.deepEqual(targets[0], { chainId: 1n, status: "diverged", actions: [],
    reason: "Cannot emit MIGRA on an upgraded classical copy" });
});

test("classical config cannot follow a planned or already activated core upgrade", async () => {
  const { withLaterConfig, copy, first } = await fixture;
  const { targets } = planMultichainFanout(withLaterConfig, [fresh, { ...copy(3), ...upgradedCore }], {
    upgradeCalldata: wire(first),
  });
  for (const plan of targets) {
    assert.deepEqual(plan, { chainId: 1n, status: "diverged", actions: [],
      reason: "Cannot emit classical config updates on an upgraded core" });
  }
});

test("pinned routing maps the core and scheme separately and guards upgraded classical catch-up", async () => {
  const { descriptor, second, copy } = await fixture;
  const routing = await readModuleRouting({
    async request({ method, params }) {
      assert.equal(params?.at(-1), "0x2a");
      if (method === "eth_call") return `0x${target.slice(2).padStart(64, "0")}${"1".padStart(64, "0")}${codeHash.slice(2)}`;
      if (method === "eth_getCode") return "0x6000";
      assert.equal(method, "eth_getStorageAt");
      return params?.[1] === PQ_SCHEME_SLOT ? `0x${"3".padStart(24, "0")}${deployment.entry.slice(2)}` : codeHash;
    },
  }, descriptor.account, "0x2a", true);
  const state: OnChainState = {
    ...routing, upgraded: true, anchored: true, rotated: false, modePq: false, lock: false,
    reserved: 0, nonce: 0n, updateNonce: 1, codeHash, pqRoot: copy(3).currentRoot!,
    commitmentPrefix192: copy(3).commitmentHigh!.slice(0, 50) as Hex,
  };
  const lagging = copyStatusFromOnChainState(2n, state, 3);
  assert.ok(Object.isFrozen(lagging));
  assert.deepEqual(lagging, {
    ...copy(3), chainId: 2n, upgraded: true, coreEpoch: 1, coreTarget: target, coreCodeHash: codeHash,
    schemeAddress: deployment.entry, schemeEpoch: 3, schemeCodeHash: codeHash,
    commitmentHigh: `0x${"0".repeat(16)}${state.commitmentPrefix192.slice(2)}`,
  });
  const before = copyStatusFromOnChainState(2n, { ...state, upgraded: false }, 3, ZERO_WORD);
  assert.deepEqual(before, {
    ...copy(3), chainId: 2n, upgraded: false, commitmentHigh: lagging.commitmentHigh,
    module: target, moduleEpoch: 1, moduleCodeHash: codeHash, initPolicyHash: ZERO_WORD,
  });
  const { commitmentHigh, ...missing } = lagging;
  const synced = { ...lagging, ...copy(5), coreEpoch: 2 };
  const { targets } = planMultichainFanout(descriptor, [
    lagging, synced, { ...synced, coreTarget: deployment.entry }, { ...synced, coreCodeHash: checkModuleCode("0x01") },
    { ...synced, coreEpoch: 3 }, missing, { ...lagging, commitmentHigh: ZERO_WORD }, { ...lagging, coreEpoch: 0 },
    { ...lagging, coreTarget: ZERO_ADDRESS }, { ...lagging, coreCodeHash: EMPTY_CODE_HASH },
    { ...lagging, schemeAddress: ZERO_ADDRESS }, { ...lagging, schemeCodeHash: EMPTY_CODE_HASH },
    { ...missing, modePq: true },
  ], { upgradeCalldata: wire(second) });
  assert.deepEqual(targets[0]!.actions.map(a => a.kind), ["pq_cert", "upgrade"]);
  assert.equal(decodePqCertCalldata(targets[0]!.actions[0]!.calldata, false).certificates.length, 2);
  assert.equal(targets[1]!.status, "synced");
  assert.ok(targets.slice(2, -1).every(t => t.status === "diverged" && t.actions.length === 0));
  assert.deepEqual(targets.at(-1)!.actions.map(a => a.kind), ["pq_cert", "upgrade"]);
  assert.equal(planMultichainFanout(descriptor, [lagging]).targets[0]!.status, "diverged");
});

test("upgrade authorizations bind the account, target, epoch, code hash, expiry and reserve pair", async () => {
  const { descriptor, first, keyIds } = await fixture;
  const plan = (upgradeCalldata: Hex, now = 0n) => planMultichainFanout(descriptor, [], { upgradeCalldata, now });
  assert.throws(() => plan(bytesToHex(encodeUpgradeCalldata({ tag: 1, payload: "0x01" }))), CodecError);
  assert.throws(() => plan(wire(first), 1n << 40n), CodecError);
  assert.throws(() => plan(wire(first), expiry + 1n), CommitmentError);
  const { a, b } = first.pair;
  const forged: Hex = `0x${a.sig.startsWith("0x00") ? "01" : "00"}${a.sig.slice(4)}`;
  for (const change of [
    { epoch: 0 }, { expiry: 0n }, { expiry: expiry + 1n },
    ...[ZERO_ADDRESS, descriptor.account, deployment.implementation, deployment.cold, deployment.checks]
      .map(target => ({ target })),
    { codeHash: ZERO_WORD }, { codeHash: EMPTY_CODE_HASH }, { opening: { pqEpoch: 6, keyIds } },
    { opening: { pqEpoch: 3, keyIds: [keyIds[1]!, keyIds[0]!, ZERO_WORD, ZERO_WORD] } },
    { pair: { a: b, b: a } }, { pair: { a: { ...a, sig: forged }, b } },
  ]) {
    assert.throws(() => plan(wire({ ...first, ...change })), CommitmentError);
  }
});
