// SPDX-License-Identifier: MIT
// The canonical text of a v1 recovery descriptor, the same bytes as serializeRecoveryDescriptor in the SDK
// (sdk/src/recovery/descriptor.ts): keys in schema order, two spaces per level, lowercase hex, one final newline.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, checkKeys, parseHex, parseDecimal } = G;

  /** Where a transaction was included, or null. */
  function canonicalAnchor(value) {
    if (value === null) return null;
    checkKeys(value, "anchor", ["chain_id", "block_number", "tx_hash"]);
    return {
      chain_id: parseDecimal(value.chain_id, "anchor.chain_id", { min: 1 }),
      block_number: parseDecimal(value.block_number, "anchor.block_number"),
      tx_hash: parseHex(value.tx_hash, { label: "anchor.tx_hash", bytes: 32 }),
    };
  }

  /** A snapshot that the planner has already read and checked. */
  function canonicalSnapshot(value) {
    const { upgrade, migra } = value;
    return {
      chain_id: Number(value.chain_id),
      block_number: Number(value.block_number),
      block_hash: value.block_hash.toLowerCase(),
      update_nonce: Number(value.update_nonce),
      pq_epoch: Number(value.pq_epoch),
      commitment: value.commitment.toLowerCase(),
      pq_root: value.pq_root.toLowerCase(),
      mode_pq: value.mode_pq,
      ...(upgrade === undefined ? {} : { upgrade: upgrade && {
        epoch: Number(upgrade.epoch),
        target: upgrade.target.toLowerCase(),
        code_hash: upgrade.code_hash.toLowerCase(),
        scheme: upgrade.scheme.toLowerCase(),
        scheme_epoch: Number(upgrade.scheme_epoch),
        scheme_code_hash: upgrade.scheme_code_hash.toLowerCase(),
        publication_key: upgrade.publication_key.toLowerCase(),
      } }),
      ...(migra === undefined ? {} : { migra }),
    };
  }

  const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
  const compareSnapshots = (a, b) => compare(a.chain_id, b.chain_id) || compare(a.block_number, b.block_number);

  /** The window of reserve epochs the replay visits at each update nonce. */
  function epochsByNonce(pack) {
    let epoch = pack.birth.pqEpoch;
    let next = 0;
    return pack.configs.map((_, nonce) => {
      const block = pack.blocks[nonce - 1];
      if (block?.op === G.OP.INIT_RESERVE) epoch = block.after.pqEpoch;
      const first = epoch;
      while (pack.pqChanges[next]?.afterUpdateNonce === nonce) epoch = pack.pqChanges[next++].pqEpoch;
      return [first, epoch];
    });
  }

  /** Compares the state records of one chain in block order. Omitted upgrades are unknown. */
  function checkSnapshotOrder(snapshots) {
    const stateFields = ["block_hash", "update_nonce", "pq_epoch", "commitment", "pq_root", "mode_pq"];
    let previous;
    let latestUpgrade;
    const schemes = new Map();
    for (const snapshot of snapshots.slice().sort(compareSnapshots)) {
      const { chain_id: chainId, block_number: blockNumber, upgrade } = snapshot;
      const mismatch = () => fail("state-mismatch", `the snapshots of ${G.chainName(chainId)} disagree at block ${blockNumber}`);
      if (previous?.chain_id !== chainId) {
        previous = undefined;
        latestUpgrade = undefined;
        schemes.clear();
      }
      if (previous?.block_number === blockNumber) {
        if (stateFields.some((field) => previous[field] !== snapshot[field]) ||
            (previous.upgrade !== undefined && upgrade !== undefined &&
             JSON.stringify(previous.upgrade) !== JSON.stringify(upgrade))) mismatch();
      } else if (previous && (snapshot.update_nonce < previous.update_nonce ||
          snapshot.pq_epoch < previous.pq_epoch || (previous.mode_pq && !snapshot.mode_pq))) {
        mismatch();
      } else if (previous?.mode_pq && snapshot.update_nonce !== previous.update_nonce) {
        fail("state-mismatch", `snapshot of ${G.chainName(chainId)} at block ${blockNumber}: update_nonce changed after MIGRA`);
      }
      if (upgrade !== undefined && latestUpgrade &&
          (!upgrade || upgrade.epoch < latestUpgrade.epoch ||
           (upgrade.epoch === latestUpgrade.epoch && (upgrade.target !== latestUpgrade.target ||
            upgrade.code_hash !== latestUpgrade.code_hash)))) mismatch();
      if (upgrade) {
        const scheme = `${upgrade.scheme}:${upgrade.scheme_code_hash}`;
        if ((schemes.get(upgrade.scheme_epoch) ?? scheme) !== scheme) mismatch();
        schemes.set(upgrade.scheme_epoch, scheme);
        latestUpgrade = upgrade;
      }
      previous = previous?.block_number === blockNumber ? { ...previous, ...snapshot } : snapshot;
    }
  }

  function checkSnapshotHistory(pack, snapshots, legacy = false) {
    if (!snapshots.length) return;
    const epochs = epochsByNonce(pack);
    const reserves = new Map(pack.reserves.map((reserve) => [reserve.pqEpoch, reserve]));
    for (const snapshot of snapshots) {
      const { update_nonce: nonce, pq_epoch: epoch, pq_root: root, commitment, mode_pq: pq } = snapshot;
      const [first, last] = epochs[nonce] ?? [];
      const reserve = reserves.get(epoch);
      if (!reserve || first === undefined || epoch < first || epoch > last || reserve.pqRoot !== root ||
          (!pq && (pack.birth.form === "native-pq" || G.commitmentAt(pack, nonce, reserve) !== commitment))) {
        fail("state-mismatch", "the snapshot does not match the descriptor history");
      }
      if (snapshot.migra !== undefined) G.readMigration(snapshot.migra, pack.birth, pack.reserves, legacy);
    }
  }

  /** Checks a descriptor as panel 3 does and returns it with every key in schema order. */
  function canonicalDescriptor(source) {
    if (!G.isObject(source) || source.schema !== G.DESCRIPTOR_SCHEMA) fail("unknown-schema", "descriptor: unknown schema");
    const pack = G.parsePackage(JSON.stringify(source));
    const changes = pack.pqChanges.map((change, i) => {
      // The planner can fill in a certificate from MIGRA. Only what the source holds is written.
      const { certificate } = source.pq_changes[i];
      return {
        after_update_nonce: change.afterUpdateNonce,
        pq_epoch: change.pqEpoch,
        key_ids: change.keyIds,
        ...(certificate === undefined ? {} : { certificate }),
      };
    });
    return {
      schema: G.DESCRIPTOR_SCHEMA,
      protocol_version: G.PROTOCOL_VERSION,
      account: pack.account,
      deployment: { ...G.DEPLOYMENT },
      birth: {
        commitment: pack.commitment,
        segment_bytes: pack.birth.hex,
        anchor: canonicalAnchor(source.birth.anchor),
      },
      updates: pack.blocks.map((block, i) => ({
        update_nonce: block.updateNonce,
        op: block.opName,
        block_bytes: block.hex,
        published_on: source.updates[i].published_on.map(canonicalAnchor),
      })),
      ...(changes.length ? { pq_changes: changes } : {}),
      snapshots: source.snapshots.map(canonicalSnapshot),
      ...(source.migra === undefined ? {} : { migra: source.migra }),
    };
  }

  // Every string in a canonical descriptor is a fixed name or checked hex, so JSON.stringify writes plain ASCII.
  const serializeDescriptor = (source) => JSON.stringify(canonicalDescriptor(source), null, 2) + "\n";

  Object.assign(G, {
    canonicalAnchor, canonicalSnapshot, compareSnapshots, epochsByNonce, checkSnapshotOrder, checkSnapshotHistory, serializeDescriptor,
  });
})(globalThis);
