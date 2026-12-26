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

  Object.assign(G, { canonicalAnchor, canonicalSnapshot, serializeDescriptor });
})(globalThis);
