// SPDX-License-Identifier: MIT
// Turns signed, public recovery data into GlauxEntry transactions. Nothing here signs, and nothing here asks for a
// key: every signature is already inside the data that comes in.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, checkKeys, parseHex, parseAddress } = G;

  const DESCRIPTOR_SCHEMA = "glaux.recovery-descriptor.v1";
  const BUNDLE_SCHEMA = "glaux.recovery-web.bundle.v1";
  const BACKUP_SCHEMA = "glaux.encrypted-backup.v1";

  // The deployment block of a v1 recovery descriptor, for this release.
  const address = (role) => G.CONTRACTS.find((item) => item.role === role).address.toLowerCase();
  const DEPLOYMENT = Object.freeze({
    deployer: G.NICK,
    implementation: address("I"),
    entry: address("Entry"),
    p256_soft: address("F"),
    slh_verifier: address("V"),
    checks: address("C"),
    cold: address("R"),
    init_hash: G.INIT_HASH,
  });

  // GlauxEntry initialises from the birth segment itself, and only the ERC-4337 EntryPoint may call the second one.
  const NOT_THROUGH_ENTRY = new Set(["glaux.initialize", "glaux.execute4337WithCallGas"]);

  const readArray = (value, label, max = 65535) => {
    if (!Array.isArray(value)) fail("bad-json", `${label}: expected a list`);
    if (value.length > max) fail("too-long", `${label}: more than ${max} items`);
    return value;
  };

  /** Runs a decoder and says which part of the data it refused. */
  function labelled(label, decode) {
    try {
      return decode();
    } catch (error) {
      if (error instanceof G.InputError) fail(error.code, `${label}: ${error.message}`);
      throw error;
    }
  }

  const usedIds = (ids) => ids.filter((id) => id !== G.ZERO32);
  const entryFits = (birth, calldata) => 34 + G.hexLength(birth) + G.hexLength(calldata) <= G.MAX_CALLDATA_BYTES;

  /** Both legs must be keys of the reserve, in increasing position. */
  function requireSigners(pair, keyIds, label, code) {
    if (pair[0].index >= pair[1].index || pair.some((leg) => keyIds[leg.index] !== leg.keyId)) {
      fail(code, `${label}: the two signing keys are not two keys of the PQ reserve, in increasing position`);
    }
  }

  /** Ties a certificate to the reserve it replaces and the key IDs it installs. Signatures are not checked. */
  function bindCertificate(certificate, reserve, keyIds, label, code) {
    const { old, newKeyIds, pair, proofs } = certificate;
    if (old.pqEpoch !== reserve.pqEpoch || old.pqRoot !== reserve.pqRoot) {
      fail(code, `${label}: the certificate opens another PQ reserve than the history holds there`);
    }
    if (newKeyIds.some((id, i) => id !== keyIds[i])) fail(code, `${label}: the certificate installs other key IDs`);
    requireSigners(pair, reserve.keyIds, label, code);
    if (proofs.some((proof) => proof.keyId !== keyIds[proof.index])) {
      fail(code, `${label}: a possession proof does not match its key ID`);
    }
  }

  /** One certificate: the next epoch, signed by two keys of a reserve that keeps at least two. */
  function applyChange(reserve, change) {
    const { label, pqEpoch, keyIds, certificate } = change;
    if (pqEpoch !== reserve.pqEpoch + 1) fail("broken-history", `${label}: expected pq_epoch ${reserve.pqEpoch + 1}`);
    if (usedIds(reserve.keyIds).length < 2) {
      fail("broken-history", `${label}: a reserve with fewer than two keys cannot sign a certificate`);
    }
    if (usedIds(keyIds).length < 2 || new Set(usedIds(keyIds)).size !== usedIds(keyIds).length) {
      fail("broken-history", `${label}: needs at least two different PQ keys`);
    }
    if (certificate) bindCertificate(certificate, reserve, keyIds, label, "certificate-mismatch");
    return change;
  }

  /**
   * Replays the history in order: the birth, every update block and every PQ reserve change. Each block must start
   * from the configuration the previous step left. A certificate moves the PQ root without a new update nonce and,
   * with MODE_PQ clear, commits the same slots and salt again under that root (Specification §7.7).
   *
   * `configs[u]` holds the slots and salt after update u. `reserves` holds every PQ reserve the history goes through.
   */
  function replay(commitment, birth, blockHexes, pqChanges) {
    let current = commitment;
    let config = { n: birth?.n, slotHashes: birth?.slotHashes, salt: birth?.salt };
    let reserve = birth && { pqEpoch: birth.pqEpoch, keyIds: birth.keyIds, pqRoot: birth.pqRoot };
    const configs = [config];
    const reserves = birth ? [reserve] : [];
    let next = 0;
    const applyChanges = (updateNonce) => {
      while (pqChanges[next]?.afterUpdateNonce === updateNonce) {
        reserve = applyChange(reserve, pqChanges[next++]);
        reserves.push(reserve);
        if (config.n) current = G.commitC(config.n, config.slotHashes, G.commitX(reserve.pqRoot, config.salt));
      }
    };
    applyChanges(0);
    const blocks = blockHexes.map((hex, i) => {
      const block = labelled(`update ${i + 1}`, () => G.decodeBlock(hex));
      if (block.before !== current) {
        fail("broken-history", `update ${i + 1} (${block.opName}): does not follow from the previous configuration`);
      }
      current = block.after.commitment;
      config = { n: block.after.n, slotHashes: block.after.slotHashes, salt: block.newSalt };
      configs.push(config);
      if (reserve && block.op === G.OP.INIT_RESERVE) {
        const { pqEpoch, pqRoot } = block.after;
        reserve = { pqEpoch, pqRoot, keyIds: block.reserve.newKeyIds };
        reserves.push(reserve);
      }
      applyChanges(i + 1);
      return { ...block, updateNonce: i + 1 };
    });
    return { blocks, pqChanges, configs, reserves, headCommitment: current };
  }

  /** Checks signed MIGRA calldata against the reserves of the history (the rules of scripts/recovery). */
  function readMigration(value, birth, reserves, legacy = false) {
    if (birth.form === "native-pq") fail("migra-mismatch", "migra: a post-quantum account cannot migrate");
    const migra = G.decodeMigraCalldata(value, { legacy });
    const atEpoch = (epoch) => reserves.find((reserve) => reserve.pqEpoch === epoch);
    const startEpoch = migra.opening.pqEpoch - migra.certificates.length;
    let epoch = startEpoch;
    for (const certificate of migra.certificates) {
      const reserve = atEpoch(epoch);
      const following = atEpoch(++epoch);
      if (!reserve || !following) fail("migra-mismatch", "migra: a certificate is outside the history in this data");
      bindCertificate(certificate, reserve, following.keyIds, "migra", "migra-mismatch");
      // The descriptor may hold a certificate only here. The reserve is the pq_changes entry it installs.
      following.certificate ??= certificate;
    }
    const reserve = atEpoch(epoch);
    if (!reserve || reserve.pqRoot !== migra.opening.pqRoot) {
      fail("migra-mismatch", "migra: signed for a PQ reserve that the history in this data does not have");
    }
    requireSigners(migra.pair, reserve.keyIds, "migra", "migra-mismatch");
    // MIGRA can run on any copy from startEpoch on. The planner leaves out the certificates the copy already has.
    return { epoch, startEpoch, certificates: migra.certificates, tail: migra.tail, module: migra.module.module };
  }

  function makePackage({
    source, commitment, birthHex, blockHexes = [], pqChanges = [], migraHex, accountCalldata,
    initHash = G.INIT_HASH, legacy = false,
  }) {
    const birth = birthHex === undefined ? undefined : G.decodeBirth(birthHex);
    if (!birth && commitment === undefined) fail("missing-field", 'without "birth", the account "commitment" is needed');
    const c = commitment === undefined ? birth.commitment : parseHex(commitment, { label: "commitment", bytes: 32 });
    if (birth && birth.commitment !== c) fail("commitment-mismatch", "the birth segment has a different commitment");
    if (birth?.form === "native-pq" && (legacy || blockHexes.length)) {
      fail("broken-history", "a post-quantum birth requires a supporting deployment and cannot carry classical updates");
    }
    const raw = accountCalldata === undefined ? undefined : G.decodeAccountCalldata(accountCalldata);
    if (raw && NOT_THROUGH_ENTRY.has(raw.path)) {
      fail("wrong-selector", `account calldata: ${raw.path} cannot be delivered this way`);
    }
    if (raw?.path === "glaux.migra") {
      raw.migration = G.decodeMigraCalldata(raw.hex);
      raw.opaque = false;
    }
    const history = replay(c, birth, blockHexes, pqChanges);
    if (legacy && history.blocks.some((block) => block.op === G.OP.SET_MODULE)) {
      fail("broken-history", "SET_MODULE is not supported on this deployment");
    }
    return {
      source,
      commitment: c,
      account: G.create2Address(c, initHash),
      birth,
      ...history,
      migra: migraHex === undefined ? undefined : readMigration(lowerHexOnly(migraHex, "migra"), birth, history.reserves, legacy),
      accountCalldata: raw,
    };
  }

  /** Descriptors write bytes as lowercase hex. Whether it is hex at all is for the decoder to say. */
  function lowerHexOnly(value, label) {
    if (typeof value !== "string" || /[A-F]/.test(value)) fail("not-hex", `${label}: expected lowercase 0x hex`);
    return value;
  }

  /** The reserve changes of a descriptor, in history order. `updates` is the number of signed updates. */
  function readPqChanges(value, updates) {
    let previous = 0;
    return readArray(value, "pq_changes").map((change, i) => {
      const label = `pq_changes[${i}]`;
      checkKeys(change, label, ["after_update_nonce", "pq_epoch", "key_ids"], ["certificate"]);
      const { after_update_nonce: afterUpdateNonce, pq_epoch: pqEpoch } = change;
      if (!Number.isInteger(afterUpdateNonce) || afterUpdateNonce < previous || afterUpdateNonce > updates) {
        fail("broken-history", `${label}.after_update_nonce: expected a whole number from ${previous} to ${updates}`);
      }
      previous = afterUpdateNonce;
      if (!Number.isInteger(pqEpoch) || pqEpoch < 1 || pqEpoch > 0xffffffff) {
        fail("broken-history", `${label}.pq_epoch: expected a whole number from 1 to 4294967295`);
      }
      const words = readArray(change.key_ids, `${label}.key_ids`, 4);
      if (words.length !== 4) fail("bad-length", `${label}.key_ids: expected four words`);
      const keyIds = words.map((id, j) => {
        const name = `${label}.key_ids[${j}]`;
        return parseHex(lowerHexOnly(id, name), { label: name, bytes: 32 });
      });
      let certificate;
      if (Object.hasOwn(change, "certificate")) {
        const hex = lowerHexOnly(change.certificate, `${label}.certificate`);
        if (hex === "0x") fail("missing-certificate", `${label}.certificate: empty`);
        certificate = labelled(`${label}.certificate`, () => G.decodeCertificate(hex));
      }
      return { label, afterUpdateNonce, pqEpoch, keyIds, pqRoot: G.pqRoot(pqEpoch, keyIds), certificate };
    });
  }

  function readAnchor(value, capsule) {
    checkKeys(value, "anchor", ["chain_id", "block_number", "tx_hash"]);
    if (!capsule) G.parseDecimal(value.block_number, "anchor.block_number");
    parseHex(value.tx_hash, { label: "anchor.tx_hash", bytes: 32 });
    return capsule ? BigInt(value.chain_id) : G.parseDecimal(value.chain_id, "anchor.chain_id", { min: 1 });
  }

  function readSnapshot(value, capsule = false, legacy = false) {
    const required = ["chain_id", "block_number", "block_hash", "update_nonce", "pq_epoch", "commitment", "pq_root", "mode_pq"];
    checkKeys(value, "snapshot", required, ["upgrade", "migra"]);
    if (typeof value.mode_pq !== "boolean") fail("bad-json", "snapshot.mode_pq: expected true or false");
    const upgrade = value.upgrade;
    if (upgrade !== undefined && upgrade !== null) {
      checkKeys(upgrade, "snapshot.upgrade", ["epoch", "target", "code_hash", "scheme", "scheme_epoch", "scheme_code_hash", "publication_key"]);
      G.parseDecimal(upgrade.epoch, "upgrade.epoch", { min: 1, max: 0xffffffff });
      G.parseDecimal(upgrade.scheme_epoch, "upgrade.scheme_epoch", { max: 0xffffffff });
      const target = parseAddress(upgrade.target, "upgrade.target");
      const scheme = parseAddress(upgrade.scheme, "upgrade.scheme");
      const codeHash = parseHex(upgrade.code_hash, { label: "upgrade.code_hash", bytes: 32 });
      const schemeHash = parseHex(upgrade.scheme_code_hash, { label: "upgrade.scheme_code_hash", bytes: 32 });
      parseHex(upgrade.publication_key, { label: "upgrade.publication_key", bytes: 32 });
      if (target === G.ZERO_ADDRESS || codeHash === G.ZERO32 || codeHash === G.EMPTY_CODE_HASH ||
          schemeHash === G.EMPTY_CODE_HASH || (scheme === G.ZERO_ADDRESS) !== (schemeHash === G.ZERO32)) {
        fail("bad-json", "snapshot.upgrade: invalid address and code hash");
      }
    }
    return {
      chainId: capsule ? BigInt(value.chain_id) : G.parseDecimal(value.chain_id, "snapshot.chain_id", { min: 1 }),
      blockNumber: capsule ? BigInt(value.block_number) : G.parseDecimal(value.block_number, "snapshot.block_number"),
      blockHash: parseHex(value.block_hash, { label: "snapshot.block_hash", bytes: 32 }),
      updateNonce: G.parseDecimal(value.update_nonce, "snapshot.update_nonce", { max: 0xffff }),
      pqEpoch: G.parseDecimal(value.pq_epoch, "snapshot.pq_epoch", { max: 0xffffffff }),
      pqRoot: parseHex(value.pq_root, { label: "snapshot.pq_root", bytes: 32 }),
      commitment: parseHex(value.commitment, { label: "snapshot.commitment", bytes: 32 }),
      modePq: value.mode_pq,
      upgraded: upgrade === undefined ? undefined : Boolean(upgrade),
      migra: value.migra === undefined ? undefined : G.decodeMigraCalldata(lowerHexOnly(value.migra, "snapshot.migra"), { legacy }),
    };
  }

  const LEGACY_INIT_HASH = "0x8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9";
  const KNOWN_PROTOCOLS = new Map([
    ["0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952", "0.4.0"],
    ["0xe7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a", "0.5.0"],
    [G.INIT_HASH, G.PROTOCOL_VERSION],
    ["0x1d5c6df05a9a8e4d1cc106e752f92a7f1b0a1289804033a861ee312b9c440da3", G.PROTOCOL_VERSION],
    [G.cloneInitHash("0x1f69833dbcf9b90e6aee54c9a4544b5ec10f5e1d"), "0.15.0"],
  ]);
  const legacyVersion = (version) => ["0.3.0", "0.4.0", "0.5.0"].includes(version);

  /** Capsule inspection can replay a self-consistent deployment. Transaction planning stays pinned. */
  function readDescriptor(source, { capsule = false } = {}) {
    checkKeys(
      source,
      "descriptor",
      ["schema", "protocol_version", "account", "deployment", "birth", "updates", "snapshots"],
      ["pq_changes", "migra"],
    );
    if (source.schema !== DESCRIPTOR_SCHEMA) fail("unknown-schema", "recovery data: unknown descriptor schema");
    const { deployment, protocol_version: version } = source;
    if (!capsule && version !== G.PROTOCOL_VERSION) {
      fail("wrong-version", `descriptor: made for another protocol version; this app handles ${G.PROTOCOL_VERSION} only`);
    }
    checkKeys(source.deployment, "deployment", Object.keys(DEPLOYMENT));
    const legacy = capsule && (deployment.init_hash === LEGACY_INIT_HASH || legacyVersion(version));
    if (capsule) {
      const { deployer, init_hash: initHash, ...contracts } = deployment;
      const addresses = Object.values(contracts);
      if (deployer !== G.NICK || initHash !== G.cloneInitHash(deployment.implementation) ||
          new Set(addresses).size !== addresses.length || addresses.some((address) => address === G.NICK || address === G.ZERO_ADDRESS)) {
        fail("wrong-deployment", "the descriptor deployment is inconsistent");
      }
      const pinnedVersion = KNOWN_PROTOCOLS.get(initHash);
      if (pinnedVersion !== undefined && pinnedVersion !== version) fail("wrong-version", "the descriptor version disagrees with its deployment");
    } else {
      for (const [key, expected] of Object.entries(DEPLOYMENT)) {
        if (deployment[key] !== expected) {
          fail("wrong-deployment", `deployment.${key}: not the v${G.PROTOCOL_VERSION} testnet deployment`);
        }
      }
    }
    checkKeys(source.birth, "birth", ["commitment", "segment_bytes", "anchor"]);
    const birthChain = source.birth.anchor === null ? undefined : readAnchor(source.birth.anchor, capsule);
    const snapshots = readArray(source.snapshots, "snapshots").map((snapshot) => readSnapshot(snapshot, capsule, legacy));
    const publishedChains = [];
    const blockHexes = readArray(source.updates, "updates").map((update, i) => {
      const label = `updates[${i}]`;
      checkKeys(update, label, ["update_nonce", "op", "block_bytes", "published_on"]);
      if (update.update_nonce !== i + 1) fail("broken-history", `${label}: expected update_nonce ${i + 1}`);
      const chains = readArray(update.published_on, `${label}.published_on`).map((anchor) => readAnchor(anchor, capsule));
      if (new Set(chains).size !== chains.length) fail("ambiguous", `${label}: duplicate publication chain`);
      publishedChains.push(chains);
      return update.block_bytes;
    });
    const result = makePackage({
      source: "recovery descriptor",
      commitment: source.birth.commitment,
      birthHex: source.birth.segment_bytes,
      blockHexes,
      pqChanges: source.pq_changes === undefined ? [] : readPqChanges(source.pq_changes, blockHexes.length),
      migraHex: source.migra,
      initHash: deployment.init_hash,
      legacy,
    });
    result.blocks.forEach((block, i) => {
      if (source.updates[i].op !== block.opName) {
        fail("broken-history", `updates[${i}]: "op" says ${String(source.updates[i].op).slice(0, 32)}, the block is ${block.opName}`);
      }
    });
    if (parseAddress(source.account, "account") !== result.account) {
      fail("commitment-mismatch", "descriptor: the birth segment belongs to a different account address");
    }
    if (capsule) {
      G.checkSnapshotOrder(source.snapshots);
      G.checkSnapshotHistory(result, source.snapshots, legacy);
    }
    return { ...result, birthChain, snapshots, publishedChains };
  }

  /**
   * Reads pasted recovery data. Accepted: a v1 recovery descriptor, a bundle exported by this app, a small JSON
   * object {birth, commitment, blocks, account_calldata}, or a bare 0x birth segment.
   */
  function parsePackage(text) {
    if (typeof text === "string" && /^\s*0x/.test(text)) {
      return makePackage({ source: "birth segment", birthHex: text.trim() });
    }
    const source = G.parseJsonObject(text, "recovery data");
    if (source.schema === DESCRIPTOR_SCHEMA) return readDescriptor(source);
    if (source.schema === BUNDLE_SCHEMA) {
      if (source.protocol_version !== G.PROTOCOL_VERSION) fail("wrong-version", "bundle: made for another protocol version");
      if (source.complete !== true || !G.isObject(source.descriptor)) {
        fail("incomplete-history", "bundle: the scan could not rebuild the full signed history, so there is no descriptor");
      }
      const pack = readDescriptor(source.descriptor);
      if (pack.account !== parseAddress(source.account, "bundle account")) fail("other-account", "bundle: descriptor for another account");
      return { ...pack, source: "exported bundle" };
    }
    if (source.schema === BACKUP_SCHEMA) {
      fail("encrypted-backup", "recovery data: this is an encrypted backup. Decrypt it in panel 3 first");
    }
    if (source.schema !== undefined) fail("unknown-schema", "recovery data: unknown schema");
    checkKeys(source, "recovery data", [], ["birth", "commitment", "blocks", "account_calldata"]);
    const blockHexes = source.blocks === undefined ? [] : readArray(source.blocks, "blocks");
    if (source.account_calldata !== undefined && blockHexes.length) {
      fail("ambiguous", 'recovery data: use either "blocks" or "account_calldata", not both');
    }
    return makePackage({
      source: "signed blocks",
      commitment: source.commitment,
      birthHex: source.birth,
      blockHexes,
      accountCalldata: source.account_calldata,
    });
  }

  /** Signed glaux.spend calldata, as an extra input next to the recovery data. */
  function parseSpend(value) {
    const decoded = G.decodeAccountCalldata(value);
    if (decoded.path !== "glaux.spend") fail("wrong-selector", `spend: expected glaux.spend calldata, found ${decoded.path}`);
    return decoded.spend;
  }

  function requireChain(expected, actual, who = "RPC") {
    if (expected !== actual) {
      fail("chain-mismatch", `${who} is on ${G.chainName(actual)} (${actual}), not ${G.chainName(expected)} (${expected})`);
    }
  }

  /** state() holds no PQ epoch, so the reserve of a copy is recognised by its pqRoot(). */
  function findReserve(pack, { pqRoot, pqEpoch }) {
    if (pqRoot === undefined && pqEpoch === undefined) {
      fail("missing-pq-state", "this data changes the PQ reserve, so pqRoot() of the account on this chain is needed");
    }
    const found = pack.reserves.find(
      (reserve) =>
        (pqRoot === undefined || reserve.pqRoot === pqRoot) && (pqEpoch === undefined || reserve.pqEpoch === pqEpoch),
    );
    if (!found) fail("state-mismatch", "the account on this chain holds a PQ reserve that this data does not have");
    return found;
  }

  /** The commitment of a copy that holds the keys of update `nonce` and the given PQ reserve. */
  function commitmentAt(pack, nonce, reserve) {
    const { n, slotHashes, salt } = pack.configs[nonce];
    return n ? G.commitC(n, slotHashes, G.commitX(reserve.pqRoot, salt)) : pack.commitment;
  }

  /**
   * Where the account on the target chain stands in this history. An account without a birth is not anchored.
   * `reserve` is set only when the data holds reserve changes or a migration.
   */
  function locate(pack, target) {
    const pq = pack.pqChanges.length > 0 || pack.migra !== undefined;
    const raw = pack.accountCalldata;
    const { state } = target;
    if (target.anchored && state.upgraded) fail("wrong-state", "the account has been upgraded; v0.6.0 calldata no longer applies");
    const modePq = target.anchored ? state.modePq : pack.birth?.form === "native-pq";
    if (modePq) {
      if ((!pq && pack.blocks.length) || target.wantsSpend || raw?.blocks.length || raw?.spend) {
        fail("wrong-state", "the account is in post-quantum mode; classical updates and spends are closed");
      }
      if (raw?.path === "glaux.migra") fail("wrong-state", "the account is already in post-quantum mode; MIGRA is closed");
    }
    if (!target.anchored) {
      if (!pack.birth) fail("missing-birth", "the account does not exist on this chain yet, so the birth segment is needed");
      return { applied: 0, commitment: pack.commitment, reserve: pq ? pack.reserves[0] : undefined, modePq };
    }
    if (modePq) {
      const applied = Math.min(state.updateNonce, pack.blocks.length);
      return { applied, commitment: undefined, reserve: pq ? findReserve(pack, state) : undefined, modePq: true };
    }
    if (raw) return { applied: 0, commitment: undefined };
    const nonce = state.updateNonce;
    if (nonce > pack.blocks.length) {
      fail(
        "history-behind",
        `the chain is at update ${nonce}, but this data ends at update ${pack.blocks.length}. Scan for newer updates first`,
      );
    }
    const reserve = pq ? findReserve(pack, state) : undefined;
    let commitment = nonce === 0 ? pack.commitment : pack.blocks[nonce - 1].after.commitment;
    if (pq) commitment = commitmentAt(pack, nonce, reserve);
    // Certificates that are not in the data also change the commitment, so a mismatch can be legitimate history.
    if (!G.commitmentMatches(commitment, state)) {
      fail("state-mismatch", `the account on this chain has a different configuration at update ${nonce}`);
    }
    // INIT_RESERVE moves the update nonce and the PQ epoch together.
    const split = (block, i) => block.op === G.OP.INIT_RESERVE && nonce > i !== reserve.pqEpoch >= block.after.pqEpoch;
    if (pq && pack.blocks.some(split)) {
      fail("state-mismatch", "the update nonce and the PQ reserve of this chain disagree about INIT_RESERVE");
    }
    return { applied: nonce, commitment, reserve, modePq: false };
  }

  function checkRawCalldata(raw, commitment, state) {
    let current = commitment;
    const matches = (value) => current !== undefined ? value === current : G.commitmentMatches(value, state);
    for (const block of raw.blocks) {
      if (!matches(block.before)) fail("state-mismatch", "account calldata: the update does not match the current configuration");
      current = block.after.commitment;
    }
    if (raw.spend && !matches(raw.spend.opening.commitment)) {
      fail("state-mismatch", "account calldata: the spend does not match the current configuration");
    }
  }

  /** The planning target of a probed glaux account. pqRoot() goes along with state() to tell the PQ epoch. */
  function targetFromProbe({ chainId, anchored, state, pqRoot, checks }, pack, { spend } = {}) {
    // The core can apply signed recovery operations even if the registered module is unavailable on this chain.
    const raw = pack?.accountCalldata;
    const updatesOnly = raw ? raw.path === "glaux.config" : pack?.blocks.length > 0;
    const coreOnly = pack && !spend && (updatesOnly || pack.pqChanges.length > 0 || pack.migra !== undefined);
    const failed = checks.find((check) => !check.ok && !(coreOnly && check.moduleOnly));
    if (failed) fail("wrong-state", `A check failed on the account: ${failed.label}.`);
    return { chainId, anchored, state: { ...state, pqRoot } };
  }

  /**
   * Plans the GlauxEntry transactions for one chain.
   * @param pack   result of parsePackage
   * @param target { chainId, anchored, state } with `state` from decodeState when the account is anchored. Data with
   *               reserve changes or a migration also needs `state.pqRoot` (or `state.pqEpoch`), see targetFromProbe.
   * @param spend  optional result of parseSpend; it must be signed for this chain and for the final configuration
   * @param expectedChainId the chain a person asked for. A chain outside the recorded testnets is planned only with it.
   */
  function planTransactions(pack, target, { spend, now, expectedChainId } = {}) {
    const recorded = G.chainById(target.chainId) !== undefined;
    if (expectedChainId !== undefined) {
      requireChain(G.parseDecimal(expectedChainId, "chain ID", { min: 1 }), target.chainId, "the account state");
    } else if (!recorded) {
      fail("wrong-chain", `chain ${target.chainId} is not one of the recorded v${G.PROTOCOL_VERSION} testnets`);
    }
    // Calldata names no chain, but a spend that was signed in this page is known to be for one.
    const spendChain = (spend ?? pack.accountCalldata?.spend)?.chainId;
    if (spendChain !== undefined) requireChain(spendChain, target.chainId, "the account state");
    if (spend && pack.accountCalldata) fail("ambiguous", "use either a signed spend or account calldata, not both");
    if (spend && pack.migra) {
      fail("wrong-state", "this data migrates the account to post-quantum mode; a classical spend cannot go with it");
    }
    const at = locate(pack, { ...target, wantsSpend: spend !== undefined });
    const { applied, commitment } = at;
    let { reserve, modePq } = at;
    let nonce = applied;
    const migra = modePq ? undefined : pack.migra;
    if (migra && reserve.pqEpoch > migra.epoch) {
      fail(
        "stale-migra",
        `migra is signed for PQ epoch ${migra.epoch}, but this chain is already at epoch ${reserve.pqEpoch}. It needs a new signature`,
      );
    }
    // A pending MIGRA goes out as soon as this chain holds the reserve its first certificate replaces, like the
    // emergency plan of the SDK (sdk/src/recovery/fanout.ts). Until then only the INIT_RESERVE updates, with the
    // updates they build on, and the earlier certificates are sent. All other updates are left out: MIGRA closes
    // them, and each one would leave the classical keys in charge for longer.
    const lastUpdate = migra
      ? pack.blocks.reduce((last, block) => (block.op === G.OP.INIT_RESERVE ? block.updateNonce : last), 0)
      : pack.blocks.length;
    const insideMigra = ({ pqEpoch }) => migra !== undefined && pqEpoch > migra.startEpoch && pqEpoch <= migra.epoch;
    // What this chain still lacks, in the order of the history: after_update_nonce places each reserve change.
    const queue = [];
    let nextChange = 0;
    for (let u = 0; u <= pack.blocks.length; u++) {
      if (u > applied && u <= lastUpdate && !at.modePq && !pack.accountCalldata) queue.push({ block: pack.blocks[u - 1] });
      while (pack.pqChanges[nextChange]?.afterUpdateNonce === u) {
        const change = pack.pqChanges[nextChange++];
        if (change.pqEpoch > at.reserve.pqEpoch && !insideMigra(change)) queue.push({ change });
      }
    }
    const pending = queue.filter((item) => item.block).length;
    // MIGRA is signed for one PQ root, so changes beyond that root follow it.
    const beyond = (item) => migra !== undefined && item.change?.pqEpoch > migra.epoch;
    const first = queue.filter((item) => !beyond(item));
    const later = queue.filter(beyond);
    const steps = [];
    const warnings = [];
    const needsBirth = () => !target.anchored && steps.length === 0;
    const add = (label, accountCalldata, details = {}) => {
      const birth = needsBirth() ? pack.birth.hex : "0x";
      steps.push({
        label: birth === "0x" ? label : `Deploy the account, then ${label}`,
        chainId: target.chainId,
        to: G.ENTRY,
        value: "0x0",
        data: G.encodeEntryCalldata(pack.commitment, birth, accountCalldata),
        updates: [],
        ...details,
        // The sender refuses a spend step whose spend is not marked for the chain of the step.
        ...(details.spend ? { spend: { ...details.spend, chainId: target.chainId } } : {}),
      });
    };
    const deploy = () => {
      add("stop there", "0x");
      steps[0].label = "Deploy and initialise the account";
    };
    /** The update as it is sent now, opened against the PQ root this chain holds by then. */
    const send = (block) => {
      let { hex } = block;
      if (reserve && block.pqRoot !== reserve.pqRoot) {
        if (block.op === G.OP.INIT_RESERVE) fail("state-mismatch", "INIT_RESERVE is signed for another PQ root");
        hex = G.reopenBlock(block, reserve.pqRoot);
      }
      if (reserve && block.op === G.OP.INIT_RESERVE) {
        reserve = pack.reserves.find((item) => item.pqEpoch === block.after.pqEpoch);
      }
      nonce = block.updateNonce;
      return { ...block, hex };
    };
    const emit = ({ block, change }) => {
      if (block) {
        const { updateNonce, opName, hex } = send(block);
        add(`apply update ${updateNonce} (${opName})`, G.concatHex(G.SELECTORS["glaux.config"], hex), {
          updates: [updateNonce],
        });
        return;
      }
      const { label, pqEpoch, certificate } = change;
      if (!certificate) {
        fail("missing-certificate", `${label}: this chain still needs the change to PQ epoch ${pqEpoch}, but it has no certificate`);
      }
      const data = G.encodePqCertCalldata(certificate.hex, modePq ? undefined : pack.configs[nonce]);
      if (needsBirth() && !entryFits(pack.birth.hex, data)) deploy();
      add(`PQ reserve change (epoch ${pqEpoch})`, data, { pqEpoch });
      reserve = change;
    };
    /**
     * MIGRA with the certificates this chain lacks, in one transaction. They keep their PqOpening there, which does
     * not name the classical configuration, so an update sent by someone else in between cannot make them revert.
     * On a chain without the account the birth goes into the same transaction. Only a payload above the size limit
     * is split.
     */
    const activate = () => {
      const calldata = () => G.encodeMigraCalldata(migra.certificates.slice(reserve.pqEpoch - migra.startEpoch), migra.tail);
      const already = steps.length;
      while (!entryFits("0x", calldata())) {
        const change = pack.pqChanges.find((item) => item.pqEpoch === reserve.pqEpoch + 1 && insideMigra(item));
        if (!change) fail("too-long", "the MIGRA payload cannot be reduced to the calldata limit");
        emit({ change });
      }
      if (needsBirth() && !entryFits(pack.birth.hex, calldata())) deploy();
      if (steps.length > already) {
        warnings.push("MIGRA does not fit in one transaction here. The classical keys stay in charge until MIGRA is mined.");
      }
      add("Activate post-quantum mode (MIGRA)", calldata());
      reserve = pack.reserves.find((item) => item.pqEpoch === migra.epoch);
      modePq = true;
      noteMigration(migra.module, warnings);
    };

    if (pack.accountCalldata) {
      const raw = pack.accountCalldata;
      checkRawCalldata(raw, commitment, target.state);
      add(`run ${raw.path}`, raw.hex, { spend: raw.spend });
      if (raw.opaque) warnings.push(`${raw.path} is passed through as it is. This app did not decode it.`);
      if (raw.migration) noteMigration(raw.migration.module.module, warnings);
      noteSpend(raw.spend, now, warnings);
    } else {
      let split = first.length;
      if (spend) {
        if (spend.opening.commitment !== pack.headCommitment) {
          fail("state-mismatch", "the spend is signed for a different configuration than the history ends in");
        }
        // Updates at the end of the queue join the spend. SET_MODULE is only valid on its own, and one
        // updateAndSpend holds at most 255 updates.
        const joins = (item) => item.block && item.block.op !== G.OP.SET_MODULE;
        while (split > 0 && joins(first[split - 1]) && first.length - split < 255) split--;
      }
      first.slice(0, split).forEach(emit);
      if (spend) {
        const joined = first.slice(split).map((item) => send(item.block));
        if (joined.length) {
          const calldata = G.concatHex(
            G.SELECTORS["glaux.updateAndSpend"],
            G.uintHex(joined.length, 1),
            ...joined.map((block) => block.hex),
            "0x" + spend.hex.slice(10),
          );
          const updates = joined.map((block) => block.updateNonce);
          add(`apply update ${updates.join(", ")} and run the spend`, calldata, { updates, spend });
        } else {
          add("run the spend", spend.hex, { spend });
        }
        noteSpend(spend, now, warnings);
      }
      if (migra) activate();
      later.forEach(emit);
      if (!steps.length && !target.anchored) deploy();
    }
    const closed = modePq ? pack.blocks.length - nonce : 0;
    if (closed) {
      warnings.push(
        migra
          ? `MIGRA goes first, so ${closed} classical update(s) in this data are left out. They have no effect after it.`
          : `This chain is in post-quantum mode, so ${closed} classical update(s) in this data cannot be applied.`,
      );
    }
    if (steps.length > 1) warnings.push("Send the transactions in order and wait for each one to be mined.");
    if (steps.length && !recorded) {
      warnings.unshift(
        `Chain ${target.chainId} is not one of the recorded testnets. Before sending, check all six pinned v${G.PROTOCOL_VERSION} runtimes in panel 4.`,
      );
    }
    return { chainId: target.chainId, account: pack.account, steps, warnings, applied, pending };
  }

  function noteSpend(spend, now, warnings) {
    if (!spend) return;
    warnings.push("A spend is signed for one chain and one nonce. Calldata does not show which, so simulate it first.");
    if (now !== undefined && spend.validUntil < now) warnings.push("The spend has expired and will revert.");
  }

  function noteMigration(module, warnings) {
    warnings.push("MIGRA is permanent: it closes classical updates and spends of this account on this chain.");
    if (module !== G.ZERO_ADDRESS) warnings.push(`MIGRA also installs the module ${G.checksumAddress(module)}.`);
  }

  // ---------------------------------------------------------------- output

  // Linux refuses a single command argument of 128 KiB or more.
  const MAX_ARGUMENT_CHARS = 131071;

  /**
   * A cast command for one planned transaction. Only checked lowercase hex and a checked integer are written into
   * it. The account name and the RPC URL stay shell variables, so neither is ever pasted into the command.
   */
  function formatCastSend({ chainId, data }) {
    const chain = G.parseDecimal(chainId, "chain ID", { min: 1 });
    const calldata = parseHex(data, { label: "calldata", minBytes: 1 });
    return [
      `cast send ${G.checksumAddress(G.ENTRY)}`,
      `--data ${calldata}`,
      `--chain ${chain}`,
      '--account "$PAYER"',
      '--rpc-url "$RPC_URL"',
    ].join(" \\\n  ");
  }

  const castFitsLinux = (data) => data.length <= MAX_ARGUMENT_CHARS;

  /** Parameters for eth_sendTransaction. The wallet chooses gas and nonce and asks the person to confirm. */
  function walletTransaction(step, from) {
    return {
      from: parseAddress(from, "wallet account"),
      to: G.ENTRY,
      value: "0x0",
      data: parseHex(step.data, { label: "calldata", minBytes: 1 }),
      chainId: "0x" + G.parseDecimal(step.chainId, "chain ID", { min: 1 }).toString(16),
    };
  }

  /** Names a pinned glaux revert without displaying arbitrary provider data. */
  function describeRevert(data) {
    return typeof data === "string" && data.length === 10 ? G.errorName(data.toLowerCase()) : undefined;
  }

  Object.assign(G, {
    DESCRIPTOR_SCHEMA,
    BUNDLE_SCHEMA,
    BACKUP_SCHEMA,
    DEPLOYMENT,
    readArray,
    lowerHexOnly,
    readDescriptor,
    parsePackage,
    readMigration,
    parseSpend,
    requireChain,
    commitmentAt,
    targetFromProbe,
    planTransactions,
    formatCastSend,
    castFitsLinux,
    walletTransaction,
    describeRevert,
  });
})(globalThis);
