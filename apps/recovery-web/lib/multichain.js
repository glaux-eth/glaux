// SPDX-License-Identifier: MIT
// Catch-up across chains, offline. Reads exported logs, bundles and recovery descriptors of one account, works out
// where each chain stands, and plans what each one still lacks. Nothing in this file makes a request.
//
// Logs only say where a chain stands: every byte of a transaction comes from signed blocks, certificates and MIGRA. A
// logged change must be the same change as the signed one with its number. Two different changes with one number, or a
// missing number, stop the plan instead of being guessed around.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, checkKeys, parseHex, parseDecimal, readArray, ZERO32 } = G;

  const REPORT_SCHEMA = "glaux.recovery-web.catch-up.v1";
  const MAX_DOCUMENTS = 64;
  const MAX_CHAINS = 64;

  /** Runs a reader and says which part of the data it refused. */
  function within(label, read) {
    try {
      return read();
    } catch (error) {
      if (error instanceof G.InputError) fail(error.code, `${label}: ${error.message}`);
      if (error instanceof G.RpcError) fail("bad-log", `${label}: ${error.message.replace("eth_getLogs: ", "")}`);
      throw error;
    }
  }

  const highest = (numbers) => numbers.reduce((top, n) => Math.max(top, n), 0);

  /**
   * The numbers after `floor`, up to `last`, that are not in `known`, as [from, to] ranges. It walks `known`, not the
   * numbers: a forged log can claim any PQ epoch up to 2^32 - 1.
   */
  function missingRanges(floor, known, last) {
    const ranges = [];
    let previous = floor;
    for (const n of [...known].sort((a, b) => a - b)) {
      if (n > previous + 1) ranges.push([previous + 1, n - 1]);
      previous = Math.max(previous, n);
    }
    if (last > previous) ranges.push([previous + 1, last]);
    return ranges;
  }
  const describeRanges = (ranges) => ranges.map(([from, to]) => (from === to ? `${from}` : `${from} to ${to}`)).join(", ");

  // ---------------------------------------------------------------- what the data says

  /** Every change seen at each number (update nonce or PQ epoch). Two different ones at one number: equivocation. */
  class Ledger {
    constructor(kind) {
      this.kind = kind;
      this.entries = new Map();
    }
    add(number, source, detail, signed) {
      if (!this.entries.has(number)) this.entries.set(number, new Map());
      const variants = this.entries.get(number);
      const key = JSON.stringify(detail);
      if (!variants.has(key)) variants.set(key, { detail, seenIn: new Set(), signed: new Map() });
      const variant = variants.get(key);
      variant.seenIn.add(source);
      if (signed) {
        const identity = signed.signedIdentity;
        if (!variant.signed.has(identity)) variant.signed.set(identity, { block: signed, seenIn: new Set() });
        variant.signed.get(identity).seenIn.add(source);
      }
    }
    numbers() {
      return [...this.entries.keys()].sort((a, b) => a - b);
    }
    /** The signed form of the change. Only meaningful without a conflict at this number. */
    signed(number) {
      return this.entries.get(number)?.values().next().value?.signed.values().next().value?.block;
    }
    conflicts() {
      const conflicts = [];
      for (const number of this.numbers()) {
        const entries = [...this.entries.get(number).values()];
        if (entries.length === 1 && entries[0].signed.size <= 1) continue;
        const variants = entries.flatMap(({ detail, seenIn, signed }) => signed.size <= 1
          ? [{ ...detail, seen_in: [...seenIn] }]
          : [...signed].map(([identity, entry]) => ({
            ...detail, signed_payload_hash: G.keccakText(identity), seen_in: [...entry.seenIn],
          })));
        conflicts.push({ kind: this.kind, number, variants });
      }
      return conflicts;
    }
  }

  // The PQ root in a block is left out on purpose: it is unsigned transport and differs between chains (§7.7).
  const updateDetail = ({ op, index, subject, newSalt }) => ({ op: G.OP_NAMES[op], index, subject, new_salt: newSalt });
  const reserveDetail = (pqRoot) => ({ pq_root: pqRoot });
  const moduleDetail = ({ module, codeHash, initPolicyHash }) => ({
    module,
    module_code_hash: codeHash,
    init_policy_hash: initPolicyHash,
  });

  const newFindings = () => ({
    account: undefined,
    birth: undefined,
    birthIdentities: new Set(),
    published: new Map(),
    publicationIssue: undefined,
    snapshots: [],
    updates: new Ledger("update"),
    reserves: new Ledger("pq_reserve"),
    migrations: new Ledger("migra"),
    changes: new Map(),
    payloads: [],
    chains: new Map(),
  });

  function claimAccount(found, account) {
    found.account ??= account;
    if (found.account !== account) fail("other-account", "this belongs to another account than the data before it");
  }

  function chainOf(found, value) {
    const chainId = parseDecimal(value, "chain ID", { min: 1 });
    if (!found.chains.has(chainId)) {
      if (found.chains.size >= MAX_CHAINS) fail("too-long", `more than ${MAX_CHAINS} chains`);
      found.chains.set(chainId, {
        chainId,
        absent: false,
        evidence: new Set(),
        rpcs: new Set(),
        logs: new Map(),
        blockHashes: new Map(),
        otherLogs: 0,
        logIssue: undefined,
        nonces: new Set(),
        epochs: new Map(),
        configured: [],
        discovered: [],
        snapshots: [],
        observations: [],
        reserveEvidenceBlock: -1,
        native: false,
        modePq: false,
        snapshotModePq: false,
        upgraded: false,
      });
    }
    return found.chains.get(chainId);
  }

  function addBirth(found, birth) {
    found.birth ??= birth.hex;
    found.birthIdentities.add(birth.signedIdentity);
  }

  /** Where the birth (nonce 0) or an update was published, at most once per chain. Only the merged descriptor uses it. */
  function addPublication(found, nonce, value) {
    const anchor = G.canonicalAnchor(value);
    if (!anchor) return;
    if (!found.published.has(nonce)) found.published.set(nonce, new Map());
    const places = found.published.get(nonce);
    const known = places.get(anchor.chain_id) ?? anchor;
    if (JSON.stringify(known) !== JSON.stringify(anchor)) {
      const what = nonce ? `update ${nonce}` : "the birth";
      found.publicationIssue ??= `two different transactions are recorded for ${what} on ${G.chainName(anchor.chain_id)}`;
    }
    places.set(anchor.chain_id, known);
  }

  function addBlock(found, nonce, block, source) {
    found.updates.add(nonce, source, updateDetail(block), block);
    if (block.op === G.OP.INIT_RESERVE) found.reserves.add(block.after.pqEpoch, source, reserveDetail(block.after.pqRoot));
  }

  /** `place` is the update a certificate follows. A signed descriptor knows better than logs, which come second. */
  function addChange(found, { pqEpoch, keyIds, certificate }, field, place) {
    const change = found.changes.get(pqEpoch) ?? { pqEpoch, keyIds };
    if (place !== undefined) change[field] = Math.min(change[field] ?? place, place);
    change.certificate ??= certificate?.hex;
    found.changes.set(pqEpoch, change);
  }

  function addMigra(found, migra, source) {
    for (const certificate of migra.certificates) {
      const { old, newKeyIds } = certificate;
      const pqEpoch = old.pqEpoch + 1;
      found.reserves.add(pqEpoch, source, reserveDetail(G.pqRoot(pqEpoch, newKeyIds)));
      addChange(found, { pqEpoch, keyIds: newKeyIds, certificate });
    }
    found.migrations.add(migra.opening.pqEpoch, source, moduleDetail(migra.module));
    found.payloads.push(migra);
  }

  // ---------------------------------------------------------------- logs

  /**
   * One exported log in the JSON-RPC form, recognised by its first topic. Returns undefined for a log that says
   * nothing about the configuration: a spend, or something a module wrote. publishConfig has no event of its own. It
   * emits Configured again, with the configuration of that moment.
   */
  function normalizeLog(raw, account) {
    if (!G.isObject(raw)) fail("bad-log", "expected a JSON object");
    if (raw.removed !== undefined && raw.removed !== false) {
      fail("bad-log", "removed by a chain reorganisation or invalid removal flag; export the logs again");
    }
    if (parseHex(raw.address, { label: "address", bytes: 20 }) !== account) fail("other-account", "a log of another address");
    if (!Array.isArray(raw.topics) || raw.topics.length > 4) fail("bad-log", "expected a list of topics");
    const topics = raw.topics.map((topic) => parseHex(topic, { label: "topic", bytes: 32 }));
    let event;
    if (topics[0] === G.DISCOVER.topic) {
      if (topics.length !== 2 || raw.data !== "0x") fail("bad-log", "not the Discover log of a glaux account");
      event = { name: "Discover", fields: { slotHash: topics[1] } };
    } else if (G.EVENTS.some((item) => item.topic === topics[0])) {
      if (topics.length !== 1) fail("bad-log", "unexpected number of topics");
      event = G.decodeEvent(topics[0], raw.data);
    } else {
      return undefined;
    }
    const { name, fields } = event;
    if (name === "Configured" && ![0, 3, 4].includes(fields.n)) fail("bad-log", "invalid Configured key count");
    if (name === "Configured" || name === "PqChanged") {
      const used = fields.keyIds.filter((id) => id !== ZERO32);
      if (new Set(used).size !== used.length || (used.length === 0) !== (fields.pqEpoch === 0)) {
        fail("bad-log", "PQ epoch and key IDs disagree");
      }
    }
    if (name === "KeyChanged" && (fields.updateNonce === 0 || !G.OP_NAMES[fields.op])) fail("bad-log", "not a glaux update");
    if (name === "PqChanged" && fields.pqEpoch === 0) fail("bad-log", "a PQ reserve change cannot lead to epoch 0");
    return {
      name,
      fields,
      blockNumber: G.parseSafeQuantity(raw.blockNumber, "block number"),
      blockHash: parseHex(raw.blockHash, { label: "block hash", bytes: 32 }),
      logIndex: G.parseSafeQuantity(raw.logIndex, "log index"),
      txHash: parseHex(raw.transactionHash, { label: "transaction hash", bytes: 32 }),
    };
  }

  /** Two exports of one chain may overlap, but they must agree. */
  function addLogs(chain, logs, account) {
    logs.forEach((raw, i) => {
      const log = within(`log ${i + 1}`, () => normalizeLog(raw, account));
      if (!log) {
        chain.otherLogs++;
        return;
      }
      const key = `${log.blockNumber}:${log.logIndex}`;
      const known = chain.logs.get(key) ?? log;
      const hash = chain.blockHashes.get(log.blockNumber) ?? log.blockHash;
      if (JSON.stringify(known) !== JSON.stringify(log) || hash !== log.blockHash) {
        fail("conflicting-logs", `log ${i + 1}: another export shows something else at block ${log.blockNumber} of this chain`);
      }
      chain.logs.set(key, log);
      chain.blockHashes.set(log.blockNumber, log.blockHash);
      chain.evidence.add(log.name === "Discover" ? "discover" : "logs");
    });
  }

  /** Goes through the logs of one chain in order and writes down what each one shows. */
  function replayLogs(found, chain) {
    const source = G.chainName(chain.chainId);
    const logs = [...chain.logs.values()].sort((a, b) => a.blockNumber - b.blockNumber || a.logIndex - b.logIndex);
    // Unknown until the logs show it: an export can start after the birth.
    let nonce;
    let epoch;
    let pendingConfigured = [];
    const holds = (fields, blockNumber, changed = false) => {
      if (epoch !== undefined && (fields.pqEpoch < epoch || (changed && fields.pqEpoch === epoch))) {
        chain.logIssue ??= "The PQ epoch in the logs does not advance in order.";
      }
      epoch = fields.pqEpoch;
      const pqRoot = G.pqRoot(epoch, fields.keyIds);
      chain.epochs.set(epoch, pqRoot);
      chain.reserveEvidenceBlock = Math.max(chain.reserveEvidenceBlock, blockNumber);
      found.reserves.add(epoch, source, reserveDetail(pqRoot));
    };
    logs.forEach(({ name, fields, txHash, blockNumber }, i) => {
      if (name === "Discover") {
        chain.discovered.push(fields.slotHash);
      } else if (name === "Configured") {
        if (fields.n === 0) chain.native = true;
        const configured = { nonce, fields };
        chain.configured.push(configured);
        pendingConfigured.push(configured);
        holds(fields, blockNumber);
      } else if (name === "KeyChanged") {
        if (nonce !== undefined && fields.updateNonce < nonce) {
          fail("conflicting-logs", `${source}: update ${fields.updateNonce} comes after update ${nonce}, which no glaux account does`);
        }
        if (chain.modePq || fields.updateNonce === nonce) chain.logIssue ??= "The update logs disagree with the order of the chain's history.";
        for (const configured of pendingConfigured) configured.before = fields.updateNonce;
        pendingConfigured = [];
        nonce = fields.updateNonce;
        chain.nonces.add(nonce);
        found.updates.add(nonce, source, updateDetail(fields));
      } else if (name === "PqChanged") {
        holds(fields, blockNumber, true);
        // INIT_RESERVE writes PqChanged right before its KeyChanged. Any other PqChanged comes from a certificate.
        const next = logs[i + 1];
        const isUpdate = next?.name === "KeyChanged" && next.txHash === txHash && next.fields.op === G.OP.INIT_RESERVE;
        if (!isUpdate) addChange(found, fields, "logged", nonce);
      } else if (name === "Migrated") {
        if (chain.modePq) chain.logIssue ??= "More than one migration was logged for this chain.";
        chain.modePq = true;
        if (!chain.native && epoch !== undefined) found.migrations.add(epoch, source, moduleDetail(fields));
      } else if (name === "Upgraded") {
        chain.upgraded = true;
      }
    });
  }

  // ---------------------------------------------------------------- documents

  function addAnchor(found, chainId) {
    const chain = chainOf(found, chainId);
    chain.evidence.add("anchors");
    return chain;
  }

  function addSnapshot(found, { chainId, migra, ...snapshot }, source) {
    const chain = chainOf(found, chainId);
    const { pqEpoch, pqRoot, modePq, upgraded } = snapshot;
    chain.snapshots.push(snapshot);
    chain.evidence.add("snapshot");
    chain.epochs.set(pqEpoch, pqRoot);
    chain.reserveEvidenceBlock = Math.max(chain.reserveEvidenceBlock, snapshot.blockNumber);
    found.reserves.add(pqEpoch, source, reserveDetail(pqRoot));
    if (modePq) chain.snapshotModePq = true;
    if (upgraded) chain.upgraded = true;
    if (migra) addMigra(found, migra, source);
  }

  /** A recovery descriptor, or the short form {birth, commitment, blocks}. Its history is replayed before it is used. */
  function readSigned(found, value, source) {
    const pack = G.parsePackage(JSON.stringify(value));
    if (pack.accountCalldata) fail("ambiguous", '"account_calldata" cannot be placed in a history; use panel 3 for it');
    claimAccount(found, pack.account);
    if (pack.birth) addBirth(found, pack.birth);
    for (const reserve of pack.reserves) found.reserves.add(reserve.pqEpoch, source, reserveDetail(reserve.pqRoot));
    for (const block of pack.blocks) addBlock(found, block.updateNonce, block, source);
    for (const change of pack.pqChanges) addChange(found, change, "signed", change.afterUpdateNonce);
    if (value.schema !== G.DESCRIPTOR_SCHEMA) return;
    if (value.migra !== undefined) addMigra(found, G.decodeMigraCalldata(value.migra), source);
    if (pack.birthChain !== undefined) addAnchor(found, pack.birthChain);
    pack.publishedChains.forEach((chains, i) => {
      for (const chainId of chains) addAnchor(found, chainId).nonces.add(i + 1);
    });
    for (const snapshot of pack.snapshots) addSnapshot(found, snapshot, source);
    addPublication(found, 0, value.birth.anchor);
    value.updates.forEach((update, i) => update.published_on.forEach((anchor) => addPublication(found, i + 1, anchor)));
    found.snapshots.push(...value.snapshots.map(G.canonicalSnapshot));
  }

  /** A bundle of this app. An incomplete one still holds good logs and signed blocks. */
  function readBundle(found, value, source) {
    checkKeys(value, "bundle", [
      "schema", "protocol_version", "chain_id", "rpc", "account", "from_block", "to_block", "to_block_hash",
      "complete", "notes", "events", "birth", "updates", "descriptor",
    ], ["observed_update_nonce", "observed_state"]);
    if (value.protocol_version !== G.PROTOCOL_VERSION) fail("wrong-version", "bundle: made for another protocol version");
    if (typeof value.complete !== "boolean" || (value.complete ? !G.isObject(value.descriptor) : value.descriptor !== null)) {
      fail("bad-json", "bundle: completeness and descriptor disagree");
    }
    const account = G.parseAddress(value.account, "account");
    claimAccount(found, account);
    const chain = chainOf(found, value.chain_id);
    chain.rpcs.add(G.redactRpcUrl(value.rpc));
    if (value.observed_update_nonce !== undefined || value.observed_state !== undefined) {
      const updateNonce = parseDecimal(value.observed_update_nonce, "observed_update_nonce", { max: 0xffff });
      const blockNumber = parseDecimal(value.to_block, "to_block");
      const blockHash = parseHex(value.to_block_hash, { label: "to_block_hash", bytes: 32 });
      const observation = { blockNumber, blockHash, updateNonce };
      if (value.observed_state !== undefined) {
        checkKeys(value.observed_state, "observed_state", ["mode_pq", "upgraded"], ["pq_root"]);
        const { mode_pq: modePq, upgraded, pq_root: root } = value.observed_state;
        if (typeof modePq !== "boolean" || typeof upgraded !== "boolean") {
          fail("bad-json", "observed_state: expected boolean mode and upgrade flags");
        }
        Object.assign(observation, { modePq, upgraded });
        if (root !== undefined) observation.pqRoot = parseHex(root, { label: "observed_state.pq_root", bytes: 32 });
        chain.upgraded ||= upgraded;
      }
      chain.observations.push(observation);
      chain.evidence.add("state");
    }
    // Decoded again from the raw data: the "fields" next to it are for people.
    const logs = readArray(value.events, "events").map((event, i) => {
      const known = G.EVENTS.find((item) => item.name === event?.name);
      if (!known) fail("bad-log", `event ${i + 1}: unknown name`);
      return {
        address: account,
        topics: [known.topic],
        data: event.data,
        blockNumber: G.quantity(parseDecimal(event.block_number, "block_number")),
        blockHash: event.block_hash,
        logIndex: G.quantity(parseDecimal(event.log_index, "log_index")),
        transactionHash: event.tx_hash,
      };
    });
    addLogs(chain, logs, account);
    if (value.descriptor) {
      if (value.descriptor.schema !== G.DESCRIPTOR_SCHEMA) fail("unknown-schema", "bundle: unknown descriptor schema");
      readSigned(found, value.descriptor, source);
    }
    if (value.birth !== null) {
      checkKeys(value.birth, "bundle.birth", ["commitment", "segment_bytes", "anchor"]);
      const birth = G.decodeBirth(value.birth.segment_bytes);
      if (birth.commitment !== value.birth.commitment) fail("commitment-mismatch", "bundle: the birth commitment differs");
      claimAccount(found, birth.account);
      addBirth(found, birth);
      addPublication(found, 0, value.birth.anchor);
      found.reserves.add(birth.pqEpoch, source, reserveDetail(birth.pqRoot));
    }
    for (const update of readArray(value.updates, "updates")) {
      const nonce = parseDecimal(update?.update_nonce, "update_nonce", { min: 1, max: 0xffff });
      checkKeys(update, `update ${nonce}`, ["update_nonce", "op", "block_bytes", "published_on"]);
      const block = within(`update ${nonce}`, () => G.decodeBlock(update.block_bytes));
      if (update.op !== block.opName) fail("broken-history", `update ${nonce}: the block operation differs`);
      addBlock(found, nonce, block, source);
      for (const anchor of readArray(update.published_on, `update ${nonce}.published_on`)) addPublication(found, nonce, anchor);
    }
  }

  /** {chain_id, logs} with the answer of eth_getLogs, or of `cast logs --json`, as it is. */
  function readLogExport(found, value) {
    checkKeys(value, "log export", ["chain_id", "logs"], ["account", "rpc"]);
    const logs = readArray(value.logs, "logs");
    const chain = chainOf(found, value.chain_id);
    if (value.rpc !== undefined) chain.rpcs.add(G.redactRpcUrl(value.rpc));
    if (value.account === undefined && !logs.length) return;
    const account = parseHex(value.account ?? logs[0]?.address, { label: "account", bytes: 20 });
    claimAccount(found, account);
    addLogs(chain, logs, account);
  }

  function readDocument(found, value, source) {
    if (!G.isObject(value)) fail("bad-json", "expected a JSON object");
    if (value.schema === G.BUNDLE_SCHEMA) readBundle(found, value, source);
    else if (value.schema === undefined && Object.hasOwn(value, "logs")) readLogExport(found, value);
    else readSigned(found, value, source);
  }

  function readDocuments(text) {
    const value = G.parseJson(text, "recovery data");
    const documents = readArray(Array.isArray(value) ? value : [value], "recovery data", MAX_DOCUMENTS);
    if (!documents.length) fail("bad-json", "recovery data: the list is empty");
    const found = newFindings();
    documents.forEach((item, i) => {
      const source = `document ${i + 1}`;
      within(source, () => readDocument(found, item, source));
    });
    return found;
  }

  /** Puts the documents of several texts into one list, the form planCatchUp reads. */
  function joinDocuments(texts) {
    const documents = texts.filter((text) => text.trim() !== "").flatMap((text) => G.parseJson(text, "recovery data"));
    return JSON.stringify(documents, null, 2);
  }

  const parseChainList = (text) =>
    [...new Set(text.split(/[\s,]+/).filter(Boolean).map((item) => parseDecimal(item, "chain ID", { min: 1 })))];

  // ---------------------------------------------------------------- one history

  /**
   * Joins the signed parts of all documents and replays them as one descriptor. Documents can place a certificate at
   * different points between the updates. The earliest is taken, and the unsigned openings of the updates are rewritten
   * to match.
   */
  function joinHistory(found, birth, blocks) {
    const reserveUpdates = blocks.filter((block) => block.op === G.OP.INIT_RESERVE);
    // A certificate needs two keys, and INIT_RESERVE is closed by then, so every certificate follows the last one.
    let place = blocks.reduce((last, block, i) => (block.op === G.OP.INIT_RESERVE ? i + 1 : last), 0);
    const changes = certificateChanges(found, birth, blocks).map((change) => {
      place = Math.min(blocks.length, Math.max(place, change.signed ?? change.logged ?? 0));
      return { ...change, place, pqRoot: G.pqRoot(change.pqEpoch, change.keyIds) };
    });
    const roots = new Set([birth, ...reserveUpdates.map((block) => block.after), ...changes].map((item) => item.pqRoot));
    const stray = blocks.findIndex((block) => !roots.has(block.pqRoot));
    if (stray !== -1) fail("broken-history", `update ${stray + 1} was sent on top of a PQ reserve that this data does not have`);

    let pqRoot = birth.pqRoot;
    let nextChange = 0;
    const settle = (nonce) => {
      while (changes[nextChange]?.place === nonce) pqRoot = changes[nextChange++].pqRoot;
    };
    settle(0);
    const updates = blocks.map((block, i) => {
      const isReserve = block.op === G.OP.INIT_RESERVE;
      const hex = isReserve || block.pqRoot === pqRoot ? block.hex : G.reopenBlock(block, pqRoot);
      if (isReserve) pqRoot = block.after.pqRoot;
      settle(i + 1);
      return { update_nonce: i + 1, op: block.opName, block_bytes: hex, published_on: [] };
    });
    // The newest MIGRA, in the form that carries the most certificates and so fits the most chains.
    const [migra] = found.payloads
      .slice()
      .sort((a, b) => b.opening.pqEpoch - a.opening.pqEpoch || b.certificates.length - a.certificates.length);
    const descriptor = {
      schema: G.DESCRIPTOR_SCHEMA,
      protocol_version: G.PROTOCOL_VERSION,
      account: birth.account,
      deployment: { ...G.DEPLOYMENT },
      birth: { commitment: birth.commitment, segment_bytes: birth.hex, anchor: null },
      updates,
      pq_changes: changes.map((change) => ({
        after_update_nonce: change.place,
        pq_epoch: change.pqEpoch,
        key_ids: change.keyIds,
        ...(change.certificate ? { certificate: change.certificate } : {}),
      })),
      snapshots: [],
      ...(migra ? { migra: migra.hex } : {}),
    };
    const pack = G.parsePackage(JSON.stringify(descriptor));
    const alternatives = new Set(found.payloads.map(({ hex }) => hex));
    alternatives.delete(migra?.hex);
    for (const hex of alternatives) G.readMigration(hex, birth, pack.reserves);
    return { pack, descriptor };
  }

  /** The reserve changes that came from certificates, in order of their epoch. */
  function certificateChanges(found, birth, blocks) {
    const byUpdate = new Set(blocks.filter((block) => block.op === G.OP.INIT_RESERVE).map((block) => block.after.pqEpoch));
    return [...found.changes.values()]
      .filter(({ pqEpoch }) => pqEpoch > birth.pqEpoch && !byUpdate.has(pqEpoch))
      .sort((a, b) => a.pqEpoch - b.pqEpoch);
  }

  /** The one history behind the data, or the reason why there is none to follow. */
  function settleHistory(found, conflicts, head, headEpoch) {
    if (conflicts.length) {
      return { gaps: [], stop: "Two different changes have the same number (equivocation). Chains that took different ones cannot be joined again, so nothing is planned." };
    }
    const signed = found.updates.numbers().filter((nonce) => found.updates.signed(nonce));
    const gaps = [];
    const missing = missingRanges(0, signed, head);
    if (missing.length) gaps.push({ kind: "update", missing });
    if (!found.birth) return { gaps, stop: "The signed birth segment is not in this data. Logs alone are not enough to build transactions." };
    if (missing.length) {
      return { gaps, stop: `The signed block of update ${describeRanges(missing)} is not in this data, so the history has a gap.` };
    }
    const birth = G.decodeBirth(found.birth);
    const blocks = signed.map((nonce) => found.updates.signed(nonce));
    const reserveEpochs = blocks.filter((block) => block.op === G.OP.INIT_RESERVE).map((block) => block.after.pqEpoch);
    const known = [...reserveEpochs, ...certificateChanges(found, birth, blocks).map((change) => change.pqEpoch)];
    const missingEpochs = missingRanges(birth.pqEpoch, known, headEpoch);
    if (missingEpochs.length) {
      gaps.push({ kind: "pq_reserve", missing: missingEpochs });
      return { gaps, stop: `The change to PQ epoch ${describeRanges(missingEpochs)} is not in this data, so the history has a gap.` };
    }
    try {
      return { gaps, ...joinHistory(found, birth, blocks) };
    } catch (error) {
      if (!(error instanceof G.InputError)) throw error;
      return { gaps, stop: `The signed parts do not form one history: ${error.message}.` };
    }
  }

  // ---------------------------------------------------------------- one chain

  const configMatches = (config, fields) =>
    config.n === fields.n &&
    config.salt === fields.salt &&
    fields.slotHashes.every((hash, i) => hash === (config.slotHashes[i] ?? ZERO32));

  const observedPqMode = (chain) => chain.observations.some(({ modePq }) => modePq);

  function stateIssue(chain, pack) {
    const states = [...chain.snapshots, ...chain.observations].sort((a, b) => a.blockNumber - b.blockNumber);
    if (!states.length) return undefined;
    const reserves = new Map(pack.reserves.map((reserve) => [reserve.pqEpoch, reserve]));
    const initReserves = pack.blocks.filter(({ op }) => op === G.OP.INIT_RESERVE);
    const logs = [...chain.logs.values()].sort((a, b) => a.blockNumber - b.blockNumber || a.logIndex - b.logIndex);
    const updates = logs.filter(({ name }) => name === "KeyChanged");
    const migratedAt = logs.find(({ name }) => name === "Migrated")?.blockNumber ?? Infinity;
    const upgradedAt = logs.find(({ name }) => name === "Upgraded")?.blockNumber ?? Infinity;
    let next = 0;
    let previous;
    let previousSnapshot;
    let pqNonce;
    let upgraded = false;
    for (const state of states) {
      const { blockNumber, blockHash, updateNonce, pqEpoch, pqRoot, modePq, commitment } = state;
      if (previous?.blockNumber === blockNumber) {
        const fields = ["blockHash", "updateNonce", "modePq", "upgraded", "pqRoot"];
        if (fields.some((field) => previous[field] !== undefined && state[field] !== undefined && previous[field] !== state[field])) {
          return `State observations disagree at block ${blockNumber}.`;
        }
      }
      if (previous?.updateNonce > updateNonce || (pqNonce !== undefined && pqNonce !== updateNonce) ||
          (modePq === false && (pqNonce !== undefined || migratedAt <= blockNumber)) ||
          (state.upgraded === false && (upgraded || upgradedAt <= blockNumber))) {
        return "State observations disagree on the order of the chain's updates, migration or upgrade.";
      }
      while (updates[next]?.blockNumber <= blockNumber) next++;
      if (updates[next - 1]?.fields.updateNonce > updateNonce ||
          (updates[next] && (modePq || updates[next].fields.updateNonce <= updateNonce))) {
        return `The ${pqEpoch === undefined ? "scan" : "snapshot"} at block ${blockNumber} disagrees with the update logs.`;
      }
      if (modePq) pqNonce = updateNonce;
      upgraded ||= state.upgraded === true;
      previous = previous?.blockNumber === blockNumber ? { ...previous, ...state } : state;
      if (pack.birth.form === "native-pq" && modePq === false) return "A native PQ account must be in post-quantum mode.";
      const logHash = chain.blockHashes.get(blockNumber);
      if (logHash !== undefined && logHash !== blockHash) {
        return `A log and a ${pqEpoch === undefined ? "scan" : "snapshot"} disagree on the hash of block ${blockNumber}.`;
      }
      if (pqEpoch === undefined) continue;

      if (previousSnapshot?.blockNumber === blockNumber && JSON.stringify(previousSnapshot) !== JSON.stringify(state)) {
        return `Two snapshots disagree on block ${blockNumber}.`;
      }
      if (previousSnapshot?.pqEpoch > pqEpoch) return "Snapshots disagree on the order of the chain's reserves.";
      const reserve = reserves.get(pqEpoch);
      const inconsistent = ({ updateNonce: at, after }) => (updateNonce >= at) !== (pqEpoch >= after.pqEpoch);
      if (!reserve || reserve.pqRoot !== pqRoot || initReserves.some(inconsistent)) {
        return `The snapshot disagrees with the signed PQ reserve at update ${updateNonce}.`;
      }
      if (!modePq && commitment !== G.commitmentAt(pack, updateNonce, reserve)) {
        return `The snapshot shows a different configuration at update ${updateNonce}.`;
      }
      previousSnapshot = state;
    }
    return undefined;
  }

  /** Where a chain stands, as far as the data shows. `pack` is undefined when there is no history to compare with. */
  function placeChain(chain, pack) {
    let reached = 0;
    let misfit = false;
    let unplacedConfig = false;
    const strangers = [];
    // Everything up to `floor` is covered at once, by a snapshot or a published configuration.
    let floor = highest(chain.snapshots.map((snapshot) => snapshot.updateNonce));
    if (pack) {
      let configuredAt = 0;
      for (const { nonce, fields, before } of chain.configured) {
        const matches = pack.configs.flatMap((config, index) => configMatches(config, fields) ? [index] : []);
        const possible = matches.filter((index) => index >= Math.max(nonce ?? 0, configuredAt) && index < (before ?? Infinity));
        if (!matches.length) unplacedConfig = true;
        if (possible.length !== 1) misfit = true;
        else {
          [configuredAt] = possible;
          floor = Math.max(floor, configuredAt);
        }
      }
      for (const slotHash of chain.discovered) {
        if (pack.birth.slotHashes.includes(slotHash)) continue;
        const adds = ({ op }) => op === G.OP.REPLACE || op === G.OP.ADD;
        const block = pack.blocks.find((item) => adds(item) && item.subject === slotHash);
        if (block) reached = Math.max(reached, block.updateNonce);
        else strangers.push(slotHash);
      }
    }
    if (!chain.evidence.has("logs") && !chain.nonces.size) floor = Math.max(floor, reached);
    const updateNonce = highest([...chain.nonces, floor, reached, ...chain.observations.map((state) => state.updateNonce)]);
    const epochs = [...chain.epochs.keys()];
    const pqEpoch = epochs.length ? highest(epochs) : undefined;
    const epochFloor = chain.snapshots.length
      ? highest(chain.snapshots.map((snapshot) => snapshot.pqEpoch))
      : epochs.reduce((low, epoch) => Math.min(low, epoch), Infinity);
    const observed = chain.observations.reduce((latest, state) =>
      state.pqRoot !== undefined && (!latest || state.blockNumber >= latest.blockNumber) ? state : latest, undefined);
    const inferredRoot = chain.epochs.get(pqEpoch) ?? (pack?.blocks[updateNonce - 1]?.after.pqRoot ?? pack?.birth.pqRoot);
    const reserveMismatch = observed && observed.blockNumber >= chain.reserveEvidenceBlock &&
      inferredRoot !== undefined && observed.pqRoot !== inferredRoot;
    return {
      updateNonce,
      pqEpoch,
      modePq: chain.modePq || chain.snapshotModePq || observedPqMode(chain) || (pack ? pack.birth.form === "native-pq" : chain.native),
      missingUpdates: missingRanges(floor, chain.nonces, updateNonce),
      missingEpochs: epochs.length ? missingRanges(epochFloor, epochs, pqEpoch) : [],
      misfit,
      unplacedConfig,
      stateIssue: pack && stateIssue(chain, pack),
      reserveMismatch,
      strangers,
    };
  }

  /** The state() of a chain as the data shows it, in the form the planner takes. */
  function targetOf(chain, at, pack) {
    if (chain.absent) return { chainId: chain.chainId, anchored: false };
    const { updateNonce, pqEpoch, modePq } = at;
    const reserve = pack.reserves.find((item) => item.pqEpoch === pqEpoch);
    const commitment = reserve
      ? G.commitmentAt(pack, updateNonce, reserve)
      : (pack.blocks[updateNonce - 1]?.after.commitment ?? pack.commitment);
    const state = {
      updateNonce,
      modePq,
      upgraded: chain.upgraded,
      pqEpoch,
      pqRoot: chain.epochs.get(pqEpoch),
      commitmentHigh: commitment.slice(0, 50),
    };
    return { chainId: chain.chainId, anchored: true, state };
  }

  const ACTIONS = { "glaux.config": "update", "glaux.pqCert": "pq_cert", "glaux.migra": "migra" };

  /** What one GlauxEntry transaction does, read back from its calldata. */
  function entryActions(data) {
    const { birth, accountCalldata } = G.decodeEntryCalldata(data);
    const action = ACTIONS[G.selectorName(accountCalldata.slice(0, 10))];
    return [...(birth ? ["initialize"] : []), ...(action ? [action] : [])];
  }

  /** Why no transaction can be planned for this chain, or undefined. */
  function refusal(chain, at, stop) {
    if (stop) return stop;
    if (!chain.absent && !chain.evidence.size) {
      return "The data shows no account event on this chain. That does not prove that the account is missing there. If it is, list the chain as one without the account.";
    }
    if (at.misfit) return "A Configured log does not fit the signed history at its place. Logs are missing, or a module wrote it.";
    if (chain.logIssue) return chain.logIssue;
    if (at.stateIssue) return at.stateIssue;
    if (at.reserveMismatch) return "The scanned PQ reserve disagrees with the reserve shown by the recovery data.";
    if (!chain.absent && !chain.upgraded && !at.modePq && !chain.nonces.size && !chain.configured.length &&
        !chain.snapshots.length && !chain.evidence.has("anchors") && !chain.evidence.has("discover")) {
      return "The available data does not show where the chain stands in the classical update history.";
    }
    if (at.missingUpdates.length) {
      return `The logs of update ${describeRanges(at.missingUpdates)} are missing, so the state of this chain is not certain. Scan it again from the first block.`;
    }
    if (at.missingEpochs.length) {
      return `The logs of PQ epoch ${describeRanges(at.missingEpochs)} are missing, so the state of this chain is not certain. Scan it again from the first block.`;
    }
    return undefined;
  }

  function planChain(chain, at, pack) {
    const closed = at.modePq && !chain.absent && !chain.upgraded && !pack.pqChanges.length && !pack.migra;
    // Post-quantum mode closed the classical updates, and the data holds nothing else.
    if (closed) return { steps: [], warnings: [] };
    return G.planTransactions(pack, targetOf(chain, at, pack), { expectedChainId: chain.chainId });
  }

  function describeChain(chain, at, { pack, stop, head, headEpoch, migrated }) {
    const seen = chain.evidence.size > 0;
    const native = pack?.birth.form === "native-pq";
    const behind = at.modePq || native ? 0 : head - (chain.absent ? 0 : at.updateNonce);
    const needsMigra = migrated && !at.modePq;
    const row = {
      chain_id: chain.chainId,
      name: G.chainName(chain.chainId),
      recorded: G.chainById(chain.chainId) !== undefined,
      status: "blocked",
      deployed: chain.absent ? false : seen ? true : null,
      lagging: chain.absent || (seen ? behind > 0 || at.pqEpoch < headEpoch || needsMigra : null),
      update_nonce: seen ? at.updateNonce : null,
      updates_behind: seen || chain.absent ? behind : null,
      pq_epoch: at.pqEpoch ?? null,
      mode_pq: seen ? at.modePq : null,
      missing_updates: at.missingUpdates,
      missing_pq_epochs: at.missingEpochs,
      evidence: [...chain.evidence].sort(),
      rpcs: [...chain.rpcs],
      reason: refusal(chain, at, stop) ?? null,
      warnings: [],
      transactions: [],
    };
    if (row.reason !== null) return stop || seen || chain.absent ? row : { ...row, status: "unknown" };

    let plan;
    try {
      plan = planChain(chain, at, pack);
    } catch (error) {
      if (!(error instanceof G.InputError)) throw error;
      return { ...row, reason: `${error.message}.` };
    }
    const unsignedMigra = needsMigra && !pack.migra;
    if (unsignedMigra && !plan.steps.length) {
      return { ...row, reason: "MIGRA ran on another chain, but the signed MIGRA is not in this data." };
    }
    const warnings = [...plan.warnings];
    if (unsignedMigra) {
      warnings.push("MIGRA ran on another chain, but the signed MIGRA is not in this data. The classical keys stay in charge here.");
    }
    if (seen && !chain.evidence.has("logs") && !chain.snapshots.length) {
      warnings.push("The position of this chain comes from Discover logs or anchors only. It may be further ahead, so dry-run each transaction.");
    }
    return {
      ...row,
      status: plan.steps.length ? "lagging" : "current",
      lagging: row.lagging || plan.steps.length > 0,
      warnings,
      transactions: plan.steps.map((step, i) => ({
        order: i + 1,
        actions: entryActions(step.data),
        label: step.label,
        updates: step.updates,
        ...(step.pqEpoch === undefined ? {} : { pq_epoch: step.pqEpoch }),
        to: step.to,
        value: step.value,
        data: step.data,
      })),
    };
  }

  /** Reads all documents, joins their signed parts into one history and places every chain in it. */
  function compareChains(text, { absent = "" } = {}) {
    const found = readDocuments(text);
    for (const chain of found.chains.values()) replayLogs(found, chain);
    for (const chainId of parseChainList(absent)) {
      const chain = chainOf(found, chainId);
      if (chain.evidence.size) fail("ambiguous", `${G.chainName(chainId)} is listed as a chain without the account, but the data shows it there`);
      chain.absent = true;
    }
    const chains = [...found.chains.values()].sort((a, b) => a.chainId - b.chainId);
    const conflicts = [found.updates, found.reserves, found.migrations].flatMap((ledger) => ledger.conflicts());
    const reportedNonces = chains.flatMap((chain) => [...chain.observations, ...chain.snapshots].map((state) => state.updateNonce));
    const head = highest([...found.updates.numbers(), ...reportedNonces]);
    const headEpoch = highest(found.reserves.numbers());
    const { gaps, pack, descriptor, stop: noHistory } = settleHistory(found, conflicts, head, headEpoch);

    const places = chains.map((chain) => placeChain(chain, pack));
    let stop = noHistory;
    places.forEach(({ strangers, unplacedConfig }, i) => {
      for (const slotHash of strangers) gaps.push({ kind: "discover", chain_id: chains[i].chainId, slot_hash: slotHash });
      if (strangers.length) {
        stop ??= `A Discover log on ${G.chainName(chains[i].chainId)} names a key that the signed history never installs, so an update is missing from this data.`;
      }
      if (unplacedConfig) {
        gaps.push({ kind: "configured", chain_id: chains[i].chainId });
        stop ??= `A Configured log does not fit the signed history on ${G.chainName(chains[i].chainId)}. An update may be missing from this data.`;
      }
    });
    const migrated = pack?.birth.form !== "native-pq" &&
      chains.some((chain) => (chain.modePq || chain.snapshotModePq || observedPqMode(chain)) && !chain.native);
    return { found, chains, places, conflicts, gaps, pack, descriptor, stop, head, headEpoch, migrated };
  }

  /**
   * Compares all chains in the data and plans, for each one, the ordered transactions that bring it to the newest
   * state seen anywhere.
   * @param text    one document or a list: recovery descriptors, bundles of this app, {chain_id, logs}, {birth, blocks}
   * @param options `absent` holds the IDs of chains where the account is not deployed, separated by commas or spaces
   * @returns a plain object, ready for export. It holds no RPC URL beyond its redacted form.
   */
  function planCatchUp(text, options) {
    const context = compareChains(text, options);
    const { found, chains, places, conflicts, gaps, stop, head, headEpoch } = context;
    return {
      schema: REPORT_SCHEMA,
      protocol_version: G.PROTOCOL_VERSION,
      account: found.account ?? null,
      signatures_checked: false,
      highest_update_nonce: head,
      highest_pq_epoch: headEpoch,
      conflicts,
      gaps,
      stopped: stop ?? null,
      other_logs: chains.reduce((sum, chain) => sum + chain.otherLogs, 0),
      chains: chains.map((chain, i) => describeChain(chain, places[i], context)),
    };
  }

  // ---------------------------------------------------------------- one descriptor

  /** The first and last PQ epoch the joined history holds at each update nonce. */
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

  /** The upgrade records along the blocks of each chain must not contradict each other (checkSnapshotPair in the SDK). */
  function requireUpgradeOrder(snapshots) {
    const latest = new Map();
    const schemes = new Map();
    for (const { chain_id: chainId, block_number: blockNumber, upgrade } of snapshots) {
      if (upgrade === undefined) continue;
      const before = latest.get(chainId);
      const key = `${chainId}:${upgrade?.scheme_epoch}`;
      const scheme = `${upgrade?.scheme}:${upgrade?.scheme_code_hash}`;
      const sameCore = before?.target === upgrade?.target && before?.code_hash === upgrade?.code_hash;
      if ((before && (!upgrade || upgrade.epoch < before.epoch || (upgrade.epoch === before.epoch && !sameCore))) ||
          (upgrade && (schemes.get(key) ?? scheme) !== scheme)) {
        fail("state-mismatch", `the snapshots of ${G.chainName(chainId)} disagree about its upgrade at block ${blockNumber}`);
      }
      if (upgrade) {
        latest.set(chainId, upgrade);
        schemes.set(key, scheme);
      }
    }
  }

  /** One snapshot per chain and block, in that order. placeChain has compared the states they show. */
  function joinSnapshots(found, pack, notes) {
    const places = new Map();
    for (const snapshot of found.snapshots) {
      const key = `${snapshot.chain_id}:${snapshot.block_number}`;
      const known = places.get(key);
      for (const field of ["upgrade", "migra"]) {
        const [a, b] = [known?.[field], snapshot[field]];
        if (a !== undefined && b !== undefined && JSON.stringify(a) !== JSON.stringify(b)) {
          fail("state-mismatch", `two snapshots of ${G.chainName(snapshot.chain_id)} at block ${snapshot.block_number} hold a different "${field}"`);
        }
      }
      places.set(key, { ...known, ...snapshot });
    }
    const snapshots = [...places.values()].sort((a, b) => a.chain_id - b.chain_id || a.block_number - b.block_number);
    requireUpgradeOrder(snapshots);
    const epochs = epochsByNonce(pack);
    return snapshots.filter(({ chain_id: chainId, block_number: blockNumber, update_nonce: nonce, pq_epoch: epoch }) => {
      const [first, last] = epochs[nonce];
      if (epoch >= first && epoch <= last) return true;
      // The chain took a certificate at another place. A descriptor has one order, and the SDK refuses other states.
      notes.push(`The snapshot of ${G.chainName(chainId)} at block ${blockNumber} is left out: that chain applied updates and PQ certificates in another order.`);
      return false;
    });
  }

  /**
   * Joins all documents into one recovery descriptor, by the rules of mergeRecoveryDescriptors in the SDK. It is
   * refused when the history has a gap, a conflict or a PQ certificate without its signed bytes. Signatures are not
   * checked here: the SDK does that when it loads the descriptor.
   * @param text, options as for planCatchUp
   * @returns { account, text, notes } with the canonical JSON text
   */
  function mergeDescriptor(text, options) {
    const { found, chains, places, pack, descriptor, stop, migrated } = compareChains(text, options);
    if (stop) fail("incomplete-history", `no descriptor can be made. ${stop}`);
    const broken = places.findIndex((at) => at.stateIssue);
    if (broken !== -1) fail("state-mismatch", `${G.chainName(chains[broken].chainId)}: ${places[broken].stateIssue}`);
    if (found.birthIdentities.size > 1) fail("commitment-mismatch", "the data holds two birth segments with different signatures");
    if (found.publicationIssue) fail("conflicting-logs", found.publicationIssue);
    const unsigned = descriptor.pq_changes.find((change) => change.certificate === undefined);
    if (unsigned) fail("missing-certificate", `the signed certificate for PQ epoch ${unsigned.pq_epoch} is not in this data`);

    const notes = [];
    const publications = (nonce) => [...(found.published.get(nonce)?.values() ?? [])];
    const snapshots = joinSnapshots(found, pack, notes);
    const merged = G.serializeDescriptor({
      ...descriptor,
      birth: { ...descriptor.birth, anchor: publications(0)[0] ?? null },
      updates: descriptor.updates.map((update) => ({
        ...update,
        published_on: publications(update.update_nonce).sort((a, b) => a.chain_id - b.chain_id),
      })),
      snapshots,
    });

    const kept = new Set([descriptor.migra, ...snapshots.map((snapshot) => snapshot.migra)]);
    if (found.payloads.some(({ hex }) => !kept.has(hex))) {
      notes.push("The data holds more than one signed MIGRA. The descriptor keeps the newest one, so keep the older files too.");
    }
    if (migrated && descriptor.migra === undefined) {
      notes.push("MIGRA ran on another chain, but the signed MIGRA is not in this data, so the descriptor does not hold it.");
    }
    places.forEach((at, i) => {
      if (at.reserveMismatch) {
        notes.push(`The scan of ${G.chainName(chains[i].chainId)} shows a PQ reserve that this data does not have. A PQ certificate may be missing.`);
      }
    });
    return { account: descriptor.account, text: merged, notes };
  }

  Object.assign(G, { REPORT_SCHEMA, normalizeLog, describeRanges, joinDocuments, planCatchUp, mergeDescriptor });
})(globalThis);
