// SPDX-License-Identifier: MIT
// The glaux.recovery-capsule.v1 frame: a recovery descriptor together with the chain of checkpoints it replays to.
// This file checks framing, canonical text, hashes and commitments. It never checks a signature, and on its own it
// says nothing about how current the capsule is: that takes a read of the chain.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, checkKeys } = G;

  const CAPSULE_SCHEMA = "glaux.recovery-capsule.v1";
  const CAPSULE_MAGIC = Object.freeze([0x47, 0x4c, 0x58, 0x43]); // "GLXC"
  const FRAME_HEADER_LENGTH = 8;
  const MAX_CAPSULE_FRAME_BYTES = 2 * 1024 * 1024;
  const MAX_CAPSULE_LINEAGE_STEPS = 256;
  const MAX_DEPTH = 8;
  const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
  const DOMAINS = new Set(["checkpoint", "capsule"]);
  const CAPSULE_KEYS = ["schema", "account", "genesis_commitment", "head_digest", "lineage", "descriptor", "capsule_digest"];
  const LINEAGE_KEYS = ["sequence", "kind", "update_nonce", "pq_epoch", "commitment", "pq_root", "module_epoch",
    "prev_digest", "checkpoint_digest"];
  const DERIVED = ["account", "genesis_commitment", "lineage", "head_digest", "capsule_digest"];

  const bad = (message) => fail("bad-capsule", `capsule: ${message}`);
  const replayed = new WeakMap();
  function freeze(value) {
    if (value && typeof value === "object" && !Object.isFrozen(value)) {
      Object.values(value).forEach(freeze);
      Object.freeze(value);
    }
    return value;
  }

  // ---------------------------------------------------------------- canonical ASCII JSON

  const quote = (value) =>
    JSON.stringify(value).replace(/[\u007f-\uffff]/g, (unit) => "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0"));

  /** No white space, keys in UTF-16 code unit order, unsigned decimal integers of at most 256 bits. */
  function encodeValue(value, depth) {
    if (value === null || typeof value === "boolean") return String(value);
    if (typeof value === "string") return quote(value);
    if (typeof value === "number") {
      if (!Number.isSafeInteger(value) || value < 0) bad("a number is not an unsigned integer");
      return String(value);
    }
    if (typeof value === "bigint") {
      if (value < 0n || value >> 256n !== 0n) bad("a number is not an unsigned integer of at most 256 bits");
      return value.toString(10);
    }
    if (depth >= MAX_DEPTH) bad("nested too deeply");
    if (Array.isArray(value)) return "[" + Array.from(value, (item) => encodeValue(item, depth + 1)).join(",") + "]";
    if (!G.isObject(value)) bad("a value has no JSON form");
    const members = Object.keys(value)
      .sort()
      .map((key) => {
        if (FORBIDDEN_KEYS.has(key)) bad("forbidden object key");
        return quote(key) + ":" + encodeValue(value[key], depth + 1);
      });
    return "{" + members.join(",") + "}";
  }

  const canonicalJson = (value) => encodeValue(value, 0);

  const NUMBER_TOKEN = /0|[1-9][0-9]{0,77}/y;
  const WORDS = [["true", true], ["false", false], ["null", null]];

  /** Reads JSON without white space. An integer above 2^53 - 1 comes back as a BigInt. */
  function parseText(text) {
    let at = 0;
    const token = (pattern) => {
      pattern.lastIndex = at;
      const match = pattern.exec(text);
      if (match) at = pattern.lastIndex;
      return match?.[0];
    };
    const eat = (character) => {
      if (text[at] !== character) return false;
      at++;
      return true;
    };
    const expect = (character) => {
      if (!eat(character)) bad(`not canonical JSON at byte ${at}`);
    };
    const string = () => {
      const start = at;
      expect('"');
      while (at < text.length) {
        const char = text[at++];
        if (char === "\\") at++;
        if (char === '"') {
          try {
            return JSON.parse(text.slice(start, at));
          } catch {
            bad("a string is not valid");
          }
        }
      }
      bad("unterminated string");
    };
    function value(depth) {
      if (depth >= MAX_DEPTH) bad("nested too deeply");
      if (text[at] === '"') return string();
      if (text[at] === "{" || text[at] === "[") {
        return text[at] === "{" ? object(depth + 1) : array(depth + 1);
      }
      for (const [word, result] of WORDS) {
        if (text.startsWith(word, at)) {
          at += word.length;
          return result;
        }
      }
      const digits = token(NUMBER_TOKEN);
      if (digits === undefined) bad(`not canonical JSON at byte ${at}`);
      const number = BigInt(digits);
      if (number >> 256n !== 0n) bad("a number has more than 256 bits");
      return number <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(number) : number;
    }
    function array(depth) {
      expect("[");
      const out = [];
      if (eat("]")) return out;
      do out.push(value(depth));
      while (eat(","));
      expect("]");
      return out;
    }
    function object(depth) {
      expect("{");
      const out = {};
      if (eat("}")) return out;
      do {
        const key = string();
        if (FORBIDDEN_KEYS.has(key) || Object.hasOwn(out, key)) bad("duplicate or forbidden object key");
        expect(":");
        out[key] = value(depth);
      } while (eat(","));
      expect("}");
      return out;
    }
    const result = value(0);
    if (at !== text.length) bad("unexpected bytes after the JSON value");
    return result;
  }

  // The SDK reads typed descriptors before writing or checking a frame. In particular, omitted pq_changes is [].
  const uint = (value, bits, min = 0n) => {
    if (typeof value !== "bigint" && !Number.isSafeInteger(value)) bad("expected an unsigned integer");
    const n = BigInt(value);
    if (n < min || n >> BigInt(bits) !== 0n) bad(`integer is outside uint${bits}`);
    return value;
  };
  const small = (value, bits, min) => Number(uint(value, bits, min));
  const hex = (value, label, bytes) => {
    if (typeof value !== "string" || !value.startsWith("0x") || value.length <= 2 || /[A-F]/.test(value)) {
      bad(`${label}: expected lowercase hex`);
    }
    return G.parseHex(value, { label, bytes, minBytes: 1, maxBytes: MAX_CAPSULE_FRAME_BYTES });
  };
  const address = (value, label) => hex(value, label, 20);
  const word = (value, label) => hex(value, label, 32);
  function list(value, label, read) {
    if (!Array.isArray(value)) bad(`${label}: expected a list`);
    return Array.from(value, read);
  }
  function checkAnchor(anchor) {
    if (anchor === null) return null;
    checkKeys(anchor, "anchor", ["chain_id", "block_number", "tx_hash"]);
    return { chain_id: BigInt(uint(anchor.chain_id, 256, 1n)), block_number: BigInt(uint(anchor.block_number, 64)),
      tx_hash: word(anchor.tx_hash, "anchor.tx_hash") };
  }

  function readCapsuleDescriptor(source) {
    checkKeys(source, "descriptor", ["schema", "protocol_version", "account", "deployment", "birth", "updates", "snapshots"],
      ["pq_changes", "migra"]);
    if (source.schema !== G.DESCRIPTOR_SCHEMA) fail("unknown-schema", "capsule: the descriptor has an unknown schema");
    if (typeof source.protocol_version !== "string") bad("descriptor.protocol_version: expected text");
    address(source.account, "descriptor.account");
    checkKeys(source.deployment, "deployment", Object.keys(G.DEPLOYMENT));
    for (const [field, value] of Object.entries(source.deployment)) {
      (field === "init_hash" ? word : address)(value, field);
    }
    const { birth } = source;
    checkKeys(birth, "birth", ["commitment", "segment_bytes", "anchor"]);
    word(birth.commitment, "birth.commitment");
    hex(birth.segment_bytes, "birth.segment_bytes");
    const anchor = checkAnchor(birth.anchor);
    const updates = list(source.updates, "updates", (update) => {
      checkKeys(update, "update", ["update_nonce", "op", "block_bytes", "published_on"]);
      if (!["REPLACE", "ADD", "REMOVE", "INIT_RESERVE", "SET_MODULE"].includes(update.op)) bad("unknown update operation");
      hex(update.block_bytes, "update.block_bytes");
      const published_on = list(update.published_on, "published_on", (publication) => {
        if (publication === null) bad("published_on: expected an anchor");
        return checkAnchor(publication);
      });
      return { ...update, published_on, update_nonce: small(update.update_nonce, 16, 1n) };
    });
    const pq_changes = list(source.pq_changes === undefined ? [] : source.pq_changes, "pq_changes", (change) => {
      checkKeys(change, "PQ change", ["after_update_nonce", "pq_epoch", "key_ids"], ["certificate"]);
      if (list(change.key_ids, "key_ids", (key) => word(key, "key ID")).length !== 4) bad("expected four key IDs");
      const { certificate, ...fields } = change;
      return { ...fields, after_update_nonce: small(change.after_update_nonce, 16), pq_epoch: small(change.pq_epoch, 32, 1n),
        ...(certificate === undefined ? {} : { certificate: hex(certificate, "certificate") }) };
    });
    const snapshots = list(source.snapshots, "snapshots", (snapshot) => {
      checkKeys(snapshot, "snapshot", ["chain_id", "block_number", "block_hash", "update_nonce", "pq_epoch", "commitment",
        "pq_root", "mode_pq"], ["upgrade", "migra"]);
      const chain_id = BigInt(uint(snapshot.chain_id, 256, 1n));
      const block_number = BigInt(uint(snapshot.block_number, 64));
      for (const field of ["block_hash", "commitment", "pq_root"]) word(snapshot[field], field);
      if (typeof snapshot.mode_pq !== "boolean") bad("snapshot.mode_pq: expected a boolean");
      const { upgrade, migra, ...fields } = snapshot;
      if (upgrade !== undefined && upgrade !== null) {
        checkKeys(upgrade, "upgrade", ["epoch", "target", "code_hash", "scheme", "scheme_epoch", "scheme_code_hash", "publication_key"]);
        address(upgrade.target, "upgrade.target");
        address(upgrade.scheme, "upgrade.scheme");
        for (const field of ["code_hash", "scheme_code_hash", "publication_key"]) word(upgrade[field], field);
      small(upgrade.epoch, 32, 1n);
      if (upgrade.target === G.ZERO_ADDRESS ||
            [G.ZERO32, G.EMPTY_CODE_HASH].includes(upgrade.code_hash) || upgrade.scheme_code_hash === G.EMPTY_CODE_HASH ||
            (upgrade.scheme === G.ZERO_ADDRESS) !== (upgrade.scheme_code_hash === G.ZERO32)) bad("invalid snapshot upgrade record");
      }
      return {
        ...fields, chain_id, block_number,
        update_nonce: small(snapshot.update_nonce, 16),
        pq_epoch: small(snapshot.pq_epoch, 32),
        ...(upgrade === undefined ? {} : { upgrade: upgrade &&
          { ...upgrade, epoch: small(upgrade.epoch, 32), scheme_epoch: small(upgrade.scheme_epoch, 32) } }),
        ...(migra === undefined ? {} : { migra: hex(migra, "snapshot.migra") }),
      };
    });
    const { migra, ...fields } = source;
    return { ...fields, birth: { ...birth, anchor }, updates, pq_changes, snapshots,
      ...(migra === undefined ? {} : { migra: hex(migra, "migra") }) };
  }

  function dataProperty(value, key, label) {
    const property = Object.getOwnPropertyDescriptor(value, key);
    if (!property || !Object.hasOwn(property, "value")) bad(`${label}: expected an own data property`);
    return property.value;
  }

  function readCapsuleRecord(source, label, keys) {
    if (!G.isObject(source) || ArrayBuffer.isView(source)) bad(`${label}: expected a plain object`);
    const prototype = Object.getPrototypeOf(source);
    if (prototype !== Object.prototype && prototype !== null) bad(`${label}: expected a plain object`);
    const value = Object.create(null);
    for (const key of Reflect.ownKeys(source)) {
      if (typeof key !== "string") bad(`${label}: unexpected symbol key`);
      value[key] = dataProperty(source, key, `${label}.${key}`);
    }
    checkKeys(value, label, keys);
    return value;
  }

  function readCapsule(source) {
    const value = readCapsuleRecord(source, "capsule", CAPSULE_KEYS);
    if (value.schema !== CAPSULE_SCHEMA) fail("unknown-schema", "capsule: unknown schema");
    address(value.account, "account");
    for (const field of ["genesis_commitment", "head_digest", "capsule_digest"]) word(value[field], field);
    const entries = value.lineage;
    if (!Array.isArray(entries) || Object.getPrototypeOf(entries) !== Array.prototype) bad("expected a plain lineage array");
    const length = dataProperty(entries, "length", "lineage.length");
    if (!Number.isInteger(length) || length < 1) bad("the lineage is empty or has an invalid length");
    if (length > MAX_CAPSULE_LINEAGE_STEPS + 1) fail("too-long", "capsule: too many lineage entries");
    if (Reflect.ownKeys(entries).length !== length + 1) bad("expected a dense lineage array without extra properties");
    const lineage = Array.from({ length }, (_, index) => {
      const label = `lineage[${index}]`;
      const step = readCapsuleRecord(dataProperty(entries, index, label), label, LINEAGE_KEYS);
      if (!["birth", "update", "pq_change"].includes(step.kind)) bad("unknown lineage kind");
      for (const field of ["commitment", "pq_root", "prev_digest", "checkpoint_digest"]) word(step[field], field);
      return { ...step, sequence: small(step.sequence, 16), update_nonce: small(step.update_nonce, 16),
        pq_epoch: small(step.pq_epoch, 32), module_epoch: small(step.module_epoch, 32) };
    });
    return { ...value, lineage, descriptor: readCapsuleDescriptor(value.descriptor) };
  }

  // ---------------------------------------------------------------- frame

  /** "GLXC", the body length as a big-endian uint32, then the canonical JSON of the capsule. */
  function encodeCapsule(capsule) {
    const body = G.utf8(canonicalJson(readCapsule(capsule)));
    if (FRAME_HEADER_LENGTH + body.length > MAX_CAPSULE_FRAME_BYTES) fail("too-long", "capsule: larger than 2 MiB");
    const frame = new Uint8Array(FRAME_HEADER_LENGTH + body.length);
    frame.set(CAPSULE_MAGIC);
    new DataView(frame.buffer).setUint32(CAPSULE_MAGIC.length, body.length);
    frame.set(body, FRAME_HEADER_LENGTH);
    return frame;
  }

  /** Reads the canonical capsule shape before doing any history replay. */
  function readFrame(frame) {
    if (!ArrayBuffer.isView(frame) || Object.prototype.toString.call(frame) !== "[object Uint8Array]") bad("expected bytes");
    if (frame.length > MAX_CAPSULE_FRAME_BYTES) fail("too-long", "capsule: larger than 2 MiB");
    if (frame.length < FRAME_HEADER_LENGTH || CAPSULE_MAGIC.some((byte, i) => frame[i] !== byte)) {
      bad("this is not a GLXC frame");
    }
    const length = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(CAPSULE_MAGIC.length);
    if (length !== frame.length - FRAME_HEADER_LENGTH) bad("the length in the header does not match the data");
    const body = frame.subarray(FRAME_HEADER_LENGTH);
    if (body.some((byte) => byte > 0x7f)) bad("the body is not ASCII");
    const text = new TextDecoder().decode(body);
    const capsule = readCapsule(parseText(text));
    if (canonicalJson(capsule) !== text) bad("the body is not in canonical form");
    return capsule;
  }

  // ---------------------------------------------------------------- lineage

  function capsuleDigestOf(domain, value) {
    if (!DOMAINS.has(domain)) bad("unknown digest domain");
    return G.sha256Hex(G.utf8(CAPSULE_SCHEMA + "/" + domain + "\0" + canonicalJson(value)));
  }

  /** Replays a descriptor into one checkpoint for the birth, for each signed update and for each PQ reserve change. */
  function replayLineage(descriptor) {
    if (descriptor.updates.length + descriptor.pq_changes.length > MAX_CAPSULE_LINEAGE_STEPS) {
      fail("too-long", `capsule: more than ${MAX_CAPSULE_LINEAGE_STEPS} lineage steps`);
    }
    const pack = G.readDescriptor(descriptor, { capsule: true });
    const { birth } = pack;
    let moduleEpoch = birth.form === "native-pq" && birth.module.module !== G.ZERO_ADDRESS ? 1 : 0;
    let { pqEpoch, pqRoot, keyIds } = birth;
    let module = birth.form === "native-pq" ? birth.module : undefined;
    let nonce = 0;
    let next = 0;
    let previous = G.ZERO32;
    const lineage = [];
    const states = [];
    const push = (kind, moduleChanged = false) => {
      const { n, slotHashes, salt } = pack.configs[nonce];
      const commitment = n ? G.commitC(n, slotHashes, G.commitX(pqRoot, salt)) : pack.commitment;
      const step = {
        sequence: lineage.length,
        kind,
        update_nonce: nonce,
        pq_epoch: pqEpoch,
        pq_root: pqRoot,
        module_epoch: moduleEpoch,
        prev_digest: previous,
      };
      // The entry calls it "commitment"; the preimage of the checkpoint digest calls it "state_commitment".
      previous = capsuleDigestOf("checkpoint", {
        ...step,
        account: descriptor.account,
        init_hash: descriptor.deployment.init_hash,
        ...(moduleChanged ? { module: module.module, module_code_hash: module.codeHash, init_policy_hash: module.initPolicyHash } : {}),
        state_commitment: commitment,
      });
      lineage.push({ ...step, commitment, checkpoint_digest: previous });
      states.push({ n, slotHashes, salt, nonce, pqEpoch, pqRoot, keyIds, moduleEpoch, module });
    };
    const certificates = () => {
      while (pack.pqChanges[next]?.afterUpdateNonce === nonce) {
        ({ pqEpoch, pqRoot, keyIds } = pack.pqChanges[next++]);
        push("pq_change");
      }
    };
    push("birth");
    certificates();
    for (const block of pack.blocks) {
      nonce = block.updateNonce;
      const moduleChanged = block.op === G.OP.SET_MODULE;
      if (moduleChanged) {
        moduleEpoch += 1;
        module = block.module;
      }
      if (block.op === G.OP.INIT_RESERVE) {
        ({ pqEpoch, pqRoot } = block.after);
        keyIds = block.reserve.newKeyIds;
      }
      push("update", moduleChanged);
      certificates();
    }
    return {
      account: pack.account,
      genesis_commitment: pack.commitment,
      lineage,
      states,
    };
  }

  function assemble(descriptor) {
    const { account, genesis_commitment, lineage, states } = replayLineage(descriptor);
    const body = {
      schema: CAPSULE_SCHEMA,
      account,
      genesis_commitment,
      head_digest: lineage.at(-1).checkpoint_digest,
      lineage,
      descriptor,
    };
    return { capsule: { ...body, capsule_digest: capsuleDigestOf("capsule", body) }, states };
  }

  const buildCapsule = (descriptor) => assemble(readCapsuleDescriptor(descriptor)).capsule;

  function openCapsule(frame) {
    const claimed = readFrame(frame);
    const { capsule_digest, ...body } = claimed;
    if (capsuleDigestOf("capsule", body) !== capsule_digest) {
      fail("capsule-mismatch", "capsule: the capsule digest does not match");
    }
    const derived = assemble(claimed.descriptor);
    for (const field of DERIVED) {
      if (canonicalJson(derived.capsule[field]) !== canonicalJson(claimed[field])) {
        fail("capsule-mismatch", `capsule: "${field}" does not follow from the descriptor`);
      }
    }
    return derived;
  }

  const decodeCapsule = (frame) => freeze(openCapsule(frame).capsule);

  /**
   * Checks a frame against the replay of its own descriptor. The result never counts as fresh, and no signature in it
   * has been checked.
   */
  function verifyCapsuleOffline(frame, { expectedAccount, expectedGenesisCommitment } = {}) {
    const { capsule, states } = openCapsule(frame);
    if ((expectedAccount !== undefined && G.parseAddress(expectedAccount, "account address") !== capsule.account) ||
        (expectedGenesisCommitment !== undefined && word(expectedGenesisCommitment, "expected genesis commitment") !== capsule.genesis_commitment)) {
      fail("other-account", "capsule: made for another account");
    }
    const result = freeze({
      status: "offline_unverified_freshness",
      fresh: false,
      reason: "no_live_state_read",
      signatures_checked: false,
      account: capsule.account,
      genesis_commitment: capsule.genesis_commitment,
      head_digest: capsule.head_digest,
      capsule_digest: capsule.capsule_digest,
      lineage: capsule.lineage,
      head: capsule.lineage.at(-1),
      native: states[0].n === 0,
      descriptor: capsule.descriptor,
    });
    replayed.set(result, states);
    return result;
  }

  // ---------------------------------------------------------------- comparison with the chain

  function holdsCommitment(word, state, root) {
    return state.n === 0 ? BigInt(word.commitmentHigh) === 0n :
      G.commitmentMatches(G.commitC(state.n, state.slotHashes, G.commitX(root, state.salt)), word);
  }

  /** Updates and certificates commute, except INIT_RESERVE which advances both counters. */
  function reachesLiveState(states, live, reserve, earliestMigrationEpoch, latestMigrationEpoch) {
    const config = states.find((state) => state.nonce === live.updateNonce);
    if (!config) return false;
    for (let i = 1; i < states.length; i++) {
      const before = states[i - 1];
      const after = states[i];
      if (after.nonce !== before.nonce && after.pqEpoch !== before.pqEpoch &&
          (live.updateNonce >= after.nonce) !== (reserve.pqEpoch >= after.pqEpoch)) return false;
    }
    if (!live.modePq || config.n === 0) return holdsCommitment(live, config, reserve.pqRoot);
    // MIGRA freezes the classical commitment before any certificates bundled in the migration.
    const maxFrozenEpoch = Math.min(reserve.pqEpoch, latestMigrationEpoch);
    return states.some((state) => state.pqEpoch > 0 && state.pqEpoch >= earliestMigrationEpoch && state.pqEpoch <= maxFrozenEpoch &&
      state.keyIds.filter((id) => id !== G.ZERO32).length >= 2 && holdsCommitment(live, config, state.pqRoot));
  }

  function judgeCapsuleAgainstAnchor(verified, anchor) {
    const states = replayed.get(verified);
    if (!states) bad("verify the capsule first");
    if (!anchor) return verified;
    if (anchor.account !== verified.account) fail("other-account", "capsule: the chain was read for another account");
    const verdict = (status, details = {}) => freeze({ ...verified, status, fresh: status === "live_fresh", reason: undefined,
      chain_id: anchor.chainId, block_number: anchor.block.number, block_hash: anchor.block.hash, ...details });
    const stale = (reason) => verdict("stale_against_chain", { reason });
    const diverged = (reason) => verdict("diverged_from_chain", { reason });
    const { state: live, pqRoot: root } = anchor;
    const { snapshots, migra } = verified.descriptor;
    const head = states.at(-1);
    const blockNumber = BigInt(anchor.block.number);
    const chainSnapshots = snapshots.filter((snapshot) => BigInt(snapshot.chain_id) === BigInt(anchor.chainId));
    if (live.lock || live.reserved !== 0 || (!live.anchored && live.nonce !== 0)) {
      fail("wrong-state", "the account has an invalid state word at the pinned block");
    }
    if (!live.anchored) {
      if (live.updateNonce || root !== G.ZERO32 || live.rotated || live.modePq || live.upgraded || BigInt(live.commitmentHigh)) {
        fail("wrong-state", "the account is not anchored, yet its state shows a history");
      }
      if (chainSnapshots.some((snapshot) => BigInt(snapshot.block_number) <= blockNumber)) {
        return diverged("the live account is unanchored after the capsule records it anchored on this chain");
      }
      return verdict("unanchored_counterfactual");
    }
    const reserve = states.find((state) => state.pqRoot === root);
    const coreEpoch = anchor.module?.epoch ?? 0;
    let earliestMigrationEpoch = 0;
    let latestMigrationEpoch = head.pqEpoch;
    for (const snapshot of chainSnapshots) {
      const snapshotBlock = BigInt(snapshot.block_number);
      if (snapshotBlock <= blockNumber) {
        if (snapshot.mode_pq) {
          latestMigrationEpoch = Math.min(latestMigrationEpoch, snapshot.pq_epoch);
        } else {
          earliestMigrationEpoch = Math.max(earliestMigrationEpoch, snapshot.pq_epoch);
        }
      }
      if (snapshotBlock === blockNumber) {
        if (snapshot.block_hash !== anchor.block.hash) return diverged("the capsule and provider disagree on the pinned block hash");
        if (snapshot.mode_pq !== live.modePq || snapshot.update_nonce !== live.updateNonce || snapshot.pq_root !== root ||
            (snapshot.upgrade !== undefined && (Boolean(snapshot.upgrade) !== live.upgraded || (snapshot.upgrade?.epoch ?? 0) !== coreEpoch))) {
          return diverged("the capsule and provider disagree on the state at the pinned block");
        }
      } else if (snapshotBlock < blockNumber) {
        if (live.updateNonce < snapshot.update_nonce || (reserve && reserve.pqEpoch < snapshot.pq_epoch) ||
            (snapshot.mode_pq && !live.modePq) || (snapshot.upgrade && !live.upgraded) ||
            coreEpoch < (snapshot.upgrade?.epoch ?? 0)) {
          return diverged("the live state regresses from an older snapshot on this chain");
        }
        if (snapshot.mode_pq && live.updateNonce !== snapshot.update_nonce) {
          return diverged("the live state holds a classical update after an older snapshot records the migration");
        }
      } else if (live.updateNonce > snapshot.update_nonce || (reserve && reserve.pqEpoch > snapshot.pq_epoch) ||
          (live.modePq && !snapshot.mode_pq) ||
          (snapshot.upgrade !== undefined && ((live.upgraded && !snapshot.upgrade) || coreEpoch > (snapshot.upgrade?.epoch ?? 0)))) {
        return diverged("the live state is ahead of a newer snapshot on this chain");
      }
    }
    if (live.updateNonce > head.nonce) return stale("on-chain updateNonce is ahead of capsule head");
    if (head.n === 0 && (!live.modePq || live.rotated || BigInt(live.commitmentHigh))) {
      return diverged("the live state word is incompatible with a native PQ birth");
    }
    if (head.n !== 0 && !live.rotated) return diverged("the live state word is missing the classical commitment flag");

    const configuration = states.find((state) => state.nonce === live.updateNonce);
    if (anchor.policy && configuration) {
      const { module, moduleEpoch } = configuration;
      const { address, epoch, codeHash, initPolicyHash } = anchor.policy;
      if (epoch !== moduleEpoch || address !== (module?.module ?? G.ZERO_ADDRESS) ||
          codeHash !== (module?.codeHash ?? G.ZERO32) || initPolicyHash !== (module?.initPolicyHash ?? G.ZERO32)) {
        return diverged("the on-chain policy module differs from the signed configuration");
      }
    }
    const copyIsBehind = chainSnapshots.some((snapshot) => BigInt(snapshot.block_number) > blockNumber &&
      ((snapshot.mode_pq && !live.modePq) || (snapshot.upgrade?.epoch ?? 0) > coreEpoch));
    let coreIsRecorded = true;
    if (live.upgraded) {
      const { epoch, address, codeHash } = anchor.module;
      const upgrades = snapshots.flatMap((snapshot) => snapshot.upgrade ? [snapshot.upgrade] : []);
      if (upgrades.every((upgrade) => epoch > upgrade.epoch)) {
        return stale("the on-chain core upgrade is ahead of every upgrade the capsule records");
      }
      const recorded = upgrades.filter((upgrade) => upgrade.epoch === epoch);
      if (recorded.some((upgrade) => upgrade.target !== address || upgrade.code_hash !== codeHash)) {
        return diverged("the on-chain core differs from the one the capsule records at the same upgrade epoch");
      }
      coreIsRecorded = recorded.length > 0;
    }
    const atHead = live.updateNonce === head.nonce;
    if (!reserve || !reachesLiveState(states, live, reserve, earliestMigrationEpoch, latestMigrationEpoch)) {
      const unknownRoot = root !== G.ZERO32 && !reserve;
      return atHead && unknownRoot && (live.modePq || holdsCommitment(live, head, root))
        ? diverged("the chain holds a PQ root that the capsule does not know at its head updateNonce")
        : diverged("the chain holds a state that the signed history of the capsule does not reach");
    }
    if (live.modePq && !atHead) return diverged("the account migrated before the classical updates at the capsule head");
    if (live.modePq && head.n !== 0 && migra === undefined &&
        !snapshots.some((snapshot) => snapshot.mode_pq || snapshot.migra !== undefined)) {
      return stale("the account migrated to PQ mode on-chain and the capsule records no migration");
    }
    if (atHead && root === head.pqRoot && !copyIsBehind && coreIsRecorded) return verdict("live_fresh");
    return verdict("chain_lagging", {
      matchedLineageIndex: states.filter((state) => state.nonce <= live.updateNonce && state.pqEpoch <= reserve.pqEpoch).length - 1,
      aheadByUpdates: head.nonce - live.updateNonce,
      aheadByPqEpochs: head.pqEpoch - reserve.pqEpoch,
    });
  }

  Object.assign(G, {
    CAPSULE_SCHEMA,
    CAPSULE_MAGIC,
    FRAME_HEADER_LENGTH,
    MAX_CAPSULE_FRAME_BYTES,
    MAX_CAPSULE_LINEAGE_STEPS,
    canonicalJson,
    capsuleDigestOf,
    encodeCapsule,
    decodeCapsule,
    buildCapsule,
    verifyCapsuleOffline,
    judgeCapsuleAgainstAnchor,
  });
})(globalThis);
