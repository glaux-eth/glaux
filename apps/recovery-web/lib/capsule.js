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
  const MAX_DEPTH = 64;
  const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
  const DOMAINS = new Set(["checkpoint", "capsule"]);
  const CAPSULE_KEYS = ["schema", "account", "genesis_commitment", "head_digest", "lineage", "descriptor", "capsule_digest"];
  const DERIVED = ["account", "genesis_commitment", "lineage", "head_digest", "capsule_digest"];

  const bad = (message) => fail("bad-capsule", `capsule: ${message}`);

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

  const STRING_TOKEN = /"[^"\\]*(?:\\.[^"\\]*)*"/y;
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
      const found = token(STRING_TOKEN);
      if (found === undefined) bad(`not canonical JSON at byte ${at}`);
      try {
        return JSON.parse(found);
      } catch {
        return bad("a string is not valid");
      }
    };
    function value(depth) {
      if (text[at] === '"') return string();
      if (text[at] === "{" || text[at] === "[") {
        if (depth >= MAX_DEPTH) bad("nested too deeply");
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

  // ---------------------------------------------------------------- frame

  /** "GLXC", the body length as a big-endian uint32, then the canonical JSON of the capsule. */
  function encodeCapsule(capsule) {
    const body = G.utf8(canonicalJson(capsule));
    if (FRAME_HEADER_LENGTH + body.length > MAX_CAPSULE_FRAME_BYTES) fail("too-long", "capsule: larger than 2 MiB");
    const frame = new Uint8Array(FRAME_HEADER_LENGTH + body.length);
    frame.set(CAPSULE_MAGIC);
    new DataView(frame.buffer).setUint32(CAPSULE_MAGIC.length, body.length);
    frame.set(body, FRAME_HEADER_LENGTH);
    return frame;
  }

  /** The capsule inside a frame. Only the one canonical encoding of it is accepted. */
  function decodeCapsule(frame) {
    if (Object.prototype.toString.call(frame) !== "[object Uint8Array]") bad("expected bytes");
    if (frame.length > MAX_CAPSULE_FRAME_BYTES) fail("too-long", "capsule: larger than 2 MiB");
    if (frame.length < FRAME_HEADER_LENGTH || CAPSULE_MAGIC.some((byte, i) => frame[i] !== byte)) {
      bad("this is not a GLXC frame");
    }
    const length = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(CAPSULE_MAGIC.length);
    if (length !== frame.length - FRAME_HEADER_LENGTH) bad("the length in the header does not match the data");
    const body = frame.subarray(FRAME_HEADER_LENGTH);
    if (body.some((byte) => byte > 0x7f)) bad("the body is not ASCII");
    const text = new TextDecoder().decode(body);
    const capsule = parseText(text);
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
    if (!G.isObject(descriptor) || descriptor.schema !== G.DESCRIPTOR_SCHEMA) {
      fail("unknown-schema", "capsule: the descriptor has an unknown schema");
    }
    const count = (value) => (Array.isArray(value) ? value.length : 0);
    if (count(descriptor.updates) + count(descriptor.pq_changes) > MAX_CAPSULE_LINEAGE_STEPS) {
      fail("too-long", `capsule: more than ${MAX_CAPSULE_LINEAGE_STEPS} lineage steps`);
    }
    let text;
    try {
      text = JSON.stringify(descriptor);
    } catch {
      bad("the descriptor holds a number that is too large");
    }
    const pack = G.parsePackage(text);
    const { birth } = pack;
    let moduleEpoch = birth.form === "native-pq" && birth.module.module !== G.ZERO_ADDRESS ? 1 : 0;
    let { pqEpoch, pqRoot } = birth;
    let nonce = 0;
    let next = 0;
    let previous = G.ZERO32;
    const lineage = [];
    const push = (kind) => {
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
        account: pack.account,
        init_hash: G.INIT_HASH,
        state_commitment: commitment,
      });
      lineage.push({ ...step, commitment, checkpoint_digest: previous });
    };
    const certificates = () => {
      while (pack.pqChanges[next]?.afterUpdateNonce === nonce) {
        ({ pqEpoch, pqRoot } = pack.pqChanges[next++]);
        push("pq_change");
      }
    };
    push("birth");
    certificates();
    for (const block of pack.blocks) {
      nonce = block.updateNonce;
      if (block.op === G.OP.SET_MODULE) moduleEpoch += 1;
      if (block.op === G.OP.INIT_RESERVE) ({ pqEpoch, pqRoot } = block.after);
      push("update");
      certificates();
    }
    return {
      account: pack.account,
      genesis_commitment: pack.commitment,
      lineage,
      native: birth.form === "native-pq",
    };
  }

  function assemble(descriptor) {
    const { account, genesis_commitment, lineage, native } = replayLineage(descriptor);
    const body = {
      schema: CAPSULE_SCHEMA,
      account,
      genesis_commitment,
      head_digest: lineage.at(-1).checkpoint_digest,
      lineage,
      descriptor,
    };
    return { capsule: { ...body, capsule_digest: capsuleDigestOf("capsule", body) }, native };
  }

  const buildCapsule = (descriptor) => assemble(descriptor).capsule;

  /**
   * Checks a frame against the replay of its own descriptor. The result never counts as fresh, and no signature in it
   * has been checked.
   */
  function verifyCapsuleOffline(frame, { expectedAccount } = {}) {
    const capsule = decodeCapsule(frame);
    checkKeys(capsule, "capsule", CAPSULE_KEYS);
    if (capsule.schema !== CAPSULE_SCHEMA) fail("unknown-schema", "capsule: unknown schema");
    const { lineage } = capsule;
    if (!Array.isArray(lineage) || lineage.length === 0) bad("the lineage is empty");
    if (lineage.length > MAX_CAPSULE_LINEAGE_STEPS + 1) {
      fail("too-long", `capsule: more than ${MAX_CAPSULE_LINEAGE_STEPS} lineage steps`);
    }
    const { capsule: derived, native } = assemble(capsule.descriptor);
    for (const field of DERIVED) {
      if (canonicalJson(derived[field]) !== canonicalJson(capsule[field])) {
        fail("capsule-mismatch", `capsule: "${field}" does not follow from the descriptor`);
      }
    }
    if (expectedAccount && G.parseAddress(expectedAccount, "account address") !== derived.account) {
      fail("other-account", "capsule: made for another account");
    }
    return {
      status: "offline_unverified_freshness",
      fresh: false,
      reason: "no_live_state_read",
      signatures_checked: false,
      account: derived.account,
      genesis_commitment: derived.genesis_commitment,
      head_digest: derived.head_digest,
      capsule_digest: derived.capsule_digest,
      lineage: derived.lineage,
      head: derived.lineage.at(-1),
      native,
      descriptor: capsule.descriptor,
    };
  }

  // ---------------------------------------------------------------- comparison with the chain

  /** What the newest snapshots of one chain in the descriptor say about the mode and the upgraded core. */
  function coreRecord(verified, chainId) {
    const snapshots = verified.descriptor.snapshots
      .filter((snapshot) => Number(snapshot.chain_id) === chainId)
      .sort((a, b) => Number(a.block_number) - Number(b.block_number));
    return {
      modePq: verified.native || (snapshots.at(-1)?.mode_pq ?? false),
      // A snapshot without the field says nothing about an upgrade; null says there was none.
      upgrade: snapshots.filter((snapshot) => snapshot.upgrade !== undefined).at(-1)?.upgrade ?? null,
    };
  }

  /** The live module and scheme words of an upgraded account against the record of the upgrade. */
  function sameUpgrade(upgrade, { module, pqScheme, pqSchemeHash }) {
    if (!module || pqScheme === undefined) return false;
    const scheme = BigInt(upgrade.scheme) | (BigInt(upgrade.scheme_epoch) << 160n);
    return (
      module.address === upgrade.target.toLowerCase() &&
      module.epoch === Number(upgrade.epoch) &&
      module.codeHash === upgrade.code_hash.toLowerCase() &&
      BigInt(pqScheme) === scheme &&
      pqSchemeHash === upgrade.scheme_code_hash.toLowerCase()
    );
  }

  /**
   * Places the live state of one chain (from readAnchor or verifyDualRpc) in the lineage of a verified capsule.
   * Only "live_fresh" counts as fresh.
   */
  function judgeCapsuleAgainstAnchor(verified, anchor) {
    if (!G.isObject(verified) || !Array.isArray(verified.lineage)) bad("verify the capsule first");
    const verdict = (status, reason) => ({
      ...verified,
      status,
      fresh: status === "live_fresh",
      reason,
      signatures_checked: false,
      ...(anchor ? { chain_id: anchor.chainId, block_number: anchor.block.number, block_hash: anchor.block.hash } : {}),
    });
    if (!anchor) return verdict("offline_unverified_freshness", "no_live_state_read");
    if (anchor.account !== verified.account) fail("other-account", "capsule: the chain was read for another account");
    if (!anchor.anchored) return verdict("unanchored_counterfactual", "account_not_initialised");

    const { state } = anchor;
    const record = coreRecord(verified, anchor.chainId);
    if (state.modePq !== record.modePq) return verdict("diverged_from_chain", "mode_pq_mismatch");
    if (state.upgraded !== Boolean(record.upgrade) || (state.upgraded && !sameUpgrade(record.upgrade, anchor))) {
      return verdict("diverged_from_chain", "upgraded_core_mismatch");
    }

    const head = verified.lineage.at(-1);
    if (state.updateNonce > head.update_nonce) return verdict("stale_against_chain", "chain_has_more_updates");
    const atNonce = verified.lineage.filter((step) => step.update_nonce === state.updateNonce);
    const committed = (step) => G.commitmentMatches(step.commitment, state);
    // A native post-quantum birth stores no commitment. Migration freezes the classical one.
    const commitmentHolds = verified.native ? !state.rotated : state.rotated && atNonce.some(committed);
    if (!commitmentHolds) return verdict("diverged_from_chain", "commitment_mismatch");
    const matches = atNonce.filter((step) => step.pq_root === anchor.pqRoot && (state.modePq || committed(step)));
    if (!matches.length) return verdict("diverged_from_chain", "pq_root_not_in_capsule");
    return matches.some((step) => step.sequence === head.sequence)
      ? verdict("live_fresh", "chain_matches_head")
      : verdict("chain_lagging", "chain_is_at_an_earlier_step");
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
