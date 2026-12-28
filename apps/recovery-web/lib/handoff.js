// SPDX-License-Identifier: MIT
// One signed vote and enough public data for a second device to review it offline.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, checkKeys, parseHex, parseDecimal, parseAddress, concatHex, uintHex, utf8, ZERO32, OP } = G;

  const HANDOFF_SCHEMA = "glaux.signing-handoff.v1";
  const ROLE = "signer1-handoff";
  const MAX_BYTES = 2 * G.MAX_CALLDATA_BYTES + 32768;
  const CHUNK_SIZE = 880;
  const MAX_FRAMES = Math.ceil(Math.ceil(MAX_BYTES * 4 / 3) / CHUNK_SIZE);
  const bad = (message) => fail("bad-handoff", message);
  const word = (value, label) => parseHex(value, { label, bytes: 32 });
  const integer = (value, label, min, max) => {
    if (!Number.isSafeInteger(value)) bad(label + ": expected a JSON integer");
    return parseDecimal(value, label, { min, max });
  };
  const readKey = (kind, key, label) => G.parseSigningKey(integer(kind, label + " kind", 1, 4), key, label);
  const requireNull = (...values) => {
    if (values.some((value) => value !== null)) bad("unexpected field value for this handoff operation");
  };

  function readOpening(item) {
    checkKeys(item, "opening", ["n", "i0", "i1", "slot_hashes", "pq_root", "old_salt"]);
    const n = integer(item.n, "key count", 3, 4);
    const i0 = integer(item.i0, "first voter", 0, n - 1);
    const i1 = integer(item.i1, "second voter", i0 + 1, n - 1);
    const slot_hashes = G.readArray(item.slot_hashes, "slot hashes", n).map((value) => word(value, "slot hash"));
    if (slot_hashes.length !== n || slot_hashes.includes(ZERO32) || new Set(slot_hashes).size !== n) {
      bad("opening: expected a distinct slot hash for every key");
    }
    return { n, i0, i1, slot_hashes, pq_root: word(item.pq_root, "PQ root"), old_salt: word(item.old_salt, "old salt") };
  }

  function readFirst(item, opening) {
    checkKeys(item, "first signer", ["voter_index", "kind", "key", "slot_hash", "sig"]);
    const { kind, key } = readKey(item.kind, item.key, "first signing key");
    const slot_hash = word(item.slot_hash, "first voter's slot hash");
    if (item.voter_index !== opening.i0 || slot_hash !== opening.slot_hashes[opening.i0] || G.slotHash(kind, key) !== slot_hash) {
      bad("the first signing key does not open the first voting seat");
    }
    const twin = G.slotHash(((kind - 1) ^ 1) + 1, key);
    if (opening.slot_hashes.includes(twin)) bad("the first signing key also appears in another seat");
    return { voter_index: opening.i0, kind, key, slot_hash, sig: parseHex(item.sig, { label: "first signature" }) };
  }

  /** The operation ballot is signed. This checksum also covers the unsigned opening and its seat choices. */
  function digestCheck(ballot, opening, updateNonce) {
    const { n, i0, i1, slot_hashes, pq_root, old_salt } = opening;
    return G.keccakHex(concatHex(
      G.keccakText(HANDOFF_SCHEMA), ballot, uintHex(updateNonce ?? 0x10000, 3),
      uintHex(n, 1), uintHex(i0, 1), uintHex(i1, 1), ...slot_hashes, pq_root, old_salt,
    ));
  }

  const jsonCalls = (calls) => calls.map(({ to, value, minCallGas, data }) => ({ to, value: value.toString(), minCallGas, data }));

  function readPayload(item, account, opening) {
    const { payload } = item;
    if (item.mode === "spend") {
      const chain_id = integer(item.chain_id, "chain ID", 1, Number.MAX_SAFE_INTEGER);
      const spend_nonce = integer(item.spend_nonce, "spend nonce", 0, 0xfffffffffe);
      const valid_until = integer(item.valid_until, "valid until", 1, 0xffffffffff);
      const update_nonce = item.update_nonce === null ? null : integer(item.update_nonce, "update nonce", 0, 0xffff);
      checkKeys(payload, "spend payload", ["calls"]);
      for (const call of G.readArray(payload.calls, "calls", 255)) {
        checkKeys(call, "call", ["to", "value", "minCallGas", "data"]);
        integer(call.minCallGas, "minimum call gas", 1, 0xffffffff);
      }
      const calls = G.signingCalls(JSON.stringify(payload.calls));
      const ballot = G.spendBallot(account, chain_id, spend_nonce, valid_until, G.callsHash(calls));
      return { chain_id, spend_nonce, valid_until, update_nonce, payload: { calls: jsonCalls(calls) }, ballot };
    }
    if (item.mode !== "config") bad("unknown handoff mode");
    requireNull(item.chain_id, item.spend_nonce, item.valid_until);
    const update_nonce = integer(item.update_nonce, "update nonce", 1, 0xffff);
    checkKeys(payload, "config payload", ["op", "index", "new_salt", "new_key", "new_key_sig"]);
    const { op } = payload;
    if (![OP.REPLACE, OP.ADD, OP.REMOVE].includes(op)) bad("unknown handoff update operation");
    const index = integer(payload.index, "operation seat", 0, 3);
    G.requireUpdateIndex({ op, index, opening });
    const new_salt = word(payload.new_salt, "new salt");
    let new_key = null;
    let new_key_sig = null;
    let subject = ZERO32;
    if (op === OP.REMOVE) {
      requireNull(payload.new_key, payload.new_key_sig);
    } else {
      checkKeys(payload.new_key, "new key", ["kind", "key"]);
      new_key = readKey(payload.new_key.kind, payload.new_key.key, "new key");
      new_key_sig = parseHex(payload.new_key_sig, { label: "new key proof" });
      subject = G.slotHash(new_key.kind, new_key.key);
      G.requireNewSlot(opening.slot_hashes, index, new_key.kind, new_key.key, subject);
    }
    const fields = [update_nonce, op, index, subject, new_salt];
    const ballot = G.configBallot(account, ...fields);
    const proof = new_key && { ...new_key, digest: G.proofSigningHash(account, new_key.kind, G.configStructHash(...fields)) };
    return {
      chain_id: null, spend_nonce: null, valid_until: null, update_nonce,
      payload: { op, index, new_salt, new_key, new_key_sig }, ballot, proof,
    };
  }

  function encodeSigningHandoff(draft, sig, proof) {
    const { account, opening: { n, i0, i1, slotHashes }, pqRoot, oldSalt, updateNonce, signers } = draft;
    const spend = draft.type === "spend";
    const opening = { n, i0, i1, slot_hashes: slotHashes, pq_root: pqRoot, old_salt: oldSalt };
    return JSON.stringify({
      schema: HANDOFF_SCHEMA, protocol_version: G.PROTOCOL_VERSION, role: ROLE, account,
      mode: spend ? "spend" : "config",
      chain_id: spend ? draft.chainId : null,
      update_nonce: updateNonce,
      spend_nonce: spend ? draft.nonce : null,
      valid_until: spend ? draft.validUntil : null,
      opening,
      payload: spend ? { calls: jsonCalls(draft.calls) } : {
        op: draft.op, index: draft.index, new_salt: draft.newSalt, new_key: draft.newKey ?? null, new_key_sig: proof ?? null,
      },
      signer1: { voter_index: i0, kind: signers[0].kind, key: signers[0].key, slot_hash: slotHashes[i0], sig },
      digest_check: digestCheck(draft.journal.entry.digest, opening, updateNonce),
    });
  }

  async function readSigningHandoff(text, { crypto = root.crypto, expectedAccount, expectedChainId, signal } = {}) {
    const item = G.parseJsonObject(text, "signing handoff", MAX_BYTES);
    // Inspect number tokens outside JSON strings, before JSON rounding can turn a fraction into an integer.
    for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/gs)) {
      if (token[0] !== '"' && !/^(?:0|[1-9]\d*)$/.test(token)) bad("handoff numbers must be written as unsigned decimal integers");
    }
    checkKeys(item, "signing handoff", [
      "schema", "protocol_version", "role", "account", "mode", "chain_id", "update_nonce", "spend_nonce", "valid_until",
      "opening", "payload", "signer1", "digest_check",
    ]);
    if (item.schema !== HANDOFF_SCHEMA || item.protocol_version !== G.PROTOCOL_VERSION || item.role !== ROLE) {
      bad("unsupported signing handoff schema, protocol or role");
    }
    const account = parseAddress(item.account, "account");
    if (account === G.ZERO_ADDRESS) bad("the handoff account is the zero address");
    if (expectedAccount !== undefined && account !== parseAddress(expectedAccount, "expected account")) {
      fail("other-account", "the handoff is for another account");
    }
    const opening = readOpening(item.opening);
    const signer1 = readFirst(item.signer1, opening);
    const { ballot, proof, ...operation } = readPayload(item, account, opening);
    if (operation.chain_id !== null && expectedChainId !== undefined) G.requireChain(expectedChainId, operation.chain_id, "the handoff");
    const digest_check = word(item.digest_check, "handoff digest");
    if (digestCheck(ballot.digest, opening, operation.update_nonce) !== digest_check) bad("handoff digest check failed");
    G.requireActive(signal);
    const digest = G.voterSigningHash(ballot, signer1.kind, signer1.voter_index, signer1.slot_hash);
    if (!(await G.verifyCompactSignature({ ...signer1, digest }, signer1.sig, crypto))) {
      fail("bad-signature", "the handoff's first signature does not verify");
    }
    if (proof && !(await G.verifyCompactSignature(proof, operation.payload.new_key_sig, crypto))) {
      fail("bad-signature", "the handoff's new key proof does not verify");
    }
    G.requireActive(signal);
    return { schema: HANDOFF_SCHEMA, protocol_version: G.PROTOCOL_VERSION, role: ROLE,
      account, mode: item.mode, ...operation, opening, signer1, digest_check };
  }

  /** Resolve the second signing key and check the whole opening against the receiver's recovery data. */
  function draftFromHandoff(handoff, pack, now = Math.floor(Date.now() / 1000)) {
    const { account, mode, opening, payload } = handoff;
    const options = { voters: [opening.i0, opening.i1], expectedAccount: account };
    const draft = mode === "spend" ? G.draftSpend(pack, {
      ...options, chainId: handoff.chain_id, nonce: handoff.spend_nonce, validUntil: handoff.valid_until,
      calls: JSON.stringify(payload.calls), now,
    }) : G.draftConfig(pack, {
      ...options, op: payload.op, index: payload.index, newSalt: payload.new_salt,
      newKind: payload.new_key?.kind, newKey: payload.new_key?.key,
    });
    if (handoff.update_nonce !== null && draft.updateNonce !== handoff.update_nonce) {
      fail("state-mismatch", "the handoff's update nonce differs from the local recovery history");
    }
    if (draft.opening.n !== opening.n || draft.pqRoot !== opening.pq_root || draft.oldSalt !== opening.old_salt ||
        draft.opening.slotHashes.some((hash, i) => hash !== opening.slot_hashes[i])) {
      fail("state-mismatch", "the handoff's opening differs from the local recovery history");
    }
    if (draft.signers[0].kind !== handoff.signer1.kind || draft.signers[0].key !== handoff.signer1.key ||
        draft.signers[1].key === handoff.signer1.key) {
      fail("bad-voters", "the handoff requires two different keys of the local recovery history");
    }
    return draft;
  }

  /** The caller keeps this map for the lifetime of the page, including across imports. */
  function rememberHandoff(conflicts, handoff) {
    const { account, chain_id, spend_nonce, update_nonce, digest_check } = handoff;
    const slot = handoff.mode === "spend" ? ["spend", account, chain_id, spend_nonce] : ["update", account, update_nonce];
    const name = slot.join(":");
    const earlier = conflicts.get(name);
    if (earlier !== undefined && earlier !== digest_check) {
      fail("handoff-conflict", "Two handoffs conflict at the same nonce. First digest: " + earlier + ". New digest: " + digest_check + ".");
    }
    conflicts.set(name, digest_check);
  }

  function encodeBase64Url(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
    return root.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  const frameId = (bytes) => G.bytesToHex(G.keccak256(bytes)).slice(2, 10);

  function handoffQrFrames(text) {
    if (typeof text !== "string" || text.length === 0 || text.length > MAX_BYTES) bad("handoff text is empty or too large");
    const bytes = utf8(text);
    if (bytes.length > MAX_BYTES) bad("handoff text is too large");
    const encoded = encodeBase64Url(bytes);
    const id = frameId(bytes);
    const total = Math.ceil(encoded.length / CHUNK_SIZE);
    return Array.from({ length: total }, (_, i) =>
      "GLXH1:" + id + ":" + (i + 1) + "/" + total + ":" + encoded.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE));
  }

  function reassembleHandoffQr(text) {
    if (typeof text !== "string" || text.length > MAX_FRAMES * 905) bad("QR handoff is too large");
    const lines = text.trim().split(/\s+/);
    const frames = new Map();
    let id, total;
    for (const line of lines) {
      const match = /^GLXH1:([a-f0-9]{8}):([1-9]\d{0,2})\/([1-9]\d{0,2}):([A-Za-z0-9_-]{1,880})$/.exec(line);
      if (!match) bad("invalid QR handoff frame");
      const [, frame, index, count, chunk] = match;
      id ??= frame;
      total ??= Number(count);
      const i = Number(index);
      if (frame !== id || Number(count) !== total || total > MAX_FRAMES || i > total) bad("QR frames belong to different handoffs");
      if (frames.has(i)) bad("duplicate QR frame");
      if (i < total && chunk.length !== CHUNK_SIZE) bad("QR frame has an incomplete chunk");
      frames.set(i, chunk);
    }
    if (frames.size !== total) bad("QR handoff is incomplete: received " + frames.size + " of " + total + " frames");
    const encoded = Array.from({ length: total }, (_, i) => frames.get(i + 1)).join("");
    let bytes, decoded;
    try {
      bytes = Uint8Array.from(root.atob(encoded.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      decoded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      bad("invalid QR handoff encoding");
    }
    if (bytes.length > MAX_BYTES || encodeBase64Url(bytes) !== encoded || frameId(bytes) !== id) bad("QR handoff checksum failed");
    return decoded;
  }

  Object.assign(G, {
    HANDOFF_SCHEMA, encodeSigningHandoff, readSigningHandoff, draftFromHandoff, rememberHandoff,
    handoffQrFrames, reassembleHandoffQr,
  });
})(globalThis);
