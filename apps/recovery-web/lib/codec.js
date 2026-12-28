// SPDX-License-Identifier: MIT
// Commitments, the state word, the clone bytecode and the compact calldata grammar of glaux v0.6.0.
// This file checks structure and commitments. It never checks a signature: the account contract does that.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, concatHex, uintHex, keccakHex, bytesToHex, ZERO32, ZERO_ADDRESS } = G;

  const bad = (message) => fail("bad-encoding", message);

  // ---------------------------------------------------------------- commitments

  const slotHash = (kind, key) => keccakHex(concatHex(uintHex(kind, 1), key));
  const keyId = (publicKey) => keccakHex(publicKey);
  const allZero = (ids) => ids.every((id) => id === ZERO32);
  const pqRoot = (epoch, ids) => (allZero(ids) ? ZERO32 : keccakHex(concatHex("0x12", uintHex(epoch, 4), ...ids)));
  const commitX = (rootHash, salt) => keccakHex(concatHex("0x11", rootHash, salt));
  const commitC = (n, hashes, x) => keccakHex(concatHex("0x10", uintHex(n, 1), ...hashes.slice(0, n), x));
  const moduleHex = (m) => concatHex(m.module, m.codeHash, m.initPolicyHash);
  const commitPqBirth = (x, m) => keccakHex(concatHex("0x1000", moduleHex(m), x));
  const create2Address = (commitment, initHash = G.INIT_HASH) =>
    "0x" + keccakHex(concatHex("0xff", G.NICK, commitment, initHash)).slice(26);

  // ---------------------------------------------------------------- clone bytecode

  // A glaux clone is a 52-byte variant of the EIP-1167 minimal proxy. It returns early on empty calldata, so a
  // plain transfer does not reach the implementation. The common 45-byte proxy is not a glaux account.
  const CLONE_HEAD = "0x3615603257363d3d373d3d3d363d73";
  const CLONE_TAIL = "0x5af43d82803e903d91603057fd5bf35b00";
  const CLONE_CREATION_HEAD = "0x3d603480600a3d3981f3";
  const PROXY_HEAD = "0x363d3d373d3d3d363d73";
  const PROXY_TAIL = "0x5af43d82803e903d91602b57fd5bf3";

  const cloneRuntime = (implementation) => concatHex(CLONE_HEAD, implementation.toLowerCase(), CLONE_TAIL);
  const cloneInitHash = (implementation) => keccakHex(concatHex(CLONE_CREATION_HEAD, cloneRuntime(implementation)));

  const targetInside = (code, head, tail) => {
    const matches =
      code.length === head.length + 40 + (tail.length - 2) && code.startsWith(head) && code.endsWith(tail.slice(2));
    return matches ? "0x" + code.slice(head.length, head.length + 40) : undefined;
  };

  /**
   * Classifies the code at an account address.
   * kind: "glaux" | "other-implementation" | "eip1167" | "delegated" | "eoa" | "empty" | "other-contract"
   */
  function classifyCode(value, nonce = 0) {
    const code = G.parseHex(value, { label: "account code" });
    if (code === "0x") return { kind: nonce > 0 ? "eoa" : "empty" };
    const cloneTarget = targetInside(code, CLONE_HEAD, CLONE_TAIL);
    if (cloneTarget) {
      if (cloneTarget === G.IMPLEMENTATION) return { kind: "glaux", implementation: cloneTarget };
      return {
        kind: "other-implementation",
        implementation: cloneTarget,
        release: Object.hasOwn(G.OLDER_IMPLEMENTATIONS, cloneTarget) ? G.OLDER_IMPLEMENTATIONS[cloneTarget] : undefined,
      };
    }
    const proxyTarget = targetInside(code, PROXY_HEAD, PROXY_TAIL);
    if (proxyTarget) return { kind: "eip1167", implementation: proxyTarget };
    if (code.length === 48 && code.startsWith("0xef0100")) {
      return { kind: "delegated", implementation: "0x" + code.slice(8) };
    }
    return { kind: "other-contract", bytes: G.hexLength(code) };
  }

  // ---------------------------------------------------------------- state word

  function decodeState(word) {
    const st = BigInt(G.parseHex(word, { label: "state()", bytes: 32 }));
    const bit = (position) => ((st >> BigInt(position)) & 1n) === 1n;
    return {
      nonce: Number(st & 0xffffffffffn),
      updateNonce: Number((st >> 40n) & 0xffffn),
      modePq: bit(56),
      lock: bit(57),
      rotated: bit(58),
      upgraded: bit(59),
      anchored: bit(60),
      reserved: Number((st >> 61n) & 7n),
      commitmentHigh: uintHex(st >> 64n, 24),
    };
  }

  /** The state word keeps only the first 24 bytes of the commitment. */
  const commitmentMatches = (commitment, state) => commitment.slice(0, 50) === state.commitmentHigh;

  // ---------------------------------------------------------------- reader

  class Reader {
    constructor(bytes, offset = 0, limit = bytes.length) {
      this.bytes = bytes;
      this.p = offset;
      this.limit = limit;
    }
    take(length, label) {
      if (length > this.limit - this.p) bad(`${label}: the data ends too early, at byte ${this.p}`);
      const start = this.p;
      this.p += length;
      return start;
    }
    /** Unsigned integer of at most 6 bytes. */
    uint(length, label) {
      let value = 0;
      for (let i = this.take(length, label); i < this.p; i++) value = value * 256 + this.bytes[i];
      return value;
    }
    hex(length, label) {
      const start = this.take(length, label);
      return bytesToHex(this.bytes.subarray(start, this.p));
    }
    slice(start, end = this.p) {
      return bytesToHex(this.bytes.subarray(start, end));
    }
    finish(label) {
      if (this.p !== this.limit) bad(`${label}: ${this.limit - this.p} unexpected bytes at the end`);
    }
  }

  // ---------------------------------------------------------------- grammar elements

  const KIND_NAMES = { 1: "P-256", 2: "P-256 WebAuthn", 3: "secp256k1", 4: "secp256k1 EIP-712" };
  const OP_NAMES = { 1: "REPLACE", 2: "ADD", 3: "REMOVE", 4: "INIT_RESERVE", 5: "SET_MODULE" };
  const OP = { REPLACE: 1, ADD: 2, REMOVE: 3, INIT_RESERVE: 4, SET_MODULE: 5 };
  const SLH_SIGNATURE_BYTES = 7856;
  const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

  function readKey(r, label) {
    const kind = r.uint(1, `${label} kind`);
    if (kind < 1 || kind > 4) bad(`${label}: unknown key kind ${kind}`);
    const key = r.hex(kind <= 2 ? 64 : 20, label);
    return { kind, key, slotHash: slotHash(kind, key) };
  }

  function lowS(hex) {
    const s = BigInt(hex);
    return s > P256_N / 2n && s < P256_N ? uintHex(P256_N - s, 32) : hex;
  }

  /** Checks the framing and optionally returns signature bytes for signedIdentity. */
  function readSignature(r, kind, label, forIdentity = false) {
    const start = r.p;
    if (kind === 2) {
      const authenticatorLength = r.uint(1, `${label} authenticator data length`);
      if (authenticatorLength < 37) bad(`${label}: authenticator data is shorter than 37 bytes`);
      r.take(authenticatorLength, `${label} authenticator data`);
      const fieldsLength = r.uint(2, `${label} client data length`);
      if (fieldsLength > 1966) bad(`${label}: client data is longer than 1966 bytes`);
      r.take(fieldsLength, `${label} client data`);
    }
    const sAt = r.take(64, label) + 32;
    if (!forIdentity) return;
    if (kind > 2) return r.slice(start);
    // GlauxVerify accepts either P-256 s value. Only the identity uses the low-s form.
    return concatHex(r.slice(start, sAt), lowS(r.slice(sAt)));
  }

  function readOpening(r) {
    const header = r.uint(1, "opening header");
    const n = header & 0x10 ? 4 : 3;
    const i0 = header & 3;
    const i1 = (header >> 2) & 3;
    if (header >> 5 !== 0 || i0 >= i1 || i1 >= n) bad("opening header: invalid key positions");
    const slotHashes = [];
    const keys = [];
    for (let j = 0; j < n; j++) {
      if (j === i0 || j === i1) {
        const key = readKey(r, `key ${j}`);
        keys.push(key);
        slotHashes.push(key.slotHash);
      } else {
        slotHashes.push(r.hex(32, `slot hash ${j}`));
      }
    }
    const x = r.hex(32, "opening X");
    return { n, i0, i1, slotHashes, keys, x, commitment: commitC(n, slotHashes, x) };
  }

  function readPair(r, opening, forIdentity = false) {
    const first = readSignature(r, opening.keys[0].kind, "first signature", forIdentity);
    const second = readSignature(r, opening.keys[1].kind, "second signature", forIdentity);
    if (forIdentity) return concatHex(first, second);
  }

  const readKeyIds = (r, label) => [0, 1, 2, 3].map((i) => r.hex(32, `${label} ${i}`));

  function readPqVector(r) {
    const pqEpoch = r.uint(4, "PQ epoch");
    const keyIds = readKeyIds(r, "PQ key ID");
    if (allZero(keyIds) !== (pqEpoch === 0)) bad("PQ epoch: must be zero exactly when there are no PQ keys");
    return { pqEpoch, keyIds, pqRoot: pqRoot(pqEpoch, keyIds) };
  }

  /** One proof for every position in `positions`, in increasing order. There is no count in the encoding. */
  function readPqProofs(r, positions) {
    return positions.map((position) => {
      const index = r.uint(1, "PQ proof index");
      if (index !== position) bad(`PQ proof: expected position ${position}, found ${index}`);
      const publicKey = r.hex(32, "PQ public key");
      r.take(SLH_SIGNATURE_BYTES, "PQ signature");
      return { index, publicKey, keyId: keyId(publicKey) };
    });
  }

  const usedPositions = (ids) => [0, 1, 2, 3].filter((i) => ids[i] !== ZERO32);

  const readModule = (r) => ({
    module: r.hex(20, "module address"),
    codeHash: r.hex(32, "module code hash"),
    initPolicyHash: r.hex(32, "module policy hash"),
  });

  /** `signedIdentity` is the segment with every P-256 signature in its low-s form, to compare two copies of a birth. */
  function readBirthSegment(r) {
    const start = r.p;
    const n = r.uint(1, "birth key count");
    if (n === 0) {
      const vector = readPqVector(r);
      const salt = r.hex(32, "birth salt");
      const module = readModule(r);
      const x = commitX(vector.pqRoot, salt);
      const commitment = commitPqBirth(x, module);
      const pqProofs = readPqProofs(r, usedPositions(vector.keyIds));
      const signedIdentity = r.slice(start);
      return {
        form: "native-pq", n, slotHashes: [], ...vector, salt, x, commitment, module, curveKeys: [], pqProofs, signedIdentity,
      };
    }
    if (n !== 3 && n !== 4) bad(`birth: a classical account has 3 or 4 keys, not ${n}`);
    const slotHashes = [];
    for (let i = 0; i < n; i++) slotHashes.push(r.hex(32, `slot hash ${i}`));
    const vector = readPqVector(r);
    const salt = r.hex(32, "birth salt");
    const x = commitX(vector.pqRoot, salt);
    const commitment = commitC(n, slotHashes, x);
    const identity = [r.slice(start)];
    const curveKeys = slotHashes.map((_, i) => {
      const keyAt = r.p;
      const key = readKey(r, `key ${i}`);
      identity.push(r.slice(keyAt), readSignature(r, key.kind, `signature of key ${i}`, true));
      return key;
    });
    const proofsAt = r.p;
    const pqProofs = readPqProofs(r, usedPositions(vector.keyIds));
    const signedIdentity = concatHex(...identity, r.slice(proofsAt));
    return { form: "classical", n, slotHashes, ...vector, salt, x, commitment, curveKeys, pqProofs, signedIdentity };
  }

  // ---------------------------------------------------------------- PQ certificates and MIGRA
  // Grammar only. How they bind to a history is checked by the planner.

  const PQ_OPENING_BYTES = 4 + 4 * 32;
  // Room for MIGRA with four certificates that each replace every key.
  const MAX_MIGRA_BYTES = 262144;

  /** Two signature legs, each index, public key and signature. */
  function readPqPair(r) {
    return [0, 1].map(() => {
      const index = r.uint(1, "PQ signer index");
      if (index > 3) bad(`PQ signer index: ${index} is out of range`);
      const publicKey = r.hex(32, "PQ public key");
      r.take(SLH_SIGNATURE_BYTES, "PQ signature");
      return { index, publicKey, keyId: keyId(publicKey) };
    });
  }

  /**
   * One certificate: opening, the four new key IDs, the pair, then one proof per key it adds. A descriptor and MIGRA
   * use the PqOpening. glaux.pqCert with MODE_PQ clear uses the longer HashOpening.
   */
  function readCertificate(r, hashOpening = false) {
    if (hashOpening) {
      const n = r.uint(1, "opening key count");
      if (n !== 3 && n !== 4) bad(`opening: a classical account has 3 or 4 keys, not ${n}`);
      r.take(32 * n, "opening slot hashes");
    }
    const old = readPqVector(r);
    if (hashOpening) r.take(32, "opening salt");
    const newKeyIds = readKeyIds(r, "new PQ key ID");
    const pair = readPqPair(r);
    const added = [0, 1, 2, 3].filter((i) => newKeyIds[i] !== ZERO32 && !old.keyIds.includes(newKeyIds[i]));
    return { old, newKeyIds, pair, proofs: readPqProofs(r, added) };
  }

  /** The MIGRA body after its selector. `tailAt` is where the part behind the certificates starts. */
  function readMigra(r, legacy) {
    const count = r.uint(1, "certificate count");
    if (count > 4) bad(`migra: at most four certificates, not ${count}`);
    const certificates = [];
    for (let i = 0; i < count; i++) {
      const start = r.p;
      const certificate = readCertificate(r);
      certificates.push({ ...certificate, hex: r.slice(start) });
    }
    const tailAt = r.p;
    const opening = readPqVector(r);
    const module = legacy
      ? { module: r.hex(20, "module"), codeHash: r.hex(32, "module code hash"), initPolicyHash: ZERO32 }
      : readModule(r);
    const pair = readPqPair(r);
    requireModule(module);
    return { certificates, tailAt, opening, module, pair };
  }

  /** Decodes one certificate under its PqOpening, the form a recovery descriptor stores. */
  function decodeCertificate(value) {
    const bytes = G.hexToBytes(value, { label: "certificate", minBytes: 1 });
    const r = new Reader(bytes);
    const certificate = readCertificate(r);
    r.finish("certificate");
    return { ...certificate, hex: bytesToHex(bytes) };
  }

  /** Decodes complete glaux.migra calldata. `tail` is everything behind the certificates. */
  function decodeMigraCalldata(value, { legacy = false } = {}) {
    const bytes = G.hexToBytes(value, { label: "migra", minBytes: 4, maxBytes: MAX_MIGRA_BYTES });
    if (bytesToHex(bytes.subarray(0, 4)) !== G.SELECTORS["glaux.migra"]) {
      fail("wrong-selector", "migra: not glaux.migra calldata");
    }
    const r = new Reader(bytes, 4);
    const { tailAt, ...migra } = readMigra(r, legacy);
    r.finish("migra");
    return { ...migra, hex: bytesToHex(bytes), tail: r.slice(tailAt) };
  }

  /**
   * glaux.migra calldata: selector, certificate count, the certificates under their PqOpening, the signed tail. The
   * pair in the tail signs the PQ root and the module, not the certificates, so a copy that already holds some of
   * them takes the rest.
   */
  function encodeMigraCalldata(certificates, tail) {
    const count = uintHex(certificates.length, 1);
    return concatHex(G.SELECTORS["glaux.migra"], count, ...certificates.map((certificate) => certificate.hex), tail);
  }

  /**
   * glaux.pqCert calldata for one certificate: selector, a count of 1, the certificate. With MODE_PQ clear the
   * account wants a HashOpening, so `config` (the classical configuration it holds when the call runs) puts the key
   * count and slot hashes in front of the stored PqOpening and the salt behind it. Omit `config` under MODE_PQ.
   * Nothing signs the opening.
   */
  function encodePqCertCalldata(certificate, config) {
    const cut = 2 + 2 * PQ_OPENING_BYTES;
    const opening = certificate.slice(0, cut);
    const body = "0x" + certificate.slice(cut);
    const opened = config ? concatHex(uintHex(config.n, 1), ...config.slotHashes, opening, config.salt) : opening;
    return concatHex(G.SELECTORS["glaux.pqCert"], "0x01", opened, body);
  }

  /**
   * The bytes of a signed update, opened against another PQ root. Voters sign neither the root nor X (INIT_RESERVE
   * excepted), so a certificate delivered out of order does not invalidate the update (Specification §7.7).
   */
  function reopenBlock(block, root) {
    const put = (hex, at, word) => hex.slice(0, 2 + 2 * at) + word.slice(2) + hex.slice(2 + 2 * at + 64);
    return put(put(block.hex, block.xAt, commitX(root, block.oldSalt)), block.rootAt, root);
  }

  /** Grammar only. The rules that need the opening are in describeBlock. */
  function readUpdateBlock(r) {
    const start = r.p;
    const opening = readOpening(r);
    const xAt = r.p - 32 - start;
    const pairIdentity = readPair(r, opening, true);
    const op = r.uint(1, "operation");
    if (!OP_NAMES[op]) bad(`operation: unknown code ${op}`);
    const index = r.uint(1, "operation index");
    if ((op === OP.INIT_RESERVE || op === OP.SET_MODULE) && index !== 0) bad(`${OP_NAMES[op]}: index must be 0`);
    const rootAt = r.p - start;
    const block = {
      op,
      opName: OP_NAMES[op],
      index,
      opening,
      xAt,
      rootAt,
      pqRoot: r.hex(32, "PQ root"),
      oldSalt: r.hex(32, "old salt"),
      newSalt: r.hex(32, "new salt"),
    };
    const bodyStart = r.p;
    let bodyIdentity;
    if (op === OP.REPLACE || op === OP.ADD) {
      block.newKey = readKey(r, "new key");
      const keyHex = r.slice(bodyStart);
      bodyIdentity = concatHex(keyHex, readSignature(r, block.newKey.kind, "new key signature", true));
    } else if (op === OP.INIT_RESERVE) {
      const old = readPqVector(r);
      const newKeyIds = readKeyIds(r, "new PQ key ID");
      const added = [0, 1, 2, 3].filter((i) => old.keyIds[i] === ZERO32 && newKeyIds[i] !== ZERO32);
      block.reserve = { old, newKeyIds, proofs: readPqProofs(r, added) };
    } else if (op === OP.SET_MODULE) {
      block.module = readModule(r);
    }
    // Ordinary updates can carry a different unsigned opening.
    block.signedIdentity = JSON.stringify([
      op, index, block.newSalt,
      opening.i0, opening.i1, ...opening.keys.map(({ kind, key }) => [kind, key]),
      pairIdentity, bodyIdentity ?? r.slice(bodyStart),
      ...(op === OP.INIT_RESERVE ? [block.pqRoot] : []),
    ]);
    return block;
  }

  function readCalls(r) {
    const count = r.uint(1, "call count");
    const calls = [];
    for (let i = 0; i < count; i++) {
      const to = r.hex(20, `call ${i} target`);
      const valueLength = r.uint(1, `call ${i} value length`);
      if (valueLength > 32) bad(`call ${i}: value is longer than 32 bytes`);
      const value = r.hex(valueLength, `call ${i} value`);
      if (value.startsWith("0x00")) bad(`call ${i}: value has a leading zero byte`);
      const minCallGas = r.uint(4, `call ${i} gas`);
      if (minCallGas === 0) bad(`call ${i}: minimum gas must not be zero`);
      const data = r.hex(r.uint(3, `call ${i} data length`), `call ${i} data`);
      calls.push({ to, value: value === "0x" ? 0n : BigInt(value), minCallGas, data });
    }
    return calls;
  }

  function readSpendBody(r) {
    const validUntil = r.uint(5, "validUntil");
    if (validUntil === 0) bad("validUntil: must not be zero");
    const opening = readOpening(r);
    readPair(r, opening);
    requireTwoKeys(opening);
    return { validUntil, opening, calls: readCalls(r) };
  }

  // ---------------------------------------------------------------- rules beyond the grammar

  function requireTwoKeys(opening) {
    if (opening.keys[0].key === opening.keys[1].key) bad("the two signing keys are the same key");
  }

  function requireModule(m) {
    if (m.module === ZERO_ADDRESS) {
      if (m.codeHash !== ZERO32 || m.initPolicyHash !== ZERO32) bad("module: hashes must be zero without a module");
    } else if (m.codeHash === ZERO32 || m.codeHash === G.EMPTY_CODE_HASH) {
      bad("module: the code hash must belong to a deployed contract");
    }
  }

  function requireUsableKey(key) {
    if (key.kind >= 3 && key.key === ZERO_ADDRESS) bad("key: the zero address cannot sign");
  }

  function requireDistinctIds(ids) {
    const used = ids.filter((id) => id !== ZERO32);
    if (new Set(used).size !== used.length) bad("PQ keys: the same key appears twice");
  }

  function requireProofKeys(proofs, ids) {
    for (const proof of proofs) {
      if (proof.keyId !== ids[proof.index]) bad(`PQ proof ${proof.index}: the public key does not match its key ID`);
    }
  }

  /** Decodes one complete birth segment and applies every rule that does not need a signature check. */
  function decodeBirth(value) {
    const bytes = G.hexToBytes(value, { label: "birth segment", minBytes: 1, maxBytes: 0xffff });
    const r = new Reader(bytes);
    const birth = readBirthSegment(r);
    r.finish("birth segment");
    if (birth.salt !== ZERO32) bad("birth: the first salt must be zero");
    if (birth.pqEpoch > 1) bad("birth: the first PQ epoch must be 1");
    requireDistinctIds(birth.keyIds);
    requireProofKeys(birth.pqProofs, birth.keyIds);
    if (birth.form === "native-pq") {
      if (birth.pqProofs.length < 2) bad("birth: a post-quantum account needs at least two PQ keys");
      requireModule(birth.module);
    }
    birth.curveKeys.forEach((key, i) => {
      requireUsableKey(key);
      if (key.slotHash !== birth.slotHashes[i]) bad(`birth: key ${i} does not match its slot hash`);
    });
    if (new Set(birth.curveKeys.map((item) => item.key)).size !== birth.curveKeys.length) {
      bad("birth: the same key appears twice");
    }
    return { ...birth, hex: bytesToHex(bytes), account: create2Address(birth.commitment) };
  }

  function requireIndex({ op, index, opening: { n } }) {
    const ok =
      (op === OP.REPLACE && index < n) ||
      (op === OP.ADD && n === 3 && index === 3) ||
      (op === OP.REMOVE && n === 4 && index === 3) ||
      ((op === OP.INIT_RESERVE || op === OP.SET_MODULE) && index === 0);
    if (!ok) bad(`${OP_NAMES[op]}: index ${index} is not allowed for a ${n}-key account`);
  }

  function requireNewSlot(slotHashes, index, kind, key, hash, reject = bad) {
    const twin = slotHash(((kind - 1) ^ 1) + 1, key);
    if (slotHashes.some((other, i) => i !== index && (other === hash || other === twin))) {
      reject("update: the new key is already in the account");
    }
  }

  /** Applies the update rules and computes the configuration after the block. */
  function describeBlock(block) {
    const { op, index, opening } = block;
    if (commitX(block.pqRoot, block.oldSalt) !== opening.x) bad("update: the old salt and PQ root do not open X");
    requireIndex(block);
    requireTwoKeys(opening);
    const slotHashes = opening.slotHashes.slice();
    let nextRoot = block.pqRoot;
    let nextEpoch;
    let subject = ZERO32;
    if (op === OP.REPLACE || op === OP.ADD) {
      const { kind, key, slotHash: hash } = block.newKey;
      requireUsableKey(block.newKey);
      requireNewSlot(slotHashes, index, kind, key, hash);
      slotHashes[index] = hash;
      subject = hash;
    } else if (op === OP.REMOVE) {
      slotHashes.pop();
    } else if (op === OP.INIT_RESERVE) {
      const { old, newKeyIds, proofs } = block.reserve;
      if (old.pqRoot !== block.pqRoot) bad("INIT_RESERVE: the old PQ keys do not match the PQ root");
      const kept = usedPositions(old.keyIds);
      if (kept.length > 1 || kept.some((i) => newKeyIds[i] !== old.keyIds[i])) {
        bad("INIT_RESERVE: can only add keys, next to at most one existing key");
      }
      if (proofs.length === 0) bad("INIT_RESERVE: adds no key");
      if (old.pqEpoch === 0xffffffff) bad("INIT_RESERVE: the PQ epoch cannot increase further");
      requireDistinctIds(newKeyIds);
      requireProofKeys(proofs, newKeyIds);
      nextEpoch = old.pqEpoch + 1;
      nextRoot = pqRoot(nextEpoch, newKeyIds);
      subject = nextRoot;
    } else {
      requireModule(block.module);
      subject = keccakHex(moduleHex(block.module));
    }
    const n = slotHashes.length;
    const commitment = commitC(n, slotHashes, commitX(nextRoot, block.newSalt));
    return {
      ...block,
      subject,
      before: opening.commitment,
      after: { n, slotHashes, pqRoot: nextRoot, pqEpoch: nextEpoch, commitment },
    };
  }

  /** Decodes one complete signed update block, without a selector in front. */
  function decodeBlock(value) {
    const bytes = G.hexToBytes(value, { label: "update block", minBytes: 1 });
    const r = new Reader(bytes);
    const block = readUpdateBlock(r);
    r.finish("update block");
    return { ...describeBlock(block), hex: bytesToHex(bytes) };
  }

  /**
   * Decodes account calldata. The three classical paths are decoded in full. The other known paths are named and
   * passed through as opaque bytes. Anything else is refused.
   */
  function decodeAccountCalldata(value) {
    const bytes = G.hexToBytes(value, { label: "account calldata", minBytes: 4 });
    const hex = bytesToHex(bytes);
    const path = G.selectorName(hex.slice(0, 10));
    if (!path) fail("unknown-selector", `account calldata: ${hex.slice(0, 10)} is not a glaux v0.6.0 selector`);
    const r = new Reader(bytes, 4);
    const result = { path, hex, blocks: [] };
    const readBlock = () => {
      const start = r.p;
      const block = describeBlock(readUpdateBlock(r));
      return { ...block, hex: r.slice(start) };
    };
    if (path === "glaux.config") {
      result.blocks.push(readBlock());
      r.finish("glaux.config");
    } else if (path === "glaux.updateAndSpend") {
      const count = r.uint(1, "update count");
      if (count === 0) bad("glaux.updateAndSpend: needs at least one update");
      for (let i = 0; i < count; i++) {
        const block = readBlock();
        if (block.op === OP.SET_MODULE) bad("glaux.updateAndSpend: SET_MODULE is only allowed in glaux.config");
        result.blocks.push(block);
      }
      const start = r.p;
      result.spend = readSpendBody(r);
      r.finish("glaux.updateAndSpend");
      result.spend.hex = concatHex(G.SELECTORS["glaux.spend"], r.slice(start));
    } else if (path === "glaux.spend") {
      result.spend = readSpendBody(r);
      r.finish("glaux.spend");
      result.spend.hex = hex;
    } else {
      result.opaque = true;
    }
    return result;
  }

  /** Decodes GlauxEntry calldata: commitment, optional birth, account calldata. */
  function decodeEntryCalldata(value) {
    const bytes = G.hexToBytes(value, { label: "GlauxEntry calldata", minBytes: 34 });
    const r = new Reader(bytes);
    const commitment = r.hex(32, "commitment");
    const birthLength = r.uint(2, "birth length");
    const birth = birthLength ? decodeBirth(r.hex(birthLength, "birth segment")) : undefined;
    const accountCalldata = r.slice(r.p, r.limit);
    return { commitment, birth, accountCalldata };
  }

  /** commitment(32) || birthLength(2) || birth || accountCalldata */
  function encodeEntryCalldata(commitment, birthHex = "0x", accountCalldata = "0x") {
    const c = G.parseHex(commitment, { label: "commitment", bytes: 32 });
    const birth = G.parseHex(birthHex, { label: "birth segment", maxBytes: 0xffff });
    const rest = G.parseHex(accountCalldata, { label: "account calldata" });
    const out = concatHex(c, uintHex(G.hexLength(birth), 2), birth, rest);
    return G.parseHex(out, { label: "GlauxEntry calldata" });
  }

  Object.assign(G, {
    slotHash,
    keyId,
    pqRoot,
    commitX,
    commitC,
    commitPqBirth,
    create2Address,
    cloneRuntime,
    cloneInitHash,
    classifyCode,
    decodeState,
    commitmentMatches,
    Reader,
    KIND_NAMES,
    OP,
    OP_NAMES,
    readBirthSegment,
    readUpdateBlock,
    readCalls,
    readCertificate,
    readMigra,
    decodeCertificate,
    decodeMigraCalldata,
    encodeMigraCalldata,
    encodePqCertCalldata,
    reopenBlock,
    decodeBirth,
    describeBlock,
    decodeBlock,
    requireUpdateIndex: requireIndex,
    requireNewSlot,
    decodeAccountCalldata,
    decodeEntryCalldata,
    encodeEntryCalldata,
  });
})(globalThis);
