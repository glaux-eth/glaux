// SPDX-License-Identifier: MIT
// Signs a REPLACE or a spend with two keys the account still has: a wallet (kind 4) or a passkey (kind 2). This page
// never holds a private key and never asks anything to sign a bare digest it cannot describe to a wallet. Every
// signature is checked here before it is put into bytes, and what is about to be signed is written to a journal first.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, concatHex, uintHex, parseHex, hexToBytes, bytesToHex, hexLength, keccakHex, parseDecimal, utf8 } = G;

  // ---------------------------------------------------------------- secp256k1 recovery (public values only)

  const K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  const K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const K1_G = [
    0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
    0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
  ];

  const mod = (value, m) => ((value % m) + m) % m;

  function inverse(value, m) {
    let [r0, r1, s0, s1] = [mod(value, m), m, 1n, 0n];
    while (r1) {
      const q = r0 / r1;
      [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1];
    }
    return mod(s0, m);
  }

  /** Affine addition on y^2 = x^3 + 7; null is the point at infinity. */
  function add(a, b) {
    if (!a) return b;
    if (!b) return a;
    const [[x1, y1], [x2, y2]] = [a, b];
    if (x1 === x2 && mod(y1 + y2, K1_P) === 0n) return null;
    const slope =
      x1 === x2 ? mod(3n * x1 * x1 * inverse(2n * y1, K1_P), K1_P) : mod((y2 - y1) * inverse(x2 - x1, K1_P), K1_P);
    const x3 = mod(slope * slope - x1 - x2, K1_P);
    return [x3, mod(slope * (x1 - x3) - y1, K1_P)];
  }

  function multiply(scalar, point) {
    let result = null;
    for (let k = scalar, addend = point; k > 0n; k >>= 1n, addend = add(addend, addend)) {
      if (k & 1n) result = add(result, addend);
    }
    return result;
  }

  function power(base, exponent, m) {
    let result = 1n;
    for (let b = mod(base, m), e = exponent; e > 0n; e >>= 1n, b = (b * b) % m) {
      if (e & 1n) result = (result * b) % m;
    }
    return result;
  }

  /** The address that made a signature over `digest`, with the account's zero-mod-order digest check. */
  function ecrecover(digest, r, s, yParity) {
    const bad = () => fail("bad-signature", "the secp256k1 signature does not recover to a key");
    if (r <= 0n || r >= K1_N || s <= 0n || s >= K1_N || (yParity !== 0 && yParity !== 1)) bad();
    const square = mod(r * r * r + 7n, K1_P);
    let y = power(square, (K1_P + 1n) / 4n, K1_P);
    if ((y * y) % K1_P !== square) bad();
    if ((y & 1n) !== BigInt(yParity)) y = K1_P - y;
    const rInverse = inverse(r, K1_N);
    const h = BigInt(parseHex(digest, { label: "digest", bytes: 32 }));
    if (h === 0n || h === K1_N) bad();
    const q = add(multiply(mod(-h * rInverse, K1_N), K1_G), multiply(mod(s * rInverse, K1_N), [r, y]));
    if (!q) bad();
    return "0x" + keccakHex(concatHex(uintHex(q[0], 32), uintHex(q[1], 32))).slice(26);
  }

  /** A 65-byte r, s, v wallet signature as the 64-byte r, vs form of the account, with s in the lower half. */
  function parseEthSignatureToCompact(value) {
    const hex = parseHex(value, { label: "wallet signature", bytes: 65 });
    const r = BigInt(hex.slice(0, 66));
    let s = BigInt("0x" + hex.slice(66, 130));
    const v = parseInt(hex.slice(130), 16);
    if (![0, 1, 27, 28].includes(v)) fail("bad-signature", "wallet signature: unknown recovery byte");
    if (r === 0n || r >= K1_N || s === 0n || s >= K1_N) fail("bad-signature", "wallet signature: r or s is out of range");
    let yParity = v % 27;
    if (s > K1_N / 2n) {
      s = K1_N - s;
      yParity ^= 1;
    }
    const compact = concatHex(uintHex(r, 32), uintHex((BigInt(yParity) << 255n) | s, 32));
    return { r, s, yParity, compact };
  }

  // ---------------------------------------------------------------- WebAuthn assertions

  const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

  /** The account accepts both forms. The low one is the form that signedIdentity compares (codec.js). */
  const normalizeP256LowS = (s) => (s > P256_N / 2n ? P256_N - s : s);

  function credentialBytes(value) {
    if (value === undefined || value === "") return undefined;
    return hexToBytes(value, { label: "credential ID", minBytes: 1, maxBytes: 1023 });
  }

  function requireActive(signal) {
    if (signal?.aborted) fail("aborted", "the input changed, so signing stopped");
  }

  /** Strict DER: SEQUENCE { INTEGER r, INTEGER s }, short lengths, minimal positive integers, nothing behind. */
  function parseDerEcdsaSignature(bytes) {
    const bad = (why) => fail("bad-signature", `passkey signature: ${why}`);
    if (bytes.length < 8 || bytes[0] !== 0x30) bad("not a DER sequence");
    if (bytes[1] >= 0x80 || bytes[1] !== bytes.length - 2) bad("wrong sequence length");
    let at = 2;
    const integer = () => {
      const length = bytes[at + 1];
      if (bytes[at] !== 0x02 || !(length > 0) || length >= 0x80 || at + 2 + length > bytes.length) bad("not a DER integer");
      const body = bytes.subarray(at + 2, at + 2 + length);
      if (body[0] & 0x80) bad("negative integer");
      if (body[0] === 0 && length > 1 && !(body[1] & 0x80)) bad("integer with a leading zero");
      at += 2 + length;
      const value = BigInt(bytesToHex(body));
      if (value === 0n || value >= P256_N) bad("integer out of range");
      return value;
    };
    const r = integer();
    const s = integer();
    if (at !== bytes.length) bad("unexpected bytes at the end");
    return { r, s };
  }

  /**
   * The bytes behind the challenge in clientDataJSON. The account rebuilds the start of the JSON itself, so it must
   * be exactly this one, or the signature can never verify on chain.
   */
  function extractClientDataFields(clientDataJSON, digest) {
    const head = utf8(`{"type":"webauthn.get","challenge":"${G.webAuthnChallengeBase64Url(digest)}",`);
    const bad = () =>
      fail("bad-client-data", "passkey: the browser wrote client data that the account cannot rebuild, or for another challenge");
    if (clientDataJSON.length <= head.length || clientDataJSON[clientDataJSON.length - 1] !== 0x7d) bad();
    if (head.some((byte, i) => clientDataJSON[i] !== byte)) bad();
    const fields = clientDataJSON.subarray(head.length, clientDataJSON.length - 1);
    if (fields.length > G.CF_LEN_MAX) fail("bad-client-data", `passkey: client data is longer than ${G.CF_LEN_MAX} bytes`);
    return bytesToHex(fields);
  }

  async function importP256(subtle, publicKey) {
    const raw = hexToBytes(concatHex("0x04", parseHex(publicKey, { label: "P-256 public key", bytes: 64 })));
    try {
      return await subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    } catch {
      return fail("bad-key", "this is not a P-256 public key (x then y, 64 bytes)");
    }
  }

  /** Asks an authenticator to sign `digest` and returns the signature in the compact form of kind 2. */
  async function signWithPasskey({ credentials, crypto, publicKey, digest, credentialId, rpId, signal }) {
    const key = await importP256(crypto.subtle, publicKey);
    const options = { challenge: hexToBytes(digest, { label: "digest", bytes: 32 }), userVerification: "required" };
    const id = credentialBytes(credentialId);
    if (id) options.allowCredentials = [{ type: "public-key", id }];
    if (rpId) options.rpId = rpId;
    requireActive(signal);
    let authenticatorData, clientDataJSON, der;
    try {
      const { response } = await credentials.get({ publicKey: options, signal });
      authenticatorData = new Uint8Array(response.authenticatorData);
      clientDataJSON = new Uint8Array(response.clientDataJSON);
      der = new Uint8Array(response.signature);
    } catch {
      requireActive(signal);
      fail("authenticator", "the passkey did not sign: it was declined, timed out, or has no credential for this domain");
    }
    requireActive(signal);
    const length = authenticatorData.length;
    if (length < G.AD_LEN_MIN || length > G.AD_LEN_MAX) fail("bad-signature", "passkey: unexpected authenticator data length");
    if ((authenticatorData[32] & 0x05) !== 0x05) {
      fail("bad-signature", "passkey: the account requires both user presence and user verification (PIN or biometrics)");
    }
    const fields = extractClientDataFields(clientDataJSON, digest);
    const { r, s } = parseDerEcdsaSignature(der);
    const lowS = normalizeP256LowS(s);
    const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataJSON));
    const message = new Uint8Array(length + clientHash.length);
    message.set(authenticatorData);
    message.set(clientHash, length);
    const signature = hexToBytes(concatHex(uintHex(r, 32), uintHex(lowS, 32)));
    if (!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, message))) {
      fail("wrong-signer", "passkey: the signature is not from the public key of this seat");
    }
    requireActive(signal);
    return concatHex(
      uintHex(length, 1), bytesToHex(authenticatorData), uintHex(hexLength(fields), 2), fields,
      uintHex(r, 32), uintHex(lowS, 32),
    );
  }

  /** Asks a wallet to sign readable typed data and returns the 64-byte form of kind 4. */
  async function signWithWalletKey({ provider, signer, typedData, digest }) {
    const expected = G.parseAddress(signer, "signer");
    if (expected === G.ZERO_ADDRESS) fail("bad-key", "signer: the zero address cannot sign");
    const checksummed = G.checksumAddress(expected);
    let answer;
    try {
      answer = await provider.request({
        method: "eth_signTypedData_v4",
        params: [checksummed, JSON.stringify(typedData)],
      });
    } catch (error) {
      if (error?.code === 4001) throw error;
      fail("wallet", `the wallet did not sign. Check that it holds ${checksummed}`);
    }
    const { r, s, yParity, compact } = parseEthSignatureToCompact(answer);
    if (ecrecover(digest, r, s, yParity) !== expected) {
      fail("wrong-signer", `the wallet signed with another key than ${checksummed}`);
    }
    return compact;
  }

  // ---------------------------------------------------------------- the account as the data describes it

  /** The configuration after the last signed update in a parsed package, with the key of every seat. */
  function signingState(pack) {
    if (pack.accountCalldata) fail("ambiguous", "signing needs the signed history, not ready-made account calldata");
    if (!pack.birth) fail("missing-birth", "signing needs recovery data with the birth segment, which names the keys");
    if (pack.birth.form === "native-pq" || pack.migra || pack.snapshots?.some((s) => s.modePq || s.migra)) {
      fail("wrong-state", "this account is, or is being moved, to post-quantum mode; classical signing is closed");
    }
    if (pack.snapshots?.some((s) => s.upgraded)) {
      fail("wrong-state", "the account has been upgraded; v0.6.0 signing no longer applies");
    }
    if (pack.snapshots?.some((s) => s.updateNonce > pack.blocks.length)) {
      fail("history-behind", "a snapshot in this data is at a newer update nonce than the signed updates; scan first");
    }
    if (pack.snapshots?.length) {
      G.checkSnapshotHistory(pack, pack.snapshots.map((snapshot) => ({
        update_nonce: snapshot.updateNonce,
        pq_epoch: snapshot.pqEpoch,
        pq_root: snapshot.pqRoot,
        commitment: snapshot.commitment,
        mode_pq: snapshot.modePq,
      })));
    }
    const keys = pack.birth.curveKeys.slice();
    for (const block of pack.blocks) {
      if (block.newKey) keys[block.index] = block.newKey;
      if (block.op === G.OP.REMOVE) keys.length = block.after.n;
    }
    const { n, slotHashes, salt } = pack.configs[pack.blocks.length];
    const pqRoot = pack.reserves.at(-1).pqRoot;
    if (G.commitC(n, slotHashes, G.commitX(pqRoot, salt)) !== pack.headCommitment) {
      fail("broken-history", "the history does not end in the configuration it was replayed to");
    }
    return { account: pack.account, n, slotHashes, salt, pqRoot, updateNonce: pack.blocks.length, keys };
  }

  function requireBrowserKey({ kind, key }, label) {
    if (kind !== G.KIND.P256_WEBAUTHN && kind !== G.KIND.SECP256K1_EIP712) {
      fail(
        "unsupported-key",
        `${label} is a ${G.KIND_NAMES[kind]} key, which signs a raw digest. This page never asks for that; use the SDK`,
      );
    }
    if (kind === G.KIND.SECP256K1_EIP712 && key === G.ZERO_ADDRESS) fail("bad-key", `${label}: the zero address cannot sign`);
  }

  /** The opening with two voting seats, lower one first. */
  function openSeats(state, voters, expectedAccount) {
    if (expectedAccount !== undefined && G.parseAddress(expectedAccount, "account") !== state.account) {
      fail("other-account", "this recovery data belongs to another account than the one in panel 1");
    }
    const [i0, i1] = [0, 1].map((j) => parseDecimal(voters[j], "signing seat", { max: state.n - 1 }));
    if (i0 >= i1) fail("bad-voters", "choose two different seats, the lower one first");
    const keys = [i0, i1].map((seat) => {
      const key = state.keys[seat];
      if (!key || G.slotHash(key.kind, key.key) !== state.slotHashes[seat]) {
        fail("state-mismatch", `seat ${seat}: the data does not hold the key behind its slot hash`);
      }
      requireBrowserKey(key, `seat ${seat}`);
      return { kind: key.kind, key: key.key };
    });
    if (keys[0].key === keys[1].key) fail("bad-voters", "the two signing keys are the same key");
    const { n, slotHashes, salt, pqRoot } = state;
    return { n, i0, i1, slotHashes, keys, x: G.commitX(pqRoot, salt) };
  }

  /** What each of the two seats signs. `message` is the readable struct without the seat. */
  function voterRequests(opening, ballot, primaryType, message) {
    return [opening.i0, opening.i1].map((seat, j) => {
      const { kind, key } = opening.keys[j];
      const voterSlotHash = opening.slotHashes[seat];
      const typed = { primaryType, message: { ...message, voterIndex: seat, voterSlotHash } };
      return {
        role: `seat ${seat}`,
        kind,
        key,
        digest: G.voterSigningHash(ballot, kind, seat, voterSlotHash),
        typedData: kind === G.KIND.SECP256K1_EIP712 ? G.buildEip712TypedData(ballot.account, typed) : undefined,
      };
    });
  }

  /** A REPLACE of one seat: two current keys vote, the new key proves that it exists. */
  function draftReplace(pack, { voters, index, newKind, newKey, newSalt, expectedAccount }) {
    const state = signingState(pack);
    const { account } = state;
    const opening = openSeats(state, voters, expectedAccount);
    const seat = parseDecimal(index, "seat to replace", { max: state.n - 1 });
    const kind = parseDecimal(newKind, "kind of the new key", { min: 1, max: 4 });
    const key =
      kind === G.KIND.SECP256K1_EIP712
        ? G.parseAddress(newKey, "new key")
        : parseHex(newKey, { label: "new key", bytes: kind <= 2 ? 64 : 20 });
    requireBrowserKey({ kind, key }, "the new key");
    const subject = G.slotHash(kind, key);
    const twin = G.slotHash(((kind - 1) ^ 1) + 1, key);
    if (state.slotHashes.slice(0, state.n).some((hash, i) => i !== seat && (hash === subject || hash === twin))) {
      fail("bad-key", "the new key is already in the account");
    }
    const salt = parseHex(newSalt, { label: "new salt", bytes: 32 });
    const updateNonce = state.updateNonce + 1;
    if (updateNonce > 0xffff) fail("out-of-range", "the account has no update nonce left");
    const op = G.OP.REPLACE;
    const fields = [updateNonce, op, seat, subject, salt];
    const ballot = G.configBallot(account, ...fields);
    const message = { updateNonce, op, index: seat, subject, newSalt: salt };
    const structHash = G.configStructHash(...fields);
    const proof = {
      role: "the new key",
      kind,
      key,
      digest: G.proofSigningHash(account, kind, structHash),
      typedData:
        kind === G.KIND.SECP256K1_EIP712
          ? G.buildEip712TypedData(account, { primaryType: "GlauxConfig", message })
          : undefined,
    };
    return {
      type: "replace",
      account,
      opening,
      op,
      index: seat,
      updateNonce,
      newKey: { kind, key },
      subject,
      oldSalt: state.salt,
      newSalt: salt,
      pqRoot: state.pqRoot,
      signers: [...voterRequests(opening, ballot, "GlauxConfigVote", message), proof],
      journal: {
        slot: `update:${account}:${updateNonce}`,
        entry: { account, nonce: updateNonce, op: "REPLACE", index: seat, subject, newSalt: salt, digest: ballot.digest },
      },
    };
  }

  /** Calls typed by a person: [{"to", "value" (wei, decimal text), "minCallGas", "data"}]. */
  function parseCalls(text) {
    const items = G.readArray(G.parseJson(text, "calls"), "calls", 255);
    return items.map((item, i) => {
      const label = `calls[${i}]`;
      G.checkKeys(item, label, ["to", "value", "minCallGas", "data"]);
      if (typeof item.value !== "string" || !/^(?:0|[1-9][0-9]{0,77})$/.test(item.value) || BigInt(item.value) >> 256n) {
        fail("bad-number", `${label}.value: expected wei as decimal text`);
      }
      return {
        to: G.parseAddress(item.to, `${label}.to`),
        value: BigInt(item.value),
        minCallGas: parseDecimal(item.minCallGas, `${label}.minCallGas`, { min: 1, max: 0xffffffff }),
        data: parseHex(item.data, { label: `${label}.data` }),
      };
    });
  }

  function requireUnexpired(validUntil, now) {
    if (validUntil < now) fail("expired", "valid until: this time has already passed");
  }

  /** A spend for one chain and one spend nonce. */
  function draftSpend(pack, { voters, chainId, nonce, validUntil, calls, now, expectedAccount }) {
    const state = signingState(pack);
    const { account } = state;
    const opening = openSeats(state, voters, expectedAccount);
    const chain = parseDecimal(chainId, "chain ID", { min: 1 });
    const spendNonce = parseDecimal(nonce, "spend nonce", { max: 0xfffffffffe });
    const expiry = parseDecimal(validUntil, "valid until", { min: 1, max: 0xffffffffff });
    // Signing it would use up this nonce in the journal for a spend that can only revert.
    if (now !== undefined) requireUnexpired(expiry, now);
    const list = parseCalls(calls);
    // Leave room for the opening, two passkey signatures and the updates that may travel with the spend.
    if (hexLength(G.encodeCalls(list)) > G.MAX_CALLDATA_BYTES - 16384) fail("too-long", "the calls are too large");
    const hash = G.callsHash(list);
    const ballot = G.spendBallot(account, chain, spendNonce, expiry, hash);
    const message = { chainId: chain, nonce: spendNonce, validUntil: expiry, callsHash: hash };
    return {
      type: "spend",
      account,
      opening,
      chainId: chain,
      nonce: spendNonce,
      validUntil: expiry,
      calls: list,
      callsHash: hash,
      signers: voterRequests(opening, ballot, "GlauxSpendVote", message),
      journal: {
        slot: `spend:${account}:${chain}:${spendNonce}`,
        entry: {
          account, chainId: chain, nonce: spendNonce, op: "SPEND", validUntil: expiry, subject: hash, digest: ballot.digest,
        },
      },
    };
  }

  // ---------------------------------------------------------------- the journal

  const JOURNAL_PREFIX = "glaux.recovery-web.signing.v1:";
  const noJournal = () => fail("no-journal", "this browser cannot safely keep the signing journal");

  /** The storage of the page, or undefined where the browser refuses it. */
  function signingStorage(window) {
    try {
      return window.localStorage;
    } catch {
      return undefined;
    }
  }

  /**
   * Write before sign. One update per account and update nonce, one spend per account, chain and spend nonce. The
   * same content may be signed again; anything else at that place is refused. Without storage nothing is signed.
   */
  function reserveSlot(storage, name, entry) {
    const text = JSON.stringify(entry);
    let stored;
    try {
      stored = storage.getItem(name);
    } catch {
      noJournal();
    }
    if (stored !== null) {
      let earlier;
      try {
        earlier = JSON.parse(stored);
      } catch {
        noJournal();
      }
      if (earlier?.digest === entry.digest) return;
      const what =
        entry.op === "SPEND"
          ? `spend at nonce ${entry.nonce} on chain ${entry.chainId} (calls hash ${earlier?.subject}, valid until ${earlier?.validUntil})`
          : `update ${entry.nonce} (seat ${earlier?.index}, new slot hash ${earlier?.subject}, new salt ${earlier?.newSalt})`;
      fail("journal-conflict", `This browser already recorded a different ${what}. It will not sign a second one.`);
    }
    try {
      storage.setItem(name, text);
      if (storage.getItem(name) === text) return;
    } catch {
      noJournal();
    }
    noJournal();
  }

  // ---------------------------------------------------------------- signing

  /** WebAuthn and WebCrypto need https or localhost, and a page opened from disk has no domain for a passkey. */
  function requireSigningContext(context) {
    const protocol = context?.location?.protocol;
    const hostname = context?.location?.hostname;
    const allowed =
      protocol === "https:" ||
      (protocol === "http:" && (hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]"));
    if (context?.isSecureContext !== true || !allowed) {
      fail(
        "insecure-context",
        "Signing works over https or on localhost only. From the repository root run: python3 -m http.server -d apps/recovery-web 8080",
      );
    }
  }

  /**
   * Collects and checks every signature of a draft, then encodes it. `env` holds what the browser offers:
   * { context, provider, credentials, crypto, storage, credentialIds, rpId, signal }.
   * @returns { calldata } for a spend, { block, calldata } for a REPLACE
   */
  async function signDraft(draft, env) {
    const { context, provider, credentials, crypto, storage, credentialIds = [], rpId, signal } = env;
    requireSigningContext(context);
    const locks = context.navigator?.locks;
    if (!storage || typeof locks?.request !== "function") noJournal();
    const usesWallet = draft.signers.some(({ kind }) => kind === G.KIND.SECP256K1_EIP712);
    const usesPasskey = draft.signers.some(({ kind }) => kind === G.KIND.P256_WEBAUTHN);
    const checkReady = () => {
      requireActive(signal);
      if (draft.type === "spend") requireUnexpired(draft.validUntil, Math.floor(Date.now() / 1000));
    };
    const requireWalletChain = async () => {
      if (draft.type !== "spend") return;
      const actual = await provider.request({ method: "eth_chainId", params: [] });
      G.requireChain(draft.chainId, G.parseSafeQuantity(actual, "wallet chain ID"), "the wallet");
    };

    // Everything that can be refused without a signature is refused before the journal takes the slot.
    checkReady();
    if (usesPasskey) {
      if (typeof credentials?.get !== "function" || !crypto?.subtle) {
        fail("no-webauthn", "this browser offers no passkey support here");
      }
      if (!Array.isArray(credentialIds)) fail("bad-encoding", "credential IDs: expected a list");
      for (const [i, { kind, key }] of draft.signers.entries()) {
        if (kind !== G.KIND.P256_WEBAUTHN) continue;
        credentialBytes(credentialIds[i]);
        await importP256(crypto.subtle, key);
      }
    }
    if (usesWallet) {
      checkReady();
      if (typeof provider?.request !== "function") fail("no-wallet", "no browser wallet was found");
      await provider.request({ method: "eth_requestAccounts", params: [] });
      await requireWalletChain();
    }
    checkReady();
    const name = JOURNAL_PREFIX + draft.journal.slot;
    try {
      // The lock protects the read and write as a single operation across tabs.
      await locks.request(name, { signal }, () => {
        checkReady();
        reserveSlot(storage, name, draft.journal.entry);
      });
    } catch (error) {
      requireActive(signal);
      if (error instanceof G.InputError) throw error;
      noJournal();
    }

    const signatures = [];
    for (const [i, { kind, key, digest, typedData }] of draft.signers.entries()) {
      checkReady();
      if (kind === G.KIND.SECP256K1_EIP712) {
        await requireWalletChain();
        checkReady();
        signatures.push(await signWithWalletKey({ provider, signer: key, typedData, digest }));
      } else {
        const credentialId = credentialIds[i];
        signatures.push(
          await signWithPasskey({ credentials, crypto, publicKey: key, digest, credentialId, rpId, signal }),
        );
      }
    }
    checkReady();

    const { opening } = draft;
    if (draft.type === "spend") {
      const calldata = G.encodeSpendCalldata({ ...draft, signatures });
      G.parseSpend(calldata);
      return { calldata };
    }
    const [first, second, proof] = signatures;
    const block = G.encodeUpdateBlock({ ...draft, opening, signatures: [first, second], proof });
    G.decodeBlock(block);
    return { block, calldata: concatHex(G.SELECTORS["glaux.config"], block) };
  }

  /** Recovery data with one more signed update, in the form it came in. It must still replay. */
  function appendBlock(text, blockHex) {
    const block = G.decodeBlock(blockHex);
    G.parsePackage(text);
    let data;
    if (/^\s*0x/.test(text)) {
      data = { birth: text.trim(), blocks: [block.hex] };
    } else {
      data = G.parseJsonObject(text, "recovery data");
      if (data.schema === G.BUNDLE_SCHEMA) data = data.descriptor;
      if (data.schema === G.DESCRIPTOR_SCHEMA) {
        const update_nonce = data.updates.length + 1;
        data.updates.push({ update_nonce, op: block.opName, block_bytes: block.hex, published_on: [] });
      } else {
        data.blocks = [...(data.blocks ?? []), block.hex];
      }
    }
    const out = JSON.stringify(data, null, 2) + "\n";
    G.parsePackage(out);
    return out;
  }

  Object.assign(G, {
    ecrecover,
    parseEthSignatureToCompact,
    parseDerEcdsaSignature,
    normalizeP256LowS,
    extractClientDataFields,
    signWithPasskey,
    signWithWalletKey,
    signingState,
    parseCalls,
    draftReplace,
    draftSpend,
    signingStorage,
    requireSigningContext,
    signDraft,
    appendBlock,
  });
})(globalThis);
