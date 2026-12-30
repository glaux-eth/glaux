// SPDX-License-Identifier: MIT
// Opens encrypted backups of the SDK (glaux.encrypted-backup.v1, sdk/src/recovery/backup.ts) with the WebCrypto of
// the browser. Nothing in this file makes a request, and nothing is stored.
//
// The key comes from PBKDF2-SHA256 over the UTF-8 passphrase, or is given as 32 raw bytes. The data is AES-256-GCM
// with a 12-byte IV and the 16-byte tag at the end. The tag also covers "glaux.encrypted-backup.v1:<account>".
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, parseHex, hexToBytes } = G;

  // Ciphertext is hex, so a backup takes twice the room of its descriptor.
  const MAX_BACKUP_CHARS = 2 * G.MAX_JSON_CHARS + 1024;
  // The limits of the SDK. The file is not authenticated yet when they apply, so they also bound the work it can ask for.
  const MIN_ITERATIONS = 100000;
  const MAX_ITERATIONS = 10000000;

  /** True for text that says it is an encrypted backup. Its fields are checked when it is opened. */
  function isEncryptedBackup(text) {
    if (typeof text !== "string" || text.length > MAX_BACKUP_CHARS || !/^[ \t\r\n]*\{/.test(text)) return false;
    try {
      return JSON.parse(text)?.schema === G.BACKUP_SCHEMA;
    } catch {
      return false;
    }
  }

  /** The SDK reads integers written with digits only. JSON.parse would also take -0, 1.0 and 1e5. */
  function requireWholeNumbers(text, label) {
    const outside = text.replace(/"[^"\\]*(?:\\.[^"\\]*)*"/gs, '""');
    if (/[-.]|\d[eE]/.test(outside)) fail("bad-json", `${label}: numbers must be written with digits only`);
  }

  const strictHex = (value, label, options) =>
    parseHex(G.lowerHexOnly(value, label), { label, maxBytes: MAX_BACKUP_CHARS, ...options });

  function readBackup(input) {
    const source = typeof input === "string" ? G.parseJsonObject(input, "backup", MAX_BACKUP_CHARS) : input;
    if (typeof input === "string") requireWholeNumbers(input, "backup");
    if (!G.isObject(source)) fail("bad-json", "backup: expected a JSON object");
    const required = ["schema", "version", "account", "iv", "ciphertext", "kdf"];
    const known = new Set([...required, "salt", "iterations"]);
    const value = Object.create(null);
    for (const key of Reflect.ownKeys(source)) {
      if (!known.has(key)) fail("unknown-field", "backup: unexpected field");
      const field = Object.getOwnPropertyDescriptor(source, key);
      if (!field || !Object.hasOwn(field, "value")) fail("bad-json", "backup: expected a data field");
      value[key] = field.value;
    }
    for (const key of required) {
      if (!Object.hasOwn(value, key)) fail("missing-field", `backup: missing "${key}"`);
    }
    if (value.schema !== G.BACKUP_SCHEMA || value.version !== 1) fail("unknown-schema", "backup: unknown schema or version");
    const backup = {
      kdf: value.kdf,
      account: strictHex(value.account, "backup.account", { bytes: 20 }),
      iv: strictHex(value.iv, "backup.iv", { bytes: 12 }),
      ciphertext: strictHex(value.ciphertext, "backup.ciphertext", { minBytes: 16 }),
    };
    if (value.kdf === "raw-aes256-gcm") {
      if (Object.hasOwn(value, "salt") || Object.hasOwn(value, "iterations")) {
        fail("unknown-field", "backup: a raw key has no salt and no iterations");
      }
      return backup;
    }
    if (value.kdf !== "pbkdf2-sha256") fail("bad-json", "backup: unknown key derivation");
    const { iterations } = value;
    if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
      fail("out-of-range", `backup.iterations: must be from ${MIN_ITERATIONS} to ${MAX_ITERATIONS}`);
    }
    return { ...backup, salt: strictHex(value.salt, "backup.salt", { bytes: 16 }), iterations };
  }

  function backupCandidates(kdf, secret) {
    if (kdf === "raw-aes256-gcm") return [secret];
    if (typeof secret !== "string" || secret === "") fail("missing-passphrase", "backup: enter the passphrase of this file");
    // With the u flag this only matches half of a surrogate pair, which has no UTF-8 form.
    if (/[\uD800-\uDFFF]/u.test(secret)) fail("bad-passphrase", "backup: the passphrase is not valid Unicode text");
    // Current SDK backups use NFKD. Older backups used the UTF-8 spelling entered at creation.
    return new Set([secret.normalize("NFKD"), secret, secret.normalize("NFC")]);
  }

  async function backupKey(subtle, { kdf, salt, iterations }, secret) {
    if (kdf === "raw-aes256-gcm") {
      const isBytes = ArrayBuffer.isView(secret) && Object.prototype.toString.call(secret) === "[object Uint8Array]";
      if (!isBytes || secret.length !== 32) {
        fail("raw-key", "backup: sealed with a raw AES key, not with a passphrase. Open it with the SDK");
      }
      const copy = Uint8Array.from(secret);
      try {
        return await subtle.importKey("raw", copy, "AES-GCM", false, ["decrypt"]);
      } finally {
        copy.fill(0);
      }
    }
    const derivation = { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(salt), iterations };
    const copy = G.utf8(secret);
    try {
      const material = await subtle.importKey("raw", copy, "PBKDF2", false, ["deriveKey"]);
      return await subtle.deriveKey(derivation, material, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    } finally {
      copy.fill(0);
      derivation.salt.fill(0);
    }
  }

  async function decryptBytes(subtle, backup, candidates, algorithm, ciphertext) {
    for (const candidate of candidates) {
      let key;
      try {
        key = await backupKey(subtle, backup, candidate);
      } catch (error) {
        if (error instanceof G.InputError) throw error;
        fail("backup-key", "backup: the browser could not prepare the decryption key");
      }
      try {
        return await subtle.decrypt(algorithm, key, ciphertext);
      } catch (error) {
        // WebCrypto reports an AES-GCM tag mismatch as OperationError.
        if (error?.name !== "OperationError") break;
      }
    }
    fail("backup-authentication", "backup: wrong passphrase, or the file was changed. Nothing was decrypted");
  }

  /** After the planner checks the schema, all strings except fixed names must be lowercase hex. */
  function requireDescriptorEncoding(value) {
    for (const [field, member] of Object.entries(value)) {
      if (member && typeof member === "object") requireDescriptorEncoding(member);
      if (typeof member === "string" && !["schema", "protocol_version", "op"].includes(field) &&
          (!member.startsWith("0x") || /[^0-9a-f]/.test(member.slice(2)))) {
        fail("bad-json", "descriptor: expected lowercase hex or an unquoted integer");
      }
    }
  }

  /** The descriptor inside decrypted bytes. Whatever is wrong with it, the error repeats nothing from it. */
  function readPlaintext(bytes) {
    try {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      const descriptor = G.parseJsonObject(text, "descriptor");
      requireWholeNumbers(text, "descriptor");
      const pack = G.readDescriptor(descriptor);
      requireDescriptorEncoding(descriptor);
      if (descriptor.pq_changes?.some((change) => change.certificate === undefined)) {
        fail("missing-certificate", "descriptor: a reserve change has no signed certificate");
      }
      const snapshots = descriptor.snapshots.map(G.canonicalSnapshot);
      G.checkSnapshotOrder(snapshots);
      G.checkSnapshotHistory(pack, snapshots);
      return { text, account: pack.account };
    } catch {
      return fail("bad-backup", `backup: it was decrypted, but it holds no v${G.PROTOCOL_VERSION} recovery descriptor that this app can read`);
    }
  }

  /**
   * Opens an encrypted backup in memory.
   * @param input  the SDK backup object or its JSON text
   * @param secret the passphrase, or the 32 bytes of a raw AES key
   * @returns { account, text } with the text of the recovery descriptor inside, once it is checked
   */
  async function decryptBackup(input, secret, { crypto = root.crypto } = {}) {
    const backup = readBackup(input);
    const subtle = crypto?.subtle;
    if (!subtle) {
      fail("no-webcrypto", "this browser offers no WebCrypto here. Open the page over https, from localhost or from disk");
    }
    const candidates = backupCandidates(backup.kdf, secret);
    const algorithm = {
      name: "AES-GCM",
      tagLength: 128,
      iv: hexToBytes(backup.iv),
      additionalData: G.utf8(`${G.BACKUP_SCHEMA}:${backup.account}`),
    };
    const ciphertext = hexToBytes(backup.ciphertext, { maxBytes: MAX_BACKUP_CHARS });
    let plaintext;
    try {
      plaintext = new Uint8Array(await decryptBytes(subtle, backup, candidates, algorithm, ciphertext));
      const descriptor = readPlaintext(plaintext);
      if (descriptor.account !== backup.account) {
        fail("other-account", "backup: the descriptor inside belongs to another account than the file names");
      }
      return descriptor;
    } finally {
      plaintext?.fill(0);
      ciphertext.fill(0);
      algorithm.iv.fill(0);
      algorithm.additionalData.fill(0);
    }
  }

  Object.assign(G, { MAX_BACKUP_CHARS, isEncryptedBackup, decryptBackup });
})(globalThis);
