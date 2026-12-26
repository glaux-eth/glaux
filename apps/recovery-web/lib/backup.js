// SPDX-License-Identifier: MIT
// Opens encrypted backups of the SDK (glaux.encrypted-backup.v1, sdk/src/recovery/backup.ts) with the WebCrypto of
// the browser. Nothing in this file makes a request, and nothing is stored.
//
// The key comes from PBKDF2-SHA256 over the UTF-8 passphrase, or is given as 32 raw bytes. The data is AES-256-GCM
// with a 12-byte IV and the 16-byte tag at the end. The tag also covers "glaux.encrypted-backup.v1:<account>".
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, checkKeys, parseHex, hexToBytes } = G;

  // Ciphertext is hex, so a backup takes twice the room of its descriptor.
  const MAX_BACKUP_CHARS = 2 * G.MAX_JSON_CHARS + 1024;
  // The limits of the SDK. The file is not authenticated yet when they apply, so they also bound the work it can ask for.
  const MIN_ITERATIONS = 100000;
  const MAX_ITERATIONS = 10000000;

  /** True for text that says it is an encrypted backup. Its fields are checked when it is opened. */
  function isEncryptedBackup(text) {
    if (typeof text !== "string" || text.length > MAX_BACKUP_CHARS || !text.includes(G.BACKUP_SCHEMA)) return false;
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

  function readBackup(text) {
    const value = G.parseJsonObject(text, "backup", MAX_BACKUP_CHARS);
    requireWholeNumbers(text, "backup");
    checkKeys(value, "backup", ["schema", "version", "account", "iv", "ciphertext", "kdf"], ["salt", "iterations"]);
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

  async function backupKey(subtle, { kdf, salt, iterations }, secret) {
    if (kdf === "raw-aes256-gcm") {
      if (!(secret instanceof Uint8Array) || secret.length !== 32) {
        fail("raw-key", "backup: sealed with a raw AES key, not with a passphrase. Open it with the SDK");
      }
      const copy = Uint8Array.from(secret);
      try {
        return await subtle.importKey("raw", copy, "AES-GCM", false, ["decrypt"]);
      } finally {
        copy.fill(0);
      }
    }
    if (typeof secret !== "string" || secret === "") fail("missing-passphrase", "backup: enter the passphrase of this file");
    // With the u flag this only matches half of a surrogate pair, which has no UTF-8 form.
    if (/[\uD800-\uDFFF]/u.test(secret)) fail("bad-passphrase", "backup: the passphrase is not valid Unicode text");
    const copy = G.utf8(secret);
    try {
      const material = await subtle.importKey("raw", copy, "PBKDF2", false, ["deriveKey"]);
      const derivation = { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(salt), iterations };
      return await subtle.deriveKey(derivation, material, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    } finally {
      copy.fill(0);
    }
  }

  /** The descriptor inside decrypted bytes. Whatever is wrong with it, the error repeats nothing from it. */
  function readPlaintext(bytes) {
    try {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      const { schema } = G.parseJsonObject(text, "descriptor");
      if (schema !== G.DESCRIPTOR_SCHEMA) fail("unknown-schema", "descriptor: unknown schema");
      requireWholeNumbers(text, "descriptor");
      return { text, account: G.parsePackage(text).account };
    } catch {
      return fail("bad-backup", `backup: it was decrypted, but it holds no v${G.PROTOCOL_VERSION} recovery descriptor that this app can read`);
    }
  }

  /**
   * Opens an encrypted backup in memory.
   * @param text   the JSON text of the backup
   * @param secret the passphrase, or the 32 bytes of a raw AES key
   * @returns { account, text } with the text of the recovery descriptor inside, once it is checked
   */
  async function decryptBackup(text, secret, { crypto = root.crypto } = {}) {
    const backup = readBackup(text);
    const subtle = crypto?.subtle;
    if (!subtle) {
      fail("no-webcrypto", "this browser offers no WebCrypto here. Open the page over https, from localhost or from disk");
    }
    const key = await backupKey(subtle, backup, secret);
    const algorithm = {
      name: "AES-GCM",
      tagLength: 128,
      iv: hexToBytes(backup.iv),
      additionalData: G.utf8(`${G.BACKUP_SCHEMA}:${backup.account}`),
    };
    let plaintext;
    try {
      plaintext = new Uint8Array(await subtle.decrypt(algorithm, key, hexToBytes(backup.ciphertext, { maxBytes: MAX_BACKUP_CHARS })));
    } catch {
      fail("backup-authentication", "backup: wrong passphrase, or the file was changed. Nothing was decrypted");
    }
    try {
      const descriptor = readPlaintext(plaintext);
      if (descriptor.account !== backup.account) {
        fail("other-account", "backup: the descriptor inside belongs to another account than the file names");
      }
      return descriptor;
    } finally {
      plaintext.fill(0);
    }
  }

  Object.assign(G, { MAX_BACKUP_CHARS, isEncryptedBackup, decryptBackup });
})(globalThis);
