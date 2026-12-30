// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, pbkdf2Sync } from "node:crypto";
import test from "node:test";
import { bytesToHex, type Hex } from "../src/bytes.js";
import { create2Address } from "../src/commitment.js";
import { encodeBirthSegment } from "../src/codec/operations.js";
import { hashOpeningCommitment } from "../src/codec/primitives.js";
import { ZERO_ADDRESS, ZERO_WORD } from "../src/constants.js";
import { TESTNET_CANDIDATE_K1_MANIFEST, TESTNET_CANDIDATE_K2_MANIFEST, deploymentInitHash } from "../src/deployments.js";
import { birthDigest } from "../src/digests.js";
import { CodecError, CommitmentError, NonCanonicalManifestError, SignerError } from "../src/errors.js";
import {
  type EncryptedRecoveryBackup, ENCRYPTED_BACKUP_SCHEMA, decryptRecoveryBackup, encryptRecoveryBackup,
  verifyEip4444Completeness,
} from "../src/recovery/backup.js";
import {
  DESCRIPTOR_SCHEMA, DEFAULT_PROTOCOL_VERSION, type RecoveryDescriptor, serializeRecoveryDescriptor,
} from "../src/recovery/descriptor.js";
import { Secp256k1RawSigner } from "../src/signers/secp256k1Raw.js";

const manifest = TESTNET_CANDIDATE_K2_MANIFEST;

async function signedBirth(deployed = manifest, protocol_version = DEFAULT_PROTOCOL_VERSION): Promise<RecoveryDescriptor> {
  const deployment = {
    deployer: deployed.deployer, implementation: deployed.addresses.I, entry: deployed.addresses.Entry,
    p256_soft: deployed.addresses.F, slh_verifier: deployed.addresses.V, checks: deployed.addresses.C,
    cold: deployed.addresses.R, init_hash: deploymentInitHash(deployed),
  };
  const signers = [1, 2, 3].map(tag => new Secp256k1RawSigner(new Uint8Array(32).fill(tag)));
  const opening = {
    n: 3, slotHashes: signers.map(s => s.slotHash), pqEpoch: 0, keyIds: Array<Hex>(4).fill(ZERO_WORD), salt: ZERO_WORD,
  };
  const commitment = hashOpeningCommitment(opening);
  const account = create2Address(commitment, deployment.init_hash);
  const curveProofs = await Promise.all(signers.map(async (signer, index) => ({
    key: { kind: signer.kind, key: signer.key },
    sig: await signer.signDigest(birthDigest(account, commitment, index, signer.slotHash)),
  })));
  return {
    schema: DESCRIPTOR_SCHEMA, protocol_version, deployment, account,
    birth: {
      commitment, segment_bytes: bytesToHex(encodeBirthSegment({ opening, curveProofs, pqProofs: [] })),
      anchor: { chain_id: (1n << 200n) + 1n, block_number: 1n, tx_hash: ZERO_WORD },
    },
    pq_changes: [], updates: [], snapshots: [],
  };
}
const history = signedBirth();

test("completeness verifies the signed birth and identifies a missing birth segment", async () => {
  const descriptor = await history;
  assert.deepEqual(verifyEip4444Completeness(descriptor), {
    complete: true, hasBirthSegment: true, headUpdateNonce: 0, headPqEpoch: 0, headPqRoot: ZERO_WORD,
    missingUpdateNonces: [], missingPqEpochs: [],
  });
  const incomplete = verifyEip4444Completeness({ ...descriptor, birth: { ...descriptor.birth, segment_bytes: "0x" } });
  assert.equal(incomplete.complete, false);
  assert.equal(incomplete.hasBirthSegment, false);
  assert.throws(() => verifyEip4444Completeness({
    ...descriptor, birth: { ...descriptor.birth, commitment: ZERO_WORD },
  }), CommitmentError);
});

test("snapshot heads and certificate positions reveal missing signed records", async () => {
  const descriptor = await history;
  const snapshot = {
    chain_id: 1n, block_number: 10n, block_hash: ZERO_WORD, update_nonce: 1, pq_epoch: 3,
    pq_root: descriptor.birth.commitment, commitment: descriptor.birth.commitment, mode_pq: false,
  };
  const incomplete = verifyEip4444Completeness({
    ...descriptor, snapshots: [snapshot],
    pq_changes: [{ after_update_nonce: 2, pq_epoch: 2, key_ids: Array<Hex>(4).fill(ZERO_WORD) }],
  });
  assert.deepEqual(incomplete, {
    complete: false, hasBirthSegment: true, missingUpdateNonces: [1, 2], missingPqEpochs: [1, 2, 3],
    headUpdateNonce: 2, headPqEpoch: 3, headPqRoot: descriptor.birth.commitment,
  });
  assert.throws(() => verifyEip4444Completeness({
    ...descriptor, snapshots: [{ ...snapshot, pq_epoch: 0xffff_ffff }],
  }), CodecError);

  const missingBirth = { ...descriptor, birth: { ...descriptor.birth, segment_bytes: "0x" as const } };
  const hidden = Object.assign([snapshot], { [Symbol.iterator]: function* () {} });
  assert.throws(() => verifyEip4444Completeness({ ...missingBirth, snapshots: hidden }), CodecError);
  assert.throws(() => verifyEip4444Completeness({ ...missingBirth, snapshots: new Array(1) }), CodecError);
});

test("completeness checks optional migration calldata on the descriptor and on snapshots", async () => {
  const descriptor = await history;
  const snapshot = {
    chain_id: 1n, block_number: 1n, block_hash: ZERO_WORD, update_nonce: 0, pq_epoch: 0,
    pq_root: ZERO_WORD, commitment: descriptor.birth.commitment, mode_pq: false, migra: "0x01" as const,
  };
  assert.throws(() => verifyEip4444Completeness({ ...descriptor, migra: "0x01" }), CodecError);
  assert.throws(() => verifyEip4444Completeness({ ...descriptor, snapshots: [snapshot] }), CodecError);
});

test("raw AES backup round trips the canonical descriptor, including large integer anchors", async () => {
  const descriptor = await history;
  const key = Buffer.alloc(32, 0x11);
  const original = Buffer.from(key);
  const backup = await encryptRecoveryBackup(descriptor, key);
  assert.equal(backup.kdf, "raw-aes256-gcm");
  assert.match(backup.iv, /^0x[0-9a-f]{24}$/);
  assert.notEqual((await encryptRecoveryBackup(descriptor, key)).iv, backup.iv);
  const text = JSON.stringify(backup);
  assert.deepEqual(await decryptRecoveryBackup(backup, key), descriptor);
  assert.deepEqual(await decryptRecoveryBackup(text, key), descriptor);
  assert.equal(JSON.stringify(backup), text);
  assert.deepEqual(key, original);
  await assert.rejects(decryptRecoveryBackup(backup, new Uint8Array(32)), SignerError);
  await assert.rejects(decryptRecoveryBackup(backup, key, { trustedManifest: manifest }), NonCanonicalManifestError);
  await assert.rejects(decryptRecoveryBackup(backup, key, { trustedManifest: { ...manifest, canonical: true } }), CodecError);
  assert.deepEqual(await decryptRecoveryBackup(backup, key, { trustedManifest: manifest, allowNonCanonical: true }), descriptor);
});

test("decryption diagnostics do not disclose the authenticated plaintext", async () => {
  const descriptor = await history;
  const key = Buffer.alloc(32, 0x7a);
  const iv = Buffer.alloc(12, 0x27);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`${ENCRYPTED_BACKUP_SCHEMA}:${descriptor.account}`));
  const material = Buffer.concat([cipher.update('{"private-fixture-marker":0}'), cipher.final(), cipher.getAuthTag()]);
  const envelope = {
    schema: ENCRYPTED_BACKUP_SCHEMA, version: 1, kdf: "raw-aes256-gcm", account: descriptor.account,
    ciphertext: bytesToHex(material), iv: bytesToHex(iv),
  } as const;
  await assert.rejects(decryptRecoveryBackup(envelope, key), (err: unknown) => {
    assert.ok(err instanceof CodecError);
    assert.doesNotMatch(err.message, /private-fixture-marker/);
    assert.equal(err.cause, undefined);
    return true;
  });
});

test("raw backup keys use their actual 32 bytes and are copied before encryption yields", async () => {
  const descriptor = await history;
  const original = new Uint8Array(32).fill(0x55);
  const supplied = original.slice();
  Object.defineProperty(supplied, Symbol.iterator, {
    value: () => new Uint8Array(16).values(),
  });
  const pending = encryptRecoveryBackup(descriptor, supplied);
  supplied.fill(0);
  const envelope = await pending;
  assert.deepEqual(await decryptRecoveryBackup(envelope, original), descriptor);
  await assert.rejects(encryptRecoveryBackup(descriptor, Object.defineProperty(new Uint8Array(16), "length", {
    value: 32,
  })), CodecError);
});

test("backup deployment pinning distinguishes both supported candidate families", async () => {
  const older = await signedBirth(TESTNET_CANDIDATE_K1_MANIFEST, "0.6.0");
  const key = new Uint8Array(32);
  const envelope = await encryptRecoveryBackup(older, key);
  const policy = { trustedManifest: TESTNET_CANDIDATE_K1_MANIFEST, allowNonCanonical: true };
  assert.deepEqual(await decryptRecoveryBackup(envelope, key, policy), older);
  for (const validate of [true, false]) {
    await assert.rejects(decryptRecoveryBackup(envelope, key, { ...policy, validate, trustedManifest: manifest }),
      CommitmentError);
  }
});

test("passphrase backups interoperate with PBKDF2-SHA256 and AES-256-GCM", async () => {
  const descriptor = await history;
  const passphrase = "κλειδί για το αρχείο 🗝";
  const backup = await encryptRecoveryBackup(descriptor, passphrase);
  assert.equal(backup.kdf, "pbkdf2-sha256");
  assert.equal(backup.iterations, 600_000);
  assert.match(backup.salt, /^0x[0-9a-f]{32}$/);
  const key = pbkdf2Sync(passphrase.normalize("NFKD"), Buffer.from(backup.salt.slice(2), "hex"), backup.iterations, 32, "sha256");
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(backup.iv.slice(2), "hex"));
  const ciphertext = Buffer.from(backup.ciphertext.slice(2), "hex");
  decipher.setAuthTag(ciphertext.subarray(-16));
  decipher.setAAD(Buffer.from(`glaux.encrypted-backup.v1:${descriptor.account}`));
  const plain = Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]);
  assert.equal(plain.toString(), serializeRecoveryDescriptor(descriptor));
  const second = await encryptRecoveryBackup(descriptor, passphrase, { kdfIterations: 100_000 });
  assert.equal(second.kdf, "pbkdf2-sha256");
  assert.equal(second.iterations, 100_000);
  assert.notEqual(second.salt, backup.salt);
  assert.deepEqual(await decryptRecoveryBackup(JSON.stringify(second), passphrase), descriptor);
  await assert.rejects(decryptRecoveryBackup(second, "different"), SignerError);
  await assert.rejects(decryptRecoveryBackup({ ...second, iterations: 100_001 }, passphrase), SignerError);
});

test("passphrase backups open across NFC and NFD spellings", async () => {
  const descriptor = await history;
  const nfc = "Caf\u00e9 \ufb01reflies orbit the harbor";
  const nfd = nfc.normalize("NFD");
  assert.notEqual(nfc, nfd);
  for (const [written, entered] of [[nfc, nfd], [nfd, nfc]] as const) {
    const backup = await encryptRecoveryBackup(descriptor, written, { kdfIterations: 100_000 });
    assert.deepEqual(await decryptRecoveryBackup(backup, entered), descriptor);
    assert.deepEqual(await decryptRecoveryBackup(backup, entered.normalize("NFKD")), descriptor);
  }
});

test("passphrase backups made with legacy raw UTF-8 still open", async () => {
  const descriptor = await history;
  const passphrase = "Cafe\u0301 \ufb01reflies orbit the harbor";
  assert.notEqual(passphrase, passphrase.normalize("NFKD"));
  assert.notEqual(passphrase, passphrase.normalize("NFC"));
  const salt = Buffer.alloc(16, 0x37);
  const iv = Buffer.alloc(12, 0x67);
  const iterations = 100_000;
  const key = pbkdf2Sync(Buffer.from(passphrase, "utf8"), salt, iterations, 32, "sha256");
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`${ENCRYPTED_BACKUP_SCHEMA}:${descriptor.account}`));
  const ciphertext = Buffer.concat([cipher.update(serializeRecoveryDescriptor(descriptor)), cipher.final(), cipher.getAuthTag()]);
  const backup = {
    schema: ENCRYPTED_BACKUP_SCHEMA, version: 1, account: descriptor.account, kdf: "pbkdf2-sha256",
    salt: bytesToHex(salt), iv: bytesToHex(iv), iterations, ciphertext: bytesToHex(ciphertext),
  } as const;
  assert.deepEqual(await decryptRecoveryBackup(JSON.stringify(backup), passphrase), descriptor);
});

test("backup encryption requires a strong passphrase unless explicitly waived", async () => {
  const descriptor = await history;
  const pin = "123456";
  const options = { kdfIterations: 100_000 };
  await assert.rejects(encryptRecoveryBackup(descriptor, pin, options), {
    name: "CodecError", message: /passphrase refused/,
  });
  const backup = await encryptRecoveryBackup(descriptor, pin, { ...options, allowWeakPassphrase: true });
  assert.deepEqual(await decryptRecoveryBackup(backup, pin), descriptor);

  const compatibilityForms = "aａ𝐚𝑎𝒂𝓪𝔞𝕒𝖆𝖺𝗮𝘢";
  assert.equal(compatibilityForms.normalize("NFKD"), "a".repeat(12));
  await assert.rejects(encryptRecoveryBackup(descriptor, compatibilityForms, options), {
    name: "CodecError", message: /insufficient character diversity/,
  });
  await assert.rejects(encryptRecoveryBackup(descriptor, "　 ", options), CodecError);
});

test("malformed fields fail decoding and validly shaped tampering fails authentication", async () => {
  const descriptor = await history;
  const key = new Uint8Array(32).fill(0x55);
  const backup = await encryptRecoveryBackup(descriptor, key);
  const text = JSON.stringify(backup);
  for (const invalid of [
    { ...backup, version: 2 }, { ...backup, salt: "" }, { ...backup, iterations: 100_000 },
    { ...backup, iv: "0x" }, { ...backup, ciphertext: "0x01" }, { ...backup, kdf: "unknown" },
    { ...backup, iv: "0x" + "AA".repeat(12) }, { ...backup, extra: true },
    { ...backup, kdf: "pbkdf2-sha256", salt: bytesToHex(new Uint8Array(16)), iterations: 99_999 },
    text.replace('"version":1', '"version":0,"version":1'), text.replace('"version":1', '"version":1e0'),
    text.replace('"version":1', '"version":01'), text + "!", "{",
  ]) {
    await assert.rejects(decryptRecoveryBackup(invalid as EncryptedRecoveryBackup | string, key), CodecError);
  }
  const flip = (hex: Hex): Hex => `0x${hex[2] === "f" ? "0" : "f"}${hex.slice(3)}`;
  for (const modified of [
    { ...backup, account: ZERO_ADDRESS }, { ...backup, iv: flip(backup.iv) },
    { ...backup, ciphertext: flip(backup.ciphertext) }, { ...backup, ciphertext: `${backup.ciphertext}00` as Hex },
  ]) {
    await assert.rejects(decryptRecoveryBackup(modified, key), SignerError);
  }
  for (const invalidSecret of ["", new Uint8Array(31), new Uint8Array(33)]) {
    await assert.rejects(encryptRecoveryBackup(descriptor, invalidSecret), CodecError);
  }
  await assert.rejects(encryptRecoveryBackup(descriptor, "example backup passphrase", { kdfIterations: 1 }), CodecError);
  await assert.rejects(encryptRecoveryBackup(descriptor, "example backup passphrase", { kdfIterations: 10_000_001 }),
    CodecError);
});

test("descriptor validation defaults on and the authenticated outer account must match the plaintext", async () => {
  const descriptor = await history;
  const key = new Uint8Array(32);
  const invalid = { ...descriptor, birth: { ...descriptor.birth, commitment: ZERO_WORD } };
  await assert.rejects(encryptRecoveryBackup(invalid, key), CommitmentError);
  const backup = await encryptRecoveryBackup(invalid, key, { validate: false });
  await assert.rejects(decryptRecoveryBackup(backup, key), CommitmentError);
  assert.deepEqual(await decryptRecoveryBackup(backup, key, { validate: false }), invalid);

  const iv = Buffer.alloc(12, 0x23);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`${ENCRYPTED_BACKUP_SCHEMA}:${ZERO_ADDRESS}`));
  const ciphertext = Buffer.concat([cipher.update(serializeRecoveryDescriptor(descriptor)), cipher.final(), cipher.getAuthTag()]);
  await assert.rejects(decryptRecoveryBackup({
    ...backup, account: ZERO_ADDRESS, iv: bytesToHex(iv), ciphertext: bytesToHex(ciphertext),
  }, key, { validate: false }), CommitmentError);
});
