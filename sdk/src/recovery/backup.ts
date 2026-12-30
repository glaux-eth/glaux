// SPDX-License-Identifier: MIT
/// <reference lib="dom" />

import {
  type Address, type Hex, type Hex32, assertHex, bytesToHex, hexToBytes, toUint,
} from "../bytes.js";
import { decodeBirthSegment, decodeUpdateBlock } from "../codec/operations.js";
import { pqRoot } from "../commitment.js";
import { OP_INIT_RESERVE, ZERO_WORD } from "../constants.js";
import { type DeploymentManifest, loadDeploymentManifest } from "../deployments.js";
import { CodecError, CommitmentError, EquivocationError, SignerError } from "../errors.js";
import { passphraseKdfInput, passphraseKdfInputsToOpen, validateBackupPassphrase } from "../pqSeed.js";
import { readPlainArray, requireBytes } from "../strict.js";
import {
  type RecoveryDescriptor, JsonScanner, parseRecoveryDescriptor, serializeRecoveryDescriptor,
  validateDeployment, validateRecoveryDescriptor,
} from "./descriptor.js";

export interface Eip4444Completeness {
  readonly complete: boolean;
  readonly missingUpdateNonces: readonly number[];
  readonly missingPqEpochs: readonly number[];
  readonly headUpdateNonce: number;
  readonly headPqEpoch: number;
  readonly headPqRoot: Hex32;
  readonly hasBirthSegment: boolean;
}

const MAX_REPORTED_GAPS = 1_000_000;

function missingPositions(positions: ReadonlySet<number>, head: number): number[] {
  if (head - positions.size > MAX_REPORTED_GAPS) {
    throw new CodecError("history has too many missing positions to enumerate");
  }
  const missing: number[] = [];
  for (let position = 1; position <= head; position++) {
    if (!positions.has(position)) missing.push(position);
  }
  return missing;
}

/**
 * Check for signed artifacts up to the highest position evidenced in the descriptor and its snapshots.
 * The birth and INIT_RESERVE can advance the reserve epoch without a PQ change certificate.
 * A complete result requires successful signature and commitment verification. When replay cannot proceed
 * because a record is missing, the head in the report is an unverified claim.
 */
export function verifyEip4444Completeness(descriptor: RecoveryDescriptor): Eip4444Completeness {
  if (!descriptor) throw new CodecError("invalid recovery descriptor history");
  const snapshots = readPlainArray(descriptor.snapshots, "snapshots") as RecoveryDescriptor["snapshots"];
  const records = readPlainArray(descriptor.updates, "updates") as RecoveryDescriptor["updates"];
  const changes = readPlainArray(
    descriptor.pq_changes === undefined ? [] : descriptor.pq_changes, "pq_changes",
  ) as RecoveryDescriptor["pq_changes"];
  const updates = new Set<number>();
  const epochs = new Set<number>();
  let headUpdateNonce = 0;
  let headPqEpoch = 0;
  let headPqRoot: Hex32 = ZERO_WORD;
  const observeEpoch = (epoch: number, root: Hex32): void => {
    if (epoch >= headPqEpoch) {
      headPqEpoch = epoch;
      headPqRoot = root;
    }
  };
  const birth = descriptor.birth?.segment_bytes;
  const hasBirthSegment = birth != null && birth !== "0x";
  if (hasBirthSegment) {
    const { opening } = decodeBirthSegment(birth);
    if (opening.pqEpoch > 0) epochs.add(opening.pqEpoch);
    observeEpoch(opening.pqEpoch, pqRoot(opening.pqEpoch, opening.keyIds));
  }
  for (const snapshot of snapshots) {
    headUpdateNonce = Math.max(headUpdateNonce, Number(toUint(snapshot?.update_nonce, 16, "snapshot.update_nonce")));
    observeEpoch(Number(toUint(snapshot?.pq_epoch, 32, "snapshot.pq_epoch")), assertHex(snapshot.pq_root, "pq_root", 32));
  }
  for (const record of records) {
    const nonce = Number(toUint(record?.update_nonce, 16, "update_nonce"));
    if (!nonce) throw new CodecError("update_nonce must be positive");
    headUpdateNonce = Math.max(headUpdateNonce, nonce);
    if (record.block_bytes == null || record.block_bytes === "0x") continue;
    const block = decodeUpdateBlock(record.block_bytes);
    updates.add(nonce);
    if (block.op === OP_INIT_RESERVE) {
      const epoch = block.oldPqOpening.pqEpoch + 1;
      observeEpoch(epoch, pqRoot(epoch, block.newKeyIds));
      epochs.add(epoch);
    }
  }
  for (const change of changes) {
    const epoch = Number(toUint(change?.pq_epoch, 32, "pq_epoch"));
    if (!epoch) throw new CodecError("pq_epoch of a change must be positive");
    headUpdateNonce = Math.max(headUpdateNonce, Number(toUint(change.after_update_nonce, 16, "after_update_nonce")));
    observeEpoch(epoch, pqRoot(epoch, change.key_ids));
    if (change.certificate != null && assertHex(change.certificate, "certificate") !== "0x") epochs.add(epoch);
  }
  const missingUpdateNonces = missingPositions(updates, headUpdateNonce);
  const missingPqEpochs = missingPositions(epochs, headPqEpoch);
  const complete = hasBirthSegment && missingUpdateNonces.length === 0 && missingPqEpochs.length === 0;
  if (complete) headPqRoot = validateRecoveryDescriptor(descriptor).pqRoot;
  return { complete, missingUpdateNonces, missingPqEpochs, headUpdateNonce, headPqEpoch, headPqRoot, hasBirthSegment };
}

export const ENCRYPTED_BACKUP_SCHEMA = "glaux.encrypted-backup.v1";

interface BackupHeader {
  readonly schema: typeof ENCRYPTED_BACKUP_SCHEMA;
  readonly version: 1;
  readonly account: Address;
  readonly iv: Hex;
  /** AES-GCM ciphertext followed by its 16-byte authentication tag. */
  readonly ciphertext: Hex;
}

type KeyParameters =
  | { readonly kdf: "raw-aes256-gcm" }
  | { readonly kdf: "pbkdf2-sha256"; readonly salt: Hex; readonly iterations: number };
type PassphraseParameters = Extract<KeyParameters, { readonly kdf: "pbkdf2-sha256" }>;

export type EncryptedRecoveryBackup = BackupHeader & KeyParameters;
export type BackupSecret = Uint8Array | string;
export interface EncryptBackupOptions {
  readonly kdfIterations?: number;
  readonly validate?: boolean;
  /**
   * Accept a passphrase that `validateBackupPassphrase` refuses, such as a short PIN. A backup can be searched
   * offline, so such a passphrase does not protect it: this is meant for test fixtures. It defaults to `false` and
   * has no effect on a raw AES key.
   */
  readonly allowWeakPassphrase?: boolean;
}
export interface DecryptBackupOptions {
  readonly validate?: boolean;
  readonly trustedManifest?: DeploymentManifest;
  readonly allowNonCanonical?: boolean;
}

const DEFAULT_ITERATIONS = 600_000;
const MIN_ITERATIONS = 100_000;
// Bound work requested by an unauthenticated PBKDF2 header.
const MAX_ITERATIONS = 10_000_000;

function iterations(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < MIN_ITERATIONS || value > MAX_ITERATIONS) {
    throw new CodecError(`PBKDF2 iterations must be an integer from ${MIN_ITERATIONS} to ${MAX_ITERATIONS}`);
  }
  return value;
}

function readFields(value: unknown, required: string[], optional: string[] = []): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new CodecError("expected an object");
  const fields: Record<string, unknown> = Object.create(null);
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string" || (!required.includes(key) && !optional.includes(key))) {
      throw new CodecError("unexpected backup field");
    }
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field || !Object.hasOwn(field, "value")) throw new CodecError("expected a backup data field");
    fields[key] = field.value;
  }
  for (const key of required) {
    if (!Object.hasOwn(fields, key)) throw new CodecError(`missing backup field ${key}`);
  }
  return fields;
}

function readBackup(value: EncryptedRecoveryBackup | string): EncryptedRecoveryBackup {
  const fromText = typeof value === "string";
  const input: unknown = fromText ? new JsonScanner(value).document() : value;
  const fields = readFields(input, ["schema", "version", "account", "iv", "ciphertext", "kdf"], ["salt", "iterations"]);
  if (fields.schema !== ENCRYPTED_BACKUP_SCHEMA || fields.version !== (fromText ? 1n : 1)) {
    throw new CodecError("unsupported encrypted backup schema or version");
  }
  const header: BackupHeader = {
    schema: ENCRYPTED_BACKUP_SCHEMA, version: 1, account: assertHex(fields.account, "account", 20),
    iv: assertHex(fields.iv, "iv", 12), ciphertext: assertHex(fields.ciphertext, "ciphertext"),
  };
  if (header.ciphertext.length < 34) throw new CodecError("ciphertext is shorter than the GCM tag");
  if (fields.kdf === "raw-aes256-gcm" && !Object.hasOwn(fields, "iterations") && !Object.hasOwn(fields, "salt")) {
    return { ...header, kdf: fields.kdf };
  }
  if (fields.kdf !== "pbkdf2-sha256") throw new CodecError("invalid backup KDF parameters");
  const count = fromText && typeof fields.iterations === "bigint" ? Number(fields.iterations) : fields.iterations;
  return { ...header, kdf: fields.kdf, salt: assertHex(fields.salt, "salt", 16), iterations: iterations(count) };
}

function checkedBoolean(value: unknown, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") throw new CodecError("expected a boolean backup option");
  return value;
}

function webCrypto(): Crypto {
  if (!globalThis.crypto?.subtle) throw new SignerError("WebCrypto is unavailable");
  return globalThis.crypto;
}

async function rawKey(crypto: Crypto, secret: BackupSecret, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  if (typeof secret === "string") throw new CodecError("AES key must be a Uint8Array");
  const copy = requireBytes(secret, "AES key", 32) as Uint8Array<ArrayBuffer>;
  try {
    return await crypto.subtle.importKey("raw", copy, "AES-GCM", false, [usage]);
  } finally {
    copy.fill(0);
  }
}

function requirePassphrase(secret: BackupSecret): string {
  if (typeof secret !== "string" || secret.length === 0 || /[\uD800-\uDFFF]/u.test(secret)) {
    throw new CodecError("passphrase must be a non-empty Unicode string");
  }
  return secret;
}

/**
 * The PBKDF2 input of the passphrase of a new backup: the UTF-8 of its NFKD form, so that the NFC and NFD spellings
 * of one passphrase open the backup on every platform.
 *
 * The passphrase must pass `validateBackupPassphrase`: a backup can be searched offline, so a short PIN protects
 * nothing. `allowWeakPassphrase` waives that policy only. The Unicode 15.0 repertoire, which keeps the NFKD form the
 * same in every runtime, always applies. An existing backup is never held to either rule.
 */
function newPassphraseInput(secret: BackupSecret, allowWeakPassphrase: boolean): Uint8Array {
  const passphrase = requirePassphrase(secret);
  let reason: string;
  try {
    if (!allowWeakPassphrase) {
      validateBackupPassphrase(passphrase);
      const normalized = passphrase.normalize("NFKD");
      if (normalized !== passphrase) validateBackupPassphrase(normalized);
    }
    return passphraseKdfInput(passphrase);
  } catch (error) {
    // The messages of the policy are fixed text: they repeat nothing of the passphrase.
    reason = error instanceof RangeError ? error.message : "invalid passphrase";
  }
  throw new CodecError(`passphrase refused: ${reason}`);
}

/** Derive the AES key of a passphrase from one PBKDF2 input. The input is cleared. */
async function passphraseKey(
  crypto: Crypto, params: PassphraseParameters, input: Uint8Array, usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  const copy = Uint8Array.from(input);
  input.fill(0);
  try {
    const material = await crypto.subtle.importKey("raw", copy, "PBKDF2", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt: Uint8Array.from(hexToBytes(params.salt)), iterations: params.iterations },
      material, { name: "AES-GCM", length: 256 }, false, [usage],
    );
  } finally {
    copy.fill(0);
  }
}

function gcmParameters(account: Address, iv: Hex): AesGcmParams {
  return {
    name: "AES-GCM", tagLength: 128, iv: Uint8Array.from(hexToBytes(iv)),
    additionalData: new TextEncoder().encode(`${ENCRYPTED_BACKUP_SCHEMA}:${account}`),
  };
}

// Recovery diagnostics can contain field names, hashes and positions supplied by the plaintext.
// Errors crossing the backup boundary preserve the failure class without retaining the original cause.
function redactedDescriptorError(cause: unknown): Error {
  const message = "invalid recovery descriptor in backup";
  if (cause instanceof CommitmentError) return new CommitmentError(message);
  if (cause instanceof EquivocationError) return new EquivocationError(message);
  if (cause instanceof SignerError) return new SignerError(message);
  return new CodecError(message);
}

/**
 * Encrypt a recovery descriptor under a 32-byte AES key or a passphrase.
 *
 * A passphrase must pass `validateBackupPassphrase` unless `options.allowWeakPassphrase` is true, and its PBKDF2
 * input is the UTF-8 of its NFKD form. A refused passphrase is a `CodecError`.
 */
export async function encryptRecoveryBackup(
  descriptor: RecoveryDescriptor, secret: BackupSecret, options: EncryptBackupOptions = {},
): Promise<EncryptedRecoveryBackup> {
  const opts = readFields(options, [], ["validate", "kdfIterations", "allowWeakPassphrase"]);
  const validate = checkedBoolean(opts.validate, true);
  const allowWeakPassphrase = checkedBoolean(opts.allowWeakPassphrase, false);
  let text: string;
  let parsed: RecoveryDescriptor;
  try {
    text = serializeRecoveryDescriptor(descriptor);
    parsed = parseRecoveryDescriptor(text);
    if (validate) validateRecoveryDescriptor(parsed);
  } catch (cause) {
    throw redactedDescriptorError(cause);
  }
  const crypto = webCrypto();
  if (typeof secret !== "string" && Object.hasOwn(opts, "kdfIterations")) {
    throw new CodecError("kdfIterations applies only to a passphrase");
  }
  let params: KeyParameters;
  let key: CryptoKey;
  if (typeof secret === "string") {
    const derivation: PassphraseParameters = {
      kdf: "pbkdf2-sha256", salt: bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
      iterations: iterations(opts.kdfIterations === undefined ? DEFAULT_ITERATIONS : opts.kdfIterations),
    };
    key = await passphraseKey(crypto, derivation, newPassphraseInput(secret, allowWeakPassphrase), "encrypt");
    params = derivation;
  } else {
    key = await rawKey(crypto, secret, "encrypt");
    params = { kdf: "raw-aes256-gcm" };
  }
  const iv = bytesToHex(crypto.getRandomValues(new Uint8Array(12)));
  const plaintext = new TextEncoder().encode(text);
  try {
    const result = await crypto.subtle.encrypt(gcmParameters(parsed.account, iv), key, plaintext);
    return { schema: ENCRYPTED_BACKUP_SCHEMA, version: 1, account: parsed.account, ...params, iv,
      ciphertext: bytesToHex(new Uint8Array(result)) };
  } finally {
    plaintext.fill(0);
  }
}

/**
 * Decrypt and authenticate the ciphertext of a backup.
 *
 * A passphrase is tried in each form of `passphraseKdfInputsToOpen`: its NFKD form, which new backups use, then the
 * forms a backup written before the normalization may hold. No passphrase policy applies: a backup opens with the
 * passphrase that sealed it, however weak. When no key authenticates the ciphertext the error is a `SignerError`.
 */
async function decryptEnvelope(
  crypto: Crypto, envelope: EncryptedRecoveryBackup, secret: BackupSecret,
): Promise<Uint8Array> {
  const ciphertext = Uint8Array.from(hexToBytes(envelope.ciphertext));
  const decrypt = async (key: CryptoKey): Promise<Uint8Array> =>
    new Uint8Array(await crypto.subtle.decrypt(gcmParameters(envelope.account, envelope.iv), key, ciphertext));
  let failure: unknown;
  if (envelope.kdf === "raw-aes256-gcm") {
    const key = await rawKey(crypto, secret, "decrypt");
    try {
      return await decrypt(key);
    } catch (cause) {
      failure = cause;
    }
  } else {
    const inputs = passphraseKdfInputsToOpen(requirePassphrase(secret));
    try {
      for (const input of inputs) {
        const key = await passphraseKey(crypto, envelope, input, "decrypt");
        try {
          return await decrypt(key);
        } catch (cause) {
          failure = cause;
        }
      }
    } finally {
      for (const input of inputs) input.fill(0);
    }
  }
  throw new SignerError("backup authentication failed", { cause: failure });
}

/**
 * Decrypt a backup and return its recovery descriptor.
 *
 * The NFC and NFD spellings of a passphrase open the same backup, and a backup sealed before passphrases were
 * normalized still opens with the passphrase as it was typed then. The passphrase policy of `encryptRecoveryBackup`
 * never applies here.
 */
export async function decryptRecoveryBackup(
  backup: EncryptedRecoveryBackup | string, secret: BackupSecret, options: DecryptBackupOptions = {},
): Promise<RecoveryDescriptor> {
  const opts = readFields(options, [], ["validate", "trustedManifest", "allowNonCanonical"]);
  const validate = checkedBoolean(opts.validate, true);
  const allowNonCanonical = checkedBoolean(opts.allowNonCanonical, false);
  const manifest = opts.trustedManifest === undefined
    ? undefined
    : loadDeploymentManifest(opts.trustedManifest, { allowNonCanonical });
  const envelope = readBackup(backup);
  const plaintext = await decryptEnvelope(webCrypto(), envelope, secret);
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
    const descriptor = parseRecoveryDescriptor(text);
    if (descriptor.account !== envelope.account) throw new CommitmentError("backup account disagrees with descriptor");
    if (validate) {
      validateRecoveryDescriptor(descriptor, manifest === undefined ? {} : { trustedManifest: manifest });
    } else if (manifest !== undefined) {
      validateDeployment(descriptor.deployment, manifest);
    }
    return descriptor;
  } catch (cause) {
    throw redactedDescriptorError(cause);
  } finally {
    plaintext.fill(0);
  }
}
