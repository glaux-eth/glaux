// SPDX-License-Identifier: MIT
/// <reference lib="dom" />

import {
  type Address, type BytesLike, type Hex, type Hex32, ADDRESS_LENGTH, WORD_LENGTH,
  assertBytes, assertHex, bytesToHex, hexToBytes, toBytes, toHex, utf8ToBytes,
} from "../bytes.js";
import { keyId } from "../commitment.js";
import { PQ_SLOTS, SLH_PK_LEN, ZERO_WORD } from "../constants.js";
import { CodecError, SignerError } from "../errors.js";
import { passphraseKdfInput, passphraseKdfInputsToOpen, validateBackupPassphrase } from "../pqSeed.js";
import { requireKnownFields, requireRecord } from "../support.js";
import {
  LocalSlhSigner, PQ_HEALTHCHECK_CONTEXT, SLH_SEED_LEN, deriveSlhSecretKey,
  slhPublicKeyFromSecret, verifySlhDsaSha2_128s,
} from "./slhDsa.js";
import type { SlhCounterStore } from "./types.js";

export { PQ_HEALTHCHECK_CONTEXT };
export type PqFactorKind = "device-enclave" | "cloud-e2e" | "recovery-factor" | "passphrase";
export type PqWrappingKey = Uint8Array | string;

export interface PqCustodyBinding {
  readonly account: BytesLike;
  readonly slotIndex: number;
  readonly factorKind: PqFactorKind;
}

type Wrapping = { readonly mode: "raw" } | {
  readonly mode: "pbkdf2-sha256";
  readonly salt: Hex;
  readonly iterations: 600000;
};
type PassphraseWrapping = Extract<Wrapping, { readonly mode: "pbkdf2-sha256" }>;

/** Options of `sealPqSeed` and `rekeyPqSeedEnvelope`. */
export interface SealPqSeedOptions {
  /**
   * Accept a passphrase that `validateBackupPassphrase` refuses, such as a short PIN. An envelope can be searched
   * offline, so such a passphrase does not protect the seed: this is meant for test fixtures and for a seed that
   * another layer already encrypts. It defaults to `false` and has no effect on a 32-byte key.
   */
  readonly allowWeakPassphrase?: boolean;
}

export interface PqSeedEnvelope extends PqCustodyBinding {
  readonly version: 1;
  readonly account: Address;
  readonly pk: Hex32;
  readonly fingerprint: Hex32;
  readonly wrapping: Wrapping;
  readonly iv: Hex;
  readonly ciphertext: Hex;
}

const ITERATIONS = 600_000;
const TAG_BYTES = 16;
const IV_BYTES = 12;
const SALT_BYTES = 16;

function fields(value: unknown, name: string, keys: readonly string[]) {
  const record = requireRecord(value, name);
  requireKnownFields(record, keys, name, name);
  return record;
}

function slot(value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value >= PQ_SLOTS) {
    throw new CodecError("slotIndex must be an integer from 0 to 3");
  }
  return value;
}

function factor(value: unknown): PqFactorKind {
  if (value !== "device-enclave" && value !== "cloud-e2e" && value !== "recovery-factor" && value !== "passphrase") {
    throw new CodecError("unknown custody factor kind");
  }
  return value;
}

function wrapping(value: unknown, kind: PqFactorKind): Wrapping {
  const record = requireRecord(value, "wrapping");
  if (record.mode === "raw" && kind !== "passphrase") {
    requireKnownFields(record, ["mode"], "wrapping", "raw wrapping");
    return { mode: "raw" };
  }
  requireKnownFields(record, ["mode", "iterations", "salt"], "wrapping", "password wrapping");
  if (record.mode !== "pbkdf2-sha256" || record.iterations !== ITERATIONS) {
    throw new CodecError("unsupported custody wrapping parameters");
  }
  return { mode: record.mode, iterations: ITERATIONS, salt: assertHex(record.salt, "salt", SALT_BYTES) };
}

/** Parse a versioned JSON envelope. Authentication takes place when the seed is opened. */
export function validatePqSeedEnvelope(value: unknown): PqSeedEnvelope {
  const e = fields(value, "envelope", [
    "version", "account", "slotIndex", "factorKind", "pk", "fingerprint", "wrapping", "iv", "ciphertext",
  ]);
  if (e.version !== 1) throw new CodecError("unsupported custody envelope version");
  const kind = factor(e.factorKind);
  const pk = assertHex(e.pk, "pk", SLH_PK_LEN);
  const fingerprint = assertHex(e.fingerprint, "fingerprint", WORD_LENGTH);
  if (fingerprint === ZERO_WORD || keyId(pk) !== fingerprint) throw new CodecError("invalid custody fingerprint");
  return {
    version: 1, account: assertHex(e.account, "account", ADDRESS_LENGTH), slotIndex: slot(e.slotIndex),
    factorKind: kind, pk, fingerprint, wrapping: wrapping(e.wrapping, kind),
    iv: assertHex(e.iv, "iv", IV_BYTES), ciphertext: assertHex(e.ciphertext, "ciphertext", SLH_SEED_LEN + TAG_BYTES),
  };
}

function random(length: number): Uint8Array {
  if (!globalThis.crypto?.getRandomValues) throw new SignerError("system randomness is unavailable");
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

type Header = Omit<PqSeedEnvelope, "ciphertext">;

function aesParams(h: Header) {
  const aad = JSON.stringify(["glaux.pq-custody", h.version, h.account, h.slotIndex, h.fingerprint, h.factorKind]);
  return { name: "AES-GCM", iv: new Uint8Array(hexToBytes(h.iv)),
    additionalData: new Uint8Array(utf8ToBytes(aad)), tagLength: TAG_BYTES * 8 };
}

/** Read the options of a new wrapping: whether a passphrase below the backup policy is accepted. */
function allowsWeakPassphrase(options: unknown): boolean {
  const { allowWeakPassphrase = false } = fields(options, "options", ["allowWeakPassphrase"]);
  if (typeof allowWeakPassphrase !== "boolean") throw new CodecError("allowWeakPassphrase must be a boolean");
  return allowWeakPassphrase;
}

/**
 * Refuse a credential that must not wrap a new envelope. A passphrase has to pass `validateBackupPassphrase`: the
 * envelope can be searched offline, so a short PIN protects nothing. `allowWeakPassphrase` waives that policy only.
 * The Unicode 15.0 repertoire, which keeps the NFKD form of the passphrase the same on every platform, always
 * applies. An existing envelope is opened with whatever passphrase sealed it: this is never called on that path.
 */
function validateNewWrappingKey(kind: PqFactorKind, key: PqWrappingKey, allowWeakPassphrase: boolean): void {
  if (typeof key === "string") {
    if (!key.length) throw new SignerError("a nonempty passphrase is required");
    // Unicode mode treats a valid pair as a single supplementary code point.
    if (/\p{Surrogate}/u.test(key)) throw new SignerError("passphrase contains an unpaired surrogate");
    let reason: string | undefined;
    try {
      if (allowWeakPassphrase) passphraseKdfInput(key).fill(0);
      else validateBackupPassphrase(key);
    } catch (error) {
      // The messages of the policy are fixed text: they repeat nothing of the passphrase.
      reason = error instanceof RangeError ? error.message : "invalid passphrase";
    }
    if (reason !== undefined) throw new SignerError(`passphrase refused: ${reason}`);
  } else if (kind === "passphrase") {
    throw new SignerError("passphrase required");
  }
}

async function rawWrappingKey(key: PqWrappingKey, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  const bytes = new Uint8Array(assertBytes(key, "wrapping key", 32));
  try {
    return await globalThis.crypto.subtle.importKey("raw", bytes, "AES-GCM", false, [usage]);
  } finally {
    bytes.fill(0);
  }
}

/** Derive the AES key of a passphrase from one PBKDF2 input (`passphraseKdfInput`). The input is cleared. */
async function passphraseWrappingKey(
  input: Uint8Array, w: PassphraseWrapping, usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  const subtle = globalThis.crypto.subtle;
  const password = new Uint8Array(input);
  input.fill(0);
  try {
    const base = await subtle.importKey("raw", password, "PBKDF2", false, ["deriveKey"]);
    return await subtle.deriveKey({
      name: "PBKDF2", hash: "SHA-256", iterations: w.iterations, salt: new Uint8Array(hexToBytes(w.salt)),
    }, base, { name: "AES-GCM", length: 256 }, false, [usage]);
  } finally {
    password.fill(0);
  }
}

/**
 * Seal a seed under a 32-byte key or a passphrase.
 *
 * A passphrase must pass `validateBackupPassphrase` unless `options.allowWeakPassphrase` is true. Its PBKDF2 input is
 * the UTF-8 of its NFKD form, so the NFC and NFD spellings of one passphrase open the envelope on every platform.
 */
export async function sealPqSeed(
  seed: Uint8Array, binding: PqCustodyBinding, key: PqWrappingKey, options: SealPqSeedOptions = {},
): Promise<PqSeedEnvelope> {
  const b = fields(binding, "binding", ["account", "slotIndex", "factorKind"]);
  const account = toHex(b.account, "account", ADDRESS_LENGTH);
  const slotIndex = slot(b.slotIndex);
  const factorKind = factor(b.factorKind);
  validateNewWrappingKey(factorKind, key, allowsWeakPassphrase(options));
  const material = new Uint8Array(assertBytes(seed, "seed", SLH_SEED_LEN));
  try {
    const sk = deriveSlhSecretKey(material);
    let pk: Hex32;
    try {
      pk = slhPublicKeyFromSecret(sk);
    } finally {
      sk.fill(0);
    }
    let w: Wrapping;
    let aes: CryptoKey;
    if (typeof key === "string") {
      const derivation: PassphraseWrapping = {
        mode: "pbkdf2-sha256", iterations: ITERATIONS, salt: bytesToHex(random(SALT_BYTES)),
      };
      aes = await passphraseWrappingKey(passphraseKdfInput(key), derivation, "encrypt");
      w = derivation;
    } else {
      aes = await rawWrappingKey(key, "encrypt");
      w = { mode: "raw" };
    }
    const h: Header = { version: 1, account, slotIndex, factorKind, pk, fingerprint: keyId(pk),
      wrapping: w, iv: bytesToHex(random(IV_BYTES)) };
    const result = await globalThis.crypto.subtle.encrypt(aesParams(h), aes, material);
    return { ...h, ciphertext: bytesToHex(new Uint8Array(result)) };
  } catch {
    throw new SignerError("could not seal custody seed");
  } finally {
    material.fill(0);
  }
}

/**
 * Decrypt the seed of an envelope. A passphrase is tried in each form of `passphraseKdfInputsToOpen`: its NFKD form,
 * which new envelopes use, then the forms an envelope sealed before the normalization may hold. No passphrase policy
 * applies here: an envelope opens with the passphrase that sealed it, however weak.
 */
async function decryptSeed(envelope: PqSeedEnvelope, key: PqWrappingKey): Promise<Uint8Array> {
  const subtle = globalThis.crypto.subtle;
  const w = envelope.wrapping;
  const ciphertext = new Uint8Array(hexToBytes(envelope.ciphertext));
  if (w.mode === "raw") {
    return new Uint8Array(await subtle.decrypt(aesParams(envelope), await rawWrappingKey(key, "decrypt"), ciphertext));
  }
  if (typeof key !== "string" || !key.length) throw new SignerError("a nonempty passphrase is required");
  const inputs = passphraseKdfInputsToOpen(key);
  try {
    for (const input of inputs) {
      const aes = await passphraseWrappingKey(input, w, "decrypt");
      try {
        return new Uint8Array(await subtle.decrypt(aesParams(envelope), aes, ciphertext));
      } catch {
        // Not this form of the passphrase: the next one is tried.
      }
    }
  } finally {
    for (const input of inputs) input.fill(0);
  }
  throw new SignerError("custody authentication failed");
}

/**
 * Decrypt and authenticate the seed, then run `use`. `use` is awaited inside the `try`, so the seed and secret key
 * stay valid until it settles and are then cleared. Authentication errors share one generic message.
 */
async function withOpenSeed<T>(
  envelope: PqSeedEnvelope, key: PqWrappingKey, use: (seed: Uint8Array, sk: Uint8Array) => T | Promise<T>,
): Promise<T> {
  let seed: Uint8Array | undefined;
  let sk: Uint8Array | undefined;
  try {
    try {
      seed = await decryptSeed(envelope, key);
      sk = deriveSlhSecretKey(seed);
      const pk = slhPublicKeyFromSecret(sk);
      if (pk !== envelope.pk || keyId(pk) !== envelope.fingerprint) throw new SignerError("custody key mismatch");
    } catch {
      throw new SignerError("could not open custody seed");
    }
    return await use(seed, sk);
  } finally {
    seed?.fill(0);
    sk?.fill(0);
  }
}

/** Return a caller-owned copy of the authenticated seed. */
export async function unsealPqSeed(envelope: unknown, key: PqWrappingKey): Promise<Uint8Array> {
  return withOpenSeed(validatePqSeedEnvelope(envelope), key, seed => new Uint8Array(seed));
}

/**
 * Seal the seed of an envelope under another factor. The old credential opens the envelope as `unsealPqSeed` does,
 * whatever its strength. A replacement passphrase follows the rules of `sealPqSeed`, `options` included.
 */
export async function rekeyPqSeedEnvelope(
  envelope: unknown, oldKey: PqWrappingKey, newFactor: PqFactorKind, newKey: PqWrappingKey,
  options: SealPqSeedOptions = {},
): Promise<PqSeedEnvelope> {
  const e = validatePqSeedEnvelope(envelope);
  const binding = { account: e.account, slotIndex: e.slotIndex, factorKind: factor(newFactor) };
  const allowWeakPassphrase = allowsWeakPassphrase(options);
  // Refuse an unusable replacement before the old credential decrypts anything.
  validateNewWrappingKey(binding.factorKind, newKey, allowWeakPassphrase);
  const replacement = typeof newKey === "string" ? newKey : new Uint8Array(assertBytes(newKey, "wrapping key", 32));
  try {
    return await withOpenSeed(e, oldKey, async seed => {
      const next = await sealPqSeed(seed, binding, replacement, { allowWeakPassphrase });
      if (next.pk !== e.pk || next.fingerprint !== e.fingerprint || next.iv === e.iv) {
        throw new SignerError("custody rekey mismatch");
      }
      return next;
    });
  } finally {
    if (typeof replacement !== "string") replacement.fill(0);
  }
}

export async function openCustodiedSlhSigner(
  envelope: unknown, key: PqWrappingKey, counterStore: SlhCounterStore,
): Promise<LocalSlhSigner> {
  if (!counterStore || typeof counterStore.incrementAndPersist !== "function") {
    throw new SignerError("counterStore must implement incrementAndPersist");
  }
  return withOpenSeed(validatePqSeedEnvelope(envelope), key, (_seed, sk) =>
    new LocalSlhSigner(sk, { counterStore, verifySecretKey: false }));
}

export function createPqHealthcheckChallenge(): Uint8Array {
  return random(WORD_LENGTH);
}

export function signPqHealthcheck(signer: LocalSlhSigner, challenge: BytesLike): Promise<Hex> {
  return signer.signHealthcheck(challenge);
}

export function verifyPqHealthcheck(pk: BytesLike, challenge: BytesLike, signature: BytesLike): boolean {
  try {
    return verifySlhDsaSha2_128s(pk, toBytes(challenge, "challenge", WORD_LENGTH), signature,
      utf8ToBytes(PQ_HEALTHCHECK_CONTEXT));
  } catch {
    return false;
  }
}

export interface PqReserveCustodySlot {
  readonly slotIndex: number;
  readonly fingerprint: BytesLike;
  readonly factorKind: PqFactorKind;
  /** Stable identifier shared by all factors that can be lost or recovered together. */
  readonly provider: string;
  readonly everyday: boolean;
}

export function validatePqReserveCustody(slots: readonly PqReserveCustodySlot[], threshold: number): void {
  if (threshold !== 2 || !Array.isArray(slots) || slots.length < 2 || slots.length > PQ_SLOTS) {
    throw new CodecError("reserve custody requires two to four active slots and a threshold of two");
  }
  const positions = new Set<number>();
  const fingerprints = new Set<Hex32>();
  const providers = new Set<string>();
  let everyday = 0;
  for (const entry of slots) {
    const r = fields(entry, "slot", ["slotIndex", "fingerprint", "factorKind", "provider", "everyday"]);
    const position = slot(r.slotIndex);
    const fingerprint = toHex(r.fingerprint, "fingerprint", WORD_LENGTH);
    factor(r.factorKind);
    if (typeof r.provider !== "string" || !/^[a-z0-9][a-z0-9._-]*$/.test(r.provider)) {
      throw new CodecError("provider must be a lowercase ASCII identifier");
    }
    if (typeof r.everyday !== "boolean") throw new CodecError("everyday must be a boolean");
    if (positions.has(position) || fingerprints.has(fingerprint) || fingerprint === ZERO_WORD) {
      throw new SignerError("reserve requires distinct slots and distinct nonzero fingerprints");
    }
    if (providers.has(r.provider)) throw new SignerError("reserve slots share a custody provider");
    positions.add(position);
    fingerprints.add(fingerprint);
    providers.add(r.provider);
    if (r.everyday) everyday++;
  }
  if (everyday < 2) throw new SignerError("reserve requires two everyday providers");
}
