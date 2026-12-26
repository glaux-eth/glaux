// SPDX-License-Identifier: MIT

/**
 * glaux-pq-seed-v1: deterministic post-quantum key generation seeds from a 256-bit steel backup.
 *
 * The root is the raw 32-byte entropy of a 24-word BIP-39 mnemonic or the 32-byte master secret of a 33-word
 * SLIP-0039 backup. Every output is byte-for-byte the output of `scripts/tools/glaux_pq_seed.py`.
 *
 *     ctx(scheme) = "glaux-pq-v1/" || scheme || "/" || uint64be(chain_scope) || uint32be(account_idx)
 *                   || uint32be(rotation_epoch)
 *     output      = HKDF-Expand-SHA256(PRK, ctx(scheme) || label, length)
 *
 * - The root is exactly 32 bytes, a 2^128 search bound under Grover's algorithm. 12-word roots are refused.
 * - `bip39` and `slip39` roots, and the salted and unsalted forms, never share a PRK.
 * - Secret and public parts use disjoint labels, so no secret HKDF block is chained into a public `PK.seed`.
 *
 * Raw BIP-39 entropy does not include the optional passphrase (the 25th word). A user who relies on one must supply
 * it as `bip39Passphrase`, otherwise the steel plate alone derives the reserve keys.
 *
 * Invalid input throws `TypeError` (wrong type) or `RangeError` (wrong value), like the reference. Clearing memory is
 * best effort: a JavaScript engine can keep copies, and strings cannot be cleared.
 */

import { extract } from "@noble/hashes/hkdf";
import { pbkdf2 } from "@noble/hashes/pbkdf2";
import { sha256 } from "@noble/hashes/sha256";
import { sha512 } from "@noble/hashes/sha512";

import { bytesToHex, concatBytes, uintToBytes, utf8ToBytes } from "./bytes.js";

/** Domain prefix of every hash and HKDF input of this derivation. */
export const SPEC_VERSION = "glaux-pq-v1";
/** Length of the root entropy: 256 bits. */
export const ROOT_ENTROPY_BYTES = 32;
/** Length of the master PRK. */
export const PRK_BYTES = 32;
/** Minimum length of a nonempty wallet salt: 128 bits. */
export const MIN_WALLET_SALT_BYTES = 16;
/** Length of `SK.seed || SK.prf` of SLH-DSA-SHA2-128s. */
export const SLH_DSA_128S_SK_BYTES = 32;
/** Length of `PK.seed` of SLH-DSA-SHA2-128s. */
export const SLH_DSA_128S_PK_SEED_BYTES = 16;
/** Length of the FIPS 205 key generation seed, `SK.seed || SK.prf || PK.seed`. */
export const SLH_DSA_128S_SEED_BYTES = 48;
/** Length of the FIPS 204 ML-DSA-65 seed, `xi`. */
export const ML_DSA_65_SEED_BYTES = 32;
/** Length of the leanSPHINCS-160 master subseed. */
export const LEANSPHINCS_SEED_BYTES = 32;
/** n of leanSPHINCS-160. */
export const LEANSPHINCS_N_BYTES = 20;
/** Length of the leanSPHINCS-160 key generation seed, `SK.seed || SK.prf || PK.seed`. */
export const LEANSPHINCS_KEYGEN_SEED_BYTES = 60;
/** PBKDF2-HMAC-SHA512 iterations applied to a BIP-39 passphrase. */
export const BIP39_PBKDF2_ITERATIONS = 2048;
/** Account indices probed by default in a recovery scan. */
export const DEFAULT_GAP_LIMIT = 16;
/** Largest accepted gap limit. */
export const MAX_GAP_LIMIT = 64;
/** Account indices an activity scan never goes past. */
export const MAX_SCAN_TOTAL = 1024;
/** Minimum length of a backup passphrase, in Unicode code points. */
export const MIN_PASSPHRASE_LENGTH = 12;
export const UINT32_MAX = 0xffffffff;
export const UINT64_MAX = 0xffffffffffffffffn;

/** Kinds of root entropy, each with its own derivation domain. */
export const VALID_SOURCE_TAGS = Object.freeze(["bip39", "slip39"] as const);

/** `bip39` for raw 24-word entropy, `slip39` for a recovered SLIP-0039 master secret. */
export type PqSeedSourceTag = (typeof VALID_SOURCE_TAGS)[number];

/** Options of `deriveMasterPrk`. Only own properties are read, and the camelCase name wins. */
export interface MasterPrkOptions {
  /** The BIP-39 passphrase (25th word), valid with the `bip39` source only. No passphrase when omitted or empty. */
  readonly bip39Passphrase?: string;
  /** Alias of `bip39Passphrase`, as spelled by the Python reference. */
  readonly bip39_passphrase?: string;
}

/** The three key generation inputs of leanSPHINCS-160, 20 bytes each. `skSeed` and `skPrf` are secret. */
export interface LeansphincsKeygenSeeds {
  readonly skSeed: Uint8Array;
  readonly skPrf: Uint8Array;
  readonly pkSeed: Uint8Array;
}

/** One scanned account. It carries public material only. Names and hex form (no `0x`) are those of the vectors. */
export interface AccountGapEntry {
  /** A `number` when it is a safe integer, else a `bigint`. */
  readonly chain_scope: number | bigint;
  readonly account_idx: number;
  readonly rotation_epoch: number;
  readonly pk_seed_hex: string;
}

/** Synchronous activity predicate of a recovery scan. */
export type AccountGapPredicate = (entry: AccountGapEntry) => boolean;

/** Options of `scanAccountGap`. Only own properties are read, and the camelCase name wins. */
export interface ScanAccountGapOptions {
  readonly rotationEpoch?: number;
  readonly rotation_epoch?: number;
  readonly isActive?: AccountGapPredicate | null;
  readonly is_active?: AccountGapPredicate | null;
}

/** One known-answer case, serialized exactly as `scripts/tools/glaux_pq_seed.py --vectors` does. */
export interface PqSeedVectorCase {
  readonly name: string;
  readonly source_tag: PqSeedSourceTag;
  readonly root_entropy_hex: string;
  readonly wallet_salt_hex: string;
  readonly bip39_passphrase: string;
  readonly chain_scope: number;
  readonly account_idx: number;
  readonly rotation_epoch: number;
  readonly argon2_salt_hex: string;
  readonly master_prk_hex: string;
  readonly slh_dsa_128s_seed_hex: string;
  readonly slh_sk_seed_hex: string;
  readonly slh_sk_prf_hex: string;
  readonly slh_pk_seed_hex: string;
  readonly ml_dsa_65_seed_hex: string;
  readonly leansphincs_seed_hex: string;
  readonly leansphincs_keygen_seed_60b_hex: string;
  readonly leansphincs_sk_seed_20b_hex: string;
  readonly leansphincs_sk_prf_20b_hex: string;
  readonly leansphincs_pk_seed_20b_hex: string;
}

/** The known-answer vectors, computed from fixed public inputs. */
export interface PqSeedVectors {
  readonly spec: string;
  readonly grover_bound_bits: number;
  readonly root_entropy_bytes: number;
  readonly cases: readonly PqSeedVectorCase[];
  readonly gap_scan_default: readonly AccountGapEntry[];
}

const SCHEME_SLH_DSA_128S = "slh-dsa-sha2-128s";
const SCHEME_ML_DSA_65 = "ml-dsa-65";
const SCHEME_LEANSPHINCS_160 = "lean-sphincs-160";

// ---------------------------------------------------------------------------------------------------------------
// Input checks.
// ---------------------------------------------------------------------------------------------------------------

function asBytes(value: unknown, name: string): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
  return value;
}

function checkUint32(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new TypeError(`${name} must be an integer`);
  }
  if (value < 0 || value > UINT32_MAX) {
    throw new RangeError(`${name} out of range [0, ${UINT32_MAX}]: ${value}`);
  }
  return value === 0 ? 0 : value; // -0 becomes 0
}

function checkUint64(value: unknown, name: string): bigint {
  let big: bigint;
  if (typeof value === "bigint") {
    big = value;
  } else if (typeof value === "number" && Number.isSafeInteger(value)) {
    big = BigInt(value);
  } else {
    throw new TypeError(`${name} must be a safe integer or a bigint`);
  }
  if (big < 0n || big > UINT64_MAX) {
    throw new RangeError(`${name} out of range [0, 2^64-1]: ${big}`);
  }
  return big;
}

function checkSourceTag(sourceTag: unknown): PqSeedSourceTag {
  if (sourceTag !== "bip39" && sourceTag !== "slip39") {
    throw new RangeError(`source_tag must be one of ${VALID_SOURCE_TAGS.join(", ")}, got ${String(sourceTag)}`);
  }
  return sourceTag;
}

function checkRoot(root32: unknown): Uint8Array {
  const root = asBytes(root32, "root_32");
  if (root.length !== ROOT_ENTROPY_BYTES) {
    throw new RangeError(
      `root_32 must be exactly ${ROOT_ENTROPY_BYTES} bytes (256-bit / 2^128 Grover bound), got ${root.length} bytes`,
    );
  }
  return root;
}

function checkPrk(prk: unknown): Uint8Array {
  const bytes = asBytes(prk, "prk");
  if (bytes.length !== PRK_BYTES) {
    throw new RangeError(`prk must be exactly ${PRK_BYTES} bytes, got ${bytes.length} bytes`);
  }
  return bytes;
}

/** In Unicode mode a valid surrogate pair is one supplementary code point, so only a lone surrogate matches. */
function hasLoneSurrogate(text: string): boolean {
  return /\p{Surrogate}/u.test(text);
}

/** The own property `camel`, else the own property `snake`, else `fallback`. Inherited properties are ignored. */
function ownOption(options: object, camel: string, snake: string, fallback: unknown): unknown {
  const record = options as Readonly<Record<string, unknown>>;
  if (Object.hasOwn(options, camel)) {
    return record[camel];
  }
  return Object.hasOwn(options, snake) ? record[snake] : fallback;
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as { readonly then?: unknown }).then === "function"
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Hashing and memory.
// ---------------------------------------------------------------------------------------------------------------

/** SHA-256 of the joined parts. They are absorbed one by one, so no joined copy of a secret is left behind. */
function sha256Parts(...parts: readonly Uint8Array[]): Uint8Array {
  const state = sha256.create();
  for (const part of parts) {
    state.update(part);
  }
  return state.digest();
}

function uint32be(value: number): Uint8Array {
  return uintToBytes(value, 4);
}

/** Hex text without `0x`, the form of the known-answer vectors. */
function plainHex(bytes: Uint8Array): string {
  return bytesToHex(bytes).slice(2);
}

/** RFC 5869 HKDF-Extract with HMAC-SHA-256. An empty salt stands for 32 zero bytes. */
export function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  const saltBytes = asBytes(salt, "salt");
  const ikmBytes = asBytes(ikm, "ikm");
  return extract(sha256, ikmBytes, saltBytes.length === 0 ? new Uint8Array(PRK_BYTES) : saltBytes);
}

/**
 * RFC 5869 HKDF-Expand with HMAC-SHA-256, for 1 to 8,160 bytes.
 *
 * The loop is written out because the library's `expand` returns a slice and leaves its own copy of the output in
 * memory. HKDF-Extract is HMAC with the salt as its key, so `hkdfExtract(prk, message)` is `HMAC(prk, message)`.
 */
export function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const prkBytes = checkPrk(prk);
  const infoBytes = asBytes(info, "info");
  if (typeof length !== "number" || !Number.isInteger(length)) {
    throw new TypeError("length must be an integer");
  }
  if (length <= 0 || length > 255 * PRK_BYTES) {
    throw new RangeError(`length must be in 1..${255 * PRK_BYTES}, got ${length}`);
  }

  const out = new Uint8Array(length);
  // T(i - 1) || info || uint8(i). T(0) is empty, so the first block skips the leading 32 bytes.
  const message = new Uint8Array(PRK_BYTES + infoBytes.length + 1);
  message.set(infoBytes, PRK_BYTES);
  try {
    for (let counter = 1, offset = 0; offset < length; counter++, offset += PRK_BYTES) {
      message[message.length - 1] = counter;
      const block = hkdfExtract(prkBytes, counter === 1 ? message.subarray(PRK_BYTES) : message);
      out.set(block.subarray(0, length - offset), offset);
      message.set(block);
      zeroize(block);
    }
  } finally {
    zeroize(message);
  }
  return out;
}

/** Overwrite `buf` with zeros in place. */
export function zeroize(buf: Uint8Array): void {
  if (!(buf instanceof Uint8Array)) {
    throw new TypeError("zeroize requires a Uint8Array");
  }
  buf.fill(0);
}

/**
 * Run `fn` on `buf`, then clear `buf`, also when `fn` throws.
 *
 * When `fn` returns a promise, `buf` is cleared once that promise settles, and the returned promise settles after
 * that. An asynchronous `fn` therefore never reads a buffer that was already cleared.
 */
export function ephemeralBuffer<T>(buf: Uint8Array, fn: (buf: Uint8Array) => T): T {
  if (!(buf instanceof Uint8Array)) {
    throw new TypeError("ephemeralBuffer requires a Uint8Array");
  }
  if (typeof fn !== "function") {
    throw new TypeError("ephemeralBuffer callback must be a function");
  }
  let pending = false;
  try {
    const result: unknown = fn(buf);
    if (isThenable(result)) {
      const settled = Promise.resolve(result).finally(() => zeroize(buf));
      pending = true;
      return settled as unknown as T;
    }
    return result as T;
  } finally {
    if (!pending) {
      zeroize(buf);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Backup passphrase policy.
// ---------------------------------------------------------------------------------------------------------------

function isForbiddenControlOrBom(char: string): boolean {
  const code = char.codePointAt(0) as number;
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0xfeff;
}

/**
 * Throw unless `passphrase` is acceptable for wrapping an offline backup.
 *
 * It refuses lone surrogates, control characters and the BOM, fewer than 12 code points once surrounding Unicode
 * spaces are trimmed, digits alone whatever separates them, and fewer than 6 distinct visible characters. A short PIN
 * falls to an offline search. The rule is the one of the Python reference. It is a floor and does not measure entropy.
 */
export function validateBackupPassphrase(passphrase: string): void {
  if (typeof passphrase !== "string") {
    throw new TypeError("passphrase must be a string");
  }
  if (hasLoneSurrogate(passphrase)) {
    throw new RangeError("passphrase contains invalid lone Unicode surrogate");
  }
  if (Array.from(passphrase).some(isForbiddenControlOrBom)) {
    throw new RangeError("passphrase contains forbidden control or BOM character");
  }
  const stripped = passphrase.replace(/^\p{Z}+|\p{Z}+$/gu, "");
  const codePoints = Array.from(stripped);
  if (codePoints.length < MIN_PASSPHRASE_LENGTH) {
    throw new RangeError(
      `backup passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters; short PIN wrapping is forbidden`,
    );
  }
  const compact = stripped.replace(/[\p{Z}\p{P}\p{S}\p{Cf}]/gu, "");
  if (compact.length > 0 && /^\p{N}+$/u.test(compact)) {
    throw new RangeError(
      "numeric-only PINs are forbidden for offline backup wrapping; " +
        "use a high-entropy passphrase or ML-KEM recovery key",
    );
  }
  const visible = codePoints.filter((char) => !/[\p{Z}\p{Cf}]/u.test(char));
  if (new Set(visible).size < 6) {
    throw new RangeError("backup passphrase has insufficient character diversity; use a high-entropy passphrase");
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Master PRK.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The 32-byte salt of an external Argon2id stretching, unique to the root:
 * `SHA-256("glaux-pq-v1:argon2:" || source_tag || root_32)`.
 */
export function deriveArgon2Salt(root32: Uint8Array, sourceTag: PqSeedSourceTag): Uint8Array {
  const root = checkRoot(root32);
  const tag = checkSourceTag(sourceTag);
  return sha256Parts(utf8ToBytes(`${SPEC_VERSION}:argon2:${tag}`), root);
}

/**
 * The 32-byte master PRK of a 256-bit root, `HKDF-Extract-SHA256(salt, root_32)`. The caller owns and clears it.
 *
 * The extract salt is one of:
 *
 * - no wallet salt, no passphrase: `"glaux-pq-v1:nopw:" || source_tag`;
 * - wallet salt only: `SHA-256("glaux-pq-v1:pw:" || source_tag || ":" || root_32 || uint32be(len) || wallet_salt)`;
 * - BIP-39 passphrase, with or without a wallet salt:
 *   `SHA-256("glaux-pq-v1:bip39-pw:" || root_32 || uint32be(32) || pw_dk || uint32be(len) || wallet_salt)`, where
 *   `pw_dk = PBKDF2-HMAC-SHA512(NFKD(passphrase), SHA-256("glaux-pq-v1:bip39-pw-salt:" || root_32), 2048, 32)`.
 *
 * `walletSalt` is empty or at least 16 bytes. SLIP-0039 binds its passphrase inside the recovered master secret, so a
 * passphrase with the `slip39` source is refused.
 */
export function deriveMasterPrk(
  root32: Uint8Array,
  sourceTag: PqSeedSourceTag,
  walletSalt: Uint8Array = new Uint8Array(0),
  options: MasterPrkOptions = {},
): Uint8Array {
  const root = checkRoot(root32);
  const tag = checkSourceTag(sourceTag);
  const salt = asBytes(walletSalt, "wallet_salt");

  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("options must be an object");
  }
  const passphrase = ownOption(options, "bip39Passphrase", "bip39_passphrase", "");
  if (typeof passphrase !== "string") {
    throw new TypeError("bip39_passphrase must be a string");
  }
  if (hasLoneSurrogate(passphrase)) {
    throw new RangeError("bip39_passphrase contains invalid lone Unicode surrogate");
  }
  if (passphrase.length > 0 && tag !== "bip39") {
    throw new RangeError(
      "bip39_passphrase is only valid with source_tag='bip39'; " +
        "SLIP-0039 binds its passphrase inside the recovered master secret",
    );
  }
  if (salt.length > 0 && salt.length < MIN_WALLET_SALT_BYTES) {
    throw new RangeError(
      `wallet_salt must be empty or at least ${MIN_WALLET_SALT_BYTES} bytes (128 bits), got ${salt.length} bytes`,
    );
  }

  if (passphrase.length === 0 && salt.length === 0) {
    return hkdfExtract(utf8ToBytes(`${SPEC_VERSION}:nopw:${tag}`), root);
  }

  let extractSalt: Uint8Array;
  if (passphrase.length > 0) {
    const normalized = utf8ToBytes(passphrase.normalize("NFKD"));
    const stretchSalt = sha256Parts(utf8ToBytes(`${SPEC_VERSION}:bip39-pw-salt:`), root);
    const stretched = pbkdf2(sha512, normalized, stretchSalt, { c: BIP39_PBKDF2_ITERATIONS, dkLen: PRK_BYTES });
    extractSalt = sha256Parts(
      utf8ToBytes(`${SPEC_VERSION}:bip39-pw:`),
      root,
      uint32be(stretched.length),
      stretched,
      uint32be(salt.length),
      salt,
    );
    zeroize(normalized);
    zeroize(stretchSalt);
    zeroize(stretched);
  } else {
    extractSalt = sha256Parts(utf8ToBytes(`${SPEC_VERSION}:pw:${tag}:`), root, uint32be(salt.length), salt);
  }
  try {
    return hkdfExtract(extractSalt, root);
  } finally {
    zeroize(extractSalt);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Child seeds.
// ---------------------------------------------------------------------------------------------------------------

/** `ctx(scheme)`, the fixed-length framing of one account of one scheme. */
function buildContext(scheme: string, chainScope: unknown, accountIdx: unknown, rotationEpoch: unknown): Uint8Array {
  const scope = checkUint64(chainScope, "chain_scope");
  const account = checkUint32(accountIdx, "account_idx");
  const epoch = checkUint32(rotationEpoch, "rotation_epoch");
  return concatBytes(
    utf8ToBytes(`${SPEC_VERSION}/${scheme}/`),
    uintToBytes(scope, 8),
    uint32be(account),
    uint32be(epoch),
  );
}

function expandLabel(prk: Uint8Array, context: Uint8Array, label: string, length: number): Uint8Array {
  return hkdfExpand(prk, concatBytes(context, utf8ToBytes(label)), length);
}

/** Join secret parts into a new array and clear them. */
function joinAndClear(...parts: readonly Uint8Array[]): Uint8Array {
  const joined = concatBytes(...parts);
  parts.forEach(zeroize);
  return joined;
}

/**
 * The public 16-byte `PK.seed` of an SLH-DSA-SHA2-128s account (label `/pk`).
 *
 * `chainScope` is 0 for multichain reserve keys or an EVM chain ID, as a safe integer or a `bigint` below 2^64.
 */
export function deriveSlhDsa128sPkSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_SLH_DSA_128S, chainScope, accountIdx, rotationEpoch);
  return expandLabel(prk, context, "/pk", SLH_DSA_128S_PK_SEED_BYTES);
}

/**
 * The 48-byte FIPS 205 seed `SK.seed || SK.prf || PK.seed` of an SLH-DSA-SHA2-128s account, as `slhKeygen` takes it.
 *
 * The secret half (label `/sk`) and `PK.seed` (label `/pk`) are separate HKDF outputs.
 */
export function deriveSlhDsa128sSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_SLH_DSA_128S, chainScope, accountIdx, rotationEpoch);
  return joinAndClear(
    expandLabel(prk, context, "/sk", SLH_DSA_128S_SK_BYTES),
    expandLabel(prk, context, "/pk", SLH_DSA_128S_PK_SEED_BYTES),
  );
}

/** The 32-byte FIPS 204 seed `xi` of an ML-DSA-65 account. */
export function deriveMlDsa65Seed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_ML_DSA_65, chainScope, accountIdx, rotationEpoch);
  return expandLabel(prk, context, "/sk", ML_DSA_65_SEED_BYTES);
}

/** The 32-byte leanSPHINCS-160 master subseed. New code should use `deriveLeansphincs60bSeed`. */
export function deriveLeansphincsSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_LEANSPHINCS_160, chainScope, accountIdx, rotationEpoch);
  return expandLabel(prk, context, "/sk", LEANSPHINCS_SEED_BYTES);
}

/** The public 20-byte `PK.seed` of a leanSPHINCS-160 account (label `/pk`). */
export function deriveLeansphincsPkSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_LEANSPHINCS_160, chainScope, accountIdx, rotationEpoch);
  return expandLabel(prk, context, "/pk", LEANSPHINCS_N_BYTES);
}

/** The three 20-byte leanSPHINCS-160 inputs, under the disjoint labels `/sk-seed`, `/sk-prf` and `/pk`. */
export function deriveLeansphincsKeygenSeeds(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): LeansphincsKeygenSeeds {
  const context = buildContext(SCHEME_LEANSPHINCS_160, chainScope, accountIdx, rotationEpoch);
  return {
    skSeed: expandLabel(prk, context, "/sk-seed", LEANSPHINCS_N_BYTES),
    skPrf: expandLabel(prk, context, "/sk-prf", LEANSPHINCS_N_BYTES),
    pkSeed: expandLabel(prk, context, "/pk", LEANSPHINCS_N_BYTES),
  };
}

/** The 60-byte leanSPHINCS-160 seed `SK.seed || SK.prf || PK.seed`. */
export function deriveLeansphincs60bSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const { skSeed, skPrf, pkSeed } = deriveLeansphincsKeygenSeeds(prk, chainScope, accountIdx, rotationEpoch);
  return joinAndClear(skSeed, skPrf, pkSeed);
}

// ---------------------------------------------------------------------------------------------------------------
// Recovery scan.
// ---------------------------------------------------------------------------------------------------------------

/**
 * Scan hardened SLH-DSA-SHA2-128s account indices from 0. Entries carry the public `PK.seed` only.
 *
 * Without `isActive` it returns the window `0 .. gapLimit - 1`. With `isActive` it returns the active entries, and
 * stops after `gapLimit` consecutive inactive indices or at index 1,024. `gapLimit` is 1 to 64.
 *
 * `isActive` is synchronous. A returned promise is refused with `TypeError`, since it would read as active. For a
 * network lookup, take the window first and query its entries.
 *
 * The fourth argument is the rotation epoch or an options object, which then replaces the fifth argument.
 */
export function scanAccountGap(
  prk: Uint8Array,
  chainScope: number | bigint,
  gapLimit: number = DEFAULT_GAP_LIMIT,
  rotationEpoch: number | ScanAccountGapOptions = 0,
  isActive: AccountGapPredicate | null = null,
): AccountGapEntry[] {
  let epochArg: unknown = rotationEpoch;
  let activeArg: unknown = isActive;
  if (rotationEpoch !== null && typeof rotationEpoch === "object" && !Array.isArray(rotationEpoch)) {
    epochArg = ownOption(rotationEpoch, "rotationEpoch", "rotation_epoch", 0) ?? 0;
    activeArg = ownOption(rotationEpoch, "isActive", "is_active", null) ?? null;
  }

  const prkBytes = checkPrk(prk);
  const scope = checkUint64(chainScope, "chain_scope");
  const epoch = checkUint32(epochArg, "rotation_epoch");
  const limit = checkUint32(gapLimit, "gap_limit");
  if (limit === 0 || limit > MAX_GAP_LIMIT) {
    throw new RangeError(`gap_limit must be in 1..${MAX_GAP_LIMIT}, got ${gapLimit}`);
  }
  if (activeArg !== null && typeof activeArg !== "function") {
    throw new TypeError("is_active must be a function or null");
  }

  const scopeValue = scope <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(scope) : scope;
  const entryAt = (accountIdx: number): AccountGapEntry => ({
    chain_scope: scopeValue,
    account_idx: accountIdx,
    rotation_epoch: epoch,
    pk_seed_hex: plainHex(deriveSlhDsa128sPkSeed(prkBytes, scope, accountIdx, epoch)),
  });

  if (activeArg === null) {
    return Array.from({ length: limit }, (_, accountIdx) => entryAt(accountIdx));
  }

  const predicate = activeArg as (entry: AccountGapEntry) => unknown;
  const found: AccountGapEntry[] = [];
  for (let accountIdx = 0, inactive = 0; inactive < limit && accountIdx < MAX_SCAN_TOTAL; accountIdx++) {
    const entry = entryAt(accountIdx);
    const active = predicate(entry);
    if (isThenable(active)) {
      throw new TypeError("is_active must be synchronous");
    }
    if (active) {
      found.push(entry);
      inactive = 0;
    } else {
      inactive++;
    }
  }
  return found;
}

// ---------------------------------------------------------------------------------------------------------------
// Known-answer vectors.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The known-answer vectors of the derivation, from fixed public inputs that must never hold funds.
 *
 * `JSON.stringify(buildVectors(), null, 2)` is the output of `scripts/tools/glaux_pq_seed.py --vectors`.
 */
export function buildVectors(): PqSeedVectors {
  const root = Uint8Array.from({ length: ROOT_ENTROPY_BYTES }, (_, index) => index);
  const walletSalt = Uint8Array.from({ length: MIN_WALLET_SALT_BYTES }, (_, index) => 0xa0 + index);
  const noSalt = new Uint8Array(0);

  const inputs: readonly (readonly [
    name: string, tag: PqSeedSourceTag, salt: Uint8Array, passphrase: string,
    scope: number, account: number, epoch: number,
  ])[] = [
    ["bip39_nopw_global_0_0", "bip39", noSalt, "", 0, 0, 0],
    ["slip39_nopw_global_0_0", "slip39", noSalt, "", 0, 0, 0],
    ["bip39_salted_global_0_0", "bip39", walletSalt, "", 0, 0, 0],
    ["slip39_salted_mainnet_1_2", "slip39", walletSalt, "", 1, 1, 2],
    ["bip39_nopw_sepolia_15_0", "bip39", noSalt, "", 11155111, 15, 0],
    ["bip39_passphrase_global_0_0", "bip39", noSalt, "correct-horse-battery-staple-92!", 0, 0, 0],
  ];

  const cases = inputs.map(([name, tag, salt, passphrase, scope, account, epoch]): PqSeedVectorCase => {
    const prk = deriveMasterPrk(root, tag, salt, { bip39Passphrase: passphrase });
    const slh = deriveSlhDsa128sSeed(prk, scope, account, epoch);
    const lean = deriveLeansphincs60bSeed(prk, scope, account, epoch);
    // The property order is part of the serialized form.
    return {
      name,
      source_tag: tag,
      root_entropy_hex: plainHex(root),
      wallet_salt_hex: plainHex(salt),
      bip39_passphrase: passphrase,
      chain_scope: scope,
      account_idx: account,
      rotation_epoch: epoch,
      argon2_salt_hex: plainHex(deriveArgon2Salt(root, tag)),
      master_prk_hex: plainHex(prk),
      slh_dsa_128s_seed_hex: plainHex(slh),
      slh_sk_seed_hex: plainHex(slh.subarray(0, 16)),
      slh_sk_prf_hex: plainHex(slh.subarray(16, 32)),
      slh_pk_seed_hex: plainHex(slh.subarray(32, 48)),
      ml_dsa_65_seed_hex: plainHex(deriveMlDsa65Seed(prk, scope, account, epoch)),
      leansphincs_seed_hex: plainHex(deriveLeansphincsSeed(prk, scope, account, epoch)),
      leansphincs_keygen_seed_60b_hex: plainHex(lean),
      leansphincs_sk_seed_20b_hex: plainHex(lean.subarray(0, 20)),
      leansphincs_sk_prf_20b_hex: plainHex(lean.subarray(20, 40)),
      leansphincs_pk_seed_20b_hex: plainHex(lean.subarray(40, 60)),
    };
  });

  return {
    spec: SPEC_VERSION,
    grover_bound_bits: 128,
    root_entropy_bytes: ROOT_ENTROPY_BYTES,
    cases,
    gap_scan_default: scanAccountGap(deriveMasterPrk(root, "bip39"), 0),
  };
}
